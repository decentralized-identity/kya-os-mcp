/**
 * The default sender of call records (./call-record.ts): the sink an author imports and gives to
 * `delegation.callRecords`. It signs a record once and keeps the signed text in a store, sends the
 * queue in batches to the address the wallet's DID document names, one wallet and one server to a
 * request, and keeps what the wallet cannot take yet for up to 23 hours, an hour less than the wallet
 * takes a record.
 *
 * A call never waits for it and never fails because of it: each method gives back a promise that does
 * not reject. This file queues records and says when to send. A pass over the queue is
 * ./call-record-delivery.ts, and a request to a wallet ./call-record-wallet.ts. At most one pass runs at a
 * time. A sender remembers who had a turn and which wallet failed, so a process makes one and keeps it.
 */

import { logger } from '../logging/index.js';
import { RuntimeFetchProvider } from '../providers/runtime-fetch.js';
import type { FetchProvider } from '../providers/base.js';
import { describeValue } from '../utils/describe-value.js';
import { developmentMode } from '../utils/development-mode.js';
import { CALL_RECORD_MAX_AGE_SECONDS } from './call-record.js';
import { createCallRecordDelivery, LEAST_WAIT_SECONDS, type CallRecordDropped } from './call-record-delivery.js';
import { callRecordSecretOf } from './call-record-key.js';
import { callRecordServerOnWeb } from './call-record-service.js';
import { signCallRecord, type CallRecordCall, type CallRecordSigner, type CallRecordStop } from './call-record-signing.js';
import type { CallRecordGate, CallRecordSink } from './call-record-sink.js';
import { callRecordSink } from './call-record-tap.js';
import { guardCallRecordStore } from './call-record-store-guard.js';
import { callRecordRow, createMemoryCallRecordStore, type CallRecordRow, type CallRecordStore } from './call-record-store.js';
import { createCallRecordWallets, MOST_WAIT_SECONDS } from './call-record-wallet.js';

export type { CallRecordDropped } from './call-record-delivery.js';

/** What a sender tells of a record it gave up on, never the record itself. */
export interface CallRecordDrop {
  readonly grant: string;
  readonly jti: string;
  readonly why: CallRecordDropped;
  /** The fault the wallet gave, for `refused`. */
  readonly fault?: string;
}

export interface CallRecordSenderOptions {
  /** Where records wait. Default: in memory, which a restart empties. A runtime gives its own. */
  readonly store?: CallRecordStore;
  /** The most records the store holds of each server, over which it drops that server's oldest calls first, and its stops last. Default 10,000. */
  readonly limit?: number;
  /** 32 bytes the record keys derive from. Default: the seed of a base64 private key. An identity that is a `CryptoKey` has none to give, and no server of it is made without one. */
  readonly secret?: Uint8Array;
  readonly fetchProvider?: FetchProvider;
  /** Take a wallet whose address is a local host, over http too, as a local demo has it. Default `false`. */
  readonly development?: boolean;
  /** How long a wallet has to answer, and the store, in milliseconds. Default 10,000. */
  readonly timeoutMs?: number;
  /** The time, in milliseconds since the epoch. Default the clock's. */
  readonly now?: () => number;
  /** How long a record is kept for a later try, in seconds. Default 82,800: 23 hours. */
  readonly retryForSeconds?: number;
  /**
   * Whether the sender sends by itself, with a timer that does not keep a process alive. Default: where
   * it keeps its own store. A runtime that gives a store calls {@link CallRecordSender.flush} from its own alarm,
   * or sets this, and the sender also sends what the store held before it was made.
   */
  readonly autoFlush?: boolean;
  /** Called for each record given up on, and again where the store failed to end it. */
  readonly onDrop?: (drop: CallRecordDrop) => void;
}

/** A sink that also sends what it was told, and is what `delegation.callRecords` takes: it is its own gate. */
export interface CallRecordSender extends CallRecordSink, CallRecordGate {
  /**
   * Throws a `TypeError` that says what to give for a signer no record can be made of: one whose private
   * key is a `CryptoKey`, where the author gave no `secret`. The middleware asks it as it is made. A host
   * that signs its own records can check this when setting up its sender.
   */
  assertSigner(signer: CallRecordSigner): void;
  /**
   * Whether the record is kept, or needs no keeping (the server is not on the web). `false` means the queue
   * dropped it, signing failed, or the store failed. A host that tells a stop again after `false` waits in
   * between, for that stop alone: one that cannot be signed stays `false`, and is to hold up no other.
   */
  record(call: CallRecordCall, signer: CallRecordSigner): Promise<boolean>;
  stopped(stop: CallRecordStop, signer: CallRecordSigner): Promise<boolean>;
  /**
   * Waits for submissions already started, sends what is due, and resolves to when the next record is due in
   * whole seconds since the epoch, or `undefined` for none. It starts no request after ten seconds: what is
   * still due then is due now. A call while a pass runs joins it. Never rejects.
   */
  flush(): Promise<number | undefined>;
}

/** How soon after a record is queued the sender sends, in milliseconds. */
const SOON_MS = 1_000;
/** The most stops it remembers having sent. */
const MOST_STOPS_KEPT = 1_000;

/** Why no record can be made of `signer`, whose key gives no secret, and what to give. */
const noSecretOf = (signer: CallRecordSigner): string =>
  `[kya-os] No call record can be made of ${describeValue(signer.did)}: its private key is a CryptoKey, or shorter than 32 bytes, so the record keys cannot be derived from it. ` +
  'Give createCallRecordSender({ secret }) 32 random bytes of your own, and keep them: they show later what a record stands for.';

export function createCallRecordSender(options: CallRecordSenderOptions = {}): CallRecordSender {
  if (options.secret !== undefined) callRecordSecretOf('', options.secret);
  const limit = options.limit ?? 10_000;
  const development = developmentMode(options.development, 'CallRecordSenderOptions.development');
  const timeoutMs = options.timeoutMs ?? 10_000;
  const store = guardCallRecordStore(options.store ?? createMemoryCallRecordStore(), timeoutMs);
  const fetchProvider = options.fetchProvider ?? new RuntimeFetchProvider({ development, dependencyTimeoutMs: timeoutMs });
  const clock = options.now ?? Date.now;
  const seconds = (): number => Math.floor(clock() / 1000);
  const retryFor = Math.min(options.retryForSeconds ?? CALL_RECORD_MAX_AGE_SECONDS - 3_600, CALL_RECORD_MAX_AGE_SECONDS - 3_600);
  const autoFlush = options.autoFlush ?? options.store === undefined;
  const wallets = createCallRecordWallets({ fetchProvider, development, timeoutMs, now: clock });
  const deliver = createCallRecordDelivery({ store, wallets, seconds, retryFor, onKept: noteKept, onDrop: drop });
  const said = new Set<string>();
  const stopsSent = new Set<string>();
  const pending = new Set<Promise<boolean>>();
  /** Whether the last record was kept. The log says once that records are not, until one is again. */
  let keeping = true;
  /** Whether the queue could be read last time. The log says this once too. */
  let reading = true;
  let pass: Promise<number | undefined> | undefined;
  let submitted = 0;
  let included = 0;
  // Both times are of the clock that does not jump: a machine that slept, or whose clock was set, keeps no record waiting.
  let timer: ReturnType<typeof setTimeout> | undefined;
  /** When `timer` fires. */
  let timerAt = 0;
  /** Until when the sender starts no pass of its own, after the store failed. */
  let restsUntil = 0;

  /** Logs `line` once for `topic`. */
  const sayOnce = (topic: string, line: string): void => {
    if (said.has(topic)) return;
    said.add(topic);
    logger.warn(line);
  };

  const idsOf = (row: CallRecordRow): Pick<CallRecordDrop, 'jti' | 'grant'> => {
    const [, , , jti, grant] = JSON.parse(row.key) as [string, string, string, string, string];
    return { jti, grant };
  };

  function drop(row: CallRecordRow, why: CallRecordDropped, fault?: string): void {
    if (!options.onDrop) return;
    const failed = (): void => logger.warn('[kya-os] The call record drop handler failed.');
    try {
      void Promise.resolve(options.onDrop({ ...idsOf(row), why, ...(fault === undefined ? {} : { fault }) })).catch(failed);
    } catch {
      failed();
    }
  }

  const stopKey = (iss: string, wallet: string, grant: string): string => JSON.stringify([iss, wallet, grant]);

  /** Remembers a stop the wallet has, so that the next call of that agent does not send it again. */
  function noteKept(row: CallRecordRow): void {
    if (row.event !== 'stopped') return;
    stopsSent.add(stopKey(row.iss, row.wallet, idsOf(row).grant));
    if (stopsSent.size > MOST_STOPS_KEPT) stopsSent.delete(stopsSent.values().next().value as string);
  }

  /**
   * Schedules the next pass in `ms`, by a timer that does not keep a process alive. A sooner time
   * replaces a later one, so one wallet's retry an hour away holds up no other wallet's records.
   */
  function schedule(ms: number): void {
    if (!autoFlush) return;
    const now = performance.now();
    const wait = Math.max(ms, restsUntil - now);
    if (timer !== undefined) {
      if (timerAt <= now + wait) return;
      clearTimeout(timer);
    }
    timerAt = now + wait;
    timer = setTimeout(() => {
      timer = undefined;
      // The store failed since this was set.
      if (performance.now() < restsUntil) return schedule(0);
      // What a pass under way did not see is due when it ends, and then waits for the timer like the rest.
      void (pass ?? flush()).then((next) => {
        if (next !== undefined) schedule(Math.min(Math.max(next * 1000 - clock(), SOON_MS), MOST_WAIT_SECONDS * 1000));
      });
    }, wait);
    (timer as { unref?: () => void }).unref?.();
  }

  function submit(what: CallRecordCall | CallRecordStop, signer: CallRecordSigner): Promise<boolean> {
    submitted++;
    const result = queue(what, signer);
    pending.add(result);
    void result.finally(() => pending.delete(result));
    return result;
  }

  async function queue(what: CallRecordCall | CallRecordStop, signer: CallRecordSigner): Promise<boolean> {
    try {
      if (!callRecordServerOnWeb(signer.did)) {
        sayOnce(`web:${signer.did}`, `[kya-os] No call record is sent for ${describeValue(signer.did)}: its DID is not on the web, so no wallet can read its DID document to check a record.`);
        return true;
      }
      if (!('scopes' in what) && stopsSent.has(stopKey(signer.did, what.wallet, what.grant))) return true;
      const secret = callRecordSecretOf(signer.privateKey, options.secret);
      if (secret === undefined) {
        sayOnce('secret', noSecretOf(signer));
        return false;
      }
      const jws = await signCallRecord(what, signer, secret);
      const row = callRecordRow(jws, seconds());
      const dropped = await store.put([row], limit);
      keeping = true;
      for (const lost of dropped) drop(lost, 'queue_full');
      if (dropped.some(({ key }) => key === row.key)) return false;
      schedule(SOON_MS);
      return true;
    } catch {
      if (keeping) logger.warn('[kya-os] Could not sign or store a call record. Nothing more is said of it until one is kept again.');
      keeping = false;
      return false;
    }
  }

  /** When the next pass is due after the store failed: never "none", or a runtime would set no alarm, and what is queued would sit until the next call. */
  function restAfterFailure(): number {
    restsUntil = performance.now() + LEAST_WAIT_SECONDS * 1000;
    return seconds() + LEAST_WAIT_SECONDS;
  }

  async function run(): Promise<number | undefined> {
    try {
      included = submitted;
      await Promise.all(pending);
      const stored = await deliver();
      const next = await store.next();
      reading = true;
      return stored ? next : Math.max(next ?? 0, restAfterFailure());
    } catch {
      if (reading) logger.warn('[kya-os] Could not read the call record queue. Nothing more is said of it until it can be read again.');
      reading = false;
      return restAfterFailure();
    }
  }

  function flush(): Promise<number | undefined> {
    // A second flush after another submission must also cover work that missed the active snapshot.
    if (pass && included !== submitted) return pass.then(flush);
    pass ??= run().finally(() => {
      pass = undefined;
    });
    return pass;
  }

  const sink: CallRecordSink = {
    assertSigner(signer) {
      if (callRecordSecretOf(signer.privateKey, options.secret) === undefined) throw new TypeError(noSecretOf(signer));
    },
    record: submit,
    stopped: submit,
  };
  // What a given store holds from before a restart goes out though no call comes.
  if (options.store !== undefined) schedule(SOON_MS);
  return { ...sink, ...callRecordSink(sink), flush } as CallRecordSender;
}
