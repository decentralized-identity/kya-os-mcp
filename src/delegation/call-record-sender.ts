/**
 * The default sender of call records (./call-record.ts): the sink an author imports and gives to
 * `delegation.callRecords`. It signs a record once and keeps the signed text in a store, sends the
 * queue in batches to the address the wallet's DID document names, one wallet and one server to a
 * request, and keeps what the wallet cannot take yet for up to 23 hours, an hour less than the wallet
 * takes a record.
 *
 * A call never waits for it and never fails because of it: each method gives back a promise that does
 * not reject. One wallet that does not answer holds up no other, and at most one pass runs at a time.
 * The address is read from the DID document of a wallet a stranger may have named, and the request
 * follows no redirect, waits a limited time, and reads a limited answer.
 */

import { logger } from '../logging/index.js';
import { RuntimeFetchProvider } from '../providers/runtime-fetch.js';
import type { FetchProvider } from '../providers/base.js';
import { readCappedBody } from '../utils/bounded-read.js';
import { answerWithinDeadline } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { developmentMode } from '../utils/development-mode.js';
import { loggedWords } from '../utils/thrown-words.js';
import { CALL_RECORD_MAX_AGE_SECONDS, CALL_RECORD_MAX_BATCH, CALL_RECORD_MAX_BODY_BYTES } from './call-record.js';
import { callRecordSecretOf } from './call-record-key.js';
import { readCallRecordService, callRecordServerOnWeb } from './call-record-service.js';
import { signCallRecord, type CallRecordCall, type CallRecordSigner, type CallRecordStop } from './call-record-signing.js';
import type { CallRecordGate, CallRecordSink } from './call-record-sink.js';
import { callRecordSink } from './call-record-tap.js';
import { callRecordRow, createMemoryCallRecordStore, type CallRecordRow, type CallRecordStore } from './call-record-store.js';

/** Why a record left the queue without a wallet keeping it. */
export type CallRecordDropped = 'too_old' | 'queue_full' | 'refused' | 'no_address';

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
  /** How long a wallet has to answer, in milliseconds. Default 10,000. */
  readonly timeoutMs?: number;
  /** The time, in milliseconds since the epoch. Default the clock's. */
  readonly now?: () => number;
  /** How long a record is kept for a later try, in seconds. Default 82,800: 23 hours. */
  readonly retryForSeconds?: number;
  /**
   * Whether the sender sends by itself, with a timer that does not keep a process alive. Default: where
   * it keeps its own store. A runtime that gives a store calls {@link CallRecordSender.flush} from its own alarm.
   */
  readonly autoFlush?: boolean;
  /** Called for each record given up on. */
  readonly onDrop?: (drop: CallRecordDrop) => void;
}

/** A sink that also sends what it was told, and is what `delegation.callRecords` takes: it is its own gate. */
export interface CallRecordSender extends CallRecordSink, CallRecordGate {
  /**
   * Throws a `TypeError` that says what to give for a signer no record can be made of: one whose private
   * key is a `CryptoKey`, where the author gave no `secret`. The middleware asks it as it is made. A host
   * that signs its own grant requests asks it before it states `records: true`.
   */
  assertSigner(signer: CallRecordSigner): void;
  /** Whether the record is kept, or needs no keeping (the server is not on the web). `false` says it was not kept: a store failed, or no record can be made of the signer. */
  record(call: CallRecordCall, signer: CallRecordSigner): Promise<boolean>;
  stopped(stop: CallRecordStop, signer: CallRecordSigner): Promise<boolean>;
  /**
   * Sends every record that is due now, once, and resolves when those tries are over, to when the next
   * record is due in whole seconds since the epoch, or `undefined` for none. A call while a pass runs
   * joins it. Never rejects.
   */
  flush(): Promise<number | undefined>;
}

/** What a pass reads from the store at once. */
const MOST_DUE = 1_000;
/** The most of a wallet's answer that is read, in bytes: a hundred results are a few thousand. */
const MOST_ANSWER_BYTES = 65_536;
/** How long a wallet's address is kept, in seconds. */
const ADDRESS_KEPT_SECONDS = 300;
/** The longest a record waits for a later try, in seconds, whatever a wallet says. */
const MOST_WAIT_SECONDS = 3_600;
/** How soon after a record is queued the sender sends, in milliseconds. */
const SOON_MS = 1_000;
/** The most stops it remembers having sent. */
const MOST_STOPS_KEPT = 1_000;
/** The envelope of a request, `{"records":[` and `]}`, in bytes. */
const ENVELOPE_BYTES = 14;

/** The seconds a try `tries` times made waits: 30, doubling, at most an hour. */
const backoff = (tries: number): number => Math.min(30 * 2 ** Math.min(tries, 10), MOST_WAIT_SECONDS);

/** What `Retry-After` says, in seconds from `at`: whole seconds or an HTTP date; `undefined` for neither. */
function retryAfterOf(header: string | null, at: number): number | undefined {
  if (header === null) return undefined;
  const seconds = /^\d+$/.test(header.trim()) ? Number(header) : (Date.parse(header) / 1000 - at);
  return Number.isFinite(seconds) ? Math.min(Math.max(Math.ceil(seconds), 1), MOST_WAIT_SECONDS) : undefined;
}

/** Why no record can be made of `signer`, whose key gives no secret, and what to give. */
const noSecretOf = (signer: CallRecordSigner): string =>
  `[kya-os] No call record can be made of ${describeValue(signer.did)}: its private key is a CryptoKey, or shorter than 32 bytes, so the record keys cannot be derived from it. ` +
  'Give createCallRecordSender({ secret }) 32 random bytes of your own, and keep them: they show later what a record stands for.';

/** The wallet's answer: its status, `Retry-After`, and body as JSON, or `undefined` where it is none. */
interface Answer {
  readonly status: number;
  readonly retryAfter: string | null;
  readonly body: unknown;
}

export function createCallRecordSender(options: CallRecordSenderOptions = {}): CallRecordSender {
  if (options.secret !== undefined) callRecordSecretOf('', options.secret);
  const store = options.store ?? createMemoryCallRecordStore();
  const limit = options.limit ?? 10_000;
  const development = developmentMode(options.development, 'CallRecordSenderOptions.development');
  const timeoutMs = options.timeoutMs ?? 10_000;
  const fetchProvider = options.fetchProvider ?? new RuntimeFetchProvider({ development, dependencyTimeoutMs: timeoutMs });
  const clock = options.now ?? Date.now;
  const seconds = (): number => Math.floor(clock() / 1000);
  const retryFor = Math.min(options.retryForSeconds ?? CALL_RECORD_MAX_AGE_SECONDS - 3_600, CALL_RECORD_MAX_AGE_SECONDS - 3_600);
  const autoFlush = options.autoFlush ?? options.store === undefined;
  const said = new Set<string>();
  const stopsSent = new Set<string>();
  const addresses = new Map<string, { until: number; address: string | undefined | 'unreadable' }>();
  let pass: Promise<number | undefined> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  /** When `timer` fires, in milliseconds since the epoch. */
  let timerAt = 0;

  /** Logs `line` once for `topic`. */
  const sayOnce = (topic: string, line: string): void => {
    if (said.has(topic)) return;
    said.add(topic);
    logger.warn(line);
  };

  const drop = (row: CallRecordRow, why: CallRecordDropped, fault?: string): void => {
    const at = row.key.indexOf(' ');
    const [jti, grant] = [row.key.slice(0, at), row.key.slice(at + 1)];
    try {
      options.onDrop?.({ grant, jti, why, ...(fault === undefined ? {} : { fault }) });
    } catch (error) {
      logger.warn(`[kya-os] onDrop of a call record threw: ${loggedWords(error)}`);
    }
  };

  /**
   * Schedules the next pass in `ms`, by a timer that does not keep a process alive. A sooner time
   * replaces a later one, so one wallet's retry an hour away holds up no other wallet's records.
   */
  function schedule(ms: number): void {
    if (!autoFlush) return;
    const at = clock() + ms;
    if (timer !== undefined) {
      if (timerAt <= at) return;
      clearTimeout(timer);
    }
    timerAt = at;
    timer = setTimeout(() => {
      timer = undefined;
      void flush().then((next) => {
        if (next !== undefined) schedule(Math.max(next * 1000 - clock(), SOON_MS));
      });
    }, ms);
    (timer as { unref?: () => void }).unref?.();
  }

  async function queue(what: CallRecordCall | CallRecordStop, signer: CallRecordSigner): Promise<boolean> {
    try {
      if (!callRecordServerOnWeb(signer.did)) {
        sayOnce(`web:${signer.did}`, `[kya-os] No call record is sent for ${describeValue(signer.did)}: its DID is not on the web, so no wallet can read its DID document to check a record.`);
        return true;
      }
      const secret = callRecordSecretOf(signer.privateKey, options.secret);
      if (secret === undefined) {
        sayOnce('secret', noSecretOf(signer));
        return false;
      }
      const stop = 'scopes' in what ? undefined : `${signer.did}\u0000${what.grant}`;
      if (stop !== undefined && stopsSent.has(stop)) return true;
      const jws = await signCallRecord(what, signer, secret);
      const row = callRecordRow(jws, seconds());
      for (const dropped of await store.put([row], limit)) drop(dropped, 'queue_full');
      if (stop !== undefined) {
        stopsSent.add(stop);
        if (stopsSent.size > MOST_STOPS_KEPT) stopsSent.delete(stopsSent.values().next().value as string);
      }
      schedule(SOON_MS);
      return true;
    } catch (error) {
      logger.warn(`[kya-os] A call record was not kept: ${loggedWords(error)}`);
      return false;
    }
  }

  /** The address `wallet` takes records at, `undefined` where its document names none, `unreadable` where it could not be read. */
  async function addressOf(wallet: string, at: number): Promise<string | undefined | 'unreadable'> {
    const kept = addresses.get(wallet);
    if (kept !== undefined && kept.until > at) return kept.address;
    let address: string | undefined | 'unreadable';
    try {
      const document = await answerWithinDeadline('the wallet\'s DID document', () => fetchProvider.resolveDID(wallet), timeoutMs);
      address = document === null ? 'unreadable' : readCallRecordService(document, wallet, { development })?.records;
    } catch (error) {
      logger.warn(`[kya-os] The DID document of the wallet ${describeValue(wallet)} could not be read: ${loggedWords(error)}`);
      address = 'unreadable';
    }
    if (address !== 'unreadable') addresses.set(wallet, { until: at + ADDRESS_KEPT_SECONDS, address });
    return address;
  }

  /** One request: the records in `jws`, to `address`. Rejects for what the wallet did not answer in time or in form. */
  async function post(address: string, jws: readonly string[]): Promise<Answer> {
    const signal = AbortSignal.timeout(timeoutMs);
    const ask = async (): Promise<Answer> => {
      const response = await fetchProvider.fetch(address, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ records: jws }),
        redirect: 'manual',
        signal,
      });
      const bytes = response.body === null
        ? new Uint8Array()
        : await readCappedBody(response.body, { maxBytes: MOST_ANSWER_BYTES, signal, tooLarge: () => new Error(`the answer is longer than ${MOST_ANSWER_BYTES} bytes`) });
      let body: unknown;
      try {
        body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      } catch {
        body = undefined;
      }
      return { status: response.status, retryAfter: response.headers.get('retry-after'), body };
    };
    return answerWithinDeadline('the wallet', ask, timeoutMs);
  }

  /** `rows` kept for a later try, each at the time `due` gives, the rows of one time together. */
  async function keepLater(rows: readonly CallRecordRow[], due: (row: CallRecordRow) => number): Promise<void> {
    const byTime = new Map<number, string[]>();
    for (const row of rows) byTime.set(due(row), [...(byTime.get(due(row)) ?? []), row.key]);
    for (const [at, keys] of byTime) await store.later(keys, at);
  }

  /**
   * Sends `batch`. Gives back how many seconds the wallet should be left alone, where it did not answer
   * as it should: a 429, a 503, no answer, or an answer that cannot be read. The rest of its rows are
   * then kept for later without being sent.
   */
  async function sendBatch(address: string, batch: readonly CallRecordRow[]): Promise<number | undefined> {
    const at = seconds();
    const later = async (rows: readonly CallRecordRow[], wait?: number): Promise<number> => {
      const waited = wait ?? backoff(Math.max(...rows.map(({ tries }) => tries)));
      await keepLater(rows, () => at + waited);
      return waited;
    };
    let answer: Answer;
    try {
      answer = await post(address, batch.map(({ jws }) => jws));
    } catch (error) {
      logger.warn(`[kya-os] A wallet did not take ${batch.length} call records: ${loggedWords(error)}`);
      return later(batch);
    }
    const { status } = answer;
    if (status === 429 || status === 503) return later(batch, retryAfterOf(answer.retryAfter, at));
    if (status === 400 || status === 413 || status === 415) {
      if (batch.length > 1) {
        const half = Math.ceil(batch.length / 2);
        const first = await sendBatch(address, batch.slice(0, half));
        if (first !== undefined) {
          await later(batch.slice(half), first);
          return first;
        }
        return sendBatch(address, batch.slice(half));
      }
      logger.warn(`[kya-os] A wallet answered ${status} to one call record, so it is dropped.`);
      await store.done([batch[0]!.key]);
      drop(batch[0]!, 'refused', String(status));
      return undefined;
    }
    const results = status === 200 && typeof answer.body === 'object' && answer.body !== null ? (answer.body as { results?: unknown }).results : undefined;
    if (!Array.isArray(results)) return later(batch);
    const ended: string[] = [];
    const waiting: Array<{ row: CallRecordRow; wait: number | undefined }> = [];
    batch.forEach((row, index) => {
      const result = (results as unknown[])[index] as { status?: unknown; fault?: unknown; retryAfter?: unknown } | null | undefined;
      if (result?.status === 'kept') ended.push(row.key);
      else if (result?.status === 'refused') {
        ended.push(row.key);
        const fault = typeof result.fault === 'string' ? result.fault : undefined;
        if (fault === 'not_yet_valid') logger.warn('[kya-os] A wallet refused a call record as not yet valid: this server\'s clock is far ahead of the wallet\'s. Set it right.');
        drop(row, 'refused', fault);
      } else {
        const wait = result?.status === 'later' && typeof result.retryAfter === 'number' && result.retryAfter > 0
          ? Math.min(Math.ceil(result.retryAfter), MOST_WAIT_SECONDS)
          : undefined;
        waiting.push({ row, wait });
      }
    });
    if (ended.length > 0) await store.done(ended);
    await keepLater(waiting.map(({ row }) => row), (row) => at + (waiting.find((one) => one.row === row)!.wait ?? backoff(row.tries)));
    return undefined;
  }

  /** `rows` as the batches a request may carry: at most 100 records and 256 KiB of body. */
  function batchesOf(rows: readonly CallRecordRow[]): CallRecordRow[][] {
    const batches: CallRecordRow[][] = [];
    let current: CallRecordRow[] = [];
    let bytes = ENVELOPE_BYTES;
    for (const row of rows) {
      const added = row.jws.length + 3;
      if (current.length > 0 && (current.length >= CALL_RECORD_MAX_BATCH || bytes + added > CALL_RECORD_MAX_BODY_BYTES)) {
        batches.push(current);
        current = [];
        bytes = ENVELOPE_BYTES;
      }
      current.push(row);
      bytes += added;
    }
    if (current.length > 0) batches.push(current);
    return batches;
  }

  async function sendGroup(rows: readonly CallRecordRow[], at: number): Promise<void> {
    const address = await addressOf(rows[0]!.wallet, at);
    if (address === 'unreadable') return keepLater(rows, (row) => at + backoff(row.tries));
    if (address === undefined) {
      await store.done(rows.map(({ key }) => key));
      for (const row of rows) drop(row, 'no_address');
      return;
    }
    const batches = batchesOf(rows);
    for (const [index, batch] of batches.entries()) {
      const wait = await sendBatch(address, batch);
      if (wait !== undefined) {
        // The wallet did not answer as it should: what is left of the group waits, unsent.
        await keepLater(batches.slice(index + 1).flat(), () => at + wait);
        return;
      }
    }
  }

  async function run(): Promise<number | undefined> {
    try {
      const at = seconds();
      const due = await store.due(at, MOST_DUE);
      const stale = due.filter((row) => at - row.iat > retryFor);
      if (stale.length > 0) {
        await store.done(stale.map(({ key }) => key));
        for (const row of stale) drop(row, 'too_old');
      }
      const groups = new Map<string, CallRecordRow[]>();
      for (const row of due) {
        if (at - row.iat > retryFor) continue;
        const group = `${row.iss}\u0000${row.wallet}`;
        groups.set(group, [...(groups.get(group) ?? []), row]);
      }
      const settled = await Promise.allSettled([...groups.values()].map((rows) => sendGroup(rows, at)));
      for (const result of settled) {
        if (result.status === 'rejected') logger.warn(`[kya-os] A wallet's call records could not be sent: ${loggedWords(result.reason)}`);
      }
      return await store.next();
    } catch (error) {
      logger.warn(`[kya-os] A pass of call records failed: ${loggedWords(error)}`);
      // Never "none due": a runtime would set no alarm, and what is queued would sit until the next call.
      const soonest = seconds() + backoff(0);
      return await store.next().then((next) => Math.max(next ?? 0, soonest), () => soonest);
    }
  }

  function flush(): Promise<number | undefined> {
    pass ??= run().finally(() => {
      pass = undefined;
    });
    return pass;
  }

  const sink: CallRecordSink = {
    assertSigner(signer) {
      if (callRecordSecretOf(signer.privateKey, options.secret) === undefined) throw new TypeError(noSecretOf(signer));
    },
    record: queue,
    stopped: queue,
  };
  return { ...sink, ...callRecordSink(sink), flush } as CallRecordSender;
}
