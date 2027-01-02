/**
 * One pass of a sender of call records (./call-record-sender.ts) over what waits in its store: whose turn it
 * is, what goes into a request, and what becomes of the records in it.
 *
 * Each wallet goes round the servers that have records for it, one batch each, and whoever had no turn for
 * longest goes first, in this pass and in the next. A batch that got no usable answer waits by its own count,
 * and a wallet that failed when last asked has few places until it answers. So no server waits long for one
 * with a backlog, for one whose records a wallet cannot take, or for a wallet that is slow or gone.
 *
 * Internal; not exported from the package surface.
 */

import { logger } from '../logging/index.js';
import { atMost } from '../utils/at-most.js';
import { BoundedCache } from '../utils/ttl-cache.js';
import { CALL_RECORD_MAX_BATCH, CALL_RECORD_MAX_BODY_BYTES } from './call-record.js';
import type { CallRecordQueue, CallRecordRetry, CallRecordRow, CallRecordStore } from './call-record-store.js';
import { MOST_WAIT_SECONDS, type CallRecordWallets, type WalletResult } from './call-record-wallet.js';

/** Why a record left the queue without a wallet keeping it. */
export type CallRecordDropped = 'too_old' | 'queue_full' | 'refused' | 'no_address';

/** The least anything waits that was put off before, in seconds, and the first wait where the wallet named none. */
export const LEAST_WAIT_SECONDS = 30;
/** The longest a wallet, or a batch, waits that got no usable answer, in seconds: soon after an outage every server's records go on. */
const MOST_PAUSE_SECONDS = 300;
/** How long a pass starts requests, in milliseconds. */
const PASS_MS = 10_000;
/** The most requests, and reads of a wallet's document, at once. */
const REQUESTS_AT_ONCE = 8;
/** The most of them to wallets that failed when last asked, all together, so that the others have room. */
const FAILED_AT_ONCE = 2;
/** The most of them to one wallet that answers, however many servers have records for it. */
const WALLET_REQUESTS_AT_ONCE = 4;
/** How many requests in a row fail before a wallet that did answer is left alone: as many as may run at once. */
const MOST_FAILURES = WALLET_REQUESTS_AT_ONCE;
/** How long a server's requests to a wallet stay smaller after a 413, in milliseconds. */
const SMALLER_MS = 300_000;
/** The most queues, and the most wallets, whose last turn is remembered. Who is forgotten goes first. */
const MOST_REMEMBERED = 10_000;
/** The envelope of a request, `{"records":[` and `]}`, in bytes. */
const ENVELOPE_BYTES = 14;

/**
 * How long to wait after something was put off that had been `before` times, in seconds. It is what the
 * wallet `asked`, but at least {@link LEAST_WAIT_SECONDS} from the second time on, so that one that asks for
 * a second each time is not asked each second for 23 hours. Where it named no time the wait doubles each
 * time, up to `most`.
 */
function waitOf(asked: number | undefined, before: number, most: number): number {
  if (asked === undefined) return Math.min(LEAST_WAIT_SECONDS * 2 ** Math.min(before, 10), most);
  return before === 0 ? asked : Math.max(asked, LEAST_WAIT_SECONDS);
}

/** The first of `rows` that one request may carry: at most `most`, 256 KiB of body, and at least one record. */
function batchOf(rows: readonly CallRecordRow[], most: number): readonly CallRecordRow[] {
  let bytes = ENVELOPE_BYTES;
  const over = rows.findIndex(({ jws }) => (bytes += jws.length + 3) > CALL_RECORD_MAX_BODY_BYTES);
  return rows.slice(0, Math.min(over === -1 ? rows.length : Math.max(over, 1), most));
}

const idOf = ({ iss, wallet }: CallRecordQueue): string => JSON.stringify([iss, wallet]);

/** What is remembered of a wallet from one pass to the next. */
interface Standing {
  /** The number of its last turn, or 0. */
  turn: number;
  /** Whether it is taken to answer. Until it has given a usable answer it has one request at a time, and again once it failed. */
  answers: boolean;
  /** How many requests in a row it gave none. */
  failures: number;
  /** How many times in a row it was left alone. */
  pauses: number;
}

const hasFailed = ({ answers, pauses }: Standing): boolean => !answers && pauses > 0;

/** One wallet in one pass. */
interface Visit {
  readonly wallet: string;
  readonly standing: Standing;
  /** The queues of it that wait for a turn. */
  readonly line: CallRecordQueue[];
  /** When no more requests are started, on the clock that does not jump. */
  readonly until: number;
  /** How many of its requests may run at once by now. */
  places: number;
  /** How many times in a row it was left alone before this pass, once it was in this one too. */
  pausesBefore?: number;
  /** Nothing more is sent to it in this pass: it is left alone, or the store failed. */
  over: boolean;
  /** Whether the store failed for it. */
  storeFailed: boolean;
  /** Whether the store knows until when the wallet is left alone. */
  stored: boolean;
}

export interface CallRecordDeliveryOptions {
  readonly store: CallRecordStore;
  readonly wallets: CallRecordWallets;
  /** The time, in whole seconds since the epoch. */
  readonly seconds: () => number;
  /** How long a record is kept for a later try, in seconds. */
  readonly retryFor: number;
  /** Told of each record a wallet kept. */
  readonly onKept: (row: CallRecordRow) => void;
  /** Told of each record given up on. */
  readonly onDrop: (row: CallRecordRow, why: CallRecordDropped, fault?: string) => void;
}

/** A pass: sends what is due, and resolves to whether the store took all it was told. One runs at a time. */
export function createCallRecordDelivery({ store, wallets, seconds, retryFor, onKept, onDrop }: CallRecordDeliveryOptions): () => Promise<boolean> {
  const inTurn = atMost(REQUESTS_AT_ONCE);
  const failedInTurn = atMost(FAILED_AT_ONCE);
  let turns = 0;
  const queueTurns = new BoundedCache<number>({ maxEntries: MOST_REMEMBERED });
  const standings = new BoundedCache<Standing>({ maxEntries: MOST_REMEMBERED });
  /**
   * How many records a request of a queue carries after a 413. It is kept for the queue and not for the wallet,
   * since one record may be too large, and what the wallet takes of other servers says nothing of that.
   */
  const sizes = new BoundedCache<number>({ maxEntries: MOST_REMEMBERED, now: () => performance.now() });
  const isOpen = (visit: Visit): boolean => !visit.over && performance.now() < visit.until;

  function noteTurn(queue: CallRecordQueue, { standing }: Visit): void {
    turns += 1;
    standing.turn = turns;
    queueTurns.set(idOf(queue), turns, Infinity);
    standings.set(queue.wallet, standing, Infinity);
  }

  /** Takes `rows` out of the queue, though no wallet has them. Told first: where the store fails, twice is better than never. */
  async function giveUp(rows: readonly CallRecordRow[], why: CallRecordDropped, fault?: string): Promise<void> {
    if (rows.length === 0) return;
    for (const row of rows) onDrop(row, why, fault);
    await store.done(rows.map(({ key }) => key));
  }

  /** Keeps the records of a request that failed for a later try, each by its own count, so that the wallet can take others meanwhile. */
  async function putOff(batch: readonly CallRecordRow[], asked?: number): Promise<void> {
    const at = seconds();
    await store.later(batch.map(({ key, tries }) => ({ key, nextTry: at + waitOf(asked, tries, MOST_PAUSE_SECONDS) })));
  }

  /**
   * Leaves the wallet alone, new records of any server included, for as long as it `asked`, or else a little
   * longer each time. The end of its visit. Requests that were under way together count as one. `isBusy` says
   * that the wallet asked for time itself: the first time that is no sign that it does not answer.
   */
  async function pause(visit: Visit, isBusy: boolean, asked?: number): Promise<void> {
    const { standing } = visit;
    visit.over = true;
    visit.pausesBefore ??= standing.pauses;
    standing.pauses = visit.pausesBefore + 1;
    standing.answers &&= isBusy && visit.pausesBefore === 0;
    standing.failures = 0;
    await store.defer(visit.wallet, seconds() + waitOf(asked, visit.pausesBefore, MOST_PAUSE_SECONDS));
  }

  /** Counts a request the wallet gave no usable answer. One that answered before is left alone after a few: one server's records may be what it cannot take. */
  async function noteFailure(visit: Visit): Promise<void> {
    const { standing } = visit;
    standing.failures += 1;
    if (!visit.over && (!standing.answers || standing.failures >= MOST_FAILURES)) await pause(visit, false);
  }

  /** Notes a usable answer. One to a request that was under way as the wallet asked for time says nothing of what comes. */
  function noteAnswer({ over, standing }: Visit): void {
    if (over) return;
    standing.answers = true;
    standing.failures = 0;
    standing.pauses = 0;
  }

  /** Ends the records of `batch` that the wallet kept or refused, and keeps the others for a later try. */
  async function settle(batch: readonly CallRecordRow[], results: readonly WalletResult[]): Promise<void> {
    const at = seconds();
    const ended: string[] = [];
    const later: CallRecordRetry[] = [];
    for (const [index, row] of batch.entries()) {
      const result = results[index]!;
      if (result.status === 'later') {
        later.push({ key: row.key, nextTry: at + waitOf(result.seconds, row.tries, MOST_WAIT_SECONDS) });
        continue;
      }
      ended.push(row.key);
      if (result.status === 'kept') {
        onKept(row);
        continue;
      }
      if (result.fault === 'not_yet_valid') logger.warn('[kya-os] A wallet refused a call record as not yet valid: this server\'s clock is far ahead of the wallet\'s. Set it right.');
      onDrop(row, 'refused', result.fault);
    }
    if (ended.length > 0) await store.done(ended);
    if (later.length > 0) await store.later(later);
  }

  /** Sends one batch of what `queue` has due. Whether it is to have another turn in this pass. */
  async function takeTurn(queue: CallRecordQueue, visit: Visit): Promise<boolean> {
    const at = seconds();
    const due = await store.due(queue, at, CALL_RECORD_MAX_BATCH);
    const isStale = ({ iat }: CallRecordRow): boolean => at - iat > retryFor;
    await giveUp(due.filter(isStale), 'too_old');
    const rows = due.filter((row) => !isStale(row));
    const wasFull = due.length >= CALL_RECORD_MAX_BATCH;
    if (rows.length === 0) return wasFull;
    const address = await wallets.addressOf(visit.wallet);
    if (address === 'unreadable') {
      // Also where the pass is over by now, or a wallet whose document never comes would take a place in each.
      noteTurn(queue, visit);
      if (!visit.over) await pause(visit, false);
      return false;
    }
    if (!isOpen(visit)) return false;
    noteTurn(queue, visit);
    if (address === undefined) {
      await giveUp(rows, 'no_address');
      return wasFull;
    }
    const batch = batchOf(rows, sizes.get(idOf(queue)) ?? CALL_RECORD_MAX_BATCH);
    const hasMore = wasFull || batch.length < rows.length;
    const answer = await wallets.send(address, batch.map(({ jws }) => jws));
    switch (answer.kind) {
      case 'results':
        noteAnswer(visit);
        await settle(batch, answer.results);
        return hasMore;
      case 'too_large':
        if (batch.length > 1) {
          sizes.set(idOf(queue), Math.ceil(batch.length / 2), performance.now() + SMALLER_MS);
          return true;
        }
        logger.warn('[kya-os] A wallet answered 413 to one call record, so it is dropped.');
        // It was this record, so its server's others go in full batches again.
        sizes.delete(idOf(queue));
        await giveUp(batch, 'refused', '413');
        await noteFailure(visit);
        return hasMore;
      case 'not_now':
        await pause(visit, true, answer.seconds);
        // They wait with the wallet, and count it: a sender made for each pass remembers no wallet.
        await putOff(batch, answer.seconds);
        return false;
      case 'unusable':
        await noteFailure(visit);
        await putOff(batch);
        return false;
    }
  }

  /** The store failed, so it may not have taken what became of the last batch. The wallet waits, or the same batch would go out again each second. */
  async function noteStoreFailure(visit: Visit): Promise<void> {
    visit.over = true;
    if (visit.storeFailed) return;
    visit.storeFailed = true;
    logger.warn('[kya-os] Could not update a wallet delivery queue.');
    visit.stored = await store.defer(visit.wallet, seconds() + LEAST_WAIT_SECONDS).then(() => true, () => false);
  }

  /** The turn of `queue`, where there is time for one. Whether it is to have another. */
  async function turnOf(queue: CallRecordQueue, visit: Visit): Promise<boolean> {
    if (!isOpen(visit)) return false;
    try {
      return await takeTurn(queue, visit);
    } catch {
      noteTurn(queue, visit);
      await noteStoreFailure(visit);
      return false;
    }
  }

  /** One place of a wallet: gives the first in its line a turn, again and again. A queue that is to have another goes to the end of the line. */
  async function goRound(visit: Visit): Promise<void> {
    visit.places += 1;
    const others: Promise<void>[] = [];
    for (let queue = visit.line.shift(); queue !== undefined; queue = visit.line.shift()) {
      const next = queue;
      const turn = (): Promise<boolean> => inTurn(() => turnOf(next, visit));
      if (await (hasFailed(visit.standing) ? failedInTurn(turn) : turn())) visit.line.push(next);
      // It answered its first request, so it has its other places too.
      while (visit.standing.answers && visit.places < WALLET_REQUESTS_AT_ONCE) others.push(goRound(visit));
    }
    await Promise.all(others);
  }

  return async function deliver() {
    const turnOfQueue = (queue: CallRecordQueue): number => queueTurns.peek(idOf(queue)) ?? 0;
    const lines = new Map<string, CallRecordQueue[]>();
    for (const queue of [...(await store.queues(seconds()))].sort((one, other) => turnOfQueue(one) - turnOfQueue(other))) {
      const line = lines.get(queue.wallet);
      if (line === undefined) lines.set(queue.wallet, [queue]);
      else line.push(queue);
    }
    const until = performance.now() + PASS_MS;
    const visits = [...lines].map(([wallet, line]): Visit => {
      const standing = standings.peek(wallet) ?? { turn: 0, answers: false, failures: 0, pauses: 0 };
      return { wallet, standing, line, until, places: 0, over: false, storeFailed: false, stored: true };
    }).sort((one, other) => one.standing.turn - other.standing.turn);
    // Each wallet has a place before any has a second.
    const running = visits.map(goRound);
    for (let places = 1; places < WALLET_REQUESTS_AT_ONCE; places += 1) {
      for (const visit of visits) if (visit.standing.answers) running.push(goRound(visit));
    }
    await Promise.all(running);
    return visits.every(({ stored }) => stored);
  };
}
