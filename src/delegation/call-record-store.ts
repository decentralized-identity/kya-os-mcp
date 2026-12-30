/**
 * Where a sender keeps the call records it has not yet sent: the port a runtime gives its own
 * storage to, and the default that keeps them in memory. A row holds the record as it was signed, so
 * a record that stays is sent as the same text and never signed again.
 */

import { base64urlDecodeToString } from '../utils/base64.js';

/** One record waiting to be sent. */
export interface CallRecordRow {
  /**
   * Opaque JSON tuple [issuer, wallet, event, jti, grant]. No two servers or recipients share a
   * deduplication key, even if they use the same grant id. No raw NUL character reaches SQL.
   */
  readonly key: string;
  /** What the record says: a `call`, or that the operator `stopped` the agent. A store drops a stop last. */
  readonly event: 'call' | 'stopped';
  /** The server that signed it, the record's `iss`. */
  readonly iss: string;
  /** The wallet it is for, the record's `aud`. */
  readonly wallet: string;
  /** The record, signed. */
  readonly jws: string;
  /** The record's `iat`, in whole seconds since the epoch. */
  readonly iat: number;
  /** How many times it was put off: by the wallet, or because the request it was in got no usable answer. */
  readonly tries: number;
  /** When it is next due, in whole seconds since the epoch. */
  readonly nextTry: number;
}

/** What waits of one server for one wallet. A request carries records of one queue. */
export type CallRecordQueue = Pick<CallRecordRow, 'iss' | 'wallet'>;

/** When a row that stays is next due, in whole seconds since the epoch. */
export type CallRecordRetry = Pick<CallRecordRow, 'key' | 'nextTry'>;

/**
 * The port. A record may arrive twice, so a row put again changes nothing. Time is in whole seconds
 * since the epoch. Every method may reject, and a sender then logs it and goes on. One that takes longer
 * than the sender's `timeoutMs` counts as rejected.
 *
 * A sender calls it many times at once. A store that reads, changes and writes back one document of its own
 * takes the calls one after another, or one call undoes what another wrote.
 */
export interface CallRecordStore {
  /**
   * Adds `rows`, and gives back what it dropped to keep at most `limit` rows of each server (`iss`):
   * a gateway serves every organisation from one store, and one busy server must not push out
   * another's records. Of one server's rows it drops the oldest calls first, and a stop only when no
   * call of its own is left. A busy agent should not push a stop out of a wallet's queue.
   */
  put(rows: readonly CallRecordRow[], limit: number): Promise<readonly CallRecordRow[]>;
  /**
   * Each queue with a row due at `now`, once, the one whose row has been due longest first, and none of a
   * deferred wallet. A sender goes round them, so that a server with a long queue holds up no other. It
   * remembers who had a turn, and takes those that had none yet first, in this order.
   */
  queues(now: number): Promise<readonly CallRecordQueue[]>;
  /**
   * At most `limit` rows of `queue` due at `now`: its stops, then its calls, the oldest first. A sender asks
   * for a queue that `queues` named, and no more once it deferred the wallet, so this need not look at that.
   */
  due(queue: CallRecordQueue, now: number, limit: number): Promise<readonly CallRecordRow[]>;
  /** Ends the rows: a wallet kept or refused them, or the sender gave them up. A key not held is ignored. */
  done(keys: readonly string[]): Promise<void>;
  /** Keeps each row for a later try, one more tried, due at its `nextTry`. A key not held is ignored. */
  later(rows: readonly CallRecordRetry[]): Promise<void>;
  /**
   * Defer the whole wallet up to this epoch second, across issuers and newly added rows.
   * Keep any later deadline. The rows keep their try count. Persist this with the queue.
   */
  defer(wallet: string, until: number): Promise<void>;
  /**
   * When the next row is due, or `undefined` for none: what a runtime sets its next alarm by. A row of a
   * deferred wallet is due no sooner than the deferral ends, or that alarm would ring again and again until then.
   */
  next(): Promise<number | undefined>;
}

/**
 * The row of `jws`, a signed record, due at `nextTry`: what a runtime that holds signed text puts in
 * its store, as the sender does for what it signs.
 *
 * @throws {TypeError} for text that is no record.
 */
export function callRecordRow(jws: string, nextTry: number): CallRecordRow {
  let payload: { jti?: unknown; iat?: unknown; iss?: unknown; aud?: unknown; grant?: unknown; event?: unknown };
  try {
    payload = JSON.parse(base64urlDecodeToString(jws.split('.')[1] ?? '')) as typeof payload;
  } catch {
    throw new TypeError('[kya-os] A call record row is made of a signed record');
  }
  const { jti, iat, iss, aud, grant, event } = payload;
  if (typeof jti !== 'string' || typeof iat !== 'number' || typeof iss !== 'string' || typeof aud !== 'string' || typeof grant !== 'string' || (event !== 'call' && event !== 'stopped')) {
    throw new TypeError('[kya-os] A call record row is made of a signed record');
  }
  return { key: JSON.stringify([iss, aud, event, jti, grant]), event, iss, wallet: aud, jws, iat, tries: 0, nextTry };
}

/** The store of a sender that is given none: rows in memory, which a restart empties. */
export function createMemoryCallRecordStore(): CallRecordStore {
  const rows = new Map<string, CallRecordRow>();
  // Issuer-local insertion order avoids scanning the entire queue on every new call.
  const held = new Map<string, Record<CallRecordRow['event'], Set<string>>>();
  const remove = (key: string): void => {
    const row = rows.get(key);
    if (!row) return;
    rows.delete(key);
    const byEvent = held.get(row.iss)!;
    byEvent[row.event].delete(key);
    if (!byEvent.call.size && !byEvent.stopped.size) held.delete(row.iss);
  };
  const deadlines = new Map<string, number>();
  const dueAt = (row: CallRecordRow): number => Math.max(row.nextTry, deadlines.get(row.wallet) ?? 0);
  return {
    async put(added, limit) {
      const dropped: CallRecordRow[] = [];
      for (const row of added) {
        if (rows.has(row.key)) continue;
        const byEvent = held.get(row.iss) ?? { call: new Set<string>(), stopped: new Set<string>() };
        byEvent[row.event].add(row.key);
        held.set(row.iss, byEvent);
        rows.set(row.key, row);
      }
      for (const iss of new Set(added.map((row) => row.iss))) {
        const { call, stopped } = held.get(iss)!;
        let over = call.size + stopped.size - limit;
        if (over <= 0) continue;
        for (const older of [call, stopped]) {
          for (const key of older) {
            if (over <= 0) break;
            dropped.push(rows.get(key)!);
            remove(key);
            over--;
          }
        }
      }
      return dropped;
    },
    async queues(now) {
      for (const [wallet, until] of deadlines) if (until <= now) deadlines.delete(wallet);
      const queues = new Map<string, { queue: CallRecordQueue; since: number }>();
      for (const row of rows.values()) {
        const { iss, wallet, nextTry } = row;
        if (dueAt(row) > now) continue;
        const id = JSON.stringify([iss, wallet]);
        queues.set(id, { queue: { iss, wallet }, since: Math.min(nextTry, queues.get(id)?.since ?? Infinity) });
      }
      return [...queues.values()].sort((one, other) => one.since - other.since).map(({ queue }) => queue);
    },
    async due({ iss, wallet }, now, limit) {
      const due: CallRecordRow[] = [];
      const { stopped = [], call = [] } = held.get(iss) ?? {};
      for (const keys of [stopped, call]) {
        for (const key of keys) {
          if (due.length >= limit) return due;
          const row = rows.get(key)!;
          if (row.wallet === wallet && dueAt(row) <= now) due.push(row);
        }
      }
      return due;
    },
    async done(keys) {
      for (const key of keys) remove(key);
    },
    async later(retries) {
      for (const { key, nextTry } of retries) {
        const row = rows.get(key);
        if (row !== undefined) rows.set(key, { ...row, tries: row.tries + 1, nextTry });
      }
    },
    async defer(wallet, until) {
      deadlines.set(wallet, Math.max(until, deadlines.get(wallet) ?? 0));
    },
    async next() {
      let soonest: number | undefined;
      for (const row of rows.values()) soonest = Math.min(soonest ?? Infinity, dueAt(row));
      return soonest;
    },
  };
}
