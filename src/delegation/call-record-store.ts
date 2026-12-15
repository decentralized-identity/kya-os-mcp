/**
 * Where a sender keeps the call records it has not yet sent: the port a runtime gives its own
 * storage to, and the default that keeps them in memory. A row holds the record as it was signed, so
 * a record that stays is sent as the same text and never signed again.
 */

import { base64urlDecodeToString } from '../utils/base64.js';

/** One record waiting to be sent. */
export interface CallRecordRow {
  /**
   * The record's `jti`, a space, and the grant: one row for each, so a record put twice is held once.
   * The `jti` is base64url, so the first space splits the key without doubt, and the key holds no
   * zero character, which SQLite cuts a text at and Postgres refuses.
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
  /** How many times it was sent and not ended. */
  readonly tries: number;
  /** When it is next due, in whole seconds since the epoch. */
  readonly nextTry: number;
}

/**
 * The port. A record may arrive twice, so a row put again changes nothing. Time is in whole seconds
 * since the epoch. Every method may reject, and a sender then logs it and goes on.
 */
export interface CallRecordStore {
  /**
   * Adds `rows`, and gives back what it dropped to keep at most `limit` rows of each server (`iss`):
   * a gateway serves every organisation from one store, and one busy server must not push out
   * another's records. Of one server's rows it drops the oldest calls first, and a stop only when no
   * call of its own is left. A stop is the one record whose loss the person cannot learn of,
   * since the sender and the gate remember it as kept, so a busy agent and a wallet that is down for
   * hours must not push it out. Only the store knows what is oldest.
   */
  put(rows: readonly CallRecordRow[], limit: number): Promise<readonly CallRecordRow[]>;
  /** At most `limit` rows due at `now`, oldest first. */
  due(now: number, limit: number): Promise<readonly CallRecordRow[]>;
  /** Ends the rows: a wallet kept or refused them, or the sender gave them up. A key not held is ignored. */
  done(keys: readonly string[]): Promise<void>;
  /** Keeps the rows for a later try, one more tried, due at `nextTry`. A key not held is ignored. */
  later(keys: readonly string[], nextTry: number): Promise<void>;
  /** When the next row is due, or `undefined` for none: what a runtime sets its next alarm by. */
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
  return { key: `${jti} ${grant}`, event, iss, wallet: aud, jws, iat, tries: 0, nextTry };
}

/** The store of a sender that is given none: rows in memory, which a restart empties. */
export function createMemoryCallRecordStore(): CallRecordStore {
  const rows = new Map<string, CallRecordRow>();
  return {
    async put(added, limit) {
      for (const row of added) if (!rows.has(row.key)) rows.set(row.key, row);
      const dropped: CallRecordRow[] = [];
      // Each server over its share, named by the rows just added, loses its own oldest calls, and only then its oldest stops.
      for (const iss of new Set(added.map((row) => row.iss))) {
        const held = [...rows].filter(([, one]) => one.iss === iss);
        const over = held.length - limit;
        if (over <= 0) continue;
        const order = [...held.filter(([, one]) => one.event === 'call'), ...held.filter(([, one]) => one.event === 'stopped')];
        for (const [key, row] of order.slice(0, over)) {
          rows.delete(key);
          dropped.push(row);
        }
      }
      return dropped;
    },
    async due(now, limit) {
      const due: CallRecordRow[] = [];
      for (const row of rows.values()) {
        if (due.length >= limit) break;
        if (row.nextTry <= now) due.push(row);
      }
      return due;
    },
    async done(keys) {
      for (const key of keys) rows.delete(key);
    },
    async later(keys, nextTry) {
      for (const key of keys) {
        const row = rows.get(key);
        if (row !== undefined) rows.set(key, { ...row, tries: row.tries + 1, nextTry });
      }
    },
    async next() {
      let soonest: number | undefined;
      for (const { nextTry } of rows.values()) soonest = soonest === undefined ? nextTry : Math.min(soonest, nextTry);
      return soonest;
    },
  };
}
