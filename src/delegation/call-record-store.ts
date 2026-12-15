/**
 * Where a sender keeps the call records it has not yet sent: the port a runtime gives its own
 * storage to, and the default that keeps them in memory. A row holds the record as it was signed, so
 * a record that stays is sent as the same text and never signed again.
 */

/** One record waiting to be sent. */
export interface CallRecordRow {
  /** The grant, a zero character, and the record's `jti`: one row for each, so a record put twice is held once. */
  readonly key: string;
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
  /** Adds `rows`, and gives back the oldest it dropped to keep at most `limit`. Only the store knows what is oldest. */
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

/** The store of a sender that is given none: rows in memory, which a restart empties. */
export function createMemoryCallRecordStore(): CallRecordStore {
  const rows = new Map<string, CallRecordRow>();
  return {
    async put(added, limit) {
      for (const row of added) if (!rows.has(row.key)) rows.set(row.key, row);
      const dropped: CallRecordRow[] = [];
      for (const [key, row] of rows) {
        if (rows.size <= limit) break;
        rows.delete(key);
        dropped.push(row);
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
