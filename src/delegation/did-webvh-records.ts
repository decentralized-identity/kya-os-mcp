/**
 * A {@link WebvhVersionStore} over storage an operator gives as two calls, a read and a
 * compare-and-set of one record for each DID, such as a row of a database table, a Redis hash or a
 * Durable Object's storage (SPEC-ENTITY-CARD.md §5.5). The store holds each log to the record with
 * {@link webvhVersionRefusal}, and keeps the log's last version with a compare-and-set of the record
 * it read, even when the record is that version already, so the record is compared where it is
 * written. Two logs of one DID admitted at once, in one process or in two, are each held to the
 * version the other keeps: when the record changed between the read and the write, the write keeps
 * nothing and the log is held to the record again. A read that is behind the record, from a replica
 * or a cache, fails the call, so the DID is refused as unavailable rather than resolved to the older
 * log the stale record would take.
 *
 * What the records cost: they grow by one for each DID whose log passes the method's checks, whoever
 * presented the DID and whatever the verifier then decides of it, and they never shrink. A record is
 * a DID and its last version's number, `versionId` and deactivation: about 130 bytes of data for a
 * DID of 75 characters, and about 300 bytes kept in a Postgres table or a Redis hash, as
 * `examples/webvh-version-store` measured them, so a million DIDs take about 300 MB. The store in
 * memory, `WebvhVersionsSeen`, is bounded, and a DID it forgets can be rolled back; a store over
 * records has no bound for that reason, and its storage must drop no record. A DID costs its
 * controller nothing to make, and the verifier's limits bound the work of one resolution, not how
 * many DIDs it resolves over time. So an operator watches the count of the records, and bounds who
 * can have the verifier resolve a DID, by authenticating or rate-limiting a caller before the
 * verifier resolves the DIDs it names.
 */

import { describeOptionValue } from '../utils/describe-value.js';
import { statusListTimeRefusal } from '../utils/statuslist-newest.js';
import {
  lastVersionOf,
  webvhVersionRefusal,
  type CheckedWebvhLog,
  type SeenWebvhVersion,
  type WebvhAdmitOptions,
  type WebvhStoreCallOptions,
  type WebvhVersionStore,
} from './did-webvh-seen.js';

/**
 * How many times a store reads a DID's record and tries to keep a version over it before it fails:
 * a compare-and-set keeps nothing only when another verifier changed the record since it was read,
 * which moves the record on, or when the read is behind the record.
 */
export const WEBVH_RECORD_ATTEMPTS = 8;

/**
 * The storage of a {@link createWebvhVersionStore} store: one record for each DID, the last version
 * of its log a verifier of the deployment has seen. Each call may answer at once or with a promise,
 * and throws, or rejects, when the storage fails; the DID asked about is then refused as
 * unavailable. A record is never removed and never expires, since a DID whose record is forgotten
 * can be rolled back, so the storage holds a record for every DID whose log a verifier of the
 * deployment has checked, and grows with them. Each call carries a `signal`, aborted once no
 * resolution waits for its answer, which storage that can cancel the work heeds and other storage
 * may ignore.
 */
export interface WebvhVersionRecords {
  /**
   * The record kept for `did`: `undefined`, or `null`, when none is. Read it where `compareAndSet`
   * writes it, not from a replica or a cache that can be behind: a store whose read is behind fails
   * every call for a DID whose record has moved on, until the read catches up.
   */
  read(did: string, options?: WebvhStoreCallOptions): SeenWebvhVersion | null | undefined | Promise<SeenWebvhVersion | null | undefined>;
  /**
   * Keep `next` as the record of `did` if the record kept for it is still `expected`: if none is,
   * when `expected` is `undefined`, and otherwise if the record kept has `expected.versionId`. Answer
   * `true` when `next` is kept, and `false`, keeping nothing, when the record is not `expected`. The
   * comparison and the write are one step, as a conditional insert or update, a transaction or a
   * script the storage runs whole makes them. When the record kept is `next` already, as it is for
   * every log that has not changed since a verifier last saw it, it may answer `true` and write
   * nothing, so long as it compared the record where a write would go, and not on a replica or a
   * cache that can be behind.
   */
  compareAndSet(
    did: string,
    expected: SeenWebvhVersion | undefined,
    next: SeenWebvhVersion,
    options?: WebvhStoreCallOptions,
  ): boolean | Promise<boolean>;
}

/**
 * A {@link WebvhVersionStore} over `records`, storage that every process of a deployment shares and
 * that outlives them. It keeps every DID: it never forgets one, a pinned root included, so it
 * ignores `pinned`. It checks each record it reads: one that is not a version kept, such as a
 * `number` a driver answers as a string, fails the call, so the DID is refused as unavailable
 * rather than held to a version it cannot read.
 */
export function createWebvhVersionStore(records: WebvhVersionRecords): WebvhVersionStore {
  return {
    async admit(did: string, log: CheckedWebvhLog, options?: WebvhAdmitOptions): Promise<string | undefined> {
      const calls = callOptions(options);
      const next = lastVersionOf(log);
      for (let attempt = 1; attempt <= WEBVH_RECORD_ATTEMPTS; attempt++) {
        const seen = recordOf(await records.read(did, calls), did);
        const refusal = webvhVersionRefusal(seen, log);
        if (refusal !== undefined) return refusal;
        if ((await records.compareAndSet(did, seen, next, calls)) === true) return undefined;
        calls.signal?.throwIfAborted();
      }
      throw new Error(
        `[kya-os] The did:webvh version records kept no version for ${did}: compareAndSet answered each of the ${WEBVH_RECORD_ATTEMPTS} times that the record kept was not the one read, which it is not while read answers from a replica or a cache behind the record`,
      );
    },

    async lastSeen(did: string, options?: WebvhStoreCallOptions): Promise<SeenWebvhVersion | undefined> {
      return recordOf(await records.read(did, callOptions(options)), did);
    },

    /**
     * A status list's newest time, kept as a record beside the DIDs': its `versionId` the time in epoch milliseconds as text, and its
     * `number` 1 and `deactivated` false, under the key `statuslist:...`, which no DID's begins with. So the records need no change
     * to keep lists too, and none of them has to hold a number as large as a time: a column of 32-bit integers keeps them.
     */
    async admitStatusList(key: string, time: number, options?: WebvhStoreCallOptions): Promise<string | undefined> {
      const calls = callOptions(options);
      const next: SeenWebvhVersion = { number: 1, versionId: String(time), deactivated: false };
      for (let attempt = 1; attempt <= WEBVH_RECORD_ATTEMPTS; attempt++) {
        const read = recordOf(await records.read(key, calls), key);
        const refusal = statusListTimeRefusal(listTimeOf(read, key), time);
        if (refusal !== undefined) return refusal;
        if ((await records.compareAndSet(key, read, next, calls)) === true) return undefined;
        calls.signal?.throwIfAborted();
      }
      throw new Error(
        `[kya-os] The did:webvh version records kept no time for ${key}: compareAndSet answered each of the ${WEBVH_RECORD_ATTEMPTS} times that the record kept was not the one read, which it is not while read answers from a replica or a cache behind the record`,
      );
    },
  };
}

/** The time a status list's record `kept` holds, epoch milliseconds; `undefined` for none; a `TypeError` when the record is not a time. */
function listTimeOf(kept: SeenWebvhVersion | undefined, key: string): number | undefined {
  if (kept === undefined) return undefined;
  const time = Number(kept.versionId);
  if (!Number.isSafeInteger(time) || time < 0 || String(time) !== kept.versionId) {
    throw new TypeError(`[kya-os] The did:webvh version records answered a record for ${key} whose versionId is ${describeOptionValue(kept.versionId)}, not a time in milliseconds`);
  }
  return time;
}

/** The options a store passes on to its records: the call's `signal`, when it has one. */
function callOptions(options: WebvhStoreCallOptions | undefined): WebvhStoreCallOptions {
  return options?.signal === undefined ? {} : { signal: options.signal };
}

/**
 * `value`, the record read for `did`, as a version kept, or `undefined` when it is `undefined` or
 * `null`; a `TypeError` naming what is wrong with it when it is anything else but a version kept.
 */
function recordOf(value: unknown, did: string): SeenWebvhVersion | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== 'object') {
    throw new TypeError(`[kya-os] The did:webvh version records answered ${describeOptionValue(value)} for ${did}, not a record`);
  }
  const { number, versionId, deactivated } = value as Partial<Record<keyof SeenWebvhVersion, unknown>>;
  if (!Number.isSafeInteger(number) || (number as number) < 1) throw recordFault(did, 'number', number, 'a whole number of 1 or more');
  if (typeof versionId !== 'string' || versionId === '') throw recordFault(did, 'versionId', versionId, 'a string that is not empty');
  if (typeof deactivated !== 'boolean') throw recordFault(did, 'deactivated', deactivated, 'a boolean');
  return { number: number as number, versionId, deactivated };
}

/** The error of a record read for `did` whose `field` is `value`, not `wanted`. */
function recordFault(did: string, field: keyof SeenWebvhVersion, value: unknown, wanted: string): TypeError {
  return new TypeError(`[kya-os] The did:webvh version records answered a record for ${did} whose ${field} is ${describeOptionValue(value)}, not ${wanted}`);
}
