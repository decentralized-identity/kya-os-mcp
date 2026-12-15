/**
 * The last version of each did:webvh log a verifier has seen (SPEC-ENTITY-CARD.md §5.5), so that it
 * never takes an older one: a server that serves the log as it stood before a key was rotated out,
 * or before the DID was deactivated, or a log rewritten from some version on, gets the DID refused,
 * never resolved to that older entry.
 *
 * A log's last version is kept once the method's own checks of the log hold, its SCID, hash chain,
 * entry proofs and witness approvals, whatever the verifier then decides of the DID: a log whose last
 * entry deactivates the DID, or that the verifier's policy refuses, is still a log the DID's
 * controller made, and a server that later serves the log from before it is rolling the DID back.
 * A deactivation once seen stays seen: no later log of the DID is taken that does not end in it, so
 * the DID never resolves live again.
 *
 * Where the versions are kept is a {@link WebvhVersionStore}. By default every verifier of the
 * process, each `DidWebvhResolver`, `RuntimeFetchProvider`, delegation gate and `resolveCard` call,
 * keeps them in one {@link WebvhVersionsSeen}, {@link sharedWebvhVersionsSeen}, so that none takes a
 * log older than one another has seen. An operator gives a store of its own, such as one backed by
 * a database, so that the versions outlive the process and every process of a deployment shares
 * them; a store in memory loses them at each restart.
 *
 * A store that forgets a DID's last version loses rollback protection for it: a verifier that has
 * no history of a DID cannot tell a log cut back from a log that is short. The in-memory store keeps
 * three kinds of DID apart, so that no kind pushes another out:
 *
 * - the roots the verifier's operator pins, which it never forgets;
 * - the DIDs it has seen deactivated, up to {@link DEFAULT_MAX_DEACTIVATED_DIDS} unless it is given
 *   another bound, forgetting the least recently held of them first, so that a deactivation is
 *   pushed out only by other deactivations;
 * - every other DID, up to {@link DEFAULT_MAX_SEEN_DIDS} unless it is given another bound,
 *   forgetting first the DIDs it has seen at version 1 alone, which a log cannot be cut back from,
 *   then the least recently held.
 *
 * An attacker who controls many DIDs can still push other DIDs of the same kind out of a bound.
 *
 * It keeps the newest time of each status list a verifier accepted, by the list's signer and URL, beside the DIDs, in a bound of
 * its own (`maxLists`) so that no list pushes a DID out and no DID a list. When it is full it forgets the list it has held
 * longest, which a list of any other signer's can make it do by flooding it, as a flood of DIDs can for the DIDs'
 * bound; the first list it forgets is logged once. A list whose time is forgotten can be replayed until its window ends.
 */

import { describeOptionValue } from '../utils/describe-value.js';
import { statusListTimeRefusal } from '../utils/statuslist-newest.js';
import { wholeNumberOption } from '../utils/whole-number-option.js';
import { logger } from '../logging/index.js';

/**
 * How many DIDs a {@link WebvhVersionsSeen} keeps the last log version of, beside the pinned roots
 * and the deactivations it keeps apart, unless it is told otherwise.
 */
export const DEFAULT_MAX_SEEN_DIDS = 16_384;

/**
 * How many deactivated DIDs a {@link WebvhVersionsSeen} keeps, apart from every other DID, unless it
 * is told otherwise: more than {@link DEFAULT_MAX_SEEN_DIDS}, since forgetting a deactivation lets
 * the log from before it be taken again.
 */
export const DEFAULT_MAX_DEACTIVATED_DIDS = 65_536;

/**
 * How many status lists' newest times a {@link WebvhVersionsSeen} keeps, apart from every DID, unless it is told otherwise. Each is
 * kept by its signer and URL, so a flood of lists of unknown signers can fill it as a flood of DIDs can fill its DIDs' bound.
 */
export const DEFAULT_MAX_SEEN_LISTS = 16_384;

/** A log of a DID whose method checks hold, as the verifier holds it to the last version it has seen. */
export interface CheckedWebvhLog {
  /** The `versionId` of each entry, first to last. */
  readonly versionIds: readonly string[];
  /** Whether its last entry deactivates the DID. */
  readonly deactivated: boolean;
}

/** What a verifier keeps of the last version it has seen of one DID's log. */
export interface SeenWebvhVersion {
  /** The number of the log's last entry: 1 for a log of its first entry alone. */
  readonly number: number;
  /** That entry's `versionId`. */
  readonly versionId: string;
  /** Whether that entry deactivated the DID. */
  readonly deactivated: boolean;
}

/** The last version of `log`, as a verifier keeps it once it has taken the log. */
export function lastVersionOf(log: CheckedWebvhLog): SeenWebvhVersion {
  const { versionIds } = log;
  return { number: versionIds.length, versionId: versionIds[versionIds.length - 1] ?? '', deactivated: log.deactivated };
}

/**
 * Why `log`, a log of a DID whose method checks hold, is refused when `seen` is the last version
 * kept of the DID's log: it ends before that version, holds another entry at it, or does not end
 * in a deactivation seen. `undefined` when it is taken, or when nothing is kept. Every
 * {@link WebvhVersionStore} holds a log to this rule.
 */
export function webvhVersionRefusal(seen: SeenWebvhVersion | undefined, log: CheckedWebvhLog): string | undefined {
  if (seen === undefined) return undefined;
  const number = log.versionIds.length;
  if (number < seen.number) {
    return `ends at version ${number}, before version ${seen.number}, which this verifier has seen`;
  }
  if (log.versionIds[seen.number - 1] !== seen.versionId) {
    return `holds another entry at version ${seen.number} than the one this verifier has seen`;
  }
  if (seen.deactivated && !log.deactivated) {
    return `does not end in the deactivation at version ${seen.number}, which this verifier has seen`;
  }
  return undefined;
}

/** What a verifier passes with each call it makes of a {@link WebvhVersionStore}. */
export interface WebvhStoreCallOptions {
  /**
   * Aborted once no resolution waits for the answer any longer: a verifier makes one call for each
   * DID, and for `admit` each version, however many of its resolutions wait on it, and gives up on
   * it at the deadline of the last of them. A store that can cancel the work, such as a query, stops
   * it then; one that cannot may ignore the signal, and its late answer is dropped. A call to keep
   * a version whose log was checked after its resolution's deadline is never aborted.
   */
  readonly signal?: AbortSignal;
}

/** What a verifier tells a {@link WebvhVersionStore} of a DID as it admits a log of it. */
export interface WebvhAdmitOptions extends WebvhStoreCallOptions {
  /**
   * The DID is a root the verifier's operator pins: a store that bounds what it keeps never forgets
   * it, nor any version of it it keeps after, once one verifier has said so.
   */
  readonly pinned?: boolean;
}

/**
 * Where a verifier keeps the last version of each did:webvh log it has seen. The library keeps
 * them in a {@link WebvhVersionsSeen} in memory unless it is given another; one of an operator's,
 * backed by storage that outlives the process, implements these two methods over it, or is made by
 * `createWebvhVersionStore` from a read and a compare-and-set of that storage, and is checked with
 * `evaluateWebvhVersionStoreContract` from `@kya-os/mcp/delegation/testing`. Either method may
 * answer at once or with a promise. A store that throws, or rejects, refuses the DID it was asked
 * about as unavailable: no log is taken that the store could not hold to the version it keeps.
 */
export interface WebvhVersionStore {
  /**
   * Hold `log`, a log of `did` whose method checks hold, to the version kept for `did` by
   * {@link webvhVersionRefusal}, and keep `lastVersionOf(log)` for `did` when the log is taken:
   * answer the refusal, or `undefined`. Both are one step for one DID, as a transaction or a
   * compare-and-set makes them, so that two logs of a DID admitted at once are each held to the
   * version the other keeps. `options` says whether `did` is a pinned root, which a store that
   * keeps every DID may ignore, and carries the call's `signal`. A verifier waits for the answer no
   * longer than its resolution's deadline, and refuses the DID as unavailable when it has none by
   * then.
   */
  admit(did: string, log: CheckedWebvhLog, options?: WebvhAdmitOptions): string | undefined | Promise<string | undefined>;
  /**
   * The version kept for `did`, or `undefined` when none is. A verifier asks it whether a cached
   * document is current, with the call's `signal` in `options`, and refuses the DID as unavailable
   * when it has no answer within its resolution's deadline.
   */
  lastSeen(did: string, options?: WebvhStoreCallOptions): SeenWebvhVersion | undefined | Promise<SeenWebvhVersion | undefined>;
  /**
   * Optional. Hold a status list, whose proof verified, to the newest time kept for it under `key`, and keep `time` when the list is
   * taken: answer the refusal ({@link statusListTimeRefusal}: `time` is before the time kept), or `undefined`. A time equal to the
   * one kept is taken. `key` is the list's signer and URL (`statusListKey`), and begins `statuslist:`, as no DID does, so a store that
   * keeps DIDs and lists in one place never mixes them. `time` is epoch milliseconds. The two steps are one step, as `admit`'s are:
   * a time never moves back. A store that throws, or rejects, refuses the list as unavailable. A store with no such method keeps no
   * list's time: a verifier then keeps the lists' times in memory, in the process's {@link sharedWebvhVersionsSeen}, which a restart
   * loses.
   */
  admitStatusList?(key: string, time: number, options?: WebvhStoreCallOptions): string | undefined | Promise<string | undefined>;
}

/** Options of {@link WebvhVersionsSeen}. */
export interface WebvhVersionsSeenOptions {
  /**
   * How many DIDs it keeps the last log version of, beside the pinned roots and the deactivations:
   * a whole number greater than 0. Default {@link DEFAULT_MAX_SEEN_DIDS}. Any other value throws a
   * `TypeError` naming the option.
   */
  readonly maxDids?: number;
  /**
   * How many deactivated DIDs it keeps, apart from every other DID: a whole number greater than 0.
   * Default {@link DEFAULT_MAX_DEACTIVATED_DIDS}. Any other value throws a `TypeError` naming the
   * option.
   */
  readonly maxDeactivatedDids?: number;
  /**
   * How many status lists' newest times it keeps: a whole number greater than 0. Default {@link DEFAULT_MAX_SEEN_LISTS}. Any other
   * value throws a `TypeError` naming the option.
   */
  readonly maxLists?: number;
}

/**
 * The last version of each did:webvh log seen, by DID, in memory: the store every verifier of the
 * process shares by default ({@link sharedWebvhVersionsSeen}). It never forgets a pinned root; it
 * keeps up to `maxDeactivatedDids` deactivated DIDs apart, forgetting the least recently held of
 * them first; and when it holds `maxDids` other DIDs, it forgets first the DIDs it has seen at
 * version 1 alone, then the least recently held.
 */
export class WebvhVersionsSeen implements WebvhVersionStore {
  /** The roots a verifier's operator pins, never forgotten. */
  private readonly pinned = new Map<string, SeenWebvhVersion>();
  /** The DIDs seen deactivated, in order of use, least recent first. */
  private readonly deactivated = new Map<string, SeenWebvhVersion>();
  /** The other DIDs seen at version 1 alone, in order of use, least recent first. */
  private readonly firstOnly = new Map<string, SeenWebvhVersion>();
  /** The other DIDs seen at a later version, in order of use, least recent first. */
  private readonly later = new Map<string, SeenWebvhVersion>();
  /** The newest time of each status list seen, in order of use, least recent first. */
  private readonly lists = new Map<string, number>();
  private warnedListsFull = false;
  private readonly maxDids: number;
  private readonly maxDeactivatedDids: number;
  private readonly maxLists: number;

  constructor(options?: WebvhVersionsSeenOptions) {
    this.maxLists = wholeNumberOption(options?.maxLists, 'WebvhVersionsSeenOptions.maxLists') ?? DEFAULT_MAX_SEEN_LISTS;
    this.maxDids = wholeNumberOption(options?.maxDids, 'WebvhVersionsSeenOptions.maxDids') ?? DEFAULT_MAX_SEEN_DIDS;
    this.maxDeactivatedDids = wholeNumberOption(options?.maxDeactivatedDids, 'WebvhVersionsSeenOptions.maxDeactivatedDids') ?? DEFAULT_MAX_DEACTIVATED_DIDS;
  }

  admit(did: string, log: CheckedWebvhLog, options?: WebvhAdmitOptions): string | undefined {
    const refusal = webvhVersionRefusal(this.lastSeen(did), log);
    if (refusal !== undefined) return refusal;
    const last = lastVersionOf(log);
    const pinned = options?.pinned === true || this.pinned.has(did);
    this.pinned.delete(did);
    this.deactivated.delete(did);
    this.firstOnly.delete(did);
    this.later.delete(did);
    if (pinned) {
      this.pinned.set(did, last);
    } else if (last.deactivated) {
      this.deactivated.set(did, last);
      if (this.deactivated.size > this.maxDeactivatedDids) this.deactivated.delete(this.deactivated.keys().next().value!);
    } else {
      (last.number === 1 ? this.firstOnly : this.later).set(did, last);
      if (this.firstOnly.size + this.later.size > this.maxDids) {
        const forgotten = this.firstOnly.size > 0 ? this.firstOnly : this.later;
        forgotten.delete(forgotten.keys().next().value!);
      }
    }
    return undefined;
  }

  admitStatusList(key: string, time: number): string | undefined {
    const seen = this.lists.get(key);
    const refusal = statusListTimeRefusal(seen, time);
    if (refusal !== undefined) return refusal;
    this.lists.delete(key);
    this.lists.set(key, time);
    if (this.lists.size > this.maxLists) {
      this.lists.delete(this.lists.keys().next().value!);
      if (!this.warnedListsFull) {
        this.warnedListsFull = true;
        logger.warn(
          `[kya-os] The store of the status list times seen is full at ${this.maxLists} lists, and has forgotten the one held longest: a list whose time it forgets can be replayed until its window ends. Give the verifier a store over shared storage (createWebvhVersionStore), which forgets none.`,
        );
      }
    }
    return undefined;
  }

  lastSeen(did: string): SeenWebvhVersion | undefined {
    return this.pinned.get(did) ?? this.deactivated.get(did) ?? this.later.get(did) ?? this.firstOnly.get(did);
  }

  /** How many DIDs' last versions are kept, of every kind. */
  get size(): number {
    return this.pinned.size + this.deactivated.size + this.firstOnly.size + this.later.size;
  }

  /** How many status lists' newest times are kept. */
  get listCount(): number {
    return this.lists.size;
  }
}

let shared: WebvhVersionsSeen | undefined;

/**
 * The {@link WebvhVersionsSeen} every verifier of the process holds did:webvh logs to unless it is
 * given a store of its own: made the first time it is asked for, and the same one after.
 */
export function sharedWebvhVersionsSeen(): WebvhVersionsSeen {
  shared ??= new WebvhVersionsSeen();
  return shared;
}

/**
 * `value` as the option `versionsSeen` named `name`: a {@link WebvhVersionStore}, an object whose
 * `admit` and `lastSeen` are functions, or `undefined`; a `TypeError` naming the option otherwise.
 */
export function webvhVersionStoreOption(value: unknown, name: string): WebvhVersionStore | undefined {
  if (value === undefined) return undefined;
  const store = value as Partial<Record<keyof WebvhVersionStore, unknown>> | null;
  if (typeof store === 'object' && store !== null && typeof store.admit === 'function' && typeof store.lastSeen === 'function') {
    return value as WebvhVersionStore;
  }
  throw new TypeError(`[kya-os] ${name} must be a store of did:webvh versions, with admit and lastSeen methods (got ${describeOptionValue(value)})`);
}
