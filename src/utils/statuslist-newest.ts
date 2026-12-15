/**
 * The status-list NEWEST-TIME rule: a verifier keeps the newest time of each status list it has accepted, and refuses an older list.
 *
 * A list's proof does not tell versions of the list apart: an earlier version, signed before a credential was revoked, still verifies,
 * and its window only bounds how long it may be served (`./statuslist-validity.ts`). So a reader that verifies a list's proof also
 * keeps, for each list, the time of the newest one it has accepted, and refuses one stated as older. A list states one time, its
 * `validFrom`, or its `issuanceDate` where it states no `validFrom`, as the validity rule reads its start.
 *
 * What this does not catch is two lists with the same time. A list signed again within one window, as an issuer that revokes
 * between two signings does, changes its bits and not its time, so an older copy with the same time is still taken until its
 * window ends. A list that states no time keeps nothing and is read as before.
 *
 * A list is kept by its signer and its URL together, so that whoever served a list at a URL cannot set the time of another
 * signer's list there. The rule is pure and checks no proof: it means something only for a list whose proof verified.
 */

import { BoundedCache } from './ttl-cache.js';
import { isRecord } from './guards.js';
import { parseDateTime } from './rfc3339.js';

/** How long a list that states no end is held, in milliseconds. */
export const UNBOUNDED_LIST_HOLD_MS = 300_000;
/** How many accepted lists a verifier holds at once, unless it is told otherwise. */
export const DEFAULT_MAX_HELD_LISTS = 256;
/** How much the accepted lists a verifier holds weigh together, in characters of their JSON, unless it is told otherwise. */
export const DEFAULT_MAX_HELD_LIST_CHARS = 8 * 1024 * 1024;

/** The member a list states its start in, and the end in: the VC 2.0 member when it is present, else its VC 1.1 predecessor. */
function statedBound(list: Record<string, unknown>, current: string, legacy: string): unknown {
  return list[current] !== undefined ? list[current] : list[legacy];
}

/** The time `list` states, in epoch milliseconds: its start. `undefined` when it states none, or one that is not an RFC 3339 date-time with its zone. */
export function statusListTimeOf(list: unknown): number | undefined {
  if (!isRecord(list)) return undefined;
  return parseDateTime(statedBound(list, 'validFrom', 'issuanceDate'), 'down');
}

/** The end `list` states, in epoch milliseconds, or `undefined` when it states none or one that is not a date. */
export function statusListEndOf(list: unknown): number | undefined {
  if (!isRecord(list)) return undefined;
  return parseDateTime(statedBound(list, 'validUntil', 'expirationDate'), 'down');
}

/**
 * The key a list's newest time is kept under: its signer, then its URL, each written so that no pair is another's.
 * It begins `statuslist:`, as no DID does, so a store that keeps DIDs and lists in one place never mixes them.
 */
export function statusListKey(signer: string, url: string): string {
  return `statuslist:${encodeURIComponent(signer)}:${encodeURIComponent(url)}`;
}

/** Why a list of `time`, epoch milliseconds, is refused when `seen` is the newest time kept for it: `undefined` when it is taken or nothing is kept. */
export function statusListTimeRefusal(seen: number | undefined, time: number): string | undefined {
  if (seen === undefined || time >= seen) return undefined;
  return `status list from ${new Date(time).toISOString()} is older than one this verifier has seen, from ${new Date(seen).toISOString()}`;
}

/** An accepted list, as a verifier holds it: its time, and the list whose proof verified. */
export interface HeldStatusList {
  readonly time: number;
  readonly list: Record<string, unknown>;
}

/** Options of {@link AcceptedStatusLists}. */
export interface AcceptedStatusListsOptions {
  /** The most lists held at once. Default {@link DEFAULT_MAX_HELD_LISTS}. */
  readonly maxLists?: number;
  /** The most the lists held weigh together, in characters of their JSON. Default {@link DEFAULT_MAX_HELD_LIST_CHARS}. */
  readonly maxChars?: number;
  /** The clock a held list runs out by, epoch milliseconds. Default `Date.now`. */
  readonly now?: () => number;
}

/**
 * The newest list a verifier has accepted for each list it reads, held for as long as its own window runs, so that a copy
 * of it from before, which a cache or a replica that is behind serves, is answered from the newer list and neither refused nor
 * taken (the newest-time rule above). In memory, bounded in how many lists and how much they weigh: when it is full it drops the
 * list held longest first, and a list too big to hold is not held; what a list's time held in the verifier's store still refuses
 * is refused as older.
 */
export class AcceptedStatusLists {
  private readonly lists: BoundedCache<HeldStatusList>;

  constructor(options: AcceptedStatusListsOptions = {}) {
    this.lists = new BoundedCache<HeldStatusList>({
      maxEntries: options.maxLists ?? DEFAULT_MAX_HELD_LISTS,
      maxWeight: options.maxChars ?? DEFAULT_MAX_HELD_LIST_CHARS,
      weigh: (_key, held) => JSON.stringify(held.list).length,
      ...(options.now === undefined ? {} : { now: options.now }),
    });
  }

  /** The list held under `key`, while its window runs. */
  get(key: string): HeldStatusList | undefined {
    return this.lists.get(key);
  }

  /**
   * Hold `list`, accepted at `time`, under `key` until its window ends (`skewMs` after the end it states, as the validity rule holds it),
   * or {@link UNBOUNDED_LIST_HOLD_MS} after `nowMs` when it states none. A list older than the one held leaves it held. A list of the
   * same time replaces it: an issuer that revokes inside one signing window signs again with the time unchanged, so the latest accepted
   * is most likely the newer. It is not always: a copy of the same time that is behind and arrives last replaces it too.
   */
  hold(key: string, list: Record<string, unknown>, time: number, nowMs: number, skewMs: number): void {
    const held = this.lists.peek(key);
    if (held !== undefined && held.time > time && nowMs < (statusListEndOf(held.list) ?? Number.POSITIVE_INFINITY) + skewMs) return;
    const end = statusListEndOf(list);
    this.lists.set(key, { time, list }, end === undefined ? nowMs + UNBOUNDED_LIST_HOLD_MS : end + skewMs);
  }
}
