/**
 * Bounded caches: the one implementation of keeping entries in memory, for a while and up to a
 * bound, shared by every cache of this package. Internal utility; not exported from the package
 * surface.
 *
 * {@link BoundedCache} keeps each entry until an instant it is given, holds no more entries than
 * a count and no more weight than a bound, and when it is full either drops the entries set
 * longest ago or keeps the new one out. {@link TtlCache} is the same cache, keeping every entry
 * for one length of time on the system clock: the delegation verifier's signature results and the
 * `withStatusCache` resolver wrapper keep theirs in one.
 *
 * A set costs the same however many entries are held: a full cache finds what to drop without
 * looking at, or copying, any entry it keeps. The entries set longest ago are found at the front of
 * a queue of every entry in the order it was set. While each entry runs out no earlier than every
 * one set before it, as under one length of time, the first to run out are at that front too, and
 * that queue is all a cache keeps, at a constant cost a set. A cache whose entries run out in
 * another order, or that refuses when full, also keeps them in a heap by the instant each runs out,
 * at a cost that grows with the logarithm of what it holds. An entry set over, deleted or dropped
 * is left where it was in either and passed over when it is reached, and each is rebuilt from what
 * is held once it is longer than twice the entries held and {@link SLACK} more: so after a set,
 * neither is longer than that.
 */

import { readClock } from './instant.js';
import { isNumberWithin } from './number-option.js';

/** What a {@link BoundedCache} does when an entry would take it past a bound. */
export type WhenFull =
  /** Drop the entries set longest ago until the new one fits: a cache of what can be fetched again. */
  | 'drop-oldest'
  /** Keep the new one out: a store whose every entry has to stay until it runs out. */
  | 'refuse';

/** Options for a {@link BoundedCache}. */
export interface BoundedCacheOptions<V> {
  /** The most entries it holds at once. Anything below one, or no number, holds none. */
  maxEntries: number;
  /** The most weight it holds at once, as `weigh` weighs entries (default: no bound but the count). */
  maxWeight?: number;
  /** What one entry weighs, a finite number, zero or more (default: nothing). One that weighs anything else is kept out. */
  weigh?: (key: string, value: V) => number;
  /** What it does when full (default `'drop-oldest'`). Entries that have run out are dropped first either way. */
  whenFull?: WhenFull;
  /** The clock entries run out by, in epoch milliseconds (default `Date.now`). */
  now?: () => number;
}

interface Entry<V> {
  key: string;
  value: V;
  until: number;
  weight: number;
}

/** How much longer than twice the entries held a queue or a heap may grow, with what was set over or dropped, before it is rebuilt. */
const SLACK = 32;

/**
 * Entries in memory, each until an instant, up to a count and a weight. The entry set longest ago
 * is the oldest, and setting a key again sets it as the newest.
 *
 * An entry is served while the clock reads before the instant it was kept until, and is dropped
 * once the clock reads that instant or later. A clock that throws, or gives no instant, serves
 * nothing and runs nothing out: an entry is then neither served nor dropped to make room. An
 * entry kept until an instant that is no number would never be served, and is kept out.
 */
export class BoundedCache<V> {
  private readonly entries = new Map<string, Entry<V>>();
  private held = 0;
  /** Every entry in the order it was set, from `head` on: what drops the oldest first. */
  private order: Array<Entry<V> | undefined> = [];
  private head = 0;
  /** The entries by the instant each runs out, soonest first, once the order they were set in no longer says it. */
  private byUntil: Array<Entry<V>> | undefined;
  /** The latest instant an entry was set to run out at since the cache was last emptied. */
  private latest = Number.NEGATIVE_INFINITY;
  private readonly maxEntries: number;
  private readonly maxWeight: number;
  private readonly weigh: (key: string, value: V) => number;
  private readonly whenFull: WhenFull;
  private readonly now: () => number;

  constructor(options: BoundedCacheOptions<V>) {
    this.maxEntries = options.maxEntries;
    this.maxWeight = options.maxWeight ?? Number.POSITIVE_INFINITY;
    this.weigh = options.weigh ?? (() => 0);
    this.whenFull = options.whenFull ?? 'drop-oldest';
    this.now = options.now ?? (() => Date.now());
    // A cache that refuses drops nothing but what has run out, so it finds that by the instant.
    if (this.whenFull === 'refuse') this.byUntil = [];
  }

  /** How many entries it holds, run out or not. */
  get size(): number {
    return this.entries.size;
  }

  /** The weight of the entries it holds, run out or not. */
  get weight(): number {
    return this.held;
  }

  /** The value kept under `key` while it has not run out. One that has is dropped. */
  get(key: string): V | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    const now = readClock(this.now);
    if (now === undefined) return undefined;
    if (now < entry.until) return entry.value;
    this.remove(entry);
    return undefined;
  }

  /** The value held under `key`, run out or not, without asking the clock. */
  peek(key: string): V | undefined {
    return this.entries.get(key)?.value;
  }

  /**
   * Keep `value` under `key` until the instant `until`, in place of what is held there, as the
   * newest entry. Resolves whether it was kept. One that is not kept leaves what was held under
   * `key` when the cache refuses, and nothing there when it drops to make room, so it never serves
   * what was set over.
   */
  set(key: string, value: V, until: number): boolean {
    const weight = this.weigh(key, value);
    if (typeof until !== 'number' || Number.isNaN(until) || !isNumberWithin(weight) || !this.makeRoom(key, weight)) {
      if (this.whenFull === 'drop-oldest') this.delete(key);
      return false;
    }
    this.delete(key);
    const entry: Entry<V> = { key, value, until, weight };
    this.entries.set(key, entry);
    this.held += weight;
    this.order.push(entry);
    if (this.order.length > 2 * this.entries.size + SLACK) {
      this.order = this.order.slice(this.head).filter((kept) => kept !== undefined && this.holds(kept));
      this.head = 0;
    }
    if (this.byUntil === undefined && until < this.latest) {
      // Set to run out before one set earlier: the oldest is no longer the first to run out.
      this.byUntil = [];
      for (const kept of this.entries.values()) this.push(kept);
    } else if (this.byUntil !== undefined) {
      this.push(entry);
    }
    this.latest = Math.max(this.latest, until);
    return true;
  }

  delete(key: string): void {
    const entry = this.entries.get(key);
    if (entry !== undefined) this.remove(entry);
  }

  /** Delete every entry `predicate` picks. */
  deleteWhere(predicate: (key: string, value: V) => boolean): void {
    for (const entry of [...this.entries.values()]) if (predicate(entry.key, entry.value)) this.remove(entry);
  }

  clear(): void {
    this.entries.clear();
    this.held = 0;
    this.order = [];
    this.head = 0;
    this.byUntil = this.whenFull === 'refuse' ? [] : undefined;
    this.latest = Number.NEGATIVE_INFINITY;
  }

  /** Whether `entry` is the one held under its key, and not one set over or dropped since. */
  private holds(entry: Entry<V>): boolean {
    return this.entries.get(entry.key) === entry;
  }

  private remove(entry: Entry<V>): void {
    this.entries.delete(entry.key);
    this.held -= entry.weight;
  }

  /**
   * Whether an entry of `weight` fits in place of what `key` holds, after making room as this
   * cache does: dropping entries that have run out, and then, when it drops to make room, the
   * ones set longest ago. Each bound is held as a comparison that fails for a bound that is no
   * number, so such a cache holds nothing. A cache that drops to make room lets go of what `key`
   * held first, as the new entry replaces it either way; one that refuses keeps it unless the new
   * one fits.
   */
  private makeRoom(key: string, weight: number): boolean {
    if (this.whenFull === 'drop-oldest') this.delete(key);
    const fits = (): boolean => {
      const own = this.entries.get(key);
      return this.entries.size - (own === undefined ? 0 : 1) + 1 <= this.maxEntries && this.held - (own?.weight ?? 0) + weight <= this.maxWeight;
    };
    if (fits()) return true;
    if (!(1 <= this.maxEntries && weight <= this.maxWeight)) return false;
    const now = readClock(this.now);
    if (now !== undefined) this.dropRunOut(now, key);
    if (this.whenFull === 'refuse') return fits();
    for (let oldest = this.oldest(); oldest !== undefined && !fits(); oldest = this.oldest()) this.remove(oldest);
    return fits();
  }

  /** Drop every entry run out at `now` but the one under `key`, soonest first, looking at none that has not. */
  private dropRunOut(now: number, key: string): void {
    const heap = this.byUntil;
    if (heap === undefined) {
      // Every entry runs out no earlier than the one set before it: the run out ones are the oldest.
      for (let oldest = this.oldest(); oldest !== undefined && now >= oldest.until; oldest = this.oldest()) this.remove(oldest);
      return;
    }
    let own: Entry<V> | undefined;
    for (let top = heap[0]; top !== undefined && (!this.holds(top) || now >= top.until); top = heap[0]) {
      const soonest = this.pop();
      if (!this.holds(soonest)) continue;
      if (soonest.key === key) own = soonest;
      else this.remove(soonest);
    }
    if (own !== undefined) this.push(own);
  }

  /** The entry held longest, with what was set over or dropped before it passed over and let go. */
  private oldest(): Entry<V> | undefined {
    while (this.head < this.order.length) {
      const entry = this.order[this.head];
      if (entry !== undefined && this.holds(entry)) return entry;
      this.order[this.head] = undefined;
      this.head += 1;
    }
    return undefined;
  }

  /** Add an entry to the heap by the instant it runs out, rebuilding it once it is more than half let go. */
  private push(entry: Entry<V>): void {
    let heap = this.byUntil as Array<Entry<V>>;
    if (heap.length >= 2 * this.entries.size + SLACK) {
      heap = this.byUntil = [];
      for (const kept of this.entries.values()) if (kept !== entry) this.push(kept);
    }
    // Each parent that runs out later than the entry moves down into the place left for it, from one past the end.
    let at = heap.length;
    while (at > 0) {
      const parent = (at - 1) >> 1;
      const above = heap[parent] as Entry<V>;
      if (above.until <= entry.until) break;
      heap[at] = above;
      at = parent;
    }
    heap[at] = entry;
  }

  /** Take the entry that runs out soonest off the heap, which is not empty. */
  private pop(): Entry<V> {
    const heap = this.byUntil as Array<Entry<V>>;
    const soonest = heap[0] as Entry<V>;
    const last = heap.pop() as Entry<V>;
    if (heap.length === 0) return soonest;
    // The child that runs out sooner moves up into the place left, until the last entry fits there.
    let at = 0;
    for (let left = 1; left < heap.length; left = 2 * at + 1) {
      const right = left + 1;
      const child = right < heap.length && (heap[right] as Entry<V>).until < (heap[left] as Entry<V>).until ? right : left;
      const below = heap[child] as Entry<V>;
      if (last.until <= below.until) break;
      heap[at] = below;
      at = child;
    }
    heap[at] = last;
    return soonest;
  }
}

/**
 * A {@link BoundedCache} that keeps every entry for `ttlMs` on the system clock, and holds at most
 * `maxEntries`, dropping the one set longest ago to make room. `ttlMs` or `maxEntries` of zero or
 * less, or no number, keeps nothing: an entry that is born run out, or that has no room, never
 * serves. Every entry runs out in the order it was set, so a set costs the same however full it is.
 *
 * An entry is dropped once the clock reads earlier than when it was set or last served: a clock
 * set back would otherwise keep it for `ttlMs` and the step together. What it holds can be had
 * again, so a drop costs only the fetch.
 */
export class TtlCache<T> {
  private readonly cache: BoundedCache<{ value: T; seen: number }>;

  constructor(private readonly options: { ttlMs: number; maxEntries: number }) {
    this.cache = new BoundedCache({ maxEntries: options.maxEntries });
  }

  get(key: string): T | undefined {
    const kept = this.cache.get(key);
    const now = readClock(Date.now);
    if (kept === undefined || now === undefined) return undefined;
    if (now < kept.seen) {
      this.cache.delete(key);
      return undefined;
    }
    kept.seen = now;
    return kept.value;
  }

  set(key: string, value: T): void {
    const now = readClock(Date.now);
    if (now !== undefined && this.options.ttlMs > 0) this.cache.set(key, { value, seen: now }, now + this.options.ttlMs);
  }

  delete(key: string): void {
    this.cache.delete(key);
  }

  deleteWhere(predicate: (key: string) => boolean): void {
    this.cache.deleteWhere((key) => predicate(key));
  }

  clear(): void {
    this.cache.clear();
  }
}
