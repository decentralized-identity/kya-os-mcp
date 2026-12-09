import { describe, expect, it } from 'vitest';
import { BoundedCache, TtlCache, type WhenFull } from '../ttl-cache.js';

/**
 * What a bounded cache holds, worked out the plain way, one entry at a time and with every entry
 * looked at on every set: the rule the cache keeps, against which it is checked step by step.
 */
class Reference {
  readonly entries = new Map<string, { value: number; until: number; weight: number }>();
  held = 0;

  constructor(
    private readonly maxEntries: number,
    private readonly maxWeight: number,
    private readonly whenFull: WhenFull,
    private readonly now: () => number,
  ) {}

  get(key: string): number | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    const now = this.now();
    if (!Number.isFinite(now)) return undefined;
    if (now < entry.until) return entry.value;
    this.delete(key);
    return undefined;
  }

  set(key: string, value: number, until: number): boolean {
    const weight = value;
    if (Number.isNaN(until) || !this.makeRoom(key, weight)) {
      if (this.whenFull === 'drop-oldest') this.delete(key);
      return false;
    }
    this.delete(key);
    this.entries.set(key, { value, until, weight });
    this.held += weight;
    return true;
  }

  delete(key: string): void {
    const entry = this.entries.get(key);
    if (entry === undefined) return;
    this.entries.delete(key);
    this.held -= entry.weight;
  }

  clear(): void {
    this.entries.clear();
    this.held = 0;
  }

  private makeRoom(key: string, weight: number): boolean {
    const own = this.entries.get(key);
    const fits = (): boolean =>
      this.entries.size - (own === undefined ? 0 : 1) + 1 <= this.maxEntries && this.held - (own?.weight ?? 0) + weight <= this.maxWeight;
    if (fits()) return true;
    if (!(1 <= this.maxEntries && weight <= this.maxWeight)) return false;
    const now = this.now();
    if (Number.isFinite(now)) for (const [other, entry] of [...this.entries]) if (other !== key && now >= entry.until) this.delete(other);
    if (this.whenFull === 'refuse') return fits();
    for (const other of [...this.entries.keys()]) {
      if (fits()) break;
      if (other !== key) this.delete(other);
    }
    return fits();
  }
}

/** Numbers from a seed, the same on every run, so a failing step can be run again. */
function numbers(seed: number): (below: number) => number {
  let state = seed >>> 0;
  return (below) => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return state % below;
  };
}

type Kind = 'one length of time' | 'any order';

/**
 * Run `steps` random steps on a cache and on the reference side by side, and hand back the first
 * step at which they differ, or `undefined` when they never do.
 */
function differs(whenFull: WhenFull, kind: Kind, seed: number, steps: number): string | undefined {
  const random = numbers(seed);
  let clock = 1_000;
  const now = (): number => clock;
  const maxEntries = 1 + random(12);
  const maxWeight = 20 + random(40);
  const cache = new BoundedCache<number>({ maxEntries, maxWeight, weigh: (_key, value) => value, whenFull, now });
  const reference = new Reference(maxEntries, maxWeight, whenFull, now);
  const keys = Array.from({ length: 24 }, (_, index) => `k${index}`);
  for (let step = 0; step < steps; step += 1) {
    const key = keys[random(keys.length)] as string;
    const roll = random(100);
    let said: unknown;
    let expected: unknown;
    if (roll < 55) {
      const value = random(9);
      const until = kind === 'one length of time' ? clock + 50 : roll < 2 ? Number.NaN : clock + random(120) - 10;
      said = cache.set(key, value, until);
      expected = reference.set(key, value, until);
    } else if (roll < 75) {
      said = cache.get(key);
      expected = reference.get(key);
    } else if (roll < 80) {
      cache.delete(key);
      reference.delete(key);
    } else if (roll < 82) {
      cache.clear();
      reference.clear();
    } else {
      clock += random(kind === 'one length of time' ? 12 : 40);
    }
    const held = keys.map((name) => cache.peek(name));
    const kept = keys.map((name) => reference.entries.get(name)?.value);
    if (said !== expected || cache.size !== reference.entries.size || cache.weight !== reference.held || JSON.stringify(held) !== JSON.stringify(kept)) {
      return `step ${step}: answered ${String(said)} for ${String(expected)}, ${JSON.stringify(held)} for ${JSON.stringify(kept)}`;
    }
  }
  return undefined;
}

describe('BoundedCache, step by step against the plain rule', () => {
  const seeds = Array.from({ length: 40 }, (_, index) => index + 1);

  it.each(['drop-oldest', 'refuse'] as const)('holds what the plain rule holds, when full %s, with entries that run out in the order they were set', (whenFull) => {
    for (const seed of seeds) expect(differs(whenFull, 'one length of time', seed, 400)).toBeUndefined();
  });

  it.each(['drop-oldest', 'refuse'] as const)('holds what the plain rule holds, when full %s, with entries that run out in any order', (whenFull) => {
    for (const seed of seeds) expect(differs(whenFull, 'any order', seed, 400)).toBeUndefined();
  });

  it('drops what has run out first, however long ago each was set, and then the oldest', () => {
    let clock = 0;
    const cache = new BoundedCache<number>({ maxEntries: 4, now: () => clock });
    cache.set('a', 1, 100);
    cache.set('b', 2, 10);
    cache.set('c', 3, 50);
    cache.set('d', 4, 200);
    clock = 60;
    expect(cache.set('e', 5, 300)).toBe(true);
    expect(['a', 'b', 'c', 'd', 'e'].map((key) => cache.peek(key))).toEqual([1, undefined, undefined, 4, 5]);
    expect(cache.set('f', 6, 300)).toBe(true);
    expect(cache.set('g', 7, 300)).toBe(true);
    expect(['a', 'd', 'e', 'f', 'g'].map((key) => cache.peek(key))).toEqual([undefined, 4, 5, 6, 7]);
  });

  it('holds what the plain rule holds through many times its size of sets, deletes and sets over', () => {
    const cache = new BoundedCache<number>({ maxEntries: 50, now: () => 0 });
    const reference = new Reference(50, Number.POSITIVE_INFINITY, 'drop-oldest', () => 0);
    for (let index = 0; index < 5_000; index += 1) {
      for (const [key, value] of [[`k${index}`, 0], ...(index % 11 === 0 ? [[`k${index - 20}`, 1]] : [])] as Array<[string, number]>) {
        expect(cache.set(key, value, 10)).toBe(reference.set(key, value, 10));
      }
      if (index % 7 === 0) {
        cache.delete(`k${index - 3}`);
        reference.delete(`k${index - 3}`);
      }
    }
    expect(cache.size).toBe(50);
    expect(Array.from({ length: 5_000 }, (_, index) => cache.peek(`k${index}`))).toEqual(Array.from({ length: 5_000 }, (_, index) => reference.entries.get(`k${index}`)?.value));
  });

  it.each([Number.NaN, undefined, '10'])('keeps out an entry kept until %s, which is no instant, and holds nothing under its key when it drops to make room', (until) => {
    const cache = new BoundedCache<number>({ maxEntries: 2, now: () => 0 });
    cache.set('a', 1, 10);
    expect(cache.set('a', 2, until as number)).toBe(false);
    expect([cache.peek('a'), cache.size]).toEqual([undefined, 0]);
  });

  it('keeps what it held under a key when the new entry is kept until no instant and it refuses when full', () => {
    const cache = new BoundedCache<number>({ maxEntries: 1, whenFull: 'refuse', now: () => 0 });
    cache.set('a', 1, 10);
    expect(cache.set('a', 2, Number.NaN)).toBe(false);
    expect(cache.set('b', 2, 10)).toBe(false);
    expect(cache.peek('a')).toBe(1);
  });

  it('keeps an entry for ever when it is kept until infinity, and drops it last of all when it refuses', () => {
    let clock = 0;
    const cache = new BoundedCache<number>({ maxEntries: 2, whenFull: 'refuse', now: () => clock });
    cache.set('ever', 1, Number.POSITIVE_INFINITY);
    cache.set('soon', 2, 5);
    clock = 1e15;
    expect(cache.set('next', 3, 2e15)).toBe(true);
    expect(cache.set('more', 4, 2e15)).toBe(false);
    expect([cache.get('ever'), cache.peek('soon'), cache.get('next')]).toEqual([1, undefined, 3]);
  });

  it('drops the oldest when full, however often its queue of sets was rebuilt to let go of sets over', () => {
    const cache = new BoundedCache<number>({ maxEntries: 3, now: () => 0 });
    cache.set('a', 0, 10);
    // Each set over 'b' leaves one more set behind in the queue, which is rebuilt many times over.
    for (let index = 1; index <= 100; index += 1) cache.set('b', index, 10);
    cache.set('c', 101, 10);
    cache.set('d', 102, 10);
    expect(['a', 'b', 'c', 'd'].map((key) => cache.peek(key))).toEqual([undefined, 100, 101, 102]);
  });

  it('drops what has run out to make room when it refuses, however often its heap was rebuilt to let go of sets over', () => {
    let clock = 0;
    const cache = new BoundedCache<number>({ maxEntries: 3, whenFull: 'refuse', now: () => clock });
    cache.set('x', 0, 5);
    // Each set over 'a' leaves one more entry behind in the heap, which is rebuilt many times over.
    for (let index = 1; index <= 100; index += 1) cache.set('a', index, index % 2 === 0 ? 1_000 : 900);
    cache.set('y', 101, 5);
    clock = 10;
    expect(cache.set('b', 102, 1_000)).toBe(true);
    expect(['x', 'y', 'a', 'b'].map((key) => cache.peek(key))).toEqual([undefined, undefined, 100, 102]);
  });
});

describe('what a BoundedCache holds in memory besides its entries', () => {
  /** The cache's own records of its entries: what memory it holds that no reader sees. */
  const kept = (cache: BoundedCache<number>): { heap: number; queue: number } => {
    const inside = cache as unknown as { byUntil?: unknown[]; order: unknown[]; head: number };
    return { heap: inside.byUntil?.length ?? 0, queue: inside.order.length - inside.head };
  };

  it.each<WhenFull>(['refuse', 'drop-oldest'])('stays within twice its entries and a little more, however often a few keys are set over (%s)', (whenFull) => {
    const cache = new BoundedCache<number>({ maxEntries: 10, whenFull, now: () => 0 });
    for (let index = 0; index < 100_000; index += 1) cache.set(`k${index % 10}`, index, 1_000 + (index % 7));
    expect(cache.size).toBe(10);
    const { heap, queue } = kept(cache);
    expect(heap).toBeLessThanOrEqual(2 * 10 + 32 + 1);
    expect(queue).toBeLessThanOrEqual(2 * 10 + 32 + 1);
  });
});

describe('TtlCache, one length of time', () => {
  it('keeps the newest maxEntries through many times its size of sets, dropping the oldest', () => {
    const cache = new TtlCache<number>({ ttlMs: 60_000, maxEntries: 100 });
    for (let index = 0; index < 10_000; index += 1) cache.set(`k${index}`, index);
    expect(cache.get('k9899')).toBeUndefined();
    expect(Array.from({ length: 100 }, (_, index) => cache.get(`k${9_900 + index}`))).toEqual(Array.from({ length: 100 }, (_, index) => 9_900 + index));
  });

  it.each([Number.NaN, -1, 0])('keeps nothing for a ttlMs of %s', (ttlMs) => {
    const cache = new TtlCache<number>({ ttlMs, maxEntries: 5 });
    cache.set('a', 1);
    expect(cache.get('a')).toBeUndefined();
  });
});
