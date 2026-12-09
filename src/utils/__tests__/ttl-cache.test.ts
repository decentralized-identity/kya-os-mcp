import { describe, it, expect, vi } from 'vitest';
import { BoundedCache, TtlCache } from '../ttl-cache.js';

describe('TtlCache', () => {
  it('serves an unexpired value and deletes an expired one on read', async () => {
    const cache = new TtlCache<string>({ ttlMs: 10, maxEntries: 10 });
    cache.set('k', 'v');
    expect(cache.get('k')).toBe('v');
    await new Promise((r) => setTimeout(r, 15));
    expect(cache.get('k')).toBeUndefined();
  });

  it('ttlMs <= 0 disables storage entirely', () => {
    const cache = new TtlCache<string>({ ttlMs: 0, maxEntries: 10 });
    cache.set('k', 'v');
    expect(cache.get('k')).toBeUndefined();
  });

  it('holds no entry at all with ttlMs of 0: there is nothing in it to delete', () => {
    const cache = new TtlCache<string>({ ttlMs: 0, maxEntries: 10 });
    cache.set('k', 'v');
    const picked = vi.fn(() => true);
    cache.deleteWhere(picked);
    expect(picked).not.toHaveBeenCalled();
  });

  it('keeps nothing, and serves nothing it kept, while the system clock gives no instant', () => {
    const cache = new TtlCache<string>({ ttlMs: 60_000, maxEntries: 10 });
    cache.set('kept', 'v');
    const now = vi.spyOn(Date, 'now').mockReturnValue(Number.NaN);
    try {
      cache.set('k', 'v');
      expect(cache.get('kept')).toBeUndefined();
    } finally {
      now.mockRestore();
    }
    const picked = vi.fn((_key: string) => false);
    cache.deleteWhere(picked);
    expect(picked.mock.calls.map(([key]) => key)).toEqual(['kept']);
  });

  it('keeps nothing at all with ttlMs of 0, so a system clock set back serves nothing either', () => {
    vi.useFakeTimers({ toFake: ['Date'], now: 1_000_000 });
    try {
      const cache = new TtlCache<string>({ ttlMs: 0, maxEntries: 10 });
      cache.set('k', 'v');
      vi.setSystemTime(999_999);
      expect(cache.get('k')).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it('drops an entry once the system clock reads earlier than it was set or last served at, so a clock set back never lengthens ttlMs', () => {
    vi.useFakeTimers({ toFake: ['Date'], now: 1_000_000 });
    try {
      const cache = new TtlCache<string>({ ttlMs: 100, maxEntries: 10 });
      cache.set('set back below its setting', 'v');
      cache.set('set back below its last serving', 'v');
      cache.set('read forward only', 'v');
      vi.setSystemTime(1_000_050);
      expect(cache.get('set back below its last serving')).toBe('v');
      expect(cache.get('read forward only')).toBe('v');
      vi.setSystemTime(1_000_040);
      expect(cache.get('set back below its last serving')).toBeUndefined();
      vi.setSystemTime(999_999);
      expect(cache.get('set back below its setting')).toBeUndefined();
      // Dropped, it stays dropped once the clock comes forward again.
      vi.setSystemTime(1_000_060);
      expect(cache.get('set back below its setting')).toBeUndefined();
      expect(cache.get('set back below its last serving')).toBeUndefined();
      expect(cache.get('read forward only')).toBe('v');
      vi.setSystemTime(1_000_099);
      expect(cache.get('read forward only')).toBe('v');
      vi.setSystemTime(1_000_100);
      expect(cache.get('read forward only')).toBeUndefined();
    } finally {
      vi.useRealTimers();
    }
  });

  it('evicts the oldest entry at maxEntries (FIFO)', () => {
    const cache = new TtlCache<number>({ ttlMs: 60_000, maxEntries: 2 });
    cache.set('a', 1);
    cache.set('b', 2);
    cache.set('c', 3);
    expect(cache.get('a')).toBeUndefined();
    expect(cache.get('b')).toBe(2);
    expect(cache.get('c')).toBe(3);
  });

  it('overwriting a key keeps order coherent: refresh survives, oldest neighbor evicts', () => {
    const cache = new TtlCache<number>({ ttlMs: 60_000, maxEntries: 2 });
    cache.set('a', 1);
    cache.set('b', 2);
    cache.set('a', 3); // refresh: delete + re-insert as newest, no phantom order entry
    cache.set('c', 4); // full → evicts 'b' (now the oldest), never the refreshed 'a'
    expect(cache.get('a')).toBe(3);
    expect(cache.get('c')).toBe(4);
    expect(cache.get('b')).toBeUndefined();
  });

  it('repeated overwrites of one key never evict below capacity', () => {
    const cache = new TtlCache<number>({ ttlMs: 60_000, maxEntries: 2 });
    cache.set('k', 1);
    for (let i = 0; i < 100; i++) cache.set('k', i); // concurrent-miss shape: same key, many sets
    cache.set('other', 7);
    expect(cache.get('k')).toBe(99);
    expect(cache.get('other')).toBe(7); // no phantom 'k' entries to mis-evict against
  });

  it('maxEntries <= 0 disables storage (parity with ttlMs)', () => {
    const cache = new TtlCache<string>({ ttlMs: 60_000, maxEntries: 0 });
    cache.set('k', 'v');
    expect(cache.get('k')).toBeUndefined();
  });

  it('deletes one key, or every key', () => {
    const cache = new TtlCache<number>({ ttlMs: 60_000, maxEntries: 10 });
    cache.set('a', 1);
    cache.set('b', 2);
    cache.delete('a');
    expect([cache.get('a'), cache.get('b')]).toEqual([undefined, 2]);
    cache.set('a', 1);
    cache.clear();
    expect([cache.get('a'), cache.get('b')]).toEqual([undefined, undefined]);
  });

  it('deleteWhere removes matching keys only', () => {
    const cache = new TtlCache<number>({ ttlMs: 60_000, maxEntries: 10 });
    cache.set('di id-1 x', 1);
    cache.set('jwt id-1 y', 2);
    cache.set('di id-2 z', 3);
    cache.deleteWhere((key) => key.includes('id-1'));
    expect(cache.get('di id-1 x')).toBeUndefined();
    expect(cache.get('jwt id-1 y')).toBeUndefined();
    expect(cache.get('di id-2 z')).toBe(3);
  });
});

describe('BoundedCache', () => {
  /** A clock a test moves, in milliseconds. */
  const clock = (start = 1000) => {
    let nowMs = start;
    return { now: () => nowMs, set: (ms: number) => (nowMs = ms) };
  };

  it('serves an entry until the instant it is kept until, and drops it then', () => {
    const time = clock();
    const cache = new BoundedCache<string>({ maxEntries: 4, now: time.now });
    expect(cache.set('a', 'one', 1010)).toBe(true);
    time.set(1009);
    expect(cache.get('a')).toBe('one');
    time.set(1010);
    expect(cache.get('a')).toBeUndefined();
    expect(cache.size).toBe(0);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY])('serves nothing on a clock that gives %s', (instant) => {
    const time = clock();
    const cache = new BoundedCache<string>({ maxEntries: 4, now: time.now });
    cache.set('a', 'one', 2000);
    time.set(instant);
    expect(cache.get('a')).toBeUndefined();
  });

  it('serves nothing, and throws nothing, on a clock that throws, and drops nothing to make room by it', () => {
    let failing = false;
    const now = (): number => {
      if (failing) throw new Error('clock unavailable');
      return 0;
    };
    const cache = new BoundedCache<string>({ maxEntries: 1, whenFull: 'refuse', now });
    cache.set('a', 'one', 10);
    failing = true;
    expect(cache.get('a')).toBeUndefined();
    expect(cache.set('b', 'two', 10)).toBe(false);
    expect(cache.peek('a')).toBe('one');
  });

  it('peeks at an entry without asking the clock, run out or not', () => {
    const time = clock();
    const cache = new BoundedCache<string>({ maxEntries: 4, now: time.now });
    cache.set('a', 'one', 1010);
    time.set(5000);
    expect(cache.peek('a')).toBe('one');
    expect(cache.peek('b')).toBeUndefined();
  });

  it('holds no more entries than it is told to, dropping the one set longest ago to make room', () => {
    const cache = new BoundedCache<number>({ maxEntries: 2, now: () => 0 });
    cache.set('a', 1, 10);
    cache.set('b', 2, 10);
    expect(cache.set('c', 3, 10)).toBe(true);
    expect([cache.get('a'), cache.get('b'), cache.get('c')]).toEqual([undefined, 2, 3]);
  });

  it('holds no more weight than it is told to, dropping the oldest until the newest fits', () => {
    const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: 10, weigh: (_key, value) => value, now: () => 0 });
    cache.set('a', 4, 10);
    cache.set('b', 3, 10);
    cache.set('c', 3, 10);
    expect(cache.weight).toBe(10);
    expect(cache.set('d', 6, 10)).toBe(true);
    expect([cache.get('a'), cache.get('b'), cache.get('c'), cache.get('d')]).toEqual([undefined, undefined, 3, 6]);
    expect(cache.weight).toBe(9);
  });

  it('drops entries that have run out before one that has not, to make room', () => {
    const time = clock(0);
    const cache = new BoundedCache<number>({ maxEntries: 2, now: time.now });
    cache.set('kept', 1, 100);
    cache.set('run out', 2, 10);
    time.set(10);
    expect(cache.set('new', 3, 100)).toBe(true);
    expect([cache.peek('kept'), cache.peek('run out'), cache.peek('new')]).toEqual([1, undefined, 3]);
  });

  it('keeps out an entry heavier than it may hold at all, and drops nothing for it', () => {
    const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: 10, weigh: (_key, value) => value, now: () => 0 });
    cache.set('a', 4, 10);
    expect(cache.set('b', 11, 10)).toBe(false);
    expect([cache.get('a'), cache.get('b')]).toEqual([4, undefined]);
    expect(cache.weight).toBe(4);
  });

  it('holds an entry that weighs all it may hold, dropping every other to make room', () => {
    const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: 10, weigh: (_key, value) => value, now: () => 0 });
    cache.set('a', 4, 10);
    expect(cache.set('b', 10, 10)).toBe(true);
    expect([cache.get('a'), cache.get('b')]).toEqual([undefined, 10]);
  });

  it('makes room only when it must: an entry that fits drops nothing, not even one that has run out', () => {
    const c = clock();
    const cache = new BoundedCache<number>({ maxEntries: 10, now: c.now });
    cache.set('a', 1, 2000);
    c.set(3000);
    expect(cache.set('b', 2, 4000)).toBe(true);
    expect([cache.size, cache.peek('a')]).toEqual([2, 1]);
  });

  it.each([Number.NaN, -1, Number.POSITIVE_INFINITY])('keeps out an entry that weighs %s', (weight) => {
    const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: Number.POSITIVE_INFINITY, weigh: () => weight, now: () => 0 });
    expect(cache.set('a', 1, 10)).toBe(false);
    expect(cache.size).toBe(0);
  });

  it.each([0, -1, Number.NaN])('keeps nothing when told to hold %s entries', (maxEntries) => {
    const cache = new BoundedCache<number>({ maxEntries, now: () => 0 });
    expect(cache.set('a', 1, 10)).toBe(false);
    expect(cache.size).toBe(0);
  });

  it('keeps nothing for a weight bound that is no number', () => {
    const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: Number.NaN, weigh: () => 1, now: () => 0 });
    expect(cache.set('a', 1, 10)).toBe(false);
  });

  it('weighs nothing unless told how, and holds any weight unless told otherwise', () => {
    const cache = new BoundedCache<number>({ maxEntries: 3, now: () => 0 });
    cache.set('a', 1, 10);
    cache.set('b', 2, 10);
    expect(cache.weight).toBe(0);
    expect(cache.size).toBe(2);
  });

  it('replaces an entry in place, as the newest, without making room by any other', () => {
    const cache = new BoundedCache<number>({ maxEntries: 2, maxWeight: 10, weigh: (_key, value) => value, now: () => 0 });
    cache.set('a', 5, 10);
    cache.set('b', 5, 10);
    expect(cache.set('a', 5, 20)).toBe(true);
    expect([cache.get('a'), cache.get('b')]).toEqual([5, 5]);
    expect(cache.set('c', 5, 10)).toBe(true);
    expect([cache.get('a'), cache.get('b'), cache.get('c')]).toEqual([5, undefined, 5]);
  });

  it('holds nothing under a key whose new entry it keeps out, when it drops to make room', () => {
    const cache = new BoundedCache<number>({ maxEntries: 2, maxWeight: 10, weigh: (_key, value) => value, now: () => 0 });
    cache.set('a', 5, 10);
    expect(cache.set('a', 11, 10)).toBe(false);
    expect(cache.get('a')).toBeUndefined();
    expect(cache.weight).toBe(0);
  });

  describe('told to refuse when full', () => {
    it('keeps out a new entry rather than drop one that has not run out', () => {
      const time = clock(0);
      const cache = new BoundedCache<number>({ maxEntries: 2, whenFull: 'refuse', now: time.now });
      cache.set('a', 1, 10);
      cache.set('b', 2, 10);
      time.set(9);
      expect(cache.set('c', 3, 10)).toBe(false);
      expect([cache.peek('a'), cache.peek('b'), cache.peek('c')]).toEqual([1, 2, undefined]);
    });

    it('makes room by dropping what has run out, and only that', () => {
      const time = clock(0);
      const cache = new BoundedCache<number>({ maxEntries: 2, whenFull: 'refuse', now: time.now });
      cache.set('a', 1, 10);
      cache.set('b', 2, 20);
      time.set(10);
      expect(cache.set('c', 3, 30)).toBe(true);
      expect([cache.peek('a'), cache.peek('b'), cache.peek('c')]).toEqual([undefined, 2, 3]);
    });

    it('drops nothing on a clock that gives no instant', () => {
      const time = clock(0);
      const cache = new BoundedCache<number>({ maxEntries: 1, whenFull: 'refuse', now: time.now });
      cache.set('a', 1, 10);
      time.set(Number.NaN);
      expect(cache.set('b', 2, 10)).toBe(false);
      expect(cache.peek('a')).toBe(1);
    });

    it('holds by weight as by count', () => {
      const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: 10, weigh: (_key, value) => value, whenFull: 'refuse', now: () => 0 });
      cache.set('a', 6, 10);
      expect(cache.set('b', 5, 10)).toBe(false);
      expect(cache.set('b', 4, 10)).toBe(true);
    });

    it('replaces an entry in place when full, and keeps what it held when the new one does not fit', () => {
      const cache = new BoundedCache<number>({ maxEntries: 1, maxWeight: 10, weigh: (_key, value) => value, whenFull: 'refuse', now: () => 0 });
      cache.set('a', 5, 10);
      expect(cache.set('a', 6, 10)).toBe(true);
      expect(cache.set('a', 11, 10)).toBe(false);
      expect(cache.peek('a')).toBe(6);
      expect(cache.weight).toBe(6);
    });
  });

  it.each([1, 4, 256])('lets its queue of %s entries grow to twice the entries and 32 more before it rebuilds it, and no longer, however many it has set and dropped', (maxEntries) => {
    const cache = new BoundedCache<number>({ maxEntries, now: () => 0 });
    const queue = (): number => (cache as unknown as { order: unknown[] }).order.length;
    let longest = 0;
    for (let index = 0; index < 10_000; index += 1) {
      cache.set(`key-${index}`, index, 1_000_000 + index);
      longest = Math.max(longest, queue());
    }
    expect(longest).toBe(2 * maxEntries + 32);
  });

  it('deletes one entry, the entries a test picks by key and value, or all', () => {
    const cache = new BoundedCache<number>({ maxEntries: 10, maxWeight: 100, weigh: (_key, value) => value, now: () => 0 });
    for (const [key, value] of [['a', 1], ['b', 2], ['c', 3], ['d', 4]] as const) cache.set(key, value, 10);
    cache.delete('a');
    cache.delete('missing');
    expect(cache.weight).toBe(9);
    cache.deleteWhere((key, value) => key === 'b' || value === 4);
    expect([cache.peek('b'), cache.peek('c'), cache.peek('d')]).toEqual([undefined, 3, undefined]);
    expect(cache.weight).toBe(3);
    cache.clear();
    expect([cache.size, cache.weight]).toEqual([0, 0]);
  });

  it('asks the clock it was given, and Date.now unless given one', () => {
    const cache = new BoundedCache<number>({ maxEntries: 1 });
    cache.set('a', 1, Date.now() + 60_000);
    expect(cache.get('a')).toBe(1);
    cache.set('b', 2, Date.now() - 1);
    expect(cache.get('b')).toBeUndefined();
  });
});
