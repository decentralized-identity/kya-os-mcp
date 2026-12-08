/**
 * How one check of one Card asks once about each credential however many times the Card carries
 * it (SPEC-ENTITY-CARD §12.12): keys that are the same JSON, member order aside, share one answer,
 * and a key that is not JSON is asked on its own.
 */
import { describe, expect, it, vi } from 'vitest';
import { admitWithinBound, askOncePerCopy } from '../once-per-copy.js';

describe('askOncePerCopy', () => {
  it('asks once for keys that are the same JSON, member order aside, and once for each key that differs', async () => {
    const asked = new Map<string, Promise<number>>();
    const ask = vi.fn(async () => 1);
    await Promise.all([askOncePerCopy(asked, ['KYBCredential', { a: 1, b: [2] }], ask), askOncePerCopy(asked, ['KYBCredential', { b: [2], a: 1 }], ask)]);
    expect(ask).toHaveBeenCalledTimes(1);
    await askOncePerCopy(asked, ['KYBCredential', { a: 1, b: [2] }], ask);
    expect(ask).toHaveBeenCalledTimes(1);
    await askOncePerCopy(asked, ['KYCCredential', { a: 1, b: [2] }], ask);
    expect(ask).toHaveBeenCalledTimes(2);
  });

  it('asks once for copies that hold an integer beyond 2^53, which RFC 8785 writes as any finite number', async () => {
    const asked = new Map<string, Promise<number>>();
    const ask = vi.fn(async () => 1);
    await askOncePerCopy(asked, ['KYBCredential', { headcount: 2 ** 53 }], ask);
    await askOncePerCopy(asked, ['KYBCredential', { headcount: 2 ** 53 }], ask);
    expect(ask).toHaveBeenCalledTimes(1);
  });

  it('asks on its own, every time, for a key that is not JSON', async () => {
    const cyclic: Record<string, unknown> = {};
    cyclic.self = cyclic;
    for (const key of [cyclic, { n: 1n }, { at: Number.NaN }]) {
      const asked = new Map<string, Promise<number>>();
      const ask = vi.fn(async () => 1);
      await askOncePerCopy(asked, key, ask);
      await askOncePerCopy(asked, key, ask);
      expect(ask).toHaveBeenCalledTimes(2);
      expect(asked.size).toBe(0);
    }
  });
});

describe('admitWithinBound', () => {
  it('admits new keys up to the bound and then none, while a copy of an admitted key is always admitted', () => {
    const admitted = new Set<string>();
    expect(admitWithinBound(admitted, { a: 1, b: 2 }, 2)).toBe(true);
    expect(admitWithinBound(admitted, { c: 3 }, 2)).toBe(true);
    expect(admitWithinBound(admitted, { d: 4 }, 2)).toBe(false);
    expect(admitWithinBound(admitted, { b: 2, a: 1 }, 2)).toBe(true);
    expect(admitted.size).toBe(2);
  });

  it('counts each key that is not JSON as new, since it is asked on its own', () => {
    const admitted = new Set<string>();
    const notJson = { n: 1n };
    expect(admitWithinBound(admitted, notJson, 2)).toBe(true);
    expect(admitWithinBound(admitted, notJson, 2)).toBe(true);
    expect(admitWithinBound(admitted, notJson, 2)).toBe(false);
    expect(admitWithinBound(admitted, { a: 1 }, 2)).toBe(false);
  });
});
