import { afterEach, describe, expect, it, vi } from 'vitest';
import { openBudget } from '../bounded-wait.js';
import { DeadlineExceededError } from '../deadline.js';
import { isKeyId, lookUpKey, passedDeadline } from '../key-lookup.js';

/** Reads an answer as a key when it is a record with a `kty`, as a verifier's `keyOf` does. */
const keyOf = (answer: unknown): { kty: string } | undefined =>
  typeof answer === 'object' && answer !== null && typeof (answer as { kty?: unknown }).kty === 'string' ? (answer as { kty: string }) : undefined;
const KEY = { kty: 'EC' };

describe('a key ID a lookup can be asked for', () => {
  it.each<[string, unknown]>([
    ['text', 'k1'],
    ['empty text', ''],
    ['nothing at all', undefined],
  ])('is %s', (_name, kid) => {
    expect(isKeyId(kid)).toBe(true);
  });

  it.each<[string, unknown]>([
    ['a number', 42],
    ['null', null],
    ['an object', { id: 'k1' }],
    ['a list', ['k1']],
    ['a boolean', true],
  ])('is not %s', (_name, kid) => {
    expect(isKeyId(kid)).toBe(false);
  });
});

describe('a key lookup', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('finds the key it answers, at once or later', async () => {
    expect(await lookUpKey(() => KEY, 50, keyOf)).toEqual({ ok: true, key: KEY });
    expect(await lookUpKey(() => Promise.resolve(KEY), 50, keyOf)).toEqual({ ok: true, key: KEY });
  });

  it.each<[string, unknown]>([
    ['nothing', undefined],
    ['null', null],
    ['nothing, later', Promise.resolve(undefined)],
    ['null, later', Promise.resolve(null)],
  ])('says the issuer or its key is not accepted when it answers %s, and never reads that answer as a key', async (_name, answer) => {
    const read = vi.fn(keyOf);
    expect(await lookUpKey(() => answer, 50, read)).toEqual({ ok: false, reason: 'issuer' });
    expect(read).not.toHaveBeenCalled();
  });

  it.each<[string, () => unknown]>([
    ['throws', () => {
      throw new Error('keys unavailable');
    }],
    ['rejects', () => Promise.reject(new Error('keys unavailable'))],
    ['throws what is not an error', () => {
      throw 'keys unavailable';
    }],
    ['answers what is not a key', () => ({ keys: [] })],
    ['answers false', () => false],
    ['answers zero', () => 0],
    ['answers empty text', () => ''],
  ])('has failed, and says nothing of the token, when it %s', async (_name, lookup) => {
    expect(await lookUpKey(lookup, 50, keyOf)).toEqual({ ok: false, reason: 'unavailable', late: false });
  });

  it('is late when it throws a deadline of its own that passed, and not when it throws what cannot be asked what it is', async () => {
    expect(await lookUpKey(() => Promise.reject(new DeadlineExceededError('the resolver gave up')), 50, keyOf)).toEqual({ ok: false, reason: 'unavailable', late: true });
    const poison = new Proxy(
      {},
      {
        getPrototypeOf: (): never => {
          throw new Error('poisoned');
        },
      },
    );
    expect(await lookUpKey(() => Promise.reject(poison), 50, keyOf)).toEqual({ ok: false, reason: 'unavailable', late: false });
  });

  it('has failed when its answer throws as it is read', async () => {
    const throwing = (): never => {
      throw new Error('answer unreadable');
    };
    expect(await lookUpKey(() => KEY, 50, throwing)).toEqual({ ok: false, reason: 'unavailable', late: false });
    const answer = {
      get kty(): never {
        throw new Error('answer unreadable');
      },
    };
    expect(await lookUpKey(() => answer, 50, keyOf)).toEqual({ ok: false, reason: 'unavailable', late: false });
  });

  it('is waited for as long as it is told, and is late once that is over', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    let settled: unknown;
    void lookUpKey(() => new Promise<never>(() => {}), 50, keyOf).then((looked) => {
      settled = looked;
    });
    await vi.advanceTimersByTimeAsync(49);
    expect(settled).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(settled).toEqual({ ok: false, reason: 'unavailable', late: true });
    // One that answers inside the wait is heard.
    let found: unknown;
    void lookUpKey(() => new Promise((resolve) => setTimeout(() => resolve(KEY), 49)), 50, keyOf).then((looked) => {
      found = looked;
    });
    await vi.advanceTimersByTimeAsync(49);
    expect(found).toEqual({ ok: true, key: KEY });
  });

  it('is waited for within what is left of an allowance it shares, and is late once that has run out', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const answerIn = (ms: number) => () => new Promise((resolve) => setTimeout(() => resolve(KEY), ms));
    const budget = openBudget(50);
    const first = lookUpKey(answerIn(30), budget, keyOf);
    await vi.advanceTimersByTimeAsync(30);
    expect(await first).toEqual({ ok: true, key: KEY });
    // 20 ms are left of the 50: a lookup that takes 30 more is late at 50, not at 80.
    let settled: unknown;
    void lookUpKey(answerIn(30), budget, keyOf).then((looked) => {
      settled = looked;
    });
    await vi.advanceTimersByTimeAsync(19);
    expect(settled).toBeUndefined();
    await vi.advanceTimersByTimeAsync(1);
    expect(settled).toEqual({ ok: false, reason: 'unavailable', late: true });
    // Nothing is asked once the allowance has run out.
    const lookup = vi.fn(() => KEY);
    expect(await lookUpKey(lookup, budget, keyOf)).toEqual({ ok: false, reason: 'unavailable', late: true });
    expect(lookup).not.toHaveBeenCalled();
    budget.close();
  });

  it('tells any dependency that ran out of time from one that failed, whatever it threw', () => {
    expect(passedDeadline(new DeadlineExceededError('gave up'))).toBe(true);
    expect(passedDeadline(new Error('refused'))).toBe(false);
    expect(passedDeadline('late')).toBe(false);
  });

  it('is asked once, with nothing, and its answer read once', async () => {
    const lookup = vi.fn((..._given: unknown[]) => KEY);
    const read = vi.fn(keyOf);
    await lookUpKey(lookup, 50, read);
    expect(lookup).toHaveBeenCalledTimes(1);
    expect(lookup.mock.calls[0]).toEqual([]);
    expect(read).toHaveBeenCalledTimes(1);
    expect(read).toHaveBeenCalledWith(KEY);
  });
});
