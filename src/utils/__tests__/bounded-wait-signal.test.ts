import { describe, expect, it } from 'vitest';
import { DeadlineError, withinSignal } from '../bounded-wait.js';

const never = (): Promise<never> => new Promise<never>(() => {});

describe('withinSignal', () => {
  it('resolves with what the work resolved, and tells it nothing', async () => {
    let handed: AbortSignal | undefined;
    expect(await withinSignal((signal) => ((handed = signal), 'done'), 200)).toBe('done');
    expect(handed?.aborted).toBe(false);
  });

  it('tells the work it was given up on, with the deadline it ran into', async () => {
    let handed: AbortSignal | undefined;
    const given = withinSignal((signal) => ((handed = signal), never()), 10);
    await expect(given).rejects.toBeInstanceOf(DeadlineError);
    expect(handed?.aborted).toBe(true);
    expect(handed?.reason).toBeInstanceOf(DeadlineError);
  });

  it('tells work that fails on its own nothing, unless it is asked to', async () => {
    const failure = new Error('refused');
    let handed: AbortSignal | undefined;
    await expect(withinSignal((signal) => ((handed = signal), Promise.reject(failure)), 200)).rejects.toBe(failure);
    expect(handed?.aborted).toBe(false);
    await expect(
      withinSignal(
        (signal) => {
          handed = signal;
          throw failure;
        },
        200,
        { abortOnFailure: true },
      ),
    ).rejects.toBe(failure);
    expect(handed?.aborted).toBe(true);
    expect(handed?.reason).toBe(failure);
  });

  it('starts no work for a wait a timer cannot keep', async () => {
    let started = false;
    await expect(withinSignal(() => (started = true), -1)).rejects.toBeInstanceOf(RangeError);
    expect(started).toBe(false);
  });
});
