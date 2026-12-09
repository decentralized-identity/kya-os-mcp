/**
 * An allowance whose end has passed while work held the event loop, before its timer could fire:
 * the next step is not started, since nothing is left to wait for it.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DeadlineError, openBudget } from '../bounded-wait.js';

/** Hold the event loop for `ms`, as work that computes without yielding does. */
const hold = (ms: number): void => {
  const until = performance.now() + ms;
  while (performance.now() < until) {
    // Nothing yields here, so no timer fires.
  }
};

afterEach(() => {
  vi.restoreAllMocks();
});

describe('an allowance whose end passed while the event loop was held', () => {
  it('does not start work asked for after its end, though its timer has not fired yet', async () => {
    const budget = openBudget(20);
    hold(30);
    const work = vi.fn(() => 'late');
    const attempt = budget.within(work);
    await expect(attempt).rejects.toBeInstanceOf(DeadlineError);
    await expect(attempt).rejects.toMatchObject({ ms: 20 });
    expect(work).not.toHaveBeenCalled();
    budget.close();
  });

  it('runs out at the instant its clock reads the allowance passed, and not a moment later', async () => {
    let at = 1_000;
    vi.spyOn(performance, 'now').mockImplementation(() => at);
    const budget = openBudget(50);
    at += 49;
    expect(await budget.within(() => 'in time')).toBe('in time');
    at += 1;
    const work = vi.fn(() => 'late');
    await expect(budget.within(work)).rejects.toBeInstanceOf(DeadlineError);
    expect(work).not.toHaveBeenCalled();
    budget.close();
  });

  it('starts work asked for before its end, on the same clock', async () => {
    const budget = openBudget(1_000);
    hold(5);
    expect(await budget.within(() => 'in time')).toBe('in time');
    budget.close();
  });
});
