import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  DeadlineError,
  MAX_DEADLINE_MS,
  boundedSink,
  deadlineOption,
  isDeadline,
  openBudget,
  settledWithin,
  within,
} from '../bounded-wait.js';

const never = (): Promise<never> => new Promise<never>(() => {});
const after = <T>(ms: number, value: T): Promise<T> => new Promise((resolve) => setTimeout(() => resolve(value), ms));

/** How a promise stands, looked at without waiting for it: what it gave, or what it was refused with. */
function watch(promise: Promise<unknown>): { state: 'pending' | 'resolved' | 'rejected'; value?: unknown } {
  const seen: { state: 'pending' | 'resolved' | 'rejected'; value?: unknown } = { state: 'pending' };
  promise.then(
    (value) => Object.assign(seen, { state: 'resolved', value }),
    (error: unknown) => Object.assign(seen, { state: 'rejected', value: error }),
  );
  return seen;
}

describe('within', () => {
  it('resolves with what the work resolved, when it settles in time', async () => {
    expect(await within(() => after(5, 'done'), 200)).toBe('done');
    expect(await within(() => 'at once', 200)).toBe('at once');
  });

  it('rejects with what the work threw, whether it threw or rejected', async () => {
    await expect(within(() => Promise.reject(new Error('refused')), 200)).rejects.toThrow('refused');
    await expect(
      within(() => {
        throw new Error('thrown');
      }, 200),
    ).rejects.toThrow('thrown');
  });

  it('rejects with a DeadlineError when the work has not settled in time, and not before', async () => {
    vi.useFakeTimers();
    try {
      const attempt = within(never, 20);
      const seen = watch(attempt);
      await vi.advanceTimersByTimeAsync(19);
      expect(seen.state).toBe('pending');
      await vi.advanceTimersByTimeAsync(1);
      expect(seen.state).toBe('rejected');
      await expect(attempt).rejects.toBeInstanceOf(DeadlineError);
      await expect(attempt).rejects.toMatchObject({ ms: 20 });
    } finally {
      vi.useRealTimers();
    }
  });

  it('does not wait at all for a deadline of zero, unless the work is already done', async () => {
    await expect(within(never, 0)).rejects.toBeInstanceOf(DeadlineError);
    expect(await within(() => 'at once', 0)).toBe('at once');
  });

  it('leaves no timer behind once the work has settled, however it settled', async () => {
    vi.useFakeTimers();
    try {
      await within(() => 'done', 60_000);
      expect(vi.getTimerCount()).toBe(0);
      await within(() => Promise.reject(new Error('refused')), 60_000).catch(() => undefined);
      expect(vi.getTimerCount()).toBe(0);
      await within(() => {
        throw new Error('threw');
      }, 60_000).catch(() => undefined);
      expect(vi.getTimerCount()).toBe(0);
      // The wait that ran out was the timer: it is gone too.
      const waiting = within(never, 60_000).catch((error: unknown) => error);
      expect(vi.getTimerCount()).toBe(1);
      vi.advanceTimersByTime(60_000);
      expect(await waiting).toBeInstanceOf(DeadlineError);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([MAX_DEADLINE_MS + 1, Number.POSITIVE_INFINITY, Number.NaN, -1])(
    'throws for a wait of %s ms, which no timer keeps, and does not start the work',
    (ms) => {
      let started = false;
      const work = (): string => {
        started = true;
        return 'done';
      };
      expect(() => within(work, ms)).toThrow(RangeError);
      expect(() => settledWithin(work, ms)).toThrow(RangeError);
      expect(started).toBe(false);
    },
  );

  it('keeps the longest wait a timer keeps: it is still waiting when a short one has run out', async () => {
    let finish: (value: string) => void = () => undefined;
    const long = within(() => new Promise<string>((resolve) => (finish = resolve)), MAX_DEADLINE_MS);
    const outcome = await Promise.race([long.catch(() => 'gave up'), after(50, 'still waiting')]);
    expect(outcome).toBe('still waiting');
    finish('done');
    expect(await long).toBe('done');
  });
});

describe('settledWithin', () => {
  it('is true when the work settled in time, whether it succeeded or failed', async () => {
    expect(await settledWithin(() => after(5, 'done'), 200)).toBe(true);
    expect(await settledWithin(() => Promise.reject(new Error('sink down')), 200)).toBe(true);
    expect(
      await settledWithin(() => {
        throw new Error('sink down');
      }, 200),
    ).toBe(true);
  });

  it('is false when the wait ran out, and never rejects', async () => {
    expect(await settledWithin(never, 20)).toBe(false);
  });

  it('lets the work finish after the wait ran out', async () => {
    let finished = false;
    const waited = await settledWithin(async () => {
      await after(40, undefined);
      finished = true;
    }, 5);
    expect(waited).toBe(false);
    await after(60, undefined);
    expect(finished).toBe(true);
  });
});

describe('isDeadline', () => {
  it('knows the longest wait a timer keeps: 32 signed bits of milliseconds', () => {
    expect(MAX_DEADLINE_MS).toBe(2_147_483_647);
  });

  it.each([0, 1, 2000, 0.5, MAX_DEADLINE_MS])('takes %s for a wait', (ms) => {
    expect(isDeadline(ms)).toBe(true);
  });

  it.each([Number.NaN, -1, MAX_DEADLINE_MS + 1, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, '5', undefined, null])(
    'does not take %s for a wait',
    (ms) => {
      expect(isDeadline(ms)).toBe(false);
    },
  );
});

describe('a wait an option gives', () => {
  it('is the wait given, or the default when none is', () => {
    expect(deadlineOption('waitMs', 250, 2000)).toBe(250);
    expect(deadlineOption('waitMs', 0, 2000)).toBe(0);
    expect(deadlineOption('waitMs', MAX_DEADLINE_MS, 2000)).toBe(MAX_DEADLINE_MS);
    expect(deadlineOption('waitMs', undefined, 2000)).toBe(2000);
  });

  it.each([Number.NaN, -1, MAX_DEADLINE_MS + 1, Number.POSITIVE_INFINITY, '250', null])('is not %s', (value) => {
    expect(() => deadlineOption('waitMs', value, 2000)).toThrow(RangeError);
  });

  it('is held to the bounds it is given as well, and says what it may be', () => {
    expect(() => deadlineOption('timeoutMs', 0, 2000, { least: 1 })).toThrow(
      'timeoutMs must be a finite number, from 1 to 2147483647: got 0',
    );
    expect(() => deadlineOption('timeoutMs', 1.5, 2000, { whole: true })).toThrow(
      'timeoutMs must be a whole number, from 0 to 2147483647: got 1.5',
    );
    // The limit of a timer is not the caller's to raise.
    expect(() => deadlineOption('timeoutMs', MAX_DEADLINE_MS + 1, 2000, { most: Number.MAX_VALUE } as never)).toThrow(RangeError);
  });
});

describe('openBudget', () => {
  // The clock is the test's to move, so each wait is held to the millisecond.
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('gives what the work gave, when it settles inside the allowance', async () => {
    const budget = openBudget(1000);
    expect(await budget.within(() => 'at once')).toBe('at once');
    const slow = watch(budget.within(() => after(400, 'done')));
    await vi.advanceTimersByTimeAsync(400);
    expect(slow).toEqual({ state: 'resolved', value: 'done' });
    budget.close();
  });

  it('rejects with what the work threw, whether it threw or rejected', async () => {
    const budget = openBudget(1000);
    await expect(budget.within(() => Promise.reject(new Error('refused')))).rejects.toThrow('refused');
    await expect(
      budget.within(() => {
        throw new Error('thrown');
      }),
    ).rejects.toThrow('thrown');
    budget.close();
  });

  it('ends a wait with a DeadlineError that names the whole allowance, at the moment it runs out', async () => {
    const budget = openBudget(1000);
    const waiting = watch(budget.within(never));
    await vi.advanceTimersByTimeAsync(999);
    expect(waiting.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(waiting.state).toBe('rejected');
    expect(waiting.value).toBeInstanceOf(DeadlineError);
    expect(waiting.value).toMatchObject({ ms: 1000 });
  });

  it('is one allowance for every wait, counted from when it was opened: a slow first step leaves less for the last', async () => {
    const budget = openBudget(1000);
    // Nothing is waited on for a while. The clock runs all the same.
    await vi.advanceTimersByTimeAsync(300);
    const first = watch(budget.within(() => after(400, 'first')));
    await vi.advanceTimersByTimeAsync(400);
    expect(first).toEqual({ state: 'resolved', value: 'first' });
    // The last step has what is left of the whole, and not an allowance of its own.
    const last = watch(budget.within(never));
    await vi.advanceTimersByTimeAsync(299);
    expect(last.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(last.value).toBeInstanceOf(DeadlineError);
    expect(last.value).toMatchObject({ ms: 1000 });
  });

  it('does not start work asked for after the allowance has run out', async () => {
    const budget = openBudget(100);
    await vi.advanceTimersByTimeAsync(100);
    let started = false;
    const attempt = budget.within(() => {
      started = true;
      return 'done';
    });
    await expect(attempt).rejects.toBeInstanceOf(DeadlineError);
    await expect(attempt).rejects.toMatchObject({ ms: 100 });
    expect(started).toBe(false);
  });

  it('ends every wait that is open when it runs out, and leaves what had settled as it was', async () => {
    const budget = openBudget(100);
    const done = watch(budget.within(() => after(50, 'in time')));
    const open = [watch(budget.within(never)), watch(budget.within(never)), watch(budget.within(() => after(500, 'late')))];
    await vi.advanceTimersByTimeAsync(100);
    expect(open.map((wait) => wait.state)).toEqual(['rejected', 'rejected', 'rejected']);
    for (const wait of open) expect(wait.value).toBeInstanceOf(DeadlineError);
    expect(done).toEqual({ state: 'resolved', value: 'in time' });
  });

  it('leaves the work running when it gives up on it: nothing here cancels it', async () => {
    const budget = openBudget(100);
    let finished = false;
    const waiting = watch(
      budget.within(async () => {
        await after(300, undefined);
        finished = true;
      }),
    );
    await vi.advanceTimersByTimeAsync(100);
    expect(waiting.state).toBe('rejected');
    expect(finished).toBe(false);
    await vi.advanceTimersByTimeAsync(200);
    expect(finished).toBe(true);
  });

  it('keeps one timer from the moment it is opened, whatever is waited on, and none once it is closed', async () => {
    const budget = openBudget(60_000);
    expect(vi.getTimerCount()).toBe(1);
    await budget.within(() => 'done');
    await budget.within(() => Promise.reject(new Error('refused'))).catch(() => undefined);
    const waiting = watch(budget.within(never));
    // A wait adds no timer of its own, and one that settles takes none away.
    expect(vi.getTimerCount()).toBe(1);
    budget.close();
    expect(vi.getTimerCount()).toBe(0);
    expect(waiting.state).toBe('pending');
  });

  it('leaves no timer behind when it runs out', async () => {
    openBudget(100);
    expect(vi.getTimerCount()).toBe(1);
    await vi.advanceTimersByTimeAsync(100);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('does not start work asked for after it was closed, and gives it up at once: nothing waits on a closed budget', async () => {
    const budget = openBudget(100);
    budget.close();
    let started = false;
    const attempt = watch(
      budget.within(() => {
        started = true;
        return never();
      }),
    );
    await vi.advanceTimersByTimeAsync(0);
    expect(attempt.state).toBe('rejected');
    expect(attempt.value).toBeInstanceOf(DeadlineError);
    expect(attempt.value).toMatchObject({ ms: 100 });
    expect(started).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('lets a wait that is open when it is closed follow its work, with no deadline on it', async () => {
    const budget = openBudget(100);
    let finish: (value: string) => void = () => undefined;
    const waiting = watch(budget.within(() => new Promise<string>((resolve) => (finish = resolve))));
    budget.close();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(waiting.state).toBe('pending');
    finish('done');
    await vi.advanceTimersByTimeAsync(0);
    expect(waiting).toEqual({ state: 'resolved', value: 'done' });
  });

  it('gives up at once on an allowance of nothing, unless the work is already done', async () => {
    const budget = openBudget(0);
    expect(await budget.within(() => 'at once')).toBe('at once');
    const waiting = watch(budget.within(never));
    await vi.advanceTimersByTimeAsync(0);
    expect(waiting.value).toBeInstanceOf(DeadlineError);
    expect(waiting.value).toMatchObject({ ms: 0 });
  });

  it.each([MAX_DEADLINE_MS + 1, Number.POSITIVE_INFINITY, Number.NaN, -1])('is not opened for %s ms, which no timer keeps', (ms) => {
    expect(() => openBudget(ms)).toThrow(RangeError);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('is opened for the longest wait a timer keeps, and is still waiting a day later', async () => {
    const budget = openBudget(MAX_DEADLINE_MS);
    const waiting = watch(budget.within(never));
    await vi.advanceTimersByTimeAsync(86_400_000);
    expect(waiting.state).toBe('pending');
    budget.close();
  });
});

describe('boundedSink', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it('waits for a sink that takes its record in time, and leaves no timer behind', async () => {
    const taken: string[] = [];
    const record = boundedSink(async (entry: string) => {
      await after(50, undefined);
      taken.push(entry);
    }, 2000);
    const written = watch(record('a'));
    await vi.advanceTimersByTimeAsync(49);
    expect(written.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(written).toEqual({ state: 'resolved', value: undefined });
    expect(taken).toEqual(['a']);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('waits for nothing on a sink that takes its record at once', async () => {
    const taken: string[] = [];
    const record = boundedSink((entry: string) => void taken.push(entry), 2000);
    await record('a');
    await record('b');
    expect(taken).toEqual(['a', 'b']);
    expect(vi.getTimerCount()).toBe(0);
  });

  it('waits on a sink that has stopped once, and on none of the records that follow: it is handed every one, in order', async () => {
    const handed: string[] = [];
    const record = boundedSink((entry: string) => {
      handed.push(entry);
      return never();
    }, 2000);
    const first = watch(record('a'));
    await vi.advanceTimersByTimeAsync(1999);
    expect(first.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    // The wait ran out. Nothing is thrown, and the path that made the record goes on.
    expect(first).toEqual({ state: 'resolved', value: undefined });
    // The sink is behind. No time passes for the records that follow.
    for (const next of ['b', 'c', 'd']) {
      const written = watch(record(next));
      await vi.advanceTimersByTimeAsync(0);
      expect(written.state).toBe('resolved');
    }
    expect(handed).toEqual(['a', 'b', 'c', 'd']);
  });

  it('waits again once the sink takes a record in time', async () => {
    let stopped = true;
    const taken: string[] = [];
    const record = boundedSink(async (entry: string) => {
      if (stopped) await never();
      await after(50, undefined);
      taken.push(entry);
    }, 2000);
    await Promise.all([record('a'), vi.advanceTimersByTimeAsync(2000)]);
    // Behind: this one is handed over and not waited on. The sink has started again, and takes it in time.
    stopped = false;
    const caughtUp = watch(record('b'));
    await vi.advanceTimersByTimeAsync(0);
    expect(caughtUp.state).toBe('resolved');
    expect(taken).toEqual([]);
    await vi.advanceTimersByTimeAsync(50);
    expect(taken).toEqual(['b']);
    // So the next one is waited on, as at first.
    const waited = watch(record('c'));
    await vi.advanceTimersByTimeAsync(49);
    expect(waited.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(waited.state).toBe('resolved');
    expect(taken).toEqual(['b', 'c']);
  });

  it('stays behind while the records it hands over are not taken in time either', async () => {
    const record = boundedSink(() => never(), 2000);
    await Promise.all([record('a'), vi.advanceTimersByTimeAsync(2000)]);
    const second = watch(record('b'));
    await vi.advanceTimersByTimeAsync(2000);
    expect(second.state).toBe('resolved');
    // The second ran out as the first did, so the third is not waited on.
    const third = watch(record('c'));
    await vi.advanceTimersByTimeAsync(0);
    expect(third.state).toBe('resolved');
  });

  it('goes by the newest record it has heard about: an older one whose wait runs out later does not put it behind again', async () => {
    let stopped = true;
    const record = boundedSink(async () => {
      if (stopped) await never();
      await after(50, undefined);
    }, 2000);
    // The first is waited on until its wait runs out. The second is handed over to a sink that is
    // behind, so nothing waits on it, and its own wait runs out two seconds after it was handed over.
    await Promise.all([record('a'), vi.advanceTimersByTimeAsync(2000)]);
    void record('b');
    await vi.advanceTimersByTimeAsync(500);
    // The sink starts again, and takes the third in time: it has caught up.
    stopped = false;
    void record('c');
    await vi.advanceTimersByTimeAsync(50);
    const fourth = watch(record('d'));
    await vi.advanceTimersByTimeAsync(49);
    expect(fourth.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(fourth.state).toBe('resolved');
    // Now the second record's wait runs out. That is old news about a sink that has since caught up.
    await vi.advanceTimersByTimeAsync(1400);
    const fifth = watch(record('e'));
    await vi.advanceTimersByTimeAsync(49);
    expect(fifth.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(fifth.state).toBe('resolved');
  });

  it('takes a sink that throws, or rejects, to have taken its record: nothing is thrown, and it is not behind for it', async () => {
    let failure: 'throws' | 'rejects' | 'none' = 'throws';
    const record = boundedSink((entry: string) => {
      if (failure === 'throws') throw new Error('sink down');
      if (failure === 'rejects') return Promise.reject(new Error('sink down'));
      return after(50, entry);
    }, 2000);
    await expect(record('a')).resolves.toBeUndefined();
    failure = 'rejects';
    await expect(record('b')).resolves.toBeUndefined();
    // A failure is not a delay: the next record is waited on.
    failure = 'none';
    const waited = watch(record('c'));
    await vi.advanceTimersByTimeAsync(49);
    expect(waited.state).toBe('pending');
    await vi.advanceTimersByTimeAsync(1);
    expect(waited.state).toBe('resolved');
    expect(vi.getTimerCount()).toBe(0);
  });

  it('waits on nothing when there is no sink', async () => {
    const record = boundedSink<string>(undefined, 2000);
    await expect(record('a')).resolves.toBeUndefined();
    expect(vi.getTimerCount()).toBe(0);
  });

  it.each([MAX_DEADLINE_MS + 1, Number.POSITIVE_INFINITY, Number.NaN, -1])(
    'is not made with a wait of %s ms, which no timer keeps, sink or no sink',
    (waitMs) => {
      const sink = vi.fn();
      expect(() => boundedSink(sink, waitMs)).toThrow(RangeError);
      expect(() => boundedSink(undefined, waitMs)).toThrow(RangeError);
      expect(sink).not.toHaveBeenCalled();
    },
  );
});
