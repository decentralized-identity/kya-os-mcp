/**
 * Bounded waits: waiting for someone else's code without waiting forever.
 *
 * A sink that records an outcome, a destination that revokes a credential, a store on the other
 * side of a network: each is awaited on a path that has to finish. These helpers bound the wait
 * and leave the work itself running, since nothing here can cancel it. {@link within} bounds one
 * wait, and {@link withinSignal} one whose work is told when it is given up on, {@link openBudget}
 * bounds several by one allowance, and {@link boundedSink} bounds what a slow sink can cost the
 * path that feeds it.
 *
 * They build on the verifiers' deadline (`./deadline.ts`): a wait that runs out rejects with a
 * {@link DeadlineError}, which is a `DeadlineExceededError`, so a refusal built from it is coded
 * `deadline_exceeded` and may say that a deadline passed, as any deadline of the library may.
 */

import { DeadlineExceededError, MAX_DEPENDENCY_TIMEOUT_MS } from './deadline.js';
import { isNumberWithin, numberOption, type NumberBounds } from './number-option.js';

/**
 * The longest wait a timer keeps, in milliseconds: a little under 25 days, the verifiers'
 * `MAX_DEPENDENCY_TIMEOUT_MS`. The runtime counts a timer in 32 signed bits, and one asked to wait
 * longer fires after a millisecond instead.
 */
export const MAX_DEADLINE_MS = MAX_DEPENDENCY_TIMEOUT_MS;

/**
 * Thrown by {@link within}, and by every wait here, when the work did not settle in time. It is a
 * `DeadlineExceededError`, the error every deadline of the library rejects with.
 */
export class DeadlineError extends DeadlineExceededError {
  constructor(readonly ms: number) {
    super(`Not settled within ${ms} ms`);
    this.name = 'DeadlineError';
  }
}

/**
 * Whether `ms` is a wait a timer can keep: a finite number of milliseconds, from zero to
 * {@link MAX_DEADLINE_MS}. A timer given `NaN`, a negative number or a longer wait fires at once.
 */
export function isDeadline(ms: unknown): ms is number {
  return isNumberWithin(ms, { most: MAX_DEADLINE_MS });
}

/**
 * The wait an option gives, in milliseconds, or `fallback` when it gives none.
 *
 * @throws {RangeError} when it gives something a timer cannot keep, or something outside `bounds`.
 */
export function deadlineOption(name: string, value: unknown, fallback: number, bounds: Omit<NumberBounds, 'most'> = {}): number {
  return numberOption(name, value, fallback, { ...bounds, most: MAX_DEADLINE_MS });
}

/** The check every wait here makes before it starts anything: `ms` is a wait a timer can keep. */
function assertDeadline(ms: number): void {
  if (!isDeadline(ms)) throw new RangeError(`A wait must be from 0 to ${MAX_DEADLINE_MS} ms: got ${String(ms)}`);
}

/**
 * The result of `work`, or a {@link DeadlineError} when it has not settled after `ms`. Work that
 * throws, or rejects, rejects here with what it threw.
 *
 * @throws {RangeError} when `ms` is not a wait a timer can keep. The work is not started.
 */
export function within<T>(work: () => T | Promise<T>, ms: number): Promise<T> {
  assertDeadline(ms);
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new DeadlineError(ms)), ms);
    const settle = <V>(pass: (value: V) => void) => (value: V): void => {
      clearTimeout(timer);
      pass(value);
    };
    try {
      Promise.resolve(work()).then(settle(resolve), settle(reject));
    } catch (error) {
      settle(reject)(error);
    }
  });
}

/**
 * {@link within}, for work that holds something open until it is told to let go: it is handed a
 * signal, which aborts with the {@link DeadlineError} when the wait runs out. Work that fails on
 * its own is not told anything, unless `abortOnFailure` says it is: then the signal aborts with
 * what it failed with, so that whatever of an exchange that ended badly is still open, a request
 * or an answer half read, is let go too.
 *
 * Rejects with a `RangeError`, before the work is started, when `ms` is not a wait a timer can keep.
 */
export async function withinSignal<T>(
  work: (signal: AbortSignal) => T | Promise<T>,
  ms: number,
  { abortOnFailure = false }: { abortOnFailure?: boolean } = {},
): Promise<T> {
  const controller = new AbortController();
  try {
    return await within(() => work(controller.signal), ms);
  } catch (error) {
    if (abortOnFailure || error instanceof DeadlineError) controller.abort(error);
    throw error;
  }
}

/**
 * Wait for `work` to settle, for at most `ms`. Resolves `true` when it settled in time, whether it
 * succeeded or failed, and `false` when the wait ran out. Never rejects: this is for work whose
 * failure changes nothing, a sink or a notification.
 *
 * @throws {RangeError} when `ms` is not a wait a timer can keep. The work is not started.
 */
export function settledWithin(work: () => unknown, ms: number): Promise<boolean> {
  return within(work, ms).then(
    () => true,
    (error: unknown) => !(error instanceof DeadlineError),
  );
}

/** One allowance of time, spent across several pieces of work done in turn. */
export interface Budget {
  /**
   * The result of `work`, or a {@link DeadlineError} once the allowance has run out, whether that
   * happens while this work is awaited or happened before it was asked for: work asked for
   * afterwards, or after the budget was closed, is not started. Work that throws, or rejects,
   * rejects here with what it threw.
   */
  within<T>(work: () => T | Promise<T>): Promise<T>;
  /**
   * Stop the clock, so no timer outlives the work it was for. Nothing waits on a closed budget:
   * work asked for afterwards is given up at once, as on a budget that has run out. A wait that is
   * open when it is closed follows its work, with no deadline on it.
   */
  close(): void;
}

/**
 * Open a {@link Budget} of `ms` milliseconds, counted from now. It is for a path that waits on
 * several seams and has to finish whatever any one of them does: each wait is bounded by what is
 * left of the whole, so a slow first step leaves less for the last and the total never grows. It
 * has run out once its timer fires, or once `ms` have passed by the clock its timer keeps time by,
 * whichever is first: work that held the event loop past the end does not have the next step
 * started with nothing left to wait for it.
 *
 * That clock is `performance.now()`, read as finely as the platform gives it. Where it ticks more
 * coarsely than an allowance, as in a browser that reduces timer precision, a step can be refused
 * up to one tick early: a step asked for a moment after the allowance opened, but just after a
 * tick, reads that whole tick as passed. Its resolution is not measured here.
 *
 * @throws {RangeError} when `ms` is not a wait a timer can keep.
 */
export function openBudget(ms: number): Budget {
  assertDeadline(ms);
  const openedAt = performance.now();
  let spent = false;
  // A timer of `ms` fires once at least `ms`, and at least one, have passed: so has this.
  const overdue = (): boolean => performance.now() - openedAt >= Math.max(1, ms);
  /**
   * Every wait there has been, to be told when the allowance runs out. One that has settled by
   * then does not hear it. A budget is for one path and is let go with it, so nothing is struck
   * off this list.
   */
  const waits: Array<(error: DeadlineError) => void> = [];
  const timer = setTimeout(() => {
    spent = true;
    for (const give of waits) give(new DeadlineError(ms));
  }, ms);
  return {
    within: <T>(work: () => T | Promise<T>): Promise<T> => {
      if (spent || overdue()) return Promise.reject(new DeadlineError(ms));
      return new Promise<T>((resolve, reject) => {
        waits.push(reject);
        try {
          Promise.resolve(work()).then(resolve, reject);
        } catch (error) {
          reject(error);
        }
      });
    },
    close: () => {
      spent = true;
      clearTimeout(timer);
    },
  };
}

/**
 * Hand records to a sink without letting it hold up the path that makes them. Each record is
 * waited on for at most `timeoutMs`. A sink that takes longer is behind: it is still handed every
 * record, in order, and none is waited on until one is taken in time again. So a sink that has
 * stopped costs the path one wait, and not one wait for every record.
 *
 * Whether the sink is behind goes by the newest record there is word of. A record handed over
 * while the sink was behind has its own wait, which can run out after a later record was taken in
 * time: that is old news, and it does not put the sink behind again.
 *
 * A sink that throws, or rejects, has taken its record: its failure changes nothing here. With no
 * sink, nothing is waited on.
 *
 * @throws {RangeError} when `timeoutMs` is not a wait a timer can keep.
 */
export function boundedSink<T>(sink: ((record: T) => unknown) | undefined, timeoutMs: number): (record: T) => Promise<void> {
  assertDeadline(timeoutMs);
  let behind = false;
  /** How many records have been handed over, and the newest of them there is word of. */
  let handed = 0;
  let heardOf = 0;
  return async (record) => {
    if (sink === undefined) return;
    handed += 1;
    const turn = handed;
    const taken = settledWithin(() => sink(record), timeoutMs).then((inTime) => {
      if (turn < heardOf) return;
      heardOf = turn;
      behind = !inTime;
    });
    if (!behind) await taken;
  };
}
