/**
 * The clock the Workload API client's cases run it on: Node's `setTimeout`, `clearTimeout` and
 * `performance.now()` faked, while its sockets stay real. The client reads them at each wait, so a
 * case moves the clock to the client's next wait itself, once the client has done what the case
 * waits on, and holds each wait exactly, in milliseconds of the clock. No case leans on the wall
 * clock for a wait the client keeps.
 */
import { vi } from 'vitest';
import { logger } from '../../../../logging/index.js';

export interface FakedClock {
  /** Milliseconds on the clock from its start to `at`, a time the fake agent kept, or to now. */
  since(at?: number): number;
  /** Move the clock to the client's next wait, and fire it: how far the clock moved. */
  next(): Promise<number>;
  /** Move the clock on by `ms`, firing each wait that falls due on the way. */
  advance(ms: number): Promise<void>;
  /** How many waits the client has set and not yet fired or stopped. */
  pending(): number;
}

/** Fake the clock, from now until {@link realClock}. */
export function fakeClock(): FakedClock {
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
  const start = performance.now();
  return {
    since: (at = performance.now()) => at - start,
    next: async () => {
      const before = performance.now();
      await vi.advanceTimersToNextTimerAsync();
      return performance.now() - before;
    },
    advance: async (ms) => {
      await vi.advanceTimersByTimeAsync(ms);
    },
    pending: () => vi.getTimerCount(),
  };
}

/**
 * One turn of the event loop, by the real setImmediate, which the faked clock leaves alone: what the
 * client set to be said in a turn has been said once it ends. A step, and no sleep.
 */
export const turn = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** Give the clock back. */
export function realClock(): void {
  vi.useRealTimers();
}

/** Each line the client tells its operator through the library's logger at warn, from now on. */
export function watchLines(): () => string[] {
  const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  return () => warn.mock.calls.map(([line]) => String(line));
}

/** A call's outcome as it comes: whether it has settled, and when on the clock, with its value or its error. */
export interface Outcome<T> {
  settled: boolean;
  ms?: number;
  value?: T;
  error?: Error & { code?: number };
}

/** Follow `promise` from now, on the clock. */
export function track<T>(promise: Promise<T>): Outcome<T> {
  const started = performance.now();
  const outcome: Outcome<T> = { settled: false };
  promise.then(
    (value) => Object.assign(outcome, { settled: true, ms: performance.now() - started, value }),
    (error: unknown) => Object.assign(outcome, { settled: true, ms: performance.now() - started, error }),
  );
  return outcome;
}

/** What a case holds of a call that failed: when it settled on the clock, its code and its words. */
export const failure = (outcome: Outcome<unknown>): { settled: boolean; ms?: number; code?: number; message?: string } => ({
  settled: outcome.settled,
  ms: outcome.ms,
  code: outcome.error?.code,
  message: outcome.error?.message,
});
