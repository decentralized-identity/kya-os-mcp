/**
 * How long the Workload API client waits, in one place: a call's deadline where its connection
 * names none, the steps of the connection's one backoff, which its streams and calls share, and of a
 * refused unary call's own, a call's last try before its deadline, and how long a call goes
 * unanswered before its line names it.
 */

/**
 * How long a call waits to be answered, whatever it waits for, where its connection was given no
 * `answerWithinMs`: 10 seconds.
 */
export const DEFAULT_ANSWER_WITHIN_MS = 10_000;

/**
 * The connection's backoff, each wait in turn after a try that did not get through: from 250 ms,
 * each twice the one before, to 8 seconds, which it then keeps. Anything that gets through sets it
 * back to its first. A unary call the agent refuses steps through the same waits on its own.
 */
export const BACKOFF_STEPS_MS: readonly number[] = [250, 500, 1_000, 2_000, 4_000, 8_000];

/**
 * How long before its deadline a call that waits makes its last try, where the backoff's next round
 * falls after it: 250 ms, so that the try has time to be answered.
 */
export const LAST_TRY_BEFORE_MS = 250;

/**
 * How long a call waits with no answer and no refusal before the connection's line names it as one
 * the agent has not answered: 1 second, and as long after a try of it reaches the agent and then
 * gets nothing. An operator whose start hangs, on an agent that takes the call and says nothing or
 * on a connection that never opens, so reads why within it, and not at the call's deadline.
 */
export const SILENT_AFTER_MS = 1_000;

/** The wait after `round` tries in a row that did not get through, counted from 0. */
export function backoffMs(round: number): number {
  const last = BACKOFF_STEPS_MS.length - 1;
  return BACKOFF_STEPS_MS[Math.min(Math.max(Math.trunc(round), 0), last)]!;
}
