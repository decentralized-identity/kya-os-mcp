/**
 * The Workload API client's fixed waits, held to their values: a call is given 10 seconds to be
 * answered where its connection names no other time; a try that does not get through is made again
 * after 250 ms, then after twice the wait before, up to 8 seconds, which it then keeps; and a call
 * that waits makes its last try 250 ms before its deadline, and is named in its connection's line
 * after 1 second with no answer and no refusal.
 *
 * The client's own cases hold it to these constants against an agent: a call that fails at its
 * deadline, a stream opened again on the backoff, and a last try.
 */
import { describe, expect, it } from 'vitest';
import { BACKOFF_STEPS_MS, backoffMs, DEFAULT_ANSWER_WITHIN_MS, LAST_TRY_BEFORE_MS, SILENT_AFTER_MS } from '../workload-api-timing.js';

describe("the Workload API client's fixed waits", () => {
  it('give a call 10 seconds to be answered where its connection names no other time', () => {
    expect(DEFAULT_ANSWER_WITHIN_MS).toBe(10_000);
  });

  it('back off from 250 ms, each wait twice the one before, to 8 seconds', () => {
    expect(BACKOFF_STEPS_MS).toEqual([250, 500, 1_000, 2_000, 4_000, 8_000]);
  });

  it('name a call the agent has not answered in its line after 1 second', () => {
    expect(SILENT_AFTER_MS).toBe(1_000);
  });

  it('make a last try 250 ms before a deadline', () => {
    expect(LAST_TRY_BEFORE_MS).toBe(250);
  });

  it('keep to 8 seconds after that, however long nothing gets through', () => {
    const rounds = [0, 1, 2, 3, 4, 5, 6, 7, 100];
    expect(rounds.map(backoffMs)).toEqual([250, 500, 1_000, 2_000, 4_000, 8_000, 8_000, 8_000, 8_000]);
  });
});
