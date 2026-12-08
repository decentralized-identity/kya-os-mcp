/**
 * The wait the client's cases are written with: on the wall clock, for what the client or the fake
 * agent does. A wait that runs out fails the case where it waits, naming what it waited for, so that
 * a case never goes on to move a faked clock past what it meant to see first.
 */
import { describe, expect, it } from 'vitest';
import { until } from './helpers/fake-workload-agent.js';

describe("the client's cases' wait", () => {
  it('fails the case where it runs out, naming what it waited for', async () => {
    await expect(until(() => false, 20)).rejects.toThrow('waited 20 ms for () => false');
  });

  it('goes on once what it waits for holds', async () => {
    let held = false;
    setTimeout(() => {
      held = true;
    }, 10);
    await expect(until(() => held, 1_000)).resolves.toBeUndefined();
  });
});
