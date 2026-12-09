/**
 * Test helpers: every rejection nobody handled while a test ran. The runner fails a run on one as
 * well, but only once the test that left it has passed; this has that test fail, by name.
 */
import { afterEach, beforeEach, expect } from 'vitest';

/**
 * Have each test of the suite it is called in fail when a rejection is left unhandled while it
 * runs. One is reported once the turn it was left in has ended, so each test is given one more turn
 * of the event loop before it is judged; a test whose work rejects later waits for that itself.
 */
export function failOnUnhandledRejections(): { reasons: unknown[] } {
  const reasons: unknown[] = [];
  const note = (reason: unknown): void => {
    reasons.push(reason);
  };
  beforeEach(() => {
    reasons.length = 0;
    process.on('unhandledRejection', note);
  });
  afterEach(async () => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    process.off('unhandledRejection', note);
    expect(reasons, 'rejections left unhandled').toEqual([]);
  });
  return { reasons };
}
