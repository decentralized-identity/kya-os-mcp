/**
 * Each test meets the operator's log at the pace a process starts with: the one pace of the path
 * (`../../utils/log-pace.ts`) is a pace of the test's own, made when the test first tells a line
 * and closed when it ends.
 *
 * A process keeps its pace for as long as it runs, and so would a test file, whose tests share
 * the modules they import: a line one test told would be held back in the next, and the lines of
 * every test of a file would count toward one minute's 100. What a line says is each test's to
 * check; how the pace holds lines back, the pace's own tests and the proofs of the review check.
 * A pace closed when its test ends clears its timers, so no count it held is told in a later one.
 *
 * The pace keeps its minutes on the global timers, so a test on its own timers drives them, and a
 * line told leaves its minute running, as it does in a process. A test that counts the timers a
 * wait leaves behind closes the pace first ({@link closeTestPace}).
 */
import { afterEach, vi } from 'vitest';
import type { LogPace, PacedLine } from '../../utils/log-pace.js';

const test = vi.hoisted(() => ({ pace: undefined as LogPace | undefined }));

vi.mock('../../utils/log-pace.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../utils/log-pace.js')>();
  return {
    ...actual,
    tellPaced: (paced: PacedLine) => {
      test.pace ??= actual.createLogPace();
      test.pace.tell(paced);
    },
  };
});

/** Close the test's pace, clearing its timers; a line told after starts a pace afresh. */
export function closeTestPace(): void {
  test.pace?.close();
  test.pace = undefined;
}

afterEach(closeTestPace);
