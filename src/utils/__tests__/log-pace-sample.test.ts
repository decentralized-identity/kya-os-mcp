/**
 * What a count of the lines held back tells of them: a sample, drawn at random among the distinct
 * lines held back, of {@link LOG_PACE_SAMPLE} at most, each cut to {@link LOG_PACE_SAMPLE_LENGTH}
 * characters, as the count's detail. So the line of a presenter's probe held back behind another's
 * decoy can reach the log, and a presenter that wants it not to cannot choose which lines are told.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { LOG_PACE_INTERVAL_MS, LOG_PACE_SAMPLE, LOG_PACE_SAMPLE_LENGTH, createLogPace } from '../log-pace.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** A pace of its own on the test's timers, and the counts it told, each with its detail. */
function paced(options?: Parameters<typeof createLogPace>[0]) {
  vi.useFakeTimers();
  const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  const pace = createLogPace(options);
  const tell = (key: string, line: string): void => pace.tell({ key, tag: '[test]', line, counted: `lines of ${key}` });
  const counts = () => warn.mock.calls.filter(([line]) => String(line).includes(' more held back in the last minute: '));
  return { tell, counts, close: pace.close };
}

describe('a count of the lines held back', () => {
  it(`is a sample of ${LOG_PACE_SAMPLE} lines at most, each cut to ${LOG_PACE_SAMPLE_LENGTH} characters`, () => {
    expect([LOG_PACE_SAMPLE, LOG_PACE_SAMPLE_LENGTH]).toEqual([3, 512]);
  });

  it('tells, as its detail, the lines it held back when they are no more than the sample holds', () => {
    const { tell, counts } = paced();
    tell('did', 'decoy.attacker.example resolved to 10.0.0.1');
    tell('did', 'vault.corp.example resolved to 10.0.0.1');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    expect(counts()).toEqual([['[test] 1 more held back in the last minute: lines of did', ['vault.corp.example resolved to 10.0.0.1']]]);
  });

  it('tells each distinct line once, however many times it was held back', () => {
    const { tell, counts } = paced();
    tell('a', 'a 1');
    for (let again = 0; again < 5; again += 1) tell('a', 'a 2');
    tell('a', 'a 3');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    expect(counts()).toEqual([['[test] 6 more held back in the last minute: lines of a', ['a 2', 'a 3']]]);
  });

  it(`tells ${LOG_PACE_SAMPLE} of many, each one held back, and starts again with the next minute's`, () => {
    const { tell, counts } = paced();
    tell('a', 'told');
    const held = Array.from({ length: 10 }, (_unused, index) => `held ${index}`);
    for (const line of held) tell('a', line);
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    tell('a', 'next minute');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    const [first, second] = counts().map(([, sample]) => sample as string[]);
    expect(new Set(first).size).toBe(LOG_PACE_SAMPLE);
    for (const line of first ?? []) expect(held).toContain(line);
    expect(second).toEqual(['next minute']);
  });

  it('may tell any of the lines held back, so a presenter cannot choose which: each is told in some of 200 minutes', () => {
    const { tell, counts, close } = paced();
    const held = Array.from({ length: 10 }, (_unused, index) => `probe ${index}`);
    for (let minute = 0; minute < 200; minute += 1) {
      tell(`k${minute}`, 'decoy');
      for (const line of held) tell(`k${minute}`, line);
      vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    }
    close();
    const told = new Set(counts().flatMap(([, sample]) => sample as string[]));
    // Each line is drawn with a chance of 3 in 10 a minute: missing from all 200 is a chance of 0.7^200.
    expect([...told].sort()).toEqual([...held].sort());
  });

  it(`cuts a line it tells to ${LOG_PACE_SAMPLE_LENGTH} characters`, () => {
    const { tell, counts } = paced();
    tell('a', 'a 1');
    tell('a', `x${'y'.repeat(LOG_PACE_SAMPLE_LENGTH * 2)}`);
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    const [[, sample]] = counts() as [[string, string[]]];
    expect(sample[0]).toHaveLength(LOG_PACE_SAMPLE_LENGTH);
    expect(sample[0]?.startsWith('xyy')).toBe(true);
  });

  it("tells, with the minute's count, a sample of the lines past its bound and of the counts it held back", () => {
    const { tell, counts } = paced({ linesPerMinute: 2 });
    tell('x', 'x 1');
    tell('y', 'y 1');
    tell('z', 'z 1');
    tell('w', 'w 1');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    expect(counts()).toEqual([['[kya-os] 2 more held back in the last minute: lines of any kind past the 2 a minute the log tells of what presenters cause', ['z 1', 'w 1']]]);
  });

  it("hands the sample of a key's count the cap holds back to the minute's count", () => {
    const { tell, counts } = paced({ linesPerMinute: 2 });
    tell('x', 'x 1');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS / 2);
    tell('a', 'a 1');
    tell('a', 'a 2');
    tell('a', 'a 3');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS / 2 + 1);
    // A new minute, filled before the count of `a` is due.
    tell('y', 'y 1');
    tell('z', 'z 1');
    vi.advanceTimersByTime(LOG_PACE_INTERVAL_MS);
    expect(counts()).toEqual([['[kya-os] 2 more held back in the last minute: lines of any kind past the 2 a minute the log tells of what presenters cause', ['a 2', 'a 3']]]);
  });
});
