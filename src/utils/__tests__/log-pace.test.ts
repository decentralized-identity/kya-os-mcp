/**
 * The pace of the operator's log on the verification path: a key's line at most once a minute, the
 * lines held back told as a count when the minute ends, at most 100 lines a minute in all, and the
 * lines past that told as one count. On the test's timers: the pace reads no clock.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { LOG_PACE_INTERVAL_MS, LOG_PACE_KEYS, LOG_PACE_LINES, createLogPace, tellPaced, type PacedLine } from '../log-pace.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const MINUTE = 60_000;

/** A pace of its own, the log it tells, and the test's timers. */
function paced(options?: Parameters<typeof createLogPace>[0]) {
  vi.useFakeTimers();
  const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  const pace = createLogPace(options);
  const line = (key: string, text = key): PacedLine => ({ key, tag: '[test]', line: text, counted: `lines of ${key}` });
  return { tell: (key: string, text?: string) => pace.tell(line(key, text)), raw: pace.tell, close: pace.close, told: () => warn.mock.calls.map((call) => String(call[0])), warn };
}

describe('the pace of the log', () => {
  it('is a minute, for 1024 keys at most, and 100 lines a minute in all', () => {
    expect([LOG_PACE_INTERVAL_MS, LOG_PACE_KEYS, LOG_PACE_LINES]).toEqual([MINUTE, 1024, 100]);
  });

  it('tells a key once a minute, and the lines it held back as a count when the minute ends', () => {
    const { tell, told } = paced();
    tell('a', 'a 1');
    vi.advanceTimersByTime(30_000);
    tell('a', 'a 2');
    tell('a', 'a 3');
    expect(told()).toEqual(['a 1']);
    vi.advanceTimersByTime(30_000);
    expect(told()).toEqual(['a 1', '[test] 2 more held back in the last minute: lines of a']);
  });

  it('keeps a key told of quiet as long as its lines keep coming, with one count a minute, and tells it afresh once a minute passes with none', () => {
    const { tell, told } = paced();
    tell('a', 'a 1');
    for (let minute = 0; minute < 3; minute += 1) {
      tell('a');
      vi.advanceTimersByTime(MINUTE);
    }
    // A minute with no line of `a` ends its quiet.
    vi.advanceTimersByTime(MINUTE);
    tell('a', 'a 2');
    expect(told()).toEqual([
      'a 1',
      '[test] 1 more held back in the last minute: lines of a',
      '[test] 1 more held back in the last minute: lines of a',
      '[test] 1 more held back in the last minute: lines of a',
      'a 2',
    ]);
  });

  it('keeps the pace of each key apart', () => {
    const { tell, told } = paced();
    for (const key of ['a', 'b', 'a', 'c', 'b']) tell(key);
    expect(told()).toEqual(['a', 'b', 'c']);
  });

  it('tells a line at the level it is given, with its detail, and a count at that level', () => {
    const { raw } = paced();
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const debug = vi.spyOn(logger, 'debug').mockImplementation(() => undefined);
    const cause = new Error('cause');
    raw({ key: 'e', tag: '[test]', line: 'e 1', counted: 'errors', level: 'error', detail: { error: cause } });
    raw({ key: 'e', tag: '[test]', line: 'e 2', counted: 'errors', level: 'error' });
    raw({ key: 'd', tag: '[test]', line: 'd 1', counted: 'debug lines', level: 'debug' });
    vi.advanceTimersByTime(MINUTE);
    expect(error.mock.calls).toEqual([['e 1', { error: cause }], ['[test] 1 more held back in the last minute: errors', ['e 2']]]);
    expect(debug.mock.calls).toEqual([['d 1']]);
  });

  it('tells 100 lines a minute in all, and the rest as one count when the minute ends', () => {
    const { tell, told } = paced();
    for (let key = 0; key < 150; key += 1) tell(`k${key}`);
    expect(told()).toHaveLength(100);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(100)).toEqual(['[kya-os] 50 more held back in the last minute: lines of any kind past the 100 a minute the log tells of what presenters cause']);
    // A new minute opens with the next line.
    tell('k149');
    expect(told().at(-1)).toBe('k149');
  });

  it('holds the counts of its keys to the same 100 lines, telling the rest in the one count', () => {
    const { tell, told } = paced();
    for (let key = 0; key < 100; key += 1) tell(`k${key}`, `k${key}`);
    for (let key = 0; key < 100; key += 1) tell(`k${key}`);
    vi.advanceTimersByTime(MINUTE);
    // The counts come due as one minute ends and the next opens: 100 fit in it, and none is lost.
    expect(told().slice(100).filter((line) => line.startsWith('[test] 1 more held back in the last minute: '))).toHaveLength(100);
    for (let key = 100; key < 110; key += 1) tell(`k${key}`);
    vi.advanceTimersByTime(MINUTE);
    expect(told().at(-1)).toBe('[kya-os] 10 more held back in the last minute: lines of any kind past the 100 a minute the log tells of what presenters cause');
  });

  it('tells 1025 keys asked in turn twice in 100 lines and a count, as the review found it did not', () => {
    const { tell, told } = paced();
    for (let round = 0; round < 2; round += 1) for (let key = 0; key < 1025; key += 1) tell(`p19-${key}`);
    expect(told()).toHaveLength(100);
    vi.advanceTimersByTime(MINUTE);
    // The minute's count comes first, then the count of each key told, in a minute of their own.
    expect(told().slice(100)).toEqual([
      '[kya-os] 1850 more held back in the last minute: lines of any kind past the 100 a minute the log tells of what presenters cause',
      ...Array.from({ length: 100 }, (_unused, key) => `[test] 1 more held back in the last minute: lines of p19-${key}`),
    ]);
  });

  it('forgets the key told of longest ago first, past the keys it holds, and tells the count of one it forgot', () => {
    const { tell, told } = paced({ keys: 2 });
    tell('a', 'a 1');
    tell('a');
    tell('b', 'b 1');
    tell('c', 'c 1');
    // `a` was forgotten for `c`: its next line is told afresh, and the count it held is still told.
    tell('a', 'a 2');
    expect(told()).toEqual(['a 1', 'b 1', 'c 1', 'a 2']);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(4)).toEqual(['[test] 1 more held back in the last minute: lines of a']);
  });

  it('keeps a key told afresh after it was forgotten quiet for its own minute, whatever the minute of its first telling does', () => {
    const { tell, told } = paced({ keys: 1 });
    tell('a', 'a 1');
    tell('b', 'b 1');
    vi.advanceTimersByTime(MINUTE / 2);
    tell('a', 'a 2');
    // The minute of `a 1` ends with nothing held back, and must not end the quiet of `a 2`, half a minute on.
    vi.advanceTimersByTime(MINUTE / 2 + 1);
    tell('a', 'a 3');
    expect(told()).toEqual(['a 1', 'b 1', 'a 2']);
    vi.advanceTimersByTime(MINUTE / 2);
    expect(told().slice(3)).toEqual(['[test] 1 more held back in the last minute: lines of a']);
  });

  it('counts each line of the count of a key the cap holds back, in the one count of the minute', () => {
    const { tell, told } = paced({ linesPerMinute: 2 });
    tell('x');
    vi.advanceTimersByTime(MINUTE / 2);
    tell('a', 'a 1');
    tell('a');
    tell('a');
    vi.advanceTimersByTime(MINUTE / 2 + 1);
    // A new minute, filled before the count of `a` is due.
    tell('y');
    tell('z');
    vi.advanceTimersByTime(MINUTE / 2);
    expect(told()).toEqual(['x', 'a 1', 'y', 'z']);
    vi.advanceTimersByTime(MINUTE / 2);
    expect(told().slice(4)).toEqual(['[kya-os] 2 more held back in the last minute: lines of any kind past the 2 a minute the log tells of what presenters cause']);
  });

  it('reads no clock: one that throws, or gives no number, changes nothing', () => {
    const { tell, told } = paced();
    vi.spyOn(Date, 'now').mockImplementation(() => {
      throw new Error('no clock');
    });
    for (let line = 0; line < 50; line += 1) tell('thrown');
    vi.spyOn(Date, 'now').mockReturnValue(Number.NaN);
    for (let line = 0; line < 50; line += 1) tell('nan');
    expect(told()).toEqual(['thrown', 'nan']);
  });

  it('leaves no timer to hold a process open', () => {
    const { tell } = paced();
    const unref = vi.fn();
    const real = setTimeout;
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((handler: () => void, ms: number) => {
      const timer = real(handler, ms);
      return Object.assign(timer, { unref });
    }) as unknown as typeof setTimeout);
    tell('a');
    expect(unref).toHaveBeenCalled();
  });

  it('never throws out of a timer when the log does', () => {
    const { tell, warn } = paced();
    tell('a');
    tell('a');
    warn.mockImplementation(() => {
      throw new Error('the log is gone');
    });
    expect(() => vi.advanceTimersByTime(MINUTE)).not.toThrow();
  });

  it('tells nothing more once closed, and clears its timers, so no count it held is told', () => {
    const { tell, told, close } = paced();
    tell('a', 'a 1');
    tell('a');
    for (let key = 0; key < 100; key += 1) tell(`k${key}`);
    close();
    expect(vi.getTimerCount()).toBe(0);
    tell('b', 'b 1');
    vi.advanceTimersByTime(3 * MINUTE);
    expect(told()).toEqual(['a 1', ...Array.from({ length: 99 }, (_unused, key) => `k${key}`)]);
  });

  it.each([0, -1, 1.5, Number.POSITIVE_INFINITY, Number.NaN])('refuses %s keys or lines when made', (bound) => {
    expect(() => createLogPace({ keys: bound })).toThrow(new RangeError('keys must be a whole number of at least 1'));
    expect(() => createLogPace({ linesPerMinute: bound })).toThrow(new RangeError('linesPerMinute must be a whole number of at least 1'));
  });

  it('is made with one key and one line a minute, and tells the one line it held back past them as a count', () => {
    const { tell, told } = paced({ keys: 1, linesPerMinute: 1 });
    tell('a');
    tell('b');
    expect(told()).toEqual(['a']);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(1)).toEqual(['[kya-os] 1 more held back in the last minute: lines of any kind past the 1 a minute the log tells of what presenters cause']);
  });

  it('is one pace for the whole path, as a process has it', async () => {
    // Each test is given a pace of its own (`../../__tests__/setup/fresh-log-pace.ts`): this is the process's.
    const { tellPaced: processPace } = await vi.importActual<typeof import('../log-pace.js')>('../log-pace.js');
    vi.useFakeTimers();
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const line = { key: 'shared', tag: '[test]', line: 'shared', counted: 'shared lines' };
    processPace(line);
    processPace(line);
    tellPaced(line);
    tellPaced(line);
    expect(warn).toHaveBeenCalledTimes(2);
    expect(processPace).not.toBe(tellPaced);
  });
});
