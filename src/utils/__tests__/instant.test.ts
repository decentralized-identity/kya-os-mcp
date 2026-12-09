import { describe, expect, it } from 'vitest';
import { clockFault, datingInstant, instantOf, isInstant, readClock } from '../instant.js';

class Stopped extends Error {
  constructor(readonly answered: unknown) {
    super('stopped');
  }
}
const failed = (answered: unknown): Error => new Stopped(answered);

describe('the instant a clock gives', () => {
  it.each([0, -1, 1_794_474_000_000, 0.5, 8.64e15, -8.64e15])('is %s, when that is what it answers', (at) => {
    expect(instantOf(() => at, failed)).toBe(at);
    expect(isInstant(at)).toBe(true);
  });

  it.each<[string, unknown]>([
    ['not a number', Number.NaN],
    ['an infinity', Number.POSITIVE_INFINITY],
    ['the other infinity', Number.NEGATIVE_INFINITY],
    ['text', '1794474000000'],
    ['nothing', undefined],
    ['a date', new Date(0)],
    // A Date made of any of these is invalid: no time can be held to it.
    ['a millisecond past the range of a date', 8.64e15 + 1],
    ['a millisecond before it', -8.64e15 - 1],
    ['1e300', 1e300],
    ['-1e300', -1e300],
  ])('is none when the clock answers %s, and the failure is made from that answer', (_name, answered) => {
    expect(isInstant(answered)).toBe(false);
    expect(() => instantOf(() => answered, failed)).toThrow(Stopped);
    expect(() => instantOf(() => answered, failed)).toThrow(expect.objectContaining({ answered }));
  });

  it('is none when the clock throws, and the failure is made from what it threw', () => {
    const thrown = new Error('clock source down');
    expect(() =>
      instantOf(() => {
        throw thrown;
      }, failed),
    ).toThrow(expect.objectContaining({ answered: thrown }));
  });
});

describe('what a clock that gives no instant did, in words', () => {
  it('is the message of what it threw, which is the cause', () => {
    const thrown = new Error('clock source down');
    expect(clockFault(thrown)).toStrictEqual({ says: 'failed: clock source down', options: { cause: thrown } });
  });

  it.each<[unknown, string]>([
    [Number.NaN, 'gives no instant: got NaN'],
    [Number.NEGATIVE_INFINITY, 'gives no instant: got -Infinity'],
    ['1794474000000', 'gives no instant: got string'],
    [undefined, 'gives no instant: got undefined'],
    [null, 'gives no instant: got object'],
  ])('names %s, what it answered instead, with no cause', (answered, says) => {
    expect(clockFault(answered)).toStrictEqual({ says, options: undefined });
  });
});

describe('a clock read where a clock that fails is an answer of its own', () => {
  it('is the instant the clock gives', () => {
    expect(readClock(() => 1_000)).toBe(1_000);
    expect(readClock(() => -8.64e15)).toBe(-8.64e15);
  });

  it.each<[string, () => unknown]>([
    ['throws', () => {
      throw new Error('clock unavailable');
    }],
    ['gives NaN', () => Number.NaN],
    ['gives infinity', () => Number.POSITIVE_INFINITY],
    ['gives an instant past the range of a date', () => 8.64e15 + 1],
    ['gives text', () => '1000'],
    ['gives nothing', () => undefined],
  ])('is nothing when the clock %s', (_name, clock) => {
    expect(readClock(clock)).toBeUndefined();
  });
});

describe('the clock something is dated by', () => {
  it('gives the instant it reads', () => {
    expect(datingInstant(() => 1_794_474_000_000, 'a change')).toBe(1_794_474_000_000);
  });

  it.each<[string, unknown, string]>([
    ['NaN', Number.NaN, 'The clock a change is dated by gives no instant: got NaN'],
    ['a word', 'now', 'The clock a change is dated by gives no instant: got string'],
    ['1e300', 1e300, 'The clock a change is dated by gives no instant: got 1e+300'],
  ])('is a RangeError that says what it gave, when it gives %s', (_name, answered, message) => {
    expect(() => datingInstant(() => answered, 'a change')).toThrow(new RangeError(message));
  });

  it('is a RangeError with what it threw as the cause, when it throws', () => {
    const thrown = new Error('clock source down');
    const reading = (): number =>
      datingInstant(() => {
        throw thrown;
      }, 'a change');
    expect(reading).toThrow(new RangeError('The clock a change is dated by failed: clock source down'));
    expect(reading).toThrow(expect.objectContaining({ cause: thrown }));
  });
});
