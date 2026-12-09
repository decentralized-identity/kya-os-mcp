import { describe, expect, it } from 'vitest';
import { isNumberWithin, numberOption } from '../number-option.js';

describe('a number an option gives', () => {
  it('is the number given, or the default when none is', () => {
    expect(numberOption('ttlSec', 30, 60)).toBe(30);
    expect(numberOption('ttlSec', 0, 60)).toBe(0);
    expect(numberOption('ttlSec', undefined, 60)).toBe(60);
  });

  it.each([Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1, '30', null, {}])('is not %s', (value) => {
    expect(() => numberOption('ttlSec', value, 60)).toThrow(RangeError);
  });

  it('is held to its least, and to whole numbers when asked', () => {
    expect(numberOption('ttlSec', 1, 60, { least: 1 })).toBe(1);
    expect(() => numberOption('ttlSec', 0.5, 60, { least: 1 })).toThrow('ttlSec must be a finite number, 1 or more: got 0.5');
    expect(numberOption('ttlSec', 1.5, 60)).toBe(1.5);
    expect(() => numberOption('ttlSec', 1.5, 60, { whole: true })).toThrow('ttlSec must be a whole number, 0 or more: got 1.5');
  });

  it('is held to its most, when it has one', () => {
    expect(numberOption('waitMs', 500, 100, { most: 500 })).toBe(500);
    expect(() => numberOption('waitMs', 501, 100, { most: 500 })).toThrow('waitMs must be a finite number, from 0 to 500: got 501');
    expect(() => numberOption('waitMs', 9, 100, { least: 10, most: 500, whole: true })).toThrow(
      'waitMs must be a whole number, from 10 to 500: got 9',
    );
  });

  it('is the default without a look at it: a default is the caller\'s own', () => {
    expect(numberOption('waitMs', undefined, -1, { least: 10, most: 500 })).toBe(-1);
  });
});

describe('whether something is a number inside its bounds', () => {
  it.each<[unknown, Parameters<typeof isNumberWithin>[1]]>([
    [0, undefined],
    [0.5, undefined],
    [Number.MAX_VALUE, undefined],
    [-3, { least: -3 }],
    [10, { least: 10, most: 10 }],
    [7, { whole: true }],
  ])('takes %s within %o', (value, bounds) => {
    expect(isNumberWithin(value, bounds)).toBe(true);
  });

  it.each<[unknown, Parameters<typeof isNumberWithin>[1]]>([
    [Number.NaN, undefined],
    [Number.POSITIVE_INFINITY, undefined],
    [Number.NEGATIVE_INFINITY, { least: Number.NEGATIVE_INFINITY }],
    [-1, undefined],
    [9, { least: 10 }],
    [11, { most: 10 }],
    [7.5, { whole: true }],
    ['7', undefined],
    [null, undefined],
    [undefined, undefined],
    [[7], undefined],
  ])('does not take %s within %o', (value, bounds) => {
    expect(isNumberWithin(value, bounds)).toBe(false);
  });
});
