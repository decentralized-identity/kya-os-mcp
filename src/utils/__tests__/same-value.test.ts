import { describe, expect, it } from 'vitest';
import { sameValue } from '../same-value.js';

describe('whether two values parsed from JSON say the same', () => {
  it.each<[string, unknown, unknown]>([
    ['one text', 'a', 'a'],
    ['one number', 7, 7],
    ['nothing', null, null],
    ['members in another order', { a: 1, b: [1, { c: 'x' }] }, { b: [1, { c: 'x' }], a: 1 }],
    ['a member that is undefined, and one that is not there', { a: 1, b: undefined }, { a: 1 }],
    ['what JSON makes of a value with an undefined member', { a: { b: undefined, c: 2 } }, JSON.parse(JSON.stringify({ a: { b: undefined, c: 2 } }))],
    ['a hole in a list, and an undefined element', [1, , 3], [1, undefined, 3]],
    ['two empty lists', [], []],
  ])('takes %s for the same', (_name, a, b) => {
    expect(sameValue(a, b)).toBe(true);
    expect(sameValue(b, a)).toBe(true);
  });

  it.each<[string, unknown, unknown]>([
    ['two texts', 'a', 'b'],
    ['a number and its text', 7, '7'],
    ['nothing and a member that is not there', null, undefined],
    ['a member with another value', { a: 1 }, { a: 2 }],
    ['a member that is there and one that is not', { a: 1, b: null }, { a: 1 }],
    ['lists of two lengths', [1, 2], [1, 2, undefined]],
    ['lists in two orders', [1, 2], [2, 1]],
    ['a list and an object with its indices', [1], { 0: 1 }],
    ['a list and a text of its letters', ['a', 'b'], 'ab'],
    ['an empty object and a number', {}, 7],
    ['an empty object and a member that is not there', {}, undefined],
    ['a hole and a value', [1, , 3], [1, 2, 3]],
    ['a difference in the last element of a list', [1, 2, 3], [1, 2, 4]],
    ['a difference deep inside', { a: [{ b: [{ c: 1 }] }] }, { a: [{ b: [{ c: 2 }] }] }],
  ])('tells %s apart', (_name, a, b) => {
    expect(sameValue(a, b)).toBe(false);
    expect(sameValue(b, a)).toBe(false);
  });
});

describe('whether two values say the same, however they are made', () => {
  /** A list nested `levels` deep, with `last` at the bottom. */
  const nested = (levels: number, last: unknown): unknown => {
    let value: unknown = last;
    for (let level = 0; level < levels; level += 1) value = [value];
    return value;
  };

  it('compares a nesting far deeper than the stack would allow a call for each level', () => {
    expect(sameValue(nested(200_000, 1), nested(200_000, 1))).toBe(true);
    expect(sameValue(nested(200_000, 1), nested(200_000, 2))).toBe(false);
  });

  it('comes to an answer for values that hold themselves', () => {
    const a: Record<string, unknown> = { n: 1 };
    a.self = a;
    const b: Record<string, unknown> = { n: 1 };
    b.self = b;
    const c: Record<string, unknown> = { n: 2 };
    c.self = c;
    expect(sameValue(a, b)).toBe(true);
    expect(sameValue(a, c)).toBe(false);
    // A loop of two says the same as a loop of one, everywhere it is read.
    const d: Record<string, unknown> = { n: 1 };
    const e: Record<string, unknown> = { n: 1, self: d };
    d.self = e;
    expect(sameValue(a, d)).toBe(true);
  });

  it('reads a part held twice as often as it is held, and no more', () => {
    const shared = Array.from({ length: 64 }, (_, index) => ({ index }));
    const wide = (depth: number): unknown => {
      if (depth === 0) return shared;
      const below = wide(depth - 1);
      return { left: below, right: below };
    };
    // Two to the twentieth paths lead to the shared part, which is compared once.
    expect(sameValue(wide(20), wide(20))).toBe(true);
  });
});
