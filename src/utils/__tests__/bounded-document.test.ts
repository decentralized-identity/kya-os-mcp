import { describe, expect, it } from 'vitest';
import { isBoundedDocument } from '../bounded-document.js';

/** Bounds as large as a signed document is held to: far more than any of the documents below weighs or nests. */
const WEIGHT = 65_536;
const DEPTH = 32;

/** `levels` objects, or arrays, one inside the next: `nested(1)` is `{}`. */
const nested = (levels: number, array = false): unknown => {
  let value: unknown = array ? [] : {};
  for (let level = 1; level < levels; level += 1) value = array ? [value] : { a: value };
  return value;
};

describe('a document worth reading', () => {
  it('weighs a document by its names and its text, and stops when it has weighed enough', () => {
    expect(isBoundedDocument({ a: 'x'.repeat(10) }, 12, DEPTH)).toBe(true);
    expect(isBoundedDocument({ a: 'x'.repeat(10) }, 11, DEPTH)).toBe(false);
    expect(isBoundedDocument([1, 2, 3], 9, DEPTH)).toBe(true);
    expect(isBoundedDocument([1, 2, 3], 8, DEPTH)).toBe(false);
    expect(isBoundedDocument('x'.repeat(WEIGHT), WEIGHT, DEPTH)).toBe(true);
    expect(isBoundedDocument('x'.repeat(WEIGHT + 1), WEIGHT, DEPTH)).toBe(false);
    expect(isBoundedDocument(null, WEIGHT, DEPTH)).toBe(true);
    // A document that contains itself is not walked for ever.
    const loop: Record<string, unknown> = {};
    loop.self = loop;
    expect(isBoundedDocument(loop, WEIGHT, DEPTH)).toBe(false);
    // Nor is a wide one read to its end.
    expect(isBoundedDocument(Array.from({ length: 1_000_000 }, () => 0), WEIGHT, DEPTH)).toBe(false);
  });

  it('weighs to the exact bound, and reads nothing once the bound is passed', () => {
    // An empty text weighs nothing, so its name can be the last thing the bound has room for.
    expect(isBoundedDocument({ a: '' }, 2, DEPTH)).toBe(true);
    expect(isBoundedDocument({ a: '' }, 1, DEPTH)).toBe(false);
    let reads = 0;
    const wide: Record<string, unknown> = {};
    for (let index = 0; index < 100; index += 1) {
      Object.defineProperty(wide, `k${index}`, { enumerable: true, get: () => ((reads += 1), 0) });
    }
    expect(isBoundedDocument(wide, 10, DEPTH)).toBe(false);
    // Three names fit. The fourth passes the bound, and its value is never read.
    expect(reads).toBe(3);
  });

  it('weighs every index of an array, a hole among them, as what reads an array reads it to its length', () => {
    // A hole weighs what the null written for it weighs: three of them, three names and three values.
    expect(isBoundedDocument(new Array(3), 9, DEPTH)).toBe(true);
    expect(isBoundedDocument(new Array(3), 8, DEPTH)).toBe(false);
    expect(isBoundedDocument([1, , 3], 8, DEPTH)).toBe(false);
    // An array of holes longer than the bound is not worth reading, wherever it sits.
    expect(isBoundedDocument(new Array(WEIGHT), WEIGHT, DEPTH)).toBe(false);
    expect(isBoundedDocument({ evidence: new Array(10_000_000) }, WEIGHT, DEPTH)).toBe(false);
    // And it is read no further than the bound: five indices fit in ten, the sixth is never read,
    // and the walk stops at it, though the array goes on: its length is read once for each of the six.
    let reads = 0;
    let lengths = 0;
    const counted = new Proxy(new Array(1000), {
      get: (target, key, receiver) => {
        if (key === 'length') lengths += 1;
        else if (typeof key === 'string' && /^\d+$/.test(key)) reads += 1;
        return Reflect.get(target, key, receiver);
      },
    });
    expect(isBoundedDocument(counted, 10, DEPTH)).toBe(false);
    expect(reads).toBe(5);
    expect(lengths).toBe(6);
  });

  it('takes nothing to be within a bound that is no number', () => {
    for (const document of ['', 'text', 0, null, {}, [], { a: 1 }]) {
      expect(isBoundedDocument(document, Number.NaN, DEPTH)).toBe(false);
    }
    for (const document of [{}, [], { a: 1 }]) expect(isBoundedDocument(document, WEIGHT, Number.NaN)).toBe(false);
  });

  it('counts the levels a document nests, and stops at the last one it accepts', () => {
    for (const array of [false, true]) {
      expect(isBoundedDocument(nested(DEPTH, array), WEIGHT, DEPTH)).toBe(true);
      expect(isBoundedDocument(nested(DEPTH + 1, array), WEIGHT, DEPTH)).toBe(false);
    }
    expect(isBoundedDocument(nested(3), WEIGHT, 3)).toBe(true);
    expect(isBoundedDocument(nested(3), WEIGHT, 2)).toBe(false);
    // What is not an object or an array is on no level of its own, however deep it sits.
    expect(isBoundedDocument({ a: { b: 'text' } }, WEIGHT, 2)).toBe(true);
    expect(isBoundedDocument('text', WEIGHT, 0)).toBe(true);
    expect(isBoundedDocument({}, WEIGHT, 0)).toBe(false);
  });
});
