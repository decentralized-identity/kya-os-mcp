import { describe, expect, it } from 'vitest';
import { runInNewContext } from 'node:vm';
import { deepFreeze } from '../deep-freeze.js';

describe('deepFreeze', () => {
  it('freezes a value and every object and array inside it, in place, and answers that value', () => {
    const value = { a: { b: [1, { c: 'd' }, null] }, e: [[2]] };
    expect(deepFreeze(value)).toBe(value);
    for (const part of [value, value.a, value.a.b, value.a.b[1], value.e, value.e[0]]) expect(Object.isFrozen(part)).toBe(true);
  });

  it('answers what is no object as it is', () => {
    for (const value of [undefined, null, 0, 'text', true, 10n]) expect(deepFreeze(value)).toBe(value);
  });

  it('walks a value that holds itself once, and a part held twice once', () => {
    const shared = { n: 1 };
    const value: Record<string, unknown> = { left: shared, right: shared };
    value.self = value;
    deepFreeze(value);
    expect([Object.isFrozen(value), Object.isFrozen(shared)]).toEqual([true, true]);
  });

  it('freezes a nesting far deeper than the stack would allow a call for each level', () => {
    const root: { next?: unknown } = {};
    let deepest = root;
    for (let level = 0; level < 200_000; level += 1) {
      const next = {};
      deepest.next = next;
      deepest = next;
    }
    deepFreeze(root);
    expect(Object.isFrozen(deepest)).toBe(true);
  });

  it('freezes a list of more objects than a call takes arguments', () => {
    const value = Array.from({ length: 300_000 }, () => ({}));
    deepFreeze(value);
    expect([Object.isFrozen(value[0]), Object.isFrozen(value[299_999])]).toEqual([true, true]);
  });

  it('freezes the parts of an object frozen before it was handed over: freezing it held only its own members still', () => {
    const inner = { open: { deeper: [{}] } as Record<string, unknown> };
    Object.freeze(inner);
    const value = { inner };
    deepFreeze(value);
    expect(Object.isFrozen(inner.open)).toBe(true);
    expect(Object.isFrozen((inner.open.deeper as object[])[0])).toBe(true);
    // A value frozen already, all the way down, is answered as it is.
    expect(deepFreeze(value)).toBe(value);
  });
});

describe('a value whose contents no freeze holds still', () => {
  it.each<[string, () => object]>([
    ['a date', () => new Date(0)],
    ['a map', () => new Map([['a', 1]])],
    ['a set', () => new Set([1])],
    ['a weak map', () => new WeakMap()],
    ['a weak set', () => new WeakSet()],
    ['a map of another realm', () => runInNewContext('new Map()') as object],
    ['a date of another realm', () => runInNewContext('new Date(0)') as object],
    ['a map that says it is something else', () => Object.setPrototypeOf(new Map(), { [Symbol.toStringTag]: 'Object' }) as object],
  ])('is refused when it holds %s, and nothing in it is frozen', (_name, make) => {
    const value = { a: { b: make() }, c: [1] };
    expect(() => deepFreeze(value)).toThrow(new TypeError('A value that holds a date, a map or a set cannot be frozen: what it holds stays writable'));
    expect([Object.isFrozen(value), Object.isFrozen(value.a), Object.isFrozen(value.c)]).toEqual([false, false, false]);
  });

  it('freezes an object that only says it is a map', () => {
    const value = { a: { [Symbol.toStringTag]: 'Map', size: 0 } };
    expect(Object.isFrozen(deepFreeze(value).a)).toBe(true);
  });

  it('freezes an object of a class of its own, and one made in another realm, which hold nothing a freeze misses', () => {
    class Point {
      constructor(readonly x: number) {}
    }
    const value = { a: new Point(1), b: Object.create({ inherited: 1 }) as object, c: runInNewContext('({ d: [1] })') as { d: number[] } };
    deepFreeze(value);
    expect([Object.isFrozen(value.a), Object.isFrozen(value.b), Object.isFrozen(value.c), Object.isFrozen(value.c.d)]).toEqual([true, true, true, true]);
  });
});

describe('a value that holds bytes', () => {
  it.each<[string, () => object]>([
    ['a typed array', () => new Uint8Array([1, 2, 3])],
    ['a data view', () => new DataView(new ArrayBuffer(4))],
    ['an array buffer', () => new ArrayBuffer(4)],
    ['a buffer shared between threads', () => new SharedArrayBuffer(4)],
  ])('is refused when it holds %s, whose bytes no freeze holds still, and nothing in it is frozen', (_name, make) => {
    const value = { a: { b: make() }, c: [1] };
    expect(() => deepFreeze(value)).toThrow(new TypeError('A value that holds bytes cannot be frozen: its bytes stay writable'));
    expect([Object.isFrozen(value), Object.isFrozen(value.a), Object.isFrozen(value.c)]).toEqual([false, false, false]);
  });

  it('is refused when the bytes are inside a part frozen before it was handed over', () => {
    const value = { a: Object.freeze({ b: new Uint8Array([1]) }), c: [1] };
    expect(() => deepFreeze(value)).toThrow(new TypeError('A value that holds bytes cannot be frozen: its bytes stay writable'));
    expect([Object.isFrozen(value), Object.isFrozen(value.c)]).toEqual([false, false]);
  });
});

describe('the members a freeze reaches', () => {
  it('are every own member of a part, named by a symbol or not enumerable among them', () => {
    const hidden = { inner: { x: 1 } };
    const symbol = Symbol('held');
    const value: Record<string | symbol, unknown> = { a: { b: 1 }, [symbol]: { c: [{}] } };
    Object.defineProperty(value, 'hidden', { value: hidden, enumerable: false });
    deepFreeze(value);
    const held = value[symbol] as { c: object[] };
    expect([Object.isFrozen(held), Object.isFrozen(held.c[0]), Object.isFrozen(hidden), Object.isFrozen(hidden.inner)]).toEqual([true, true, true, true]);
  });

  it.each<[string, PropertyDescriptor]>([
    ['read through a getter', { get: () => ({ fresh: 1 }), enumerable: true }],
    ['written through a setter', { set: () => undefined, enumerable: true }],
    ['read through a getter, and not enumerable', { get: () => ({ fresh: 1 }), enumerable: false }],
  ])('are refused when one is %s, which no freeze holds still, and no getter is called and nothing is frozen', (_name, accessor) => {
    let calls = 0;
    const counted = accessor.get === undefined ? accessor : { ...accessor, get: () => ((calls += 1), (accessor.get as () => unknown)()) };
    const inner = Object.defineProperty({}, 'member', counted);
    const value = { a: { inner }, c: [1] };
    expect(() => deepFreeze(value)).toThrow(new TypeError('A value with a member read through a getter or written through a setter cannot be frozen: what it answers is made when it is read'));
    expect(calls).toBe(0);
    expect([Object.isFrozen(value), Object.isFrozen(value.a), Object.isFrozen(inner), Object.isFrozen(value.c)]).toEqual([false, false, false, false]);
  });
});
