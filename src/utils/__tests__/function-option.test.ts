import { describe, expect, it } from 'vitest';
import { atOnceOption, functionOption, methodsOption } from '../function-option.js';

describe('a function an option gives', () => {
  it.each([() => 1, async () => 1, function named() {}, class Lookup {}, Date.now])('is %o', (value) => {
    expect(() => functionOption('keys', value)).not.toThrow();
    expect(() => functionOption('keys', value, { optional: true })).not.toThrow();
  });

  it.each([undefined, null, 0, 'keys', [], [() => 1], {}, { call: () => 1 }])('is not %o', (value) => {
    expect(() => functionOption('keys', value)).toThrow(new TypeError('keys must be a function'));
  });

  it('may be left out only when it is optional', () => {
    expect(() => functionOption('now', undefined, { optional: true })).not.toThrow();
    expect(() => functionOption('now', undefined, { optional: false })).toThrow(new TypeError('now must be a function'));
    expect(() => functionOption('now', undefined, {})).toThrow(new TypeError('now must be a function'));
  });

  it.each([null, 0, '', 'now', {}])('is not %o, even when it is optional', (value) => {
    expect(() => functionOption('parents.now', value, { optional: true })).toThrow(new TypeError('parents.now must be a function'));
  });
});

describe('an object an option gives, with the methods it is called by', () => {
  const METHODS = ['read', 'replace'];

  it.each<[string, unknown]>([
    ['a plain object', { read: () => [], replace: () => true }],
    ['an object with more besides', { read: () => [], replace: async () => true, size: 3 }],
    [
      'an instance whose methods are on its prototype',
      new (class Store {
        read(): never[] {
          return [];
        }
        replace(): boolean {
          return true;
        }
      })(),
    ],
    ['a function that has the methods on it, as a status reader that can be told to forget is', Object.assign(() => [], { read: () => [], replace: () => true })],
  ])('is %s', (_name, value) => {
    expect(() => methodsOption('store', value, METHODS)).not.toThrow();
    expect(() => methodsOption('store', value, METHODS, { optional: true })).not.toThrow();
  });

  it.each<[string, unknown, string]>([
    ['nothing', undefined, 'store must be an object with read, replace'],
    ['null', null, 'store must be an object with read, replace'],
    ['a name', 'redis', 'store must be an object with read, replace'],
    ['a function without the methods', () => [], 'store.read must be a function'],
    ['an object without the methods', {}, 'store.read must be a function'],
    ['an object with one of them', { read: () => [] }, 'store.replace must be a function'],
    ['an object whose method is not a function', { read: () => [], replace: true }, 'store.replace must be a function'],
  ])('is not %s, and says what it lacks', (_name, value, message) => {
    expect(() => methodsOption('store', value, METHODS)).toThrow(new TypeError(message));
  });

  it('may be left out only when it is optional, and is held to its methods when it is given', () => {
    expect(() => methodsOption('effects.status', undefined, ['forget'], { optional: true })).not.toThrow();
    expect(() => methodsOption('effects.status', undefined, ['forget'])).toThrow(TypeError);
    expect(() => methodsOption('effects.status', {}, ['forget'], { optional: true })).toThrow(
      new TypeError('effects.status.forget must be a function'),
    );
    expect(() => methodsOption('effects.status', null, ['forget'], { optional: true })).toThrow(TypeError);
  });
});

describe('a lookup an option gives, which must answer at once', () => {
  const lookups = (): string[] => [];
  it.each<[string, unknown]>([
    ['a function', lookups],
    ['a named function', function named() {
      return [];
    }],
    ['a bound function', lookups.bind(null)],
    ['nothing, where it was left out', undefined],
    // It cannot be told from one that answers a list until it is called, and is read as a lookup that failed when it is.
    ['a plain function that returns a promise', () => Promise.resolve([])],
  ])('is %s', (_name, value) => {
    expect(() => atOnceOption('deploymentIssuers', value, 'every call would fail')).not.toThrow();
  });

  it.each<[string, unknown]>([
    ['an async function', async () => []],
    ['an async named function', async function named() {
      return [];
    }],
    ['a generator function', function* listed() {
      yield 'did:web:platform.example';
    }],
    ['an async generator function', async function* listed() {
      yield 'did:web:platform.example';
    }],
  ])('is not %s, and says what would follow', (_name, value) => {
    expect(() => atOnceOption('deploymentIssuers', value, 'every call would fail')).toThrow(
      new TypeError('deploymentIssuers must answer at once, with a list or nothing: an async or generator function answers something else, and every call would fail'),
    );
  });
});
