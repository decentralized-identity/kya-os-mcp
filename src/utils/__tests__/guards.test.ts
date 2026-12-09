/**
 * The guards the package's readers share: `isPlainObjectOfThisRealm`, the one test of a plain
 * object that the status-list acceptance rule and the RFC 8785 serializer share; `issuerOf`, the one
 * reading of the issuer a credential or status list names (VC Data Model 2.0 §4.7: a URL, or an
 * object whose `id` is one) that the delegation verifiers, the Entity Card's verifier and the cheqd
 * status list resolver share; and the names, lists and members the integrations read.
 */

import { runInNewContext } from 'node:vm';
import { describe, it, expect } from 'vitest';
import {
  A_NAME,
  MAX_NAME_LENGTH,
  given,
  holdsProtoMember,
  isListOf,
  isName,
  isPlainObjectOfThisRealm,
  isStringList,
  issuerOf,
} from '../guards.js';

const ACME = 'did:web:acme.example';

describe('issuerOf', () => {
  it('reads an issuer named by a string, or by the id of an object', () => {
    expect(issuerOf(ACME)).toBe(ACME);
    expect(issuerOf({ id: ACME, name: 'Acme' })).toBe(ACME);
    expect(issuerOf('acme')).toBe('acme');
    expect(issuerOf({ id: '' })).toBe('');
  });

  it('reads none from anything else, never converting it', () => {
    const throwing = {
      toString(): string {
        throw new Error('converted');
      },
    };
    const values: unknown[] = [
      { id: 5 },
      {},
      { id: null },
      { id: [ACME] },
      { id: { id: ACME } },
      { id: throwing },
      JSON.parse('{"id":{"toString":"x"}}'),
      [ACME],
      Object.assign([ACME], { id: ACME }),
      throwing,
      5,
      null,
      undefined,
      true,
    ];
    for (const value of values) expect(issuerOf(value)).toBeUndefined();
  });
});

describe('isPlainObjectOfThisRealm', () => {
  it('holds for an object whose prototype is Object.prototype or null', () => {
    const plain: unknown[] = [
      {},
      { id: ACME },
      Object.create(null),
      Object.assign(Object.create(null), { id: ACME }),
      Object.freeze({ id: ACME }),
      JSON.parse('{"__proto__":{"id":"x"}}'),
      new Object(),
    ];
    for (const value of plain) expect(isPlainObjectOfThisRealm(value)).toBe(true);
  });

  it('fails for an array, a class instance, an object of another prototype, and anything that is not an object', () => {
    class Named {}
    const others: unknown[] = [
      [],
      [{}],
      Object.setPrototypeOf([], null),
      Object.setPrototypeOf([], Object.prototype),
      new Named(),
      new (class Object {})(),
      new Date(0),
      new Map(),
      /x/,
      Object.create({}),
      Object.create(Object.create(null)),
      runInNewContext('({})'),
      () => undefined,
      'text',
      5,
      true,
      null,
      undefined,
    ];
    for (const value of others) expect(isPlainObjectOfThisRealm(value)).toBe(false);
  });
});

describe('whether something is a name', () => {
  it.each(['a', ' ', 'did:web:acme.example', 'spiffe://prod.example/gateway'])('takes %o', (value) => {
    expect(isName(value)).toBe(true);
  });

  it.each([undefined, null, '', 0, 7, true, [], ['a'], {}, { id: 'a' }, () => 'a', new String('a')])('does not take %o', (value) => {
    expect(isName(value)).toBe(false);
  });

  it('takes text of MAX_NAME_LENGTH characters, the longest a SPIFFE ID may be, and no longer', () => {
    expect(MAX_NAME_LENGTH).toBe(2048);
    expect(isName('a'.repeat(MAX_NAME_LENGTH))).toBe(true);
    expect(isName('a'.repeat(MAX_NAME_LENGTH + 1))).toBe(false);
    expect(isName('a'.repeat(10 * 1024 * 1024))).toBe(false);
  });

  it('is stated as an error states it', () => {
    expect(A_NAME).toBe('a name: text of 1 to 2048 characters');
  });
});

describe('whether something is a list of what one check takes', () => {
  const isText = (value: unknown): value is string => typeof value === 'string';

  it.each<[string, unknown]>([
    ['an empty list', []],
    ['a list of text', ['a', '']],
  ])('takes %s', (_name, value) => {
    expect(isListOf(value, isText)).toBe(true);
    expect(isStringList(value)).toBe(true);
  });

  it.each<[string, unknown]>([
    ['text, which has elements too', 'a b'],
    ['a list with one element of another kind', ['a', 7]],
    ['a list with a hole in it', ['a', , 'b']],
    ['a list that is all holes', new Array(3)],
    ['a list of holes as long as a list can be', new Array(2 ** 32 - 1)],
    ['an object that has a length and elements', { length: 1, 0: 'a' }],
    ['a list whose hole its prototype fills', Object.setPrototypeOf(['a', , 'c'], Object.assign(Object.create(Array.prototype), { 1: 'b' }))],
    ['nothing', undefined],
  ])('does not take %s', (_name, value) => {
    expect(isListOf(value, isText)).toBe(false);
    expect(isStringList(value)).toBe(false);
  });

  it('asks the check about every index in turn, a hole as nothing, and stops at the first it does not take', () => {
    const asked: unknown[] = [];
    const check = (value: unknown): value is string => (asked.push(value), typeof value === 'string');
    expect(isListOf(['a', 'b', 7, 'c'], check)).toBe(false);
    expect(asked).toEqual(['a', 'b', 7]);
    asked.length = 0;
    expect(isListOf(['a', , 'c'], check)).toBe(false);
    expect(asked).toEqual(['a']);
  });

  it('reads a list by its own elements alone: a member of another name, an own __proto__ among them, changes nothing', () => {
    const listed = JSON.parse('["a","b"]') as string[];
    Object.defineProperty(listed, '__proto__', { value: { 0: 7 }, enumerable: true });
    Object.defineProperty(listed, 'extra', { value: 7, enumerable: true });
    expect(isStringList(listed)).toBe(true);
    expect(Object.getPrototypeOf(listed)).toBe(Array.prototype);
    const named = Object.assign(['a'], { ['__proto__']: null });
    expect(isStringList(named)).toBe(true);
  });
});

describe('one member of what was handed over', () => {
  it('is read from a record', () => {
    expect(given({ root: 'did:web:acme.example' }, 'root')).toBe('did:web:acme.example');
    expect(given({}, 'root')).toBeUndefined();
  });

  it.each([undefined, null, 7, 'root', ['did:web:acme.example']])('is nothing from %o, which is no record', (value) => {
    expect(given(value, 'root')).toBeUndefined();
  });

  it('is nothing, and never a throw, when reading it throws', () => {
    const hostile = Object.defineProperty({}, 'root', {
      get: () => {
        throw new Error('read me not');
      },
    });
    expect(given(hostile, 'root')).toBeUndefined();
    const revoked = Proxy.revocable({}, {});
    revoked.revoke();
    expect(given(revoked.proxy, 'root')).toBeUndefined();
  });
});

describe('whether parsed JSON holds an own member named __proto__', () => {
  it.each([
    ['at the top', '{"a":1,"__proto__":{"b":2}}'],
    ['in a member', '{"a":{"__proto__":null}}'],
    ['in a list', '{"a":[1,{"__proto__":{}}]}'],
    ['deep down', `${'{"a":'.repeat(50)}{"__proto__":1}${'}'.repeat(50)}`],
  ])('finds one %s', (_where, text) => {
    expect(holdsProtoMember(JSON.parse(text))).toBe(true);
  });

  it.each([
    ['plain JSON', '{"a":{"b":[1,"__proto__",{"c":null}]},"proto":1}'],
    ['a list', '[1,[2,[3]]]'],
    ['a scalar', '"__proto__"'],
    ['null', 'null'],
  ])('finds none in %s', (_what, text) => {
    expect(holdsProtoMember(JSON.parse(text))).toBe(false);
  });

  it('does not count an inherited one, or one a literal sets as the prototype', () => {
    expect(holdsProtoMember({ __proto__: { a: 1 } })).toBe(false);
    expect(holdsProtoMember(Object.create(JSON.parse('{"__proto__":1}')))).toBe(false);
  });

  it('walks an object that holds itself to an end, once for each object', () => {
    const looped: Record<string, unknown> = { a: 1 };
    looped.self = looped;
    looped.list = [looped, { back: looped }];
    expect(holdsProtoMember(looped)).toBe(false);
    const found = JSON.parse('{"x":{"__proto__":1}}') as Record<string, unknown>;
    found.self = found;
    expect(holdsProtoMember({ first: found, again: found })).toBe(true);
  });

  it('walks nesting deeper than the call stack goes', () => {
    let nested: unknown = JSON.parse('{"__proto__":1}');
    for (let level = 0; level < 200_000; level += 1) nested = [nested];
    expect(holdsProtoMember(nested)).toBe(true);
  });

  it('walks a list and an object longer than a call takes arguments', () => {
    expect(holdsProtoMember(JSON.parse(`[${'0,'.repeat(200_000)}{"__proto__":1}]`))).toBe(true);
    expect(holdsProtoMember(JSON.parse(`[{"__proto__":1}${',0'.repeat(200_000)}]`))).toBe(true);
    expect(holdsProtoMember(JSON.parse(`[${'0,'.repeat(200_000)}0]`))).toBe(false);
    const wide = `{${Array.from({ length: 200_000 }, (_, i) => `"m${i}":0`).join(',')},"z":{"__proto__":1}}`;
    expect(holdsProtoMember(JSON.parse(wide))).toBe(true);
  });
});
