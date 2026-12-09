/**
 * The one read of a signed document that a verifier and an issuer share: a plain copy of it, or
 * why it is none this module reads.
 */
import { describe, expect, it } from 'vitest';
import { MAX_DOCUMENT_DEPTH, MAX_DOCUMENT_WEIGHT, readSignedDocument } from '../signed-document.js';

/** `levels` objects, one inside the next: `nested(1)` is `{}`. */
const nested = (levels: number): Record<string, unknown> => {
  let value: Record<string, unknown> = {};
  for (let level = 1; level < levels; level += 1) value = { a: value };
  return value;
};

describe('a signed document read once', () => {
  it('is a plain copy of the document, not the document itself', () => {
    const list = ['x'];
    const document = { a: 1, list };
    const read = readSignedDocument(document);
    expect(read).toEqual({ ok: true, document: { a: 1, list: ['x'] } });
    expect(read.ok && read.document).not.toBe(document);
    expect(read.ok && read.document.list).not.toBe(list);
  });

  it.each<[string, unknown]>([
    ['a list', [1]],
    ['text', 'text'],
    ['a number', 42],
    ['null', null],
    ['a boolean', true],
    ['nothing', undefined],
  ])('is no document when it is %s', (_name, document) => {
    expect(readSignedDocument(document)).toEqual({ ok: false, fault: 'form' });
  });

  it.each<[string, Record<string, unknown>]>([
    ['half a surrogate pair', { note: JSON.parse('"\\ud800"') as string }],
    ['an undefined member', { note: undefined }],
    ['a date', { note: new Date(0) }],
  ])('has no canonical form when it holds %s', (_name, document) => {
    expect(readSignedDocument(document)).toEqual({ ok: false, fault: 'form' });
  });

  it('is held to its bounds of weight and depth, to the edge', () => {
    // A note of n characters weighs n, and its name five more.
    expect(readSignedDocument({ note: 'x'.repeat(MAX_DOCUMENT_WEIGHT - 5) }).ok).toBe(true);
    expect(readSignedDocument({ note: 'x'.repeat(MAX_DOCUMENT_WEIGHT - 4) })).toEqual({ ok: false, fault: 'bounds' });
    expect(readSignedDocument(nested(MAX_DOCUMENT_DEPTH)).ok).toBe(true);
    expect(readSignedDocument(nested(MAX_DOCUMENT_DEPTH + 1))).toEqual({ ok: false, fault: 'bounds' });
  });

  it('says so of a member named __proto__, at any depth', () => {
    expect(readSignedDocument(JSON.parse('{"a":{"__proto__":1}}'))).toEqual({ ok: false, fault: 'proto' });
  });

  it('holds the copy to the bounds again: a document that reads light at the first look and heavy when it is copied is refused', () => {
    // A Proxy answers its member light when it is looked up, and heavy when its own description is
    // read, as the canonical form reads it.
    const heavy = 'x'.repeat(MAX_DOCUMENT_WEIGHT);
    const document = new Proxy<Record<string, unknown>>(
      { note: 'x' },
      {
        get: (target, name) => Reflect.get(target, name),
        getOwnPropertyDescriptor: (target, name) =>
          name === 'note' ? { value: heavy, writable: true, enumerable: true, configurable: true } : Reflect.getOwnPropertyDescriptor(target, name),
      },
    );
    expect(readSignedDocument(document)).toEqual({ ok: false, fault: 'bounds' });
  });
});
