/**
 * The Workload API client's protocol buffers reader, at the edges of the wire format, through
 * `decodeJwtBundlesResponse`, whose map of bundles is read with the same field reader as every
 * other answer. A varint is read to ten bytes and no further; a length-delimited field, a fixed
 * field of wire type 1 or 5, or a varint that runs past its message is refused, inside a map entry
 * too; varint and fixed fields are read past, and unknown fields dropped; the group wire types, and
 * 6 and 7, which no message uses, are refused.
 */
import { describe, expect, it } from 'vitest';
import { decodeJwtBundlesResponse } from '../workload-api-proto.js';

const ID = 'spiffe://a';

/** The bytes of each part in turn: a list of bytes as given, and text as UTF-8. */
const bytes = (...parts: ReadonlyArray<readonly number[] | string>): Uint8Array =>
  Buffer.concat(parts.map((part) => (typeof part === 'string' ? Buffer.from(part, 'utf8') : Buffer.from(part))));

/** One entry of the bundles map, field 1: its key `ID` and its value `k`, each one byte long or less. */
const ENTRY = bytes([0x0a, 2 + ID.length + 3, 0x0a, ID.length], ID, [0x12, 0x01], 'k');

/** Ten bytes of a varint: nine with more to come, and its last. */
const TEN_BYTES = [...new Array<number>(9).fill(0xff), 0x01];

/** The map a decoded answer holds, each value as text. */
const read = (message: Uint8Array): Record<string, string> =>
  Object.fromEntries(Object.entries(decodeJwtBundlesResponse(message).bundles).map(([id, value]) => [id, Buffer.from(value).toString('utf8')]));

describe('the Workload API protocol buffers reader', () => {
  it.each([
    ['a varint field, wire type 0, before the map and after it', bytes([0x18, 0x96, 0x01], ENTRY, [0x20, 0x00])],
    ['a varint field of ten bytes, the most a varint holds', bytes([0x18], TEN_BYTES, ENTRY)],
    ['a fixed field of eight bytes, wire type 1', bytes([0x19, 1, 2, 3, 4, 5, 6, 7, 8], ENTRY)],
    ['a fixed field of eight bytes, wire type 1, that ends the message', bytes(ENTRY, [0x19, 1, 2, 3, 4, 5, 6, 7, 8])],
    ['a fixed field of four bytes, wire type 5', bytes([0x1d, 1, 2, 3, 4], ENTRY)],
    ['a fixed field of four bytes, wire type 5, that ends the message', bytes(ENTRY, [0x1d, 1, 2, 3, 4])],
    ['a length-delimited field of a number the message does not have', bytes([0x3a, 0x02], 'xy', ENTRY)],
  ])('reads past %s, and reads the map', (_label, message) => {
    expect(read(message)).toEqual({ [ID]: 'k' });
  });

  it.each([
    ['a tag whose varint the message ends', bytes(ENTRY, [0x80]), 'a varint runs past its message'],
    ['a length whose varint the message ends', bytes(ENTRY, [0x0a, 0x80]), 'a varint runs past its message'],
    ['a varint field the message ends', bytes(ENTRY, [0x18, 0xff]), 'a varint runs past its message'],
    ['a varint of eleven bytes', bytes([0x18, 0xff], TEN_BYTES, ENTRY), 'a varint runs past its message'],
    ['a length-delimited field longer than what is left', bytes(ENTRY, [0x0a, 0x05], 'ab'), 'a field runs past its message'],
    ['a length of ten bytes, past any message', bytes([0x0a], TEN_BYTES, ENTRY), 'a field runs past its message'],
    ['a fixed field of wire type 1 with fewer than eight bytes left', bytes(ENTRY, [0x19, 1, 2, 3]), 'a field runs past its message'],
    ['a fixed field of wire type 5 with fewer than four bytes left', bytes(ENTRY, [0x1d, 1, 2]), 'a field runs past its message'],
    ['a map entry whose own field runs past the entry', bytes([0x0a, 0x03, 0x0a, 0x05], 'a'), 'a field runs past its message'],
    ['wire type 3, the start of a group', bytes(ENTRY, [0x1b]), 'wire type 3, which workloadapi.proto does not use'],
    ['wire type 4, the end of a group', bytes(ENTRY, [0x1c]), 'wire type 4, which workloadapi.proto does not use'],
    ['wire type 6', bytes(ENTRY, [0x1e]), 'wire type 6, which workloadapi.proto does not use'],
    ['wire type 7', bytes(ENTRY, [0x1f]), 'wire type 7, which workloadapi.proto does not use'],
  ])('refuses %s', (_label, message, refusal) => {
    expect(() => decodeJwtBundlesResponse(message)).toThrow(new Error(refusal));
  });
});
