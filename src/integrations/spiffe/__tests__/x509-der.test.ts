/**
 * The DER reader an X.509-SVID is read through: one encoding for each value, and nothing past
 * what a certificate needs. Every way BER spells a value that DER does not is refused, so no two
 * readers can take one certificate for two different ones.
 */
import { describe, expect, it } from 'vitest';
import {
  DER_RULES,
  DerError,
  asciiText,
  MAX_DER_DEPTH,
  elementAtIndex,
  elementsOf,
  leadingElements,
  readBitString,
  readBoolean,
  readElement,
  readInteger,
  readNamedBits,
  readOid,
  readSmallInteger,
  readTime,
  sameBytes,
} from '../der.js';

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);

/** What `read` throws. */
function thrownBy(read: () => unknown): unknown {
  try {
    read();
  } catch (error) {
    return error;
  }
  return undefined;
}

describe('a rule broken', () => {
  it('is named from a closed set, each name once, and apart from the words, which may name what was read', () => {
    expect(new Set(DER_RULES).size).toBe(DER_RULES.length);
    for (const [read, rule, words] of [
      [() => readElement(bytes()), 'cut-short', 'no element'],
      [() => readElement(bytes(0x04)), 'cut-short', 'no length'],
      [() => readElement(bytes(0x04, 0x02, 0xaa)), 'cut-short', 'contents cut short'],
      [() => readElement(bytes(0x04, 0x83, 0x01, 0x00, 0x00)), 'too-long', 'a length of more than two octets'],
      [() => readElement(bytes(0x04, 0x80)), 'length-form', 'an indefinite length'],
      [() => readElement(bytes(0x24, 0x00)), 'tag-form', 'universal tag 0x24 is not DER'],
      [() => readOid(readElement(bytes(0x06, 0x00))), 'oid-form', 'an object identifier has at least one arc'],
      [() => readBoolean(readElement(bytes(0x01, 0x01, 0x01))), 'boolean-form', 'a boolean is 0x00 or 0xff'],
    ] as const) {
      const thrown = thrownBy(read);
      expect(thrown).toBeInstanceOf(DerError);
      expect(thrown).toMatchObject({ rule, message: words });
      expect(DER_RULES).toContain((thrown as DerError).rule);
    }
  });
});

describe('one DER element', () => {
  it('reads a short length, a long one, and its contents', () => {
    const short = readElement(bytes(0x04, 0x02, 0xaa, 0xbb));
    expect([short.tag, [...short.contents]]).toEqual([0x04, [0xaa, 0xbb]]);
    const long = readElement(Uint8Array.from([0x04, 0x81, 0x80, ...new Array<number>(128).fill(7)]));
    expect(long.contents.length).toBe(128);
  });

  it.each<[string, Uint8Array]>([
    ['nothing at all', bytes()],
    ['a tag with no length', bytes(0x30)],
    ['contents cut short', bytes(0x04, 0x03, 0x01, 0x02)],
    ['a long length cut short', bytes(0x04, 0x82, 0x01)],
    ['bytes after the element', bytes(0x05, 0x00, 0x00)],
    ['an indefinite length', bytes(0x30, 0x80, 0x00, 0x00)],
    ['an indefinite length, with the 128 bytes after it a length of 128 would read', Uint8Array.from([0x04, 0x80, ...new Array<number>(128).fill(0)])],
    ['a long form for a length under 128', bytes(0x04, 0x81, 0x01, 0xaa)],
    ['a long length with a leading zero', bytes(0x04, 0x82, 0x00, 0x80, ...new Array<number>(128).fill(0))],
    ['a length of more than two octets', bytes(0x04, 0x83, 0x01, 0x00, 0x00)],
    ['a constructed octet string', bytes(0x24, 0x03, 0x04, 0x01, 0xaa)],
    ['an end-of-contents tag', bytes(0x00, 0x00)],
    ['a nested element whose length is not DER', bytes(0x30, 0x04, 0x04, 0x81, 0x01, 0xaa)],
    ['a tag number in the high form', bytes(0x1f, 0x22, 0x00)],
  ])('refuses %s', (_name, encoded) => {
    expect(() => readElement(encoded)).toThrow(DerError);
  });

  it('reads a document of 16384 bytes, and none longer', () => {
    const document = (contents: number): Uint8Array => {
      const encoded = new Uint8Array(4 + contents);
      encoded.set([0x04, 0x82, contents >> 8, contents & 0xff]);
      return encoded;
    };
    // The bound is written out here, not read from MAX_DER_BYTES, so that a change to it fails here.
    expect(readElement(document(16_380)).encoded.length).toBe(16_384);
    expect(() => readElement(document(16_381))).toThrow(DerError);
  });

  it(`reads elements nested ${MAX_DER_DEPTH - 1} deep, and no deeper`, () => {
    const nested = (depth: number): Uint8Array => {
      let encoded = Uint8Array.from([0x05, 0x00]);
      for (let level = 0; level < depth; level += 1) encoded = Uint8Array.from([0x30, encoded.length, ...encoded]);
      return encoded;
    };
    expect(() => readElement(nested(MAX_DER_DEPTH - 1))).not.toThrow();
    expect(() => readElement(nested(MAX_DER_DEPTH))).toThrow(DerError);
  });
});

describe('the elements of a constructed element', () => {
  it('reads each in turn, of the tag asked for', () => {
    const sequence = readElement(bytes(0x30, 0x06, 0x02, 0x01, 0x05, 0x01, 0x01, 0xff));
    const elements = elementsOf(sequence, 0x30);
    expect(readSmallInteger(elementAtIndex(elements, 0, 0x02))).toBe(5);
    expect(readBoolean(elementAtIndex(elements, 1))).toBe(true);
    expect(() => elementAtIndex(elements, 2)).toThrow(DerError);
    expect(() => elementAtIndex(elements, 1, 0x02)).toThrow(DerError);
  });

  it('refuses a primitive element, another tag, and contents that do not divide into elements', () => {
    expect(() => elementsOf(readElement(bytes(0x04, 0x00)))).toThrow(DerError);
    expect(() => elementsOf(readElement(bytes(0x31, 0x00)), 0x30)).toThrow(DerError);
    expect(() => elementsOf(readElement(bytes(0x30, 0x03, 0x02, 0x05, 0x01)))).toThrow(DerError);
  });
});

describe('the values a certificate holds', () => {
  it('reads a boolean only as 0x00 or 0xff', () => {
    expect(readBoolean(readElement(bytes(0x01, 0x01, 0x00)))).toBe(false);
    expect(() => readBoolean(readElement(bytes(0x01, 0x01, 0x01)))).toThrow(DerError);
    expect(() => readBoolean(readElement(bytes(0x01, 0x02, 0xff, 0xff)))).toThrow(DerError);
  });

  it('reads an integer only in its fewest octets', () => {
    expect([...readInteger(readElement(bytes(0x02, 0x02, 0x00, 0x80)))]).toEqual([0x00, 0x80]);
    expect(() => readInteger(readElement(bytes(0x02, 0x02, 0x00, 0x7f)))).toThrow(DerError);
    expect(() => readInteger(readElement(bytes(0x02, 0x02, 0xff, 0x80)))).toThrow(DerError);
    expect(() => readInteger(readElement(bytes(0x02, 0x00)))).toThrow(DerError);
  });

  it('reads a small integer that is not negative', () => {
    expect(readSmallInteger(readElement(bytes(0x02, 0x01, 0x00)))).toBe(0);
    expect(readSmallInteger(readElement(bytes(0x02, 0x01, 0x7f)))).toBe(127);
    expect(readSmallInteger(readElement(bytes(0x02, 0x04, 0x7f, 0xff, 0xff, 0xff)))).toBe(2 ** 31 - 1);
    expect(() => readSmallInteger(readElement(bytes(0x02, 0x01, 0xff)))).toThrow(new DerError('integer-range', 'a negative integer'));
    expect(() => readSmallInteger(readElement(bytes(0x02, 0x01, 0x80)))).toThrow(new DerError('integer-range', 'a negative integer'));
    expect(() => readSmallInteger(readElement(bytes(0x02, 0x05, 0x00, 0x80, 0x00, 0x00, 0x00)))).toThrow(new DerError('integer-range', 'an integer past 2^31 - 1'));
  });

  it('reads an object identifier, and refuses one whose arcs are not in their fewest octets', () => {
    expect(readOid(readElement(bytes(0x06, 0x03, 0x55, 0x1d, 0x13)))).toBe('2.5.29.19');
    expect(readOid(readElement(bytes(0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07)))).toBe('1.2.840.10045.3.1.7');
    expect(readOid(readElement(bytes(0x06, 0x03, 0x69, 0x84, 0x00)))).toBe('2.25.512');
    // The first octet holds two arcs, the first of them 0 or 1 below 80, and 2 from there on (X.690 §8.19.4).
    for (const [first, oid] of [[39, '0.39'], [40, '1.0'], [79, '1.39'], [80, '2.0']] as const) expect(readOid(readElement(bytes(0x06, 0x01, first)))).toBe(oid);
    expect(readOid(readElement(Uint8Array.from([0x06, 0x0b, 0x69, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01])))).toBe('2.25.18446744073709551617');
    expect(() => readOid(readElement(bytes(0x06, 0x02, 0x80, 0x01)))).toThrow(DerError);
    expect(() => readOid(readElement(bytes(0x06, 0x01, 0x81)))).toThrow(DerError);
    expect(() => readOid(readElement(bytes(0x06, 0x00)))).toThrow(DerError);
  });

  it('reads IA5 text as ASCII, to 0x7f and no further', () => {
    expect(asciiText(bytes(0x00, 0x41, 0x7f))).toBe('\u0000A\u007f');
    expect(() => asciiText(bytes(0x41, 0x80))).toThrow(DerError);
  });

  it('holds two byte strings the same only when they are as long', () => {
    expect(sameBytes(bytes(1, 2), bytes(1, 2))).toBe(true);
    expect(sameBytes(bytes(), bytes())).toBe(true);
    expect(sameBytes(bytes(1), bytes(1, 2))).toBe(false);
    expect(sameBytes(bytes(1, 2), bytes(1))).toBe(false);
    expect(sameBytes(bytes(1, 2), bytes(1, 3))).toBe(false);
  });

  it('reads a bit string whose unused bits are zero', () => {
    expect(readBitString(readElement(bytes(0x03, 0x02, 0x07, 0x80)))).toEqual({ bits: bytes(0x80), unused: 7 });
    expect(() => readBitString(readElement(bytes(0x03, 0x02, 0x07, 0x81)))).toThrow(DerError);
    expect(() => readBitString(readElement(bytes(0x03, 0x02, 0x08, 0x00)))).toThrow(DerError);
    expect(() => readBitString(readElement(bytes(0x03, 0x01, 0x01)))).toThrow(DerError);
  });

  it('reads a named bit list only with its trailing zero bits left off (X.690 §11.2.2)', () => {
    expect(readNamedBits(readElement(bytes(0x03, 0x02, 0x07, 0x80)))).toEqual({ bits: bytes(0x80), unused: 7 });
    expect(readNamedBits(readElement(bytes(0x03, 0x02, 0x05, 0xa0)))).toEqual({ bits: bytes(0xa0), unused: 5 });
    expect(readNamedBits(readElement(bytes(0x03, 0x03, 0x07, 0x00, 0x80)))).toEqual({ bits: bytes(0x00, 0x80), unused: 7 });
    expect(readNamedBits(readElement(bytes(0x03, 0x02, 0x00, 0x01)))).toEqual({ bits: bytes(0x01), unused: 0 });
    expect(readNamedBits(readElement(bytes(0x03, 0x01, 0x00)))).toEqual({ bits: bytes(), unused: 0 });
    for (const written of [bytes(0x03, 0x02, 0x06, 0x80), bytes(0x03, 0x02, 0x00, 0x80), bytes(0x03, 0x03, 0x00, 0x80, 0x00), bytes(0x03, 0x02, 0x00, 0x00)]) {
      expect(() => readNamedBits(readElement(written))).toThrow(DerError);
    }
  });

  describe('a time', () => {
    const utc = (text: string) => readTime(readElement(Uint8Array.from([0x17, text.length, ...new TextEncoder().encode(text)])));
    const general = (text: string) => readTime(readElement(Uint8Array.from([0x18, text.length, ...new TextEncoder().encode(text)])));

    it('is read as a UTCTime through 2049, and as a GeneralizedTime from 2050, to the second, in Z (RFC 5280 §4.1.2.5)', () => {
      expect(utc('261117093000Z')).toBe(Date.parse('2026-11-17T09:30:00Z'));
      expect(utc('500101000000Z')).toBe(Date.parse('1950-01-01T00:00:00Z'));
      expect(utc('491231235959Z')).toBe(Date.parse('2049-12-31T23:59:59Z'));
      expect(general('20500101000000Z')).toBe(Date.parse('2050-01-01T00:00:00Z'));
      expect(general('99991231235959Z')).toBe(Date.parse('9999-12-31T23:59:59Z'));
      for (const text of ['2611170930Z', '261117093000+0100']) expect(() => utc(text)).toThrow(DerError);
      for (const text of ['20500101000000.5Z', '205001010000Z']) expect(() => general(text)).toThrow(DerError);
    });

    it.each(['20491231235959Z', '20261117093000Z', '19500101000000Z', '19491231235959Z', '00500101000000Z'])('is refused as a GeneralizedTime of %s, a year before 2050', (text) => {
      expect(() => general(text)).toThrow(DerError);
    });

    it.each([
      ['the last second of a day', '261117235959Z', '2026-11-17T23:59:59Z'],
      ['the first of a year', '270101000000Z', '2027-01-01T00:00:00Z'],
      ['the last of a year', '261231000000Z', '2026-12-31T00:00:00Z'],
      ['February 29 of a leap year', '280229000000Z', '2028-02-29T00:00:00Z'],
      ['April 30', '260430000000Z', '2026-04-30T00:00:00Z'],
    ])('reads %s', (_name, text, iso) => {
      expect(utc(text)).toBe(Date.parse(iso));
    });

    it.each([
      ['an hour of 24', '261117240000Z'],
      ['a minute of 60', '261117096000Z'],
      ['a second of 60, a leap second', '261117093060Z'],
      ['a month of 13', '261317093000Z'],
      ['a month of 0', '260017093000Z'],
      ['a day of 0', '261100093000Z'],
      ['November 31', '261131093000Z'],
      ['April 31', '260431000000Z'],
      ['February 29 of a year that is no leap year', '270229000000Z'],
      ['February 30', '280230000000Z'],
    ])('is refused with %s, which names no time', (_name, text) => {
      expect(() => utc(text)).toThrow(DerError);
      // The same day and time in the 2050s, as a GeneralizedTime writes it.
      expect(() => general(`205${text.slice(1)}`)).toThrow(DerError);
    });
  });
});

describe('elements written one after another', () => {
  const three = bytes(0x30, 0x01, 0x05, 0x30, 0x00, 0x30, 0x02, 0x05, 0x00);

  it('are read in order, each by its own length, with nothing inside one read', () => {
    const { elements, more } = leadingElements(three, 0x30, 8);
    expect(elements.map((element) => [...element.encoded])).toEqual([[0x30, 0x01, 0x05], [0x30, 0x00], [0x30, 0x02, 0x05, 0x00]]);
    expect(more).toBe(false);
    expect(leadingElements(bytes(), 0x30, 8)).toEqual({ elements: [], more: false });
  });

  it('are read no further than the most asked for, and say that more follow, whatever those are', () => {
    const { elements, more } = leadingElements(Uint8Array.from([...three, 0xff, 0xff]), 0x30, 3);
    expect(elements.length).toBe(3);
    expect(more).toBe(true);
    expect(leadingElements(three, 0x30, 2)).toMatchObject({ elements: [{ tag: 0x30 }, { tag: 0x30 }], more: true });
  });

  it.each<[string, Uint8Array]>([
    ['one of another tag', bytes(0x30, 0x00, 0x31, 0x00)],
    ['a length cut short', bytes(0x30, 0x82, 0x01)],
    ['contents cut short', bytes(0x30, 0x05, 0x00)],
    ['an indefinite length', bytes(0x30, 0x80, 0x00, 0x00)],
    ['a long form for a length under 128', bytes(0x30, 0x81, 0x01, 0x00)],
    ['a length of more than two octets', bytes(0x30, 0x84, 0, 0, 0, 1, 0)],
  ])('are not read from %s', (_name, encoded) => {
    expect(() => leadingElements(encoded, 0x30, 8)).toThrow(DerError);
  });
});
