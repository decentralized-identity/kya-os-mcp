/**
 * A strict, bounded reader of DER (ITU-T X.690 §10), the encoding an X.509 certificate is signed
 * in. It reads exactly what a certificate needs and refuses every way BER spells a value that DER
 * does not, so that no two readers can take one certificate for two different ones:
 *
 * - a length is definite, in its fewest octets, and never longer than what holds it;
 * - a tag is in the low form, and a universal tag is constructed only for a SEQUENCE or a SET;
 * - a document is one element, with nothing after it, of no more than {@link MAX_DER_BYTES};
 * - a whole document is walked once when it is read, to a depth of {@link MAX_DER_DEPTH}, so a
 *   part that is kept as bytes and never decoded, a name among them, is DER too;
 * - a boolean is `0x00` or `0xff`, an integer is in its fewest octets, an object identifier's arcs
 *   are in theirs, and a bit string's unused bits are zero;
 * - a named bit list, as a key usage is, has its trailing zero bits left off (§11.2.2);
 * - a time is the type RFC 5280 §4.1.2.5 gives its year: a UTCTime through 2049, a
 *   GeneralizedTime from 2050.
 *
 * A value at its default is left out (§11.5); the reader of a certificate refuses one written out,
 * but for the one it reads as BoringSSL does (`./x509-certificate.ts`).
 *
 * Every failure throws a {@link DerError}, and nothing else is thrown: the certificate reader turns
 * one into a refusal. Elements are views into the bytes they were read from, never copies.
 */

/** The longest DER document read, in bytes: 16 KiB, ample for a certificate. */
export const MAX_DER_BYTES = 16_384;

/** How deep a document's elements may nest: a certificate's go nine or ten deep. */
export const MAX_DER_DEPTH = 24;

/**
 * The rules a certificate is read to, each by a name of its own: those of DER, then those of RFC
 * 5280's certificate (`./x509-certificate.ts`). A closed set, so that a rule broken can key what is
 * told of it, and nothing a presenter wrote can name one.
 */
export const DER_RULES = [
  'too-long',
  'too-deep',
  'trailing-bytes',
  'cut-short',
  'tag-form',
  'length-form',
  'unexpected-tag',
  'primitive-element',
  'missing-element',
  'boolean-form',
  'integer-form',
  'integer-range',
  'oid-form',
  'bit-string-form',
  'named-bits-form',
  'ia5-text',
  'time-form',
  'time-value',
  'certificate-shape',
  'version',
  'serial-negative',
  'algorithm-shape',
  'algorithm-mismatch',
  'validity-shape',
  'key-shape',
  'key-bits',
  'signature-bits',
  'unique-ids',
  'extensions-shape',
  'extension-shape',
  'extension-twice',
  'critical-false',
  'basic-constraints-shape',
  'key-usage-empty',
  'name-constraints-shape',
  'subtree-base',
  'general-name',
  'empty-list',
] as const;

/** A rule a certificate is read to. */
export type DerRule = (typeof DER_RULES)[number];

/**
 * What is thrown for bytes that are not the DER asked for: the rule they broke, from the closed set
 * {@link DER_RULES}, and in words, which may name what was read, such as an OID.
 */
export class DerError extends Error {
  readonly rule: DerRule;

  constructor(rule: DerRule, message: string) {
    super(message);
    this.name = 'DerError';
    this.rule = rule;
  }
}

/** One element: its tag octet, its contents, and the whole encoding, tag and length included. */
export interface DerElement {
  readonly tag: number;
  readonly contents: Uint8Array;
  readonly encoded: Uint8Array;
}

/** Tag octets of the universal types a certificate holds. */
export const DER_TAG = {
  boolean: 0x01,
  integer: 0x02,
  bitString: 0x03,
  octetString: 0x04,
  null: 0x05,
  oid: 0x06,
  utf8String: 0x0c,
  printableString: 0x13,
  ia5String: 0x16,
  utcTime: 0x17,
  generalizedTime: 0x18,
  sequence: 0x30,
  set: 0x31,
} as const;

const CONSTRUCTED = 0x20;
const CLASS_MASK = 0xc0;
const UNIVERSAL = 0x00;

/**
 * Read a document: exactly one element, nothing after it, and every element within it DER.
 *
 * @throws {DerError} when it is not.
 */
export function readElement(bytes: Uint8Array): DerElement {
  if (bytes.length > MAX_DER_BYTES) throw new DerError('too-long', `longer than ${MAX_DER_BYTES} bytes`);
  const element = elementAt(bytes, 0);
  if (element.encoded.length !== bytes.length) throw new DerError('trailing-bytes', 'bytes after the element');
  walk(element, 1);
  return element;
}

/**
 * The elements of a constructed element, in order: of tag `tag` when one is given.
 *
 * @throws {DerError} when it is primitive, of another tag, or its contents are not whole elements.
 */
export function elementsOf(element: DerElement, tag?: number): DerElement[] {
  if (tag !== undefined && element.tag !== tag) throw new DerError('unexpected-tag', `expected tag ${hex(tag)}, got ${hex(element.tag)}`);
  if ((element.tag & CONSTRUCTED) === 0) throw new DerError('primitive-element', 'a primitive element has no elements');
  const elements: DerElement[] = [];
  for (let offset = 0; offset < element.contents.length; ) {
    const next = elementAt(element.contents, offset);
    elements.push(next);
    offset += next.encoded.length;
  }
  return elements;
}

/**
 * The first elements written one after another in `bytes`, each of tag `tag`, no more than `most`
 * of them: each is read by its own tag and length, as every element is, and nothing within it is
 * read. `more` says whether bytes follow the last one read, which are not read at all.
 *
 * @throws {DerError} when one of them is not a whole element of `tag`.
 */
export function leadingElements(bytes: Uint8Array, tag: number, most: number): { elements: DerElement[]; more: boolean } {
  const elements: DerElement[] = [];
  let offset = 0;
  while (offset < bytes.length && elements.length < most) {
    const next = elementAt(bytes, offset);
    expectTag(next, tag);
    elements.push(next);
    offset += next.encoded.length;
  }
  return { elements, more: offset < bytes.length };
}

/**
 * The element at `index` of a list read by {@link elementsOf}, of tag `tag` when one is given.
 *
 * @throws {DerError} when there is none, or it is of another tag.
 */
export function elementAtIndex(elements: readonly DerElement[], index: number, tag?: number): DerElement {
  const element = elements[index];
  if (element === undefined) throw new DerError('missing-element', `no element at ${index}`);
  if (tag !== undefined && element.tag !== tag) throw new DerError('unexpected-tag', `expected tag ${hex(tag)}, got ${hex(element.tag)}`);
  return element;
}

/** Whether `element` is of `tag`, for an optional element read by the tag it may have. */
export function isTag(element: DerElement | undefined, tag: number): element is DerElement {
  return element !== undefined && element.tag === tag;
}

/** @throws {DerError} unless `element` is a BOOLEAN of `0x00` or `0xff`. */
export function readBoolean(element: DerElement): boolean {
  expectTag(element, DER_TAG.boolean);
  const [value] = element.contents;
  if (element.contents.length !== 1 || (value !== 0x00 && value !== 0xff)) throw new DerError('boolean-form', 'a boolean is 0x00 or 0xff');
  return value === 0xff;
}

/**
 * The two's complement octets of an INTEGER, in their fewest.
 *
 * @throws {DerError} unless `element` is an INTEGER of one or more octets, none of them redundant.
 */
export function readInteger(element: DerElement): Uint8Array {
  expectTag(element, DER_TAG.integer);
  const { contents } = element;
  const [first, second] = contents;
  if (first === undefined) throw new DerError('integer-form', 'an integer has at least one octet');
  if (second !== undefined && ((first === 0x00 && second < 0x80) || (first === 0xff && second >= 0x80))) {
    throw new DerError('integer-form', 'an integer is in its fewest octets');
  }
  return contents;
}

/**
 * An INTEGER from 0 to 2^31 - 1, as a version or a path length is.
 *
 * @throws {DerError} unless `element` is one.
 */
export function readSmallInteger(element: DerElement): number {
  const octets = readInteger(element);
  if ((octets[0] ?? 0) >= 0x80) throw new DerError('integer-range', 'a negative integer');
  if (octets.length > 4) throw new DerError('integer-range', 'an integer past 2^31 - 1');
  return octets.reduce((value, octet) => value * 256 + octet, 0);
}

/**
 * The most octets an arc of an object identifier is read as a number from: 140 bits, past the 128
 * of the longest arc any registration hands out, a UUID's under 2.25 (ITU-T X.667).
 */
export const MAX_OID_ARC_OCTETS = 20;

/**
 * An OBJECT IDENTIFIER in dotted form.
 *
 * An arc longer than {@link MAX_OID_ARC_OCTETS} is written `x` and the hex of its octets as they
 * are encoded. No identifier this reader compares with has one, and since each arc is held to its
 * fewest octets, the hex tells any two such arcs apart. Read as a number, an arc of n octets costs
 * n * n, gathered one octet at a time and then written in decimal, and a certificate's sender
 * chooses n; so the whole identifier costs what it is long.
 *
 * @throws {DerError} unless `element` is one, each arc in its fewest octets.
 */
export function readOid(element: DerElement): string {
  expectTag(element, DER_TAG.oid);
  const { contents } = element;
  if (contents.length === 0) throw new DerError('oid-form', 'an object identifier has at least one arc');
  const arcs: string[] = [];
  let start = 0;
  for (let index = 0; index < contents.length; index += 1) {
    const octet = contents[index] as number;
    if (index === start && octet === 0x80) throw new DerError('oid-form', 'an arc is in its fewest octets');
    if ((octet & 0x80) !== 0) continue;
    arcs.push(arcText(contents.subarray(start, index + 1), arcs.length === 0));
    start = index + 1;
  }
  if (start !== contents.length) throw new DerError('oid-form', 'an arc is cut short');
  return arcs.join('.');
}

/** One arc as `readOid` writes it; the `first` holds the first two arcs of the identifier. */
function arcText(octets: Uint8Array, first: boolean): string {
  if (octets.length > MAX_OID_ARC_OCTETS) {
    const written = `x${Array.from(octets, (octet) => octet.toString(16).padStart(2, '0')).join('')}`;
    // An arc this long holds a value of 80 or more, which only the root 2 allows of the first.
    return first ? `2.${written}` : written;
  }
  const arc = octets.reduce((value, octet) => (value << 7n) | BigInt(octet & 0x7f), 0n);
  if (!first) return String(arc);
  return arc < 40n ? `0.${arc}` : arc < 80n ? `1.${arc - 40n}` : `2.${arc - 80n}`;
}

/** A BIT STRING: its octets, and how many bits of the last are unused. */
export interface DerBitString {
  readonly bits: Uint8Array;
  readonly unused: number;
}

/** @throws {DerError} unless `element` is a BIT STRING whose unused bits are zero. */
export function readBitString(element: DerElement): DerBitString {
  expectTag(element, DER_TAG.bitString);
  const { contents } = element;
  const unused = contents[0];
  if (unused === undefined || unused > 7) throw new DerError('bit-string-form', 'a bit string states 0 to 7 unused bits');
  const bits = contents.slice(1);
  const last = bits[bits.length - 1];
  if (last === undefined ? unused !== 0 : (last & ((1 << unused) - 1)) !== 0) throw new DerError('bit-string-form', 'unused bits are zero');
  return { bits, unused };
}

/**
 * A BIT STRING that is a named bit list, as a key usage is: its trailing zero bits left off, so
 * its last bit is set, or it has none (X.690 §11.2.2).
 *
 * @throws {DerError} unless `element` is one.
 */
export function readNamedBits(element: DerElement): DerBitString {
  const bitString = readBitString(element);
  const last = bitString.bits[bitString.bits.length - 1];
  if (last !== undefined && ((last >> bitString.unused) & 1) === 0) throw new DerError('named-bits-form', 'a named bit list has no trailing zero bits');
  return bitString;
}

/** Whether bit `index` of a bit string is set, bit 0 being the high bit of the first octet. */
export function hasBit(bitString: DerBitString, index: number): boolean {
  const octet = bitString.bits[index >> 3];
  return octet !== undefined && (octet & (0x80 >> (index & 7))) !== 0;
}

/** @throws {DerError} unless `element` is an OCTET STRING. */
export function readOctetString(element: DerElement): Uint8Array {
  expectTag(element, DER_TAG.octetString);
  return element.contents;
}

/**
 * Contents read as ASCII, as an IA5String is.
 *
 * @throws {DerError} for an octet past 0x7f.
 */
export function asciiText(contents: Uint8Array): string {
  let text = '';
  for (const octet of contents) {
    if (octet > 0x7f) throw new DerError('ia5-text', 'IA5 text is ASCII');
    text += String.fromCharCode(octet);
  }
  return text;
}

const UTC_TIME = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/;
const GENERALIZED_TIME = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/;

/** The first year a certificate writes as a GeneralizedTime (RFC 5280 §4.1.2.5). */
const FIRST_GENERALIZED_YEAR = 2050;

/**
 * A UTCTime or GeneralizedTime as epoch milliseconds, as RFC 5280 §4.1.2.5 has a certificate write
 * one: to the second, in `Z`, with no fraction, a UTCTime through 2049 and a GeneralizedTime from
 * 2050. A UTCTime's two-digit year is 1950 to 2049.
 *
 * @throws {DerError} unless `element` is one, naming a time that exists.
 */
export function readTime(element: DerElement): number {
  const utc = element.tag === DER_TAG.utcTime;
  if (!utc && element.tag !== DER_TAG.generalizedTime) throw new DerError('unexpected-tag', 'expected a time');
  const match = (utc ? UTC_TIME : GENERALIZED_TIME).exec(asciiText(element.contents));
  if (match === null) throw new DerError('time-form', 'a time is written to the second, in Z');
  const [year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0] = match.slice(1).map(Number);
  const fullYear = utc ? (year >= 50 ? 1900 + year : 2000 + year) : year;
  if (!utc && fullYear < FIRST_GENERALIZED_YEAR) throw new DerError('time-form', `a time before ${FIRST_GENERALIZED_YEAR} is a UTCTime`);
  if (month < 1 || month > 12 || day < 1 || day > daysIn(fullYear, month) || hour > 23 || minute > 59 || second > 59) throw new DerError('time-value', 'no such time');
  return Date.UTC(fullYear, month - 1, day, hour, minute, second);
}

/** How many days month `month`, from 1, of `year` has. */
function daysIn(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

/** @throws {DerError} unless `element` is of `tag`. */
export function expectTag(element: DerElement, tag: number): void {
  if (element.tag !== tag) throw new DerError('unexpected-tag', `expected tag ${hex(tag)}, got ${hex(element.tag)}`);
}

/** Whether two byte strings are the same bytes. */
export function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) if (a[index] !== b[index]) return false;
  return true;
}

/** The element that starts at `offset` of `bytes`, which must hold all of it. */
function elementAt(bytes: Uint8Array, offset: number): DerElement {
  const tag = bytes[offset];
  if (tag === undefined) throw new DerError('cut-short', 'no element');
  if ((tag & 0x1f) === 0x1f) throw new DerError('tag-form', 'a tag in the high form');
  if ((tag & CLASS_MASK) === UNIVERSAL && (tag === 0x00 || ((tag & CONSTRUCTED) !== 0 && tag !== DER_TAG.sequence && tag !== DER_TAG.set))) {
    throw new DerError('tag-form', `universal tag ${hex(tag)} is not DER`);
  }
  const first = bytes[offset + 1];
  if (first === undefined) throw new DerError('cut-short', 'no length');
  let length = first;
  let header = 2;
  if (first >= 0x80) {
    const octets = first & 0x7f;
    if (octets === 0) throw new DerError('length-form', 'an indefinite length');
    if (octets > 2) throw new DerError('too-long', 'a length of more than two octets');
    length = 0;
    for (let index = 0; index < octets; index += 1) {
      const octet = bytes[offset + 2 + index];
      if (octet === undefined) throw new DerError('cut-short', 'a length cut short');
      if (index === 0 && octet === 0) throw new DerError('length-form', 'a length is in its fewest octets');
      length = length * 256 + octet;
    }
    if (length < 0x80) throw new DerError('length-form', 'a length is in its fewest octets');
    header += octets;
  }
  const end = offset + header + length;
  if (end > bytes.length) throw new DerError('cut-short', 'contents cut short');
  return { tag, contents: bytes.subarray(offset + header, end), encoded: bytes.subarray(offset, end) };
}

/** Read every constructed element within `element`, no deeper than {@link MAX_DER_DEPTH}. */
function walk(element: DerElement, depth: number): void {
  if ((element.tag & CONSTRUCTED) === 0) return;
  if (depth >= MAX_DER_DEPTH) throw new DerError('too-deep', `nested deeper than ${MAX_DER_DEPTH}`);
  for (const child of elementsOf(element)) walk(child, depth + 1);
}

function hex(tag: number): string {
  return `0x${tag.toString(16).padStart(2, '0')}`;
}
