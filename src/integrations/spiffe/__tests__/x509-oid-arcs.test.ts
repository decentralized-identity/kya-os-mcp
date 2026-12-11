import { describe, expect, it } from 'vitest';
import { DerError, MAX_DER_BYTES, MAX_OID_ARC_OCTETS, readElement, readOid } from '../der.js';

/** The fewest base-128 octets of `value`, each but the last with its top bit set. */
function arcOctets(value: bigint): number[] {
  const octets = [Number(value & 0x7fn)];
  for (let rest = value >> 7n; rest > 0n; rest >>= 7n) octets.unshift(Number(rest & 0x7fn) | 0x80);
  return octets;
}

/** An OBJECT IDENTIFIER element holding `contents`, with its length in the fewest octets. */
function oid(contents: readonly number[]): ReturnType<typeof readElement> {
  const length = contents.length < 0x80 ? [contents.length] : contents.length < 0x100 ? [0x81, contents.length] : [0x82, contents.length >> 8, contents.length & 0xff];
  return readElement(Uint8Array.from([0x06, ...length, ...contents]));
}

const hex = (octets: readonly number[]): string => octets.map((octet) => octet.toString(16).padStart(2, '0')).join('');

/** An arc of `count` octets: 0x81 repeated, then 0x01. */
const longArc = (count: number): number[] => [...new Array<number>(count - 1).fill(0x81), 0x01];

/** The least of three timings of `work`, in milliseconds: the one a busy machine interrupted least. */
function leastMs(work: () => void): number {
  return Math.min(
    ...[0, 1, 2].map(() => {
      const started = performance.now();
      work();
      return performance.now() - started;
    }),
  );
}

/** An arc gathered into one number an octet at a time and written in decimal: the n * n the reader does not pay. */
function asOneNumber(octets: readonly number[]): string {
  return String(octets.reduce((value, octet) => (value << 7n) | BigInt(octet & 0x7f), 0n));
}

describe('an arc of an object identifier', () => {
  it("is read as a number up to its bound, a UUID's arc under 2.25 among them", () => {
    const uuid = 0xf81d4fae7dec11d0a76500a0c91e6bf6n;
    expect(arcOctets(uuid).length).toBeLessThanOrEqual(MAX_OID_ARC_OCTETS);
    expect(readOid(oid([0x69, ...arcOctets(uuid)]))).toBe(`2.25.${uuid}`);
    const most = (1n << BigInt(7 * MAX_OID_ARC_OCTETS)) - 1n;
    expect(arcOctets(most)).toHaveLength(MAX_OID_ARC_OCTETS);
    expect(readOid(oid([0x2a, ...arcOctets(most)]))).toBe(`1.2.${most}`);
  });

  it('is written past its bound as x and the hex of its octets, which tells two such arcs apart', () => {
    const past = longArc(MAX_OID_ARC_OCTETS + 1);
    expect(readOid(oid([0x2a, ...past]))).toBe(`1.2.x${hex(past)}`);
    const other = [0x82, ...past.slice(1)];
    expect(readOid(oid([0x2a, ...other]))).not.toBe(readOid(oid([0x2a, ...past])));
    expect(readOid(oid([0x2a, ...past, 0x05]))).toBe(`1.2.x${hex(past)}.5`);
  });

  it('is written so as the first, which joins the first two arcs, under 2', () => {
    const past = longArc(MAX_OID_ARC_OCTETS + 1);
    expect(readOid(oid(past))).toBe(`2.x${hex(past)}`);
  });

  it('is held to its fewest octets and to its end however long it is', () => {
    const past = longArc(MAX_OID_ARC_OCTETS + 1);
    expect(() => readOid(oid([0x2a, 0x80, ...past]))).toThrow(DerError);
    expect(() => readOid(oid([0x2a, ...past.slice(0, -1)]))).toThrow(DerError);
  });

  it('costs what it is long: one arc as long as a certificate may hold, read many times', () => {
    const arc = longArc(MAX_DER_BYTES - 8);
    const element = oid([0x2a, ...arc]);
    const read = leastMs(() => {
      for (let count = 0; count < 5; count += 1) readOid(element);
    });
    const squared = leastMs(() => {
      for (let count = 0; count < 5; count += 1) asOneNumber(arc);
    });
    // Measured against the cost it avoids, on the same machine at the same moment, so that neither
    // a slow machine nor a busy one decides it: the two differ about twentyfold.
    expect(read).toBeLessThan(squared / 4);
  });
});
