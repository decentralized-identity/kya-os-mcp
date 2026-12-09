/**
 * Protocol buffers, as much of the wire format as `workloadapi.proto`'s messages use, by hand: each
 * message the client reads or writes. Length-delimited fields, repeated messages and maps are read,
 * varint and fixed fields are read past, unknown fields are dropped, and the group wire types are
 * refused. A WIT-SVID answer is read through {@link pickWitSvids}, which makes nothing of a WIT-SVID
 * no one asked for but its SPIFFE ID: its token and its key are read past, never made into a string.
 */
import type {
  WorkloadApiJwtBundlesResponse,
  WorkloadApiJwtSvidResponse,
  WorkloadApiWitBundlesResponse,
  WorkloadApiWitSvidResponse,
  WorkloadApiX509BundlesResponse,
  WorkloadApiX509Svid,
  WorkloadApiX509SvidResponse,
} from './workload-api.js';

export const EMPTY: Uint8Array = new Uint8Array(0);

/** A message of string fields, each written as `[number, value]`, an unset or empty value left out. */
export function encodeFields(fields: ReadonlyArray<readonly [number, string | undefined]>): Uint8Array {
  const parts: Buffer[] = [];
  for (const [field, value] of fields) {
    if (value === undefined || value === '') continue;
    const bytes = Buffer.from(value, 'utf8');
    parts.push(Buffer.from(varintOf((field << 3) | 2)), Buffer.from(varintOf(bytes.length)), bytes);
  }
  return Buffer.concat(parts);
}

function varintOf(value: number): number[] {
  const out: number[] = [];
  let left = value;
  while (left > 0x7f) {
    out.push((left & 0x7f) | 0x80);
    left = Math.floor(left / 128);
  }
  out.push(left);
  return out;
}

/** Each length-delimited field of a message, by its number; the other wire types are read past. */
function* lengthFields(bytes: Uint8Array): Generator<[number, Uint8Array]> {
  let at = 0;
  const varint = (): number => {
    let value = 0;
    for (let shift = 0; ; shift += 7) {
      if (at >= bytes.length || shift > 63) throw new Error('a varint runs past its message');
      const byte = bytes[at++]!;
      value += (byte & 0x7f) * 2 ** shift;
      if ((byte & 0x80) === 0) return value;
    }
  };
  while (at < bytes.length) {
    const tag = varint();
    const wire = tag % 8;
    if (wire === 0) varint();
    else if (wire === 1) at += 8;
    else if (wire === 5) at += 4;
    else if (wire === 2) {
      const length = varint();
      if (at + length > bytes.length) throw new Error('a field runs past its message');
      yield [Math.floor(tag / 8), bytes.subarray(at, at + length)];
      at += length;
    } else throw new Error(`wire type ${wire}, which workloadapi.proto does not use`);
    if (at > bytes.length) throw new Error('a field runs past its message');
  }
}

const utf8 = new TextDecoder('utf-8', { fatal: true });
const text = (bytes: Uint8Array): string => utf8.decode(bytes);

/** Fields 1 to `count` of a message whose fields are all strings, in that order. */
function stringsOf(bytes: Uint8Array, count: number): string[] {
  const values = new Array<string>(count).fill('');
  for (const [field, value] of lengthFields(bytes)) if (field >= 1 && field <= count) values[field - 1] = text(value);
  return values;
}

/** The map in field `field` of a message, each entry's key as text and its value read by `read`. */
function mapOf<V>(bytes: Uint8Array, field: number, read: (value: Uint8Array) => V): Record<string, V> {
  const entries: Array<[string, V]> = [];
  for (const [number, entry] of lengthFields(bytes)) {
    if (number !== field) continue;
    let key = '';
    let value: Uint8Array = EMPTY;
    for (const [part, inner] of lengthFields(entry)) {
      if (part === 1) key = text(inner);
      else if (part === 2) value = inner;
    }
    entries.push([key, read(value)]);
  }
  // fromEntries defines each key as the object's own, a key such as __proto__ among them.
  return Object.fromEntries(entries);
}

/** Bytes the client keeps, copied out of the buffer they came in, which the stream may use again, as a plain Uint8Array. */
const kept = (bytes: Uint8Array): Uint8Array => new Uint8Array(bytes);

export function decodeX509SvidResponse(bytes: Uint8Array): WorkloadApiX509SvidResponse {
  const svids: WorkloadApiX509Svid[] = [];
  const crl: Uint8Array[] = [];
  for (const [field, value] of lengthFields(bytes)) {
    if (field === 2) crl.push(kept(value));
    if (field !== 1) continue;
    const svid: WorkloadApiX509Svid = { spiffeId: '', x509Svid: EMPTY, x509SvidKey: EMPTY, bundle: EMPTY };
    for (const [part, inner] of lengthFields(value)) {
      if (part === 1) svid.spiffeId = text(inner);
      else if (part === 2) svid.x509Svid = kept(inner);
      else if (part === 3) svid.x509SvidKey = kept(inner);
      else if (part === 4) svid.bundle = kept(inner);
      else if (part === 5) svid.hint = text(inner);
    }
    svids.push(svid);
  }
  return { svids, crl, federatedBundles: mapOf(bytes, 3, kept) };
}

export function decodeX509BundlesResponse(bytes: Uint8Array): WorkloadApiX509BundlesResponse {
  const crl: Uint8Array[] = [];
  for (const [field, value] of lengthFields(bytes)) if (field === 1) crl.push(kept(value));
  return { crl, bundles: mapOf(bytes, 2, kept) };
}

export function decodeJwtSvidResponse(bytes: Uint8Array): WorkloadApiJwtSvidResponse {
  const svids: Array<WorkloadApiJwtSvidResponse['svids'][number]> = [];
  for (const [field, value] of lengthFields(bytes)) {
    if (field !== 1) continue;
    const [spiffeId, svid, hint] = stringsOf(value, 3) as [string, string, string];
    svids.push(hint === '' ? { spiffeId, svid } : { spiffeId, svid, hint });
  }
  return { svids };
}

export const decodeJwtBundlesResponse = (bytes: Uint8Array): WorkloadApiJwtBundlesResponse => ({ bundles: mapOf(bytes, 1, kept) });
export const decodeWitBundlesResponse = (bytes: Uint8Array): WorkloadApiWitBundlesResponse => ({ bundles: mapOf(bytes, 1, text) });

/** What the asked set holds where every WIT-SVID was asked for, by an ask with no SPIFFE ID. */
export const EVERY_ID = '';

/** A WIT-SVID answer, picked: the WIT-SVIDs of the SPIFFE IDs asked for, and the SPIFFE ID of each it held. */
export interface WitPick {
  svids: WorkloadApiWitSvidResponse['svids'];
  /** The SPIFFE ID of every WIT-SVID in the answer, asked for or not: a name, and nothing of its token or key. */
  held: string[];
}

/**
 * A WITSVIDResponse, picked down to the WIT-SVIDs of the SPIFFE IDs in `asked`, or all of them where
 * it holds {@link EVERY_ID}. Of any other, its SPIFFE ID alone is read; its token and key are read past.
 */
export function pickWitSvids(bytes: Uint8Array, asked: ReadonlySet<string>): WitPick {
  const svids: Array<WorkloadApiWitSvidResponse['svids'][number]> = [];
  const held: string[] = [];
  for (const [field, value] of lengthFields(bytes)) {
    if (field !== 1) continue;
    let spiffeId = '';
    for (const [part, inner] of lengthFields(value)) if (part === 1) spiffeId = text(inner);
    held.push(spiffeId);
    if (!asked.has(EVERY_ID) && !asked.has(spiffeId)) continue;
    const [, witSvid, witSvidKey, hint] = stringsOf(value, 4) as [string, string, string, string];
    svids.push(hint === '' ? { spiffeId, witSvid, witSvidKey } : { spiffeId, witSvid, witSvidKey, hint });
  }
  return { svids, held };
}
