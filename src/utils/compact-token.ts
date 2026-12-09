/**
 * What a compact JWS says, read so that it says one thing: its protected header and its payload,
 * each a JSON object that names every member once, at any depth, and none `__proto__`. A token that
 * names a member twice is read one way by one parser and another way by the next (RFC 7515 §4, RFC
 * 7519 §4), and one that names `__proto__` is read with that member by `JSON.parse` and without it
 * by a copy made by assignment, as a schema makes one: neither is read at all. Nothing is verified
 * here.
 *
 * And the digest a compact token is named by, which is the same for every spelling of it that
 * verifies ({@link compactTokenDigest}).
 */

import { base64url } from 'jose';
import { base64urlEncodeFromBytes } from './base64.js';
import { jwsSegmentBytes } from './base64-reading.js';
import { textDigest, type Sha256Digest } from './digest.js';
import { holdsProtoMember, isRecord } from './guards.js';
import { ProtoMemberError } from './proto-member.js';
import { parseStrictJson } from './strict-json.js';

/** One part of a compact token, read as a JSON object. Throws on anything else. */
function partOf(segment: string): Record<string, unknown> {
  const value = parseStrictJson(new TextDecoder('utf-8', { fatal: true }).decode(base64url.decode(segment)));
  if (!isRecord(value)) throw new SyntaxError('a part of the token is not a JSON object');
  if (holdsProtoMember(value)) throw new ProtoMemberError();
  return value;
}

/**
 * The protected header and the claims of a compact token, each a JSON object that names every
 * member once, at any depth, and none `__proto__`. Nothing is verified: this is what the token says.
 *
 * @throws {SyntaxError} when the token is not three parts, its header or claims are not JSON
 *   objects, or one of them names a member twice.
 * @throws {ProtoMemberError} (a `SyntaxError`) when its header or claims name a member `__proto__`,
 *   at any depth.
 * @throws {TypeError} when its header or claims are not base64url, or not UTF-8: the decoder's own
 *   error. A caller takes any throw for a token not read.
 */
export function readCompactToken(token: string): { header: Record<string, unknown>; claims: Record<string, unknown> } {
  const parts = token.split('.');
  if (parts.length !== 3) throw new SyntaxError('a compact token is three parts');
  const [header = '', claims = ''] = parts;
  return { header: partOf(header), claims: partOf(claims) };
}

/**
 * The digest a compact token is named by: that of its text as its signer wrote it.
 *
 * Its header and its payload are taken as they were handed over, since its signature covers them
 * so. Its signature is not: a JWS library reads one signature from many strings, passing over white
 * space and padding and dropping the spare bits of the last character ({@link jwsSegmentBytes}), so
 * a holder could name one credential by as many digests as it has spellings. The signature is taken
 * by its bytes and written again as RFC 7515 §2 has it, in base64url without padding. So a token
 * that verifies has one digest however its signature is spelled, and one as its issuer wrote it has
 * the digest of its text. A token whose signature is not read as base64url at all, which no key
 * verifies, is taken as handed over.
 */
export function compactTokenDigest(token: string): Promise<Sha256Digest> {
  const cut = token.lastIndexOf('.');
  const signature = cut < 0 ? undefined : jwsSegmentBytes(token.slice(cut + 1));
  return textDigest(signature === undefined ? token : `${token.slice(0, cut)}.${base64urlEncodeFromBytes(signature)}`);
}

