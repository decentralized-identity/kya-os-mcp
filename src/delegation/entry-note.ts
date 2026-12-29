/**
 * The entry note: a wallet's word that a grant it gave is the credential a call presents, by which a
 * verifier's `trustedRootWallets` admits the chain's root. A note is in this format, which
 * REFERENCE-IMPLEMENTATION.md states and no specification requires:
 * - a compact JWS of at most {@link ENTRY_NOTE_MAX_LENGTH} characters, each segment base64url as
 *   RFC 7515 writes it, and a 64-byte signature;
 * - its header exactly `{ alg: "EdDSA", typ: "kya-entry-note+jwt", kid }`, where `kid` is the
 *   `#entry-note` method of the wallet its payload's `iss` names;
 * - its payload exactly `{ iss, sub, iat, grantIssuer, grantSha256, credentialStatus }`: the wallet's
 *   DID; the grant's `jti`; when the wallet gave the note, in whole seconds since the epoch, which
 *   only the rule for a person who moved to another wallet reads (./list-signer.ts); the grant's
 *   issuer; the SHA-256 of the grant's VC-JWT, exactly as it travels, in base64url; and the grant's
 *   status entry;
 * - the Ed25519 signature of `header.payload` by the wallet's `#entry-note` key, which
 *   `./wallet-admission.ts` checks against the wallet's DID document.
 * This module reads a note's form and says whether it is the note of the presented root, reading
 * nothing. It never throws.
 */

import { sha256 } from '../utils/digest.js';
import type { DelegationCredential } from '../types/protocol.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { strictBase64urlBytes, strictBase64urlText } from '../utils/base64-reading.js';
import { isRecord } from '../utils/guards.js';
import { credentialIssuerDid } from './credential-issuer.js';
import { canonicalizeJSON, parseVCJWT } from './utils.js';

/** The type a note's header names. */
export const ENTRY_NOTE_TYPE = 'kya-entry-note+jwt';
/** The method of the wallet's DID whose key signs a note. */
export const ENTRY_NOTE_METHOD = '#entry-note';
/** The most characters a note has. */
export const ENTRY_NOTE_MAX_LENGTH = 8_192;

/** A note in the format: the wallet it names, the key it names, its payload, and what its signature covers. */
export interface EntryNote {
  /** The wallet's DID, the payload's `iss`. */
  readonly wallet: string;
  /** The header's `kid`: the wallet's {@link ENTRY_NOTE_METHOD} method. */
  readonly kid: string;
  readonly sub: string;
  /** When the wallet says it gave the note, in whole seconds since the epoch. */
  readonly iat: number;
  readonly grantIssuer: string;
  readonly grantSha256: string;
  readonly credentialStatus: Readonly<Record<string, unknown>>;
}

const HEADER_MEMBERS = ['alg', 'kid', 'typ'];
const PAYLOAD_MEMBERS = ['credentialStatus', 'grantIssuer', 'grantSha256', 'iat', 'iss', 'sub'];

/** The JSON object a segment carries, or `undefined` for a segment that is not base64url of the UTF-8 of one. */
function jsonObjectOf(segment: string): Record<string, unknown> | undefined {
  const text = strictBase64urlText(segment);
  if (text === undefined) return undefined;
  try {
    const value: unknown = JSON.parse(text);
    return isRecord(value) && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Whether `object` has exactly the members `names`, in any order. */
function hasExactly(object: Record<string, unknown>, names: readonly string[]): boolean {
  const own = Object.keys(object).sort();
  return own.length === names.length && own.every((name, index) => name === names[index]);
}

/** `note` read as an entry note, or `undefined` when it is not one in the format. Its signature is not checked here. */
export function readEntryNote(note: unknown): EntryNote | undefined {
  if (typeof note !== 'string' || note.length > ENTRY_NOTE_MAX_LENGTH) return undefined;
  const segments = note.split('.');
  if (segments.length !== 3) return undefined;
  const header = jsonObjectOf(segments[0]!);
  const payload = jsonObjectOf(segments[1]!);
  if (header === undefined || payload === undefined || strictBase64urlBytes(segments[2]!)?.length !== 64) return undefined;
  if (!hasExactly(header, HEADER_MEMBERS) || !hasExactly(payload, PAYLOAD_MEMBERS)) return undefined;
  const { iss, sub, iat, grantIssuer, grantSha256, credentialStatus } = payload;
  if (header.alg !== 'EdDSA' || header.typ !== ENTRY_NOTE_TYPE || typeof iss !== 'string' || header.kid !== `${iss}${ENTRY_NOTE_METHOD}`) {
    return undefined;
  }
  if (typeof sub !== 'string' || typeof grantIssuer !== 'string' || typeof grantSha256 !== 'string' || !isRecord(credentialStatus)) {
    return undefined;
  }
  if (!Number.isSafeInteger(iat) || (iat as number) < 0) return undefined;
  return { wallet: iss, kid: header.kid, sub, iat: iat as number, grantIssuer, grantSha256, credentialStatus };
}

/** What of the presented root a note does not name as the root has it, in the order the wallet's own check reads them. */
export type EntryNoteMismatch = 'id' | 'issuer' | 'entry' | 'digest';

/** The JSON of `value` in canonical form, or `undefined` when it has none. */
function canonical(value: unknown): string | undefined {
  try {
    return canonicalizeJSON(value);
  } catch {
    return undefined;
  }
}

/**
 * Whether `note` is the note of `root`, the credential the VC-JWT `jwt` carries, exactly as it was
 * presented: `undefined` when it names the JWT's `jti`, its `iss`, which is the credential's issuer,
 * the credential's status entry, member for member, and the JWT's SHA-256; otherwise the first of
 * those it does not.
 */
export async function entryNoteMismatch(note: EntryNote, root: DelegationCredential, jwt: string): Promise<EntryNoteMismatch | undefined> {
  const claims = parseVCJWT(jwt)?.payload;
  if (claims === undefined || note.sub !== claims.jti) return 'id';
  if (note.grantIssuer !== claims.iss || note.grantIssuer !== credentialIssuerDid(root)) return 'issuer';
  const entry = canonical(root.credentialStatus);
  if (entry === undefined || entry !== canonical(note.credentialStatus)) return 'entry';
  const digest = base64urlEncodeFromBytes(await sha256(new TextEncoder().encode(jwt)));
  return note.grantSha256 === digest ? undefined : 'digest';
}
