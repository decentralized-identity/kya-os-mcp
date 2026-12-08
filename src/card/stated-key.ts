/**
 * The Ed25519 key a verification method states, read as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads
 * the key of a credential a Card carries and of a status list read for one. Not exported from the
 * package.
 *
 * The key is the one the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58`, in
 * that order and not the document's, the method states gives, whatever its value and whatever the
 * others state, so two readers never take
 * two keys from one method: a `publicKeyJwk` as it is; a `publicKeyMultibase` as a Multikey (W3C
 * Controlled Identifiers v1.0 §2.2.2), the multibase prefix `z` and then, in base58btc, the header
 * `0xed 0x01` and the 32 bytes of the key; and a `publicKeyBase58` as the 32 bytes of the key alone
 * in base58btc. The library's other readers take a `publicKeyMultibase` with or without its header
 * and read the first member that holds a key (`../delegation/verification-method-key`), as they did
 * before the Card read attestations.
 */
import { base58Decode, MAX_BASE58_DECODE_LENGTH } from '../utils/base58.js';
import { ED25519_MULTICODEC_PREFIX, ED25519_PUBLIC_KEY_LENGTH, publicKeyToJwk } from '../delegation/did-key-resolver.js';
import { isRecord } from '../utils/guards.js';

/** The members a verification method states a key in, in the order rule 5(l) reads them. */
const KEY_MEMBERS = ['publicKeyJwk', 'publicKeyMultibase', 'publicKeyBase58'] as const;

/** A key as a JWK, for the caller to hold to `kty` `OKP`, `crv` `Ed25519` and a usable `x`. */
export interface StatedJwk {
  kty: string;
  crv: string;
  x: string;
}

/**
 * The key `method` states, as a JWK, or `undefined` when the first of the key members it states,
 * `null` included, states no key in its form. A `publicKeyJwk` is handed back as the method states
 * it, for the caller to hold to an Ed25519 key.
 */
export function statedEd25519Jwk(method: object): StatedJwk | undefined {
  const members = method as Readonly<Record<string, unknown>>;
  const member = KEY_MEMBERS.find((name) => members[name] !== undefined);
  if (member === undefined) return undefined;
  const value = members[member];
  if (member === 'publicKeyJwk') return isRecord(value) ? (value as unknown as StatedJwk) : undefined;
  if (typeof value !== 'string') return undefined;
  const key = member === 'publicKeyMultibase' ? multikeyBytes(value) : base58Bytes(value);
  return key === undefined ? undefined : publicKeyToJwk(key);
}

/** The 32 bytes of an Ed25519 Multikey, `z` and in base58btc its header and its key, or `undefined`. */
function multikeyBytes(value: string): Uint8Array | undefined {
  if (!value.startsWith('z')) return undefined;
  const decoded = base58Bytes(value.slice(1), ED25519_MULTICODEC_PREFIX.length + ED25519_PUBLIC_KEY_LENGTH);
  if (decoded === undefined || decoded[0] !== ED25519_MULTICODEC_PREFIX[0] || decoded[1] !== ED25519_MULTICODEC_PREFIX[1]) return undefined;
  return decoded.slice(ED25519_MULTICODEC_PREFIX.length);
}

/** `value` decoded from base58btc when it is `length` bytes, or `undefined`. */
function base58Bytes(value: string, length: number = ED25519_PUBLIC_KEY_LENGTH): Uint8Array | undefined {
  try {
    // A DID document is counterparty data: the decode is bounded before it runs.
    const decoded = base58Decode(value, MAX_BASE58_DECODE_LENGTH);
    return decoded.length === length ? decoded : undefined;
  } catch {
    return undefined;
  }
}
