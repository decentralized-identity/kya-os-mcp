/**
 * Post-quantum public keys as a DID document publishes them: an `AKP` JWK (RFC 9964 §4) in a
 * `JsonWebKey` method, or a `Multikey` (VC-DI-QR §2.1.1) for the two suites that have a multicodec
 * header. Each reading gives the suite and the raw key, or the reason the value is not a key.
 */

import { isCanonicalBase64url, strictBase64urlBytes } from '../utils/base64-reading.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { sha256 } from '../utils/digest.js';
import { isPostQuantumAlgorithm, POST_QUANTUM_SUITES, type PostQuantumAlgorithm } from './suites.js';

/** A post-quantum public key: its suite and its raw bytes, of exactly the suite's length. */
export interface PostQuantumPublicKey {
  readonly alg: PostQuantumAlgorithm;
  readonly publicKey: Uint8Array;
}

/** A key read from a published value, or why the value is not one. */
export type PostQuantumKeyReading = { readonly key: PostQuantumPublicKey } | { readonly refused: string };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function keyOf(alg: PostQuantumAlgorithm, bytes: Uint8Array): PostQuantumKeyReading {
  const expected = POST_QUANTUM_SUITES[alg].publicKeyLength;
  if (bytes.length !== expected) {
    return { refused: `A ${alg} public key is ${expected} bytes, not ${bytes.length}` };
  }
  return { key: Object.freeze({ alg, publicKey: bytes }) };
}

/**
 * The key an `AKP` JWK holds (RFC 9964 §4): `kty` is `AKP`, `alg` is a post-quantum suite, and
 * `pub` is the key as base64url, written as RFC 7515 §2 writes it and as the one string its bytes
 * encode to, so a key has one `pub` and one thumbprint. A JWK that carries `priv` is refused: a
 * public key MUST NOT carry one (RFC 9964 §4), and one published so has lost its secret. Other
 * members are not read.
 */
export function readPostQuantumJwk(jwk: unknown): PostQuantumKeyReading {
  if (!isPlainObject(jwk)) return { refused: 'A JWK is a JSON object' };
  if (jwk.kty !== 'AKP') return { refused: 'A post-quantum JWK has kty "AKP"' };
  if (!isPostQuantumAlgorithm(jwk.alg)) return { refused: 'An AKP JWK names a post-quantum suite as its alg' };
  if (Object.prototype.hasOwnProperty.call(jwk, 'priv')) return { refused: 'A public JWK carries no priv' };
  if (typeof jwk.pub !== 'string' || !isCanonicalBase64url(jwk.pub)) {
    return { refused: 'An AKP JWK states pub as base64url with no padding, white space or spare bits' };
  }
  return keyOf(jwk.alg, strictBase64urlBytes(jwk.pub) as Uint8Array);
}

/**
 * The key a `Multikey`'s `publicKeyMultibase` holds (VC-DI-QR §2.1.1): `u`, the multibase header
 * of base64url, then base64url of the suite's multicodec header and the raw key, written as RFC
 * 7515 §2 writes base64url and as the one string its bytes encode to. Only ML-DSA-44 and
 * SLH-DSA-SHA2-128s have a header; another suite's key is published as a JWK.
 */
export function readPostQuantumMultikey(publicKeyMultibase: unknown): PostQuantumKeyReading {
  if (typeof publicKeyMultibase !== 'string' || !publicKeyMultibase.startsWith('u')) {
    return { refused: 'A post-quantum Multikey is base64url multibase, beginning with "u"' };
  }
  const encoded = publicKeyMultibase.slice(1);
  if (!isCanonicalBase64url(encoded)) {
    return { refused: 'A post-quantum Multikey is base64url with no padding, white space or spare bits' };
  }
  const bytes = strictBase64urlBytes(encoded) as Uint8Array;
  for (const suite of Object.values(POST_QUANTUM_SUITES)) {
    const header = suite.multikeyHeader;
    if (header !== undefined && bytes.length >= header.length && header.every((byte, index) => bytes[index] === byte)) {
      return keyOf(suite.alg, bytes.slice(header.length));
    }
  }
  return { refused: 'A post-quantum Multikey begins with the multicodec header of ML-DSA-44 or SLH-DSA-SHA2-128s' };
}

/**
 * The post-quantum key a DID document's verification method publishes: a `JsonWebKey` by its
 * `publicKeyJwk`, or a `Multikey` by its `publicKeyMultibase`. The method's `id`, `controller`
 * and relationships are the caller's to check; this reads the key alone.
 */
export function readPostQuantumMethodKey(method: unknown): PostQuantumKeyReading {
  if (!isPlainObject(method)) return { refused: 'A verification method is a JSON object' };
  if (method.type === 'JsonWebKey') return readPostQuantumJwk(method.publicKeyJwk);
  if (method.type === 'Multikey') return readPostQuantumMultikey(method.publicKeyMultibase);
  return { refused: 'A post-quantum key is published by a JsonWebKey or a Multikey method' };
}

/** `key` as the `AKP` JWK that publishes it, with no `kid`. */
export function postQuantumJwk(key: PostQuantumPublicKey): { kty: 'AKP'; alg: PostQuantumAlgorithm; pub: string } {
  return { kty: 'AKP', alg: key.alg, pub: base64urlEncodeFromBytes(key.publicKey) };
}

/**
 * The RFC 7638 thumbprint of `key`: base64url of the SHA-256 of `alg`, `kty` and `pub`, in that
 * order, the members RFC 9964 §6 names for an `AKP` key. A `cnf.jkt` binds a post-quantum key by
 * it as it binds an Ed25519 key.
 */
export async function postQuantumJwkThumbprint(key: PostQuantumPublicKey): Promise<string> {
  const { alg, kty, pub } = postQuantumJwk(key);
  const members = JSON.stringify({ alg, kty, pub });
  return base64urlEncodeFromBytes(await sha256(new TextEncoder().encode(members)));
}
