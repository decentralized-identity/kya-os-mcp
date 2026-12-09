/**
 * DID:key Resolver
 *
 * Resolves did:key DIDs to DID Documents with verification methods.
 * Supports Ed25519 keys (multicodec prefix 0xed01).
 *
 * did:key format: did:key:z<multibase-base58btc(<multicodec-prefix><public-key>)>
 *
 * For Ed25519:
 * - Multicodec prefix: 0xed 0x01
 * - Public key: 32 bytes
 * - Multibase prefix: 'z' (base58btc)
 *
 * @see https://w3c-ccg.github.io/did-method-key/
 */

import { didKeyFragment } from '../utils/did-helpers.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import type { DIDResolver, DIDDocument, DidResolutionFailure, VerificationMethod } from './vc-verifier.js';
import { DidResolutionFailures, invalidDid } from './did-resolution-failure.js';
import { extractPublicKeyFromDidKey, isEd25519DidKey, UNDECODABLE_DID_KEY } from './did-key-decoding.js';

export { ED25519_MULTICODEC_PREFIX, ED25519_PUBLIC_KEY_LENGTH, extractPublicKeyFromDidKey, isEd25519DidKey } from './did-key-decoding.js';

/**
 * Convert Ed25519 public key bytes to JWK format
 *
 * @param publicKeyBytes - 32-byte Ed25519 public key
 * @returns JWK object
 */
export function publicKeyToJwk(publicKeyBytes: Uint8Array): {
  kty: string;
  crv: string;
  x: string;
} {
  return {
    kty: 'OKP',
    crv: 'Ed25519',
    x: base64urlEncodeFromBytes(publicKeyBytes),
  };
}

/**
 * Create a DID:key resolver
 *
 * Returns a DIDResolver that can resolve did:key DIDs to DID Documents.
 * Currently supports only Ed25519 keys. Its `lastFailure` says why it found
 * no document for a did:key: one that does not decode is `invalid_document`,
 * since asking again cannot change that. A DID of another method records
 * nothing, so a resolver that composes this one with others reports the
 * failure of the one that serves the DID.
 *
 * @returns DIDResolver implementation for did:key
 */
export function createDidKeyResolver(): DIDResolver {
  const failures = new DidResolutionFailures();
  /** Record `failure` as the last for `did`, and find no document. */
  const failed = (did: string, failure: DidResolutionFailure): null => {
    failures.record(did, failure);
    return null;
  };
  return {
    resolve: async (did: string): Promise<DIDDocument | null> => {
      if (!did.startsWith('did:key:')) return null;
      const document = resolveDidKeySync(did);
      if (document === null) {
        return failed(did, invalidDid(UNDECODABLE_DID_KEY));
      }
      failures.clear(did);
      return document;
    },
    lastFailure: (did: string) => failures.get(did),
  };
}

/**
 * Resolve a did:key DID synchronously
 *
 * Convenience function for cases where async is not needed.
 *
 * @param did - The did:key DID to resolve
 * @returns DID Document or null if invalid
 */
export function resolveDidKeySync(did: string): DIDDocument | null {
  if (!isEd25519DidKey(did)) {
    return null;
  }

  const publicKeyBytes = extractPublicKeyFromDidKey(did);
  if (!publicKeyBytes) {
    return null;
  }

  const publicKeyJwk = publicKeyToJwk(publicKeyBytes);
  const multibaseKey = did.replace('did:key:', '');

  const fragment = didKeyFragment(did);

  const verificationMethod: VerificationMethod = {
    id: `${did}#${fragment}`,
    type: 'Ed25519VerificationKey2020',
    controller: did,
    publicKeyJwk,
    publicKeyMultibase: multibaseKey,
  };

  return {
    id: did,
    verificationMethod: [verificationMethod],
    authentication: [`${did}#${fragment}`],
    assertionMethod: [`${did}#${fragment}`],
  };
}
