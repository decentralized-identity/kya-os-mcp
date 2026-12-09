/**
 * A did:key DID's Ed25519 public key, read from the DID itself with no resolver: the multibase
 * base58btc value (`z`) of the multicodec header 0xed 0x01 and the 32-byte key
 * (https://w3c-ccg.github.io/did-method-key/). A module of its own, so that the DID resolution
 * helpers (`./did-resolution-failure`) decide a did:key that does not decode from the DID alone, as
 * SPEC-ENTITY-CARD.md Appendix D.6 says, without importing the resolver that imports them.
 * `./did-key-resolver` exports what this module exports, as it did before the module was split.
 */

import { logger } from '../logging/index.js';
import { base58Decode } from '../utils/base58.js';

/** Ed25519 multicodec prefix (0xed 0x01) */
export const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);

/** Ed25519 public key length */
export const ED25519_PUBLIC_KEY_LENGTH = 32;

/**
 * Longest base58btc part (after `did:key:z`) worth decoding. Every Ed25519
 * did:key encodes exactly 34 bytes (the 0xed01 prefix and the 32-byte key),
 * which is always 47 characters, so a longer string cannot be one. The bound
 * leaves headroom over 47 while keeping an attacker-sized DID (a proof's
 * `meta.did`, a credential's issuer or subject) away from the decoder.
 */
const MAX_DID_KEY_BASE58_LENGTH = 64;

/**
 * Check if a DID is a valid did:key with Ed25519 key
 *
 * Ed25519 keys in did:key start with 'z6Mk' after the method prefix.
 * The 'z' is the multibase prefix for base58btc, and '6Mk' is the
 * base58-encoded prefix for Ed25519 (0xed 0x01).
 *
 * @param did - The DID to check
 * @returns true if it's a valid did:key with Ed25519 key
 */
export function isEd25519DidKey(did: string): boolean {
  return did.startsWith('did:key:z6Mk');
}

/**
 * Extract the public key bytes from a did:key DID
 *
 * @param did - The did:key DID
 * @returns Public key bytes or null if invalid
 */
export function extractPublicKeyFromDidKey(did: string): Uint8Array | null {
  if (!did.startsWith('did:key:z')) {
    return null;
  }

  try {
    // Extract the multibase-encoded part (after 'did:key:')
    const multibaseKey = did.replace('did:key:', '');

    // Remove the 'z' multibase prefix (base58btc)
    const base58Encoded = multibaseKey.slice(1);

    // Bounded before decoding (base58 decoding is quadratic in input length):
    // anything longer than an Ed25519 did:key throws here, unread, and the
    // catch below returns null.
    const multicodecBytes = base58Decode(base58Encoded, MAX_DID_KEY_BASE58_LENGTH);

    // Exactly the Ed25519 multicodec prefix (0xed 0x01) and a 32-byte key:
    // trailing bytes are not part of any key.
    if (
      multicodecBytes.length !== ED25519_MULTICODEC_PREFIX.length + ED25519_PUBLIC_KEY_LENGTH ||
      multicodecBytes[0] !== ED25519_MULTICODEC_PREFIX[0] ||
      multicodecBytes[1] !== ED25519_MULTICODEC_PREFIX[1]
    ) {
      return null;
    }

    // Extract the public key (bytes after the prefix)
    return multicodecBytes.slice(ED25519_MULTICODEC_PREFIX.length);
  } catch (error) {
    logger.debug('Failed to extract public key from did:key', error);
    return null;
  }
}

/** Why no document is found for a did:key that does not decode. */
export const UNDECODABLE_DID_KEY = 'the DID is not an Ed25519 did:key whose public key decodes';

/**
 * Whether `did` is a did:key that decodes to an Ed25519 public key, as `resolveDidKeySync` reads
 * one: `did:key:z` and the base58btc of exactly the header 0xed 0x01 and 32 bytes.
 */
export function decodesToEd25519Key(did: string): boolean {
  return isEd25519DidKey(did) && extractPublicKeyFromDidKey(did) !== null;
}
