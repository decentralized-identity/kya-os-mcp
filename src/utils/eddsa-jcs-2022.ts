/**
 * Shared W3C Data Integrity `eddsa-jcs-2022` cryptosuite primitives (W3C vc-di-eddsa §3.3).
 *
 * Pure, runtime-portable building blocks shared across `@kya-os/mcp/delegation`,
 * `@kya-os/mcp/card`, and `@kya-os/mcp/cheqd` so every Data Integrity path computes the
 * exact same RFC 8785 (JCS) dual-hash signing input, multibase `z`+base58btc signature
 * encoding, and `@context` prefix checks without duplicating cryptosuite math or
 * introducing cross-module cycles.
 */

import type { CryptoProvider } from '../providers/base.js';
import type { RefusalCode } from '../refusal-codes.js';
import { base58Decode, base58Encode } from './base58.js';
import { CanonicalJsonError, canonicalizeJson, canonicalizeJsonBytes, type CanonicalJsonOptions } from './canonical-json.js';
import { describeValue } from './describe-value.js';
import { isRecord } from './guards.js';
import { MAX_JSON_NESTING_DEPTH } from './json-preflight.js';
import { nestsDeeperThan } from './plain-data.js';
import { DATE_TIME_FORM, parseDateTime } from './rfc3339.js';

/** W3C Data Integrity proof type value. */
export const DATA_INTEGRITY_PROOF_TYPE = 'DataIntegrityProof' as const;

/** W3C Data Integrity EdDSA-JCS cryptosuite identifier. */
export const EDDSA_JCS_2022_CRYPTOSUITE = 'eddsa-jcs-2022' as const;

/** W3C Data Integrity v2 JSON-LD context URL (VC Data Integrity §2.4.2). */
export const DATA_INTEGRITY_V2_CONTEXT = 'https://w3id.org/security/data-integrity/v2' as const;

/** Length of an RFC 8032 Ed25519 signature in bytes. */
export const ED25519_SIGNATURE_LENGTH = 64;

/** A 64-byte signature encodes to at most 88 base58 characters; bound decoding before it runs. */
export const MAX_PROOF_VALUE_BASE58 = 100;

/** Raw 32-byte SHA-256 digest function. */
export type Sha256Bytes = (bytes: Uint8Array) => Promise<Uint8Array>;

/** Raw 32-byte SHA-256 digest via WebCrypto (`crypto.subtle`). */
export const webCryptoSha256Bytes: Sha256Bytes = async (bytes: Uint8Array): Promise<Uint8Array> => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', copy));
};

const SHA256_PREFIX = 'sha256:';
const HEX_64 = /^[0-9a-f]{64}$/i;

/**
 * Adapt a `CryptoProvider.hash` (`"sha256:<64 hex>"`) into a raw-byte {@link Sha256Bytes}
 * function, falling back to {@link webCryptoSha256Bytes} when no provider hash is given.
 */
export function sha256BytesFromProvider(
  crypto?: Partial<Pick<CryptoProvider, 'hash'>>,
): Sha256Bytes {
  if (typeof crypto?.hash !== 'function') return webCryptoSha256Bytes;
  const hashFn = crypto.hash.bind(crypto);
  return async (bytes: Uint8Array): Promise<Uint8Array> => {
    const digest = await hashFn(bytes);
    const hex = digest.startsWith(SHA256_PREFIX) ? digest.slice(SHA256_PREFIX.length) : digest;
    if (!HEX_64.test(hex)) {
      throw new Error('CryptoProvider.hash did not return a 32-byte SHA-256 hex digest');
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  };
}

/** Whether `proof` is a plain object declaring `DataIntegrityProof` with `cryptosuite: "eddsa-jcs-2022"`. */
export function isEddsaJcs2022Proof(proof: unknown): proof is Record<string, unknown> {
  return (
    isRecord(proof) &&
    proof['type'] === DATA_INTEGRITY_PROOF_TYPE &&
    proof['cryptosuite'] === EDDSA_JCS_2022_CRYPTOSUITE
  );
}

/**
 * Decode an `eddsa-jcs-2022` multibase `z`+base58btc `proofValue` to 64 Ed25519 signature bytes,
 * or `undefined` when the string is missing, lacks `z`, exceeds {@link MAX_PROOF_VALUE_BASE58},
 * contains invalid base58btc characters, or does not decode to exactly 64 bytes.
 */
export function decodeEddsaJcs2022Signature(proofValue: unknown): Uint8Array | undefined {
  if (typeof proofValue !== 'string' || !proofValue.startsWith('z')) return undefined;
  try {
    const signature = base58Decode(proofValue.slice(1), MAX_PROOF_VALUE_BASE58);
    return signature.length === ED25519_SIGNATURE_LENGTH ? signature : undefined;
  } catch {
    return undefined;
  }
}

/** Encode a 64-byte Ed25519 signature as a multibase `z`+base58btc `proofValue`. */
export function encodeEddsaJcs2022Signature(signature: Uint8Array): string {
  if (signature.length !== ED25519_SIGNATURE_LENGTH) {
    throw new Error(`Expected ${ED25519_SIGNATURE_LENGTH}-byte Ed25519 signature, got ${signature.length}`);
  }
  return `z${base58Encode(signature)}`;
}

/**
 * Whether `value` is a valid `xsd:dateTimeStamp`: an RFC 3339 date-time with an explicit UTC
 * offset whose `T` and any `Z` are upper-case (VC Data Integrity §2.1, vc-di-eddsa §3.3.5 step 3).
 */
export function isValidXsdDateTimeStamp(value: unknown): boolean {
  return typeof value === 'string' && parseDateTime(value) !== undefined && !/[tz]/.test(value);
}

/**
 * Shallow-copy a document's `@context` for inclusion in `proof['@context']` so an in-place
 * append to the document's `@context` array after signing cannot mutate the proof's copy.
 */
export function copyContext(context: unknown): unknown {
  return Array.isArray(context) ? [...context] : context;
}

function contextsOf(value: unknown): unknown[] {
  return Array.isArray(value) ? value : value === undefined ? [] : [value];
}

/**
 * Whether `documentContext` starts with `proofContext`, entry for entry, compared in RFC 8785
 * canonical form (W3C vc-di-eddsa §3.3.2 step 4).
 */
export function proofContextStartsDocumentContext(
  documentContext: unknown,
  proofContext: unknown,
  canonical?: CanonicalJsonOptions,
): boolean {
  const whole = contextsOf(documentContext);
  const prefix = contextsOf(proofContext);
  return (
    prefix.length <= whole.length &&
    prefix.every((entry, i) => canonicalizeJson(entry, canonical) === canonicalizeJson(whole[i], canonical))
  );
}

/**
 * Copy own property descriptors of `object` except `excluded`. Preserves `__proto__` as an own
 * data property and keeps accessors/symbols intact so RFC 8785 canonicalization fails closed on
 * non-JSON values instead of silently dropping or invoking them.
 */
export function withoutOwnMember(
  object: Record<string, unknown>,
  excluded: string,
): Record<string, unknown> {
  const copy: Record<string, unknown> = {};
  for (const key of Reflect.ownKeys(object)) {
    if (key === excluded) continue;
    Object.defineProperty(copy, key, Object.getOwnPropertyDescriptor(object, key)!);
  }
  return copy;
}

/** SHA-256 of `value`'s RFC 8785 canonical UTF-8 bytes. */
export async function jcsSha256(
  value: Record<string, unknown>,
  sha256: Sha256Bytes = webCryptoSha256Bytes,
  canonical?: CanonicalJsonOptions,
): Promise<Uint8Array> {
  return sha256(canonicalizeJsonBytes(value, canonical));
}

/** Concatenate the 32-byte proof configuration hash and 32-byte unsecured document hash. */
export function concatEddsaJcs2022Hashes(
  configurationHash: Uint8Array,
  documentHash: Uint8Array,
): Uint8Array {
  const data = new Uint8Array(configurationHash.length + documentHash.length);
  data.set(configurationHash, 0);
  data.set(documentHash, configurationHash.length);
  return data;
}

/**
 * Compute the 64-byte W3C `eddsa-jcs-2022` hash data (`SHA-256(JCS(proofConfig)) ||
 * SHA-256(JCS(unsecuredDoc))`) per W3C vc-di-eddsa §3.3.2.
 *
 * Returns `undefined` when `proof` states `@context` and `document['@context']` does not start
 * with it (step 4 failure). Never runs any omitted-`@context` legacy fallback.
 */
export async function eddsaJcs2022HashData(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  options: {
    readonly canonical?: CanonicalJsonOptions;
    readonly sha256?: Sha256Bytes;
  } = {},
): Promise<Uint8Array | undefined> {
  const sha256 = options.sha256 ?? webCryptoSha256Bytes;
  const unsecured = withoutOwnMember(document, 'proof');
  const config = withoutOwnMember(proof, 'proofValue');

  if (Object.hasOwn(config, '@context') && config['@context'] !== undefined) {
    if (!proofContextStartsDocumentContext(document['@context'], config['@context'], options.canonical)) {
      return undefined;
    }
    Object.defineProperty(unsecured, '@context', {
      value: config['@context'],
      enumerable: true,
      configurable: true,
      writable: true,
    });
  }

  const [configurationHash, documentHash] = await Promise.all([
    jcsSha256(config, sha256, options.canonical),
    jcsSha256(unsecured, sha256, options.canonical),
  ]);
  return concatEddsaJcs2022Hashes(configurationHash, documentHash);
}

/** Result of checking an embedded `eddsa-jcs-2022` proof's structure before DID resolution. */
export interface EddsaJcs2022ProofRefusal {
  readonly code: RefusalCode;
  readonly reason: string;
}

/**
 * Whether `verificationMethod` names a key of `issuerDid` (either `<issuerDid>#<fragment>` or
 * relative `#<fragment>` with a non-empty fragment).
 */
function namesIssuerVerificationMethod(verificationMethod: unknown, issuerDid: string): boolean {
  if (typeof verificationMethod !== 'string' || verificationMethod.length === 0) return false;
  if (verificationMethod.startsWith('#')) return verificationMethod.length > 1;
  return (
    verificationMethod.startsWith(`${issuerDid}#`) &&
    verificationMethod.length > issuerDid.length + 1
  );
}

/**
 * Validate an embedded `eddsa-jcs-2022` proof's key-free invariants before any DID resolution:
 * nesting bound, no `previousProof` chain, explicit `proofPurpose: "assertionMethod"`,
 * issuer-scoped `verificationMethod`, multibase `z`+base58btc 64-byte `proofValue`,
 * `xsd:dateTimeStamp` `created` (when present), valid/unexpired `expires` (when present), and
 * `proof['@context']` prefix matching (when present).
 *
 * Returns `undefined` when all key-free checks pass, or a coded refusal otherwise.
 */
export function eddsaJcs2022EmbeddedProofRefusal(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  issuerDid?: string,
  options: { readonly canonical?: CanonicalJsonOptions; readonly nowMs?: number } = {},
): EddsaJcs2022ProofRefusal | undefined {
  if (nestsDeeperThan(document, MAX_JSON_NESTING_DEPTH)) {
    return {
      code: 'invalid_proof',
      reason: `A credential object nests at most ${MAX_JSON_NESTING_DEPTH} levels deep`,
    };
  }
  if (proof['previousProof'] !== undefined) {
    return {
      code: 'invalid_proof',
      reason: `The proof states previousProof ${describeValue(proof['previousProof'])}, so it is a member of a proof chain, not one proof`,
    };
  }
  if (proof['proofPurpose'] !== 'assertionMethod') {
    const reason =
      proof['proofPurpose'] === undefined
        ? 'Proof purpose is absent, not assertionMethod'
        : `Proof purpose ${describeValue(proof['proofPurpose'])} is not assertionMethod`;
    return { code: 'key_not_authorized', reason };
  }
  if (issuerDid !== undefined && !namesIssuerVerificationMethod(proof['verificationMethod'], issuerDid)) {
    return {
      code: 'key_not_authorized',
      reason: `Proof verificationMethod ${describeValue(proof['verificationMethod'])} is not a key of the issuer ${describeValue(issuerDid)}`,
    };
  }
  if (decodeEddsaJcs2022Signature(proof['proofValue']) === undefined) {
    return {
      code: 'invalid_proof',
      reason: 'Proof proofValue is not a base58btc multibase Ed25519 signature',
    };
  }
  if (proof['created'] !== undefined && !isValidXsdDateTimeStamp(proof['created'])) {
    return {
      code: 'invalid_proof',
      reason: `Proof created ${describeValue(proof['created'])} is not ${DATE_TIME_FORM} with upper-case T and Z`,
    };
  }
  if (proof['expires'] !== undefined) {
    const expiresAt = parseDateTime(proof['expires']);
    if (expiresAt === undefined) {
      return {
        code: 'delegation_malformed',
        reason: `Proof expires ${describeValue(proof['expires'])} is not ${DATE_TIME_FORM}`,
      };
    }
    if (expiresAt < (options.nowMs ?? Date.now())) {
      return {
        code: 'delegation_expired',
        reason: 'Delegation credential proof expired',
      };
    }
  }
  if (Object.hasOwn(proof, '@context') && proof['@context'] !== undefined) {
    try {
      if (!proofContextStartsDocumentContext(document['@context'], proof['@context'], options.canonical)) {
        return {
          code: 'invalid_proof',
          reason: "The proof's @context is not the start of the document's @context",
        };
      }
    } catch (error) {
      if (error instanceof CanonicalJsonError) {
        return {
          code: 'invalid_proof',
          reason: `The proof's @context has no canonical JSON form: ${error.message}`,
        };
      }
      throw error;
    }
  }
  return undefined;
}
