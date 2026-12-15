/**
 * Shared W3C Data Integrity `eddsa-jcs-2022` primitives (W3C vc-di-eddsa §3.3).
 */

import type { CryptoProvider } from '../providers/base.js';
import type { RefusalCode } from '../refusal-codes.js';
import { base58Decode, base58Encode } from './base58.js';
import {
  CanonicalJsonError,
  canonicalizeJson,
  canonicalizeJsonBytes,
  type CanonicalJsonOptions,
} from './canonical-json.js';
import { describeValue } from './describe-value.js';
import { isRecord } from './guards.js';
import { MAX_JSON_NESTING_DEPTH } from './json-preflight.js';
import { nestsDeeperThan } from './plain-data.js';
import { parseXsdDateTimeStamp } from './rfc3339.js';
import { isFragment } from './uri-syntax.js';

export const DATA_INTEGRITY_PROOF_TYPE = 'DataIntegrityProof' as const;
export const EDDSA_JCS_2022_CRYPTOSUITE = 'eddsa-jcs-2022' as const;
export const DATA_INTEGRITY_V2_CONTEXT = 'https://w3id.org/security/data-integrity/v2' as const;
export const ED25519_SIGNATURE_LENGTH = 64;
export const MAX_PROOF_VALUE_BASE58 = 100;

export type Sha256Bytes = (bytes: Uint8Array) => Promise<Uint8Array>;

export interface EddsaJcs2022ProofRefusal {
  readonly code: RefusalCode;
  readonly reason: string;
}

export interface EddsaJcs2022PreparedVerification {
  readonly data: Uint8Array;
  readonly signature: Uint8Array;
}

export const webCryptoSha256Bytes: Sha256Bytes = async (bytes: Uint8Array): Promise<Uint8Array> => {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', copy));
};

const SHA256_PREFIX = 'sha256:';
const HEX_64 = /^[0-9a-f]{64}$/i;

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

export function isEddsaJcs2022Proof(proof: unknown): proof is Record<string, unknown> {
  return (
    isRecord(proof) &&
    proof['type'] === DATA_INTEGRITY_PROOF_TYPE &&
    proof['cryptosuite'] === EDDSA_JCS_2022_CRYPTOSUITE
  );
}

/** Whether `keyId` is `<issuer>#<fragment>` (or `#<fragment>` when `fragmentAlone`). */
export function namesIssuerKey(keyId: string, issuer: string, fragmentAlone: boolean): boolean {
  const prefix = fragmentAlone && keyId.startsWith('#') ? '#' : `${issuer}#`;
  if (!keyId.startsWith(prefix)) return false;
  const fragment = keyId.slice(prefix.length);
  return fragment.length > 0 && isFragment(fragment);
}

export function decodeEddsaJcs2022Signature(proofValue: unknown): Uint8Array | undefined {
  if (typeof proofValue !== 'string' || !proofValue.startsWith('z')) return undefined;
  try {
    const signature = base58Decode(proofValue.slice(1), MAX_PROOF_VALUE_BASE58);
    return signature.length === ED25519_SIGNATURE_LENGTH ? signature : undefined;
  } catch {
    return undefined;
  }
}

export function encodeEddsaJcs2022Signature(signature: Uint8Array): string {
  if (signature.length !== ED25519_SIGNATURE_LENGTH) {
    throw new Error(`Expected ${ED25519_SIGNATURE_LENGTH}-byte Ed25519 signature, got ${signature.length}`);
  }
  return `z${base58Encode(signature)}`;
}

export function copyContext(context: unknown): unknown {
  return Array.isArray(context) ? [...context] : context;
}

function contextsOf(value: unknown): unknown[] {
  return Array.isArray(value) ? value : value === undefined ? [] : [value];
}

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

function descriptorsWithout(object: Record<string, unknown>, excluded: string): PropertyDescriptorMap {
  const descriptors = Object.getOwnPropertyDescriptors(object);
  delete descriptors[excluded];
  return descriptors;
}

export function buildEddsaJcs2022ProofConfig(params: {
  readonly verificationMethod: string;
  readonly proofPurpose: string;
  readonly created?: string;
  readonly expires?: string;
  readonly context?: unknown;
}): {
  type: typeof DATA_INTEGRITY_PROOF_TYPE;
  cryptosuite: typeof EDDSA_JCS_2022_CRYPTOSUITE;
  created: string;
  verificationMethod: string;
  proofPurpose: string;
  expires?: string;
  '@context'?: unknown;
} {
  return {
    type: DATA_INTEGRITY_PROOF_TYPE,
    cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE,
    created: params.created ?? new Date().toISOString(),
    verificationMethod: params.verificationMethod,
    proofPurpose: params.proofPurpose,
    ...(params.expires === undefined ? {} : { expires: params.expires }),
    ...(params.context === undefined ? {} : { '@context': copyContext(params.context) }),
  };
}

export async function jcsSha256(
  value: Record<string, unknown>,
  sha256: Sha256Bytes = webCryptoSha256Bytes,
  canonical?: CanonicalJsonOptions,
): Promise<Uint8Array> {
  return sha256(canonicalizeJsonBytes(value, canonical));
}

export function concatEddsaJcs2022Hashes(
  configurationHash: Uint8Array,
  documentHash: Uint8Array,
): Uint8Array {
  const data = new Uint8Array(configurationHash.length + documentHash.length);
  data.set(configurationHash, 0);
  data.set(documentHash, configurationHash.length);
  return data;
}

function alignInputs(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
): { readonly unsecured: Record<string, unknown>; readonly config: Record<string, unknown> } {
  const documentMembers = descriptorsWithout(document, 'proof');
  const config: Record<string, unknown> = Object.defineProperties({}, descriptorsWithout(proof, 'proofValue'));
  if (Object.hasOwn(config, '@context') && config['@context'] !== undefined) {
    documentMembers['@context'] = {
      value: config['@context'],
      enumerable: true,
      configurable: true,
      writable: true,
    };
  }
  return { unsecured: Object.defineProperties({}, documentMembers), config };
}

/** Split `document`/`proof` into `{ unsecured, config }` with vc-di-eddsa §3.3.2 step 4 `@context` alignment. */
export function splitEddsaJcs2022Inputs(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  canonical?: CanonicalJsonOptions,
): { readonly unsecured: Record<string, unknown>; readonly config: Record<string, unknown> } | undefined {
  if (
    Object.hasOwn(proof, '@context') &&
    proof['@context'] !== undefined &&
    !proofContextStartsDocumentContext(document['@context'], proof['@context'], canonical)
  ) {
    return undefined;
  }
  return alignInputs(document, proof);
}

async function hashSplitInputs(
  split: { readonly unsecured: Record<string, unknown>; readonly config: Record<string, unknown> },
  sha256: Sha256Bytes,
  canonical?: CanonicalJsonOptions,
): Promise<Uint8Array> {
  const [configurationHash, documentHash] = await Promise.all([
    jcsSha256(split.config, sha256, canonical),
    jcsSha256(split.unsecured, sha256, canonical),
  ]);
  return concatEddsaJcs2022Hashes(configurationHash, documentHash);
}

/** Compute `SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsecuredDoc))` per vc-di-eddsa §3.3.2. */
export async function eddsaJcs2022HashData(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  options: {
    readonly canonical?: CanonicalJsonOptions;
    readonly sha256?: Sha256Bytes;
  } = {},
): Promise<Uint8Array | undefined> {
  const split = splitEddsaJcs2022Inputs(document, proof, options.canonical);
  if (split === undefined) return undefined;
  return hashSplitInputs(split, options.sha256 ?? webCryptoSha256Bytes, options.canonical);
}

interface EddsaJcs2022InspectionOptions {
  readonly canonical?: CanonicalJsonOptions;
  readonly nowMs?: number;
  /** §6.2 delegation digests cover the presented document, including its entire context. */
  readonly requireExactContext?: boolean;
}

function inspectEddsaJcs2022Proof(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  issuerDid?: string,
  options: EddsaJcs2022InspectionOptions = {},
): { readonly signature: Uint8Array } | EddsaJcs2022ProofRefusal {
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
  const vm = proof['verificationMethod'];
  if (issuerDid !== undefined && (typeof vm !== 'string' || !namesIssuerKey(vm, issuerDid, true))) {
    return {
      code: 'key_not_authorized',
      reason: `Proof verificationMethod ${describeValue(vm)} is not a key of the issuer ${describeValue(issuerDid)}`,
    };
  }
  const signature = decodeEddsaJcs2022Signature(proof['proofValue']);
  if (signature === undefined) {
    return {
      code: 'invalid_proof',
      reason: 'Proof proofValue is not a base58btc multibase Ed25519 signature',
    };
  }
  if (proof['created'] !== undefined && parseXsdDateTimeStamp(proof['created']) === undefined) {
    return {
      code: 'invalid_proof',
      reason: `Proof created ${describeValue(proof['created'])} is not an xsd:dateTimeStamp`,
    };
  }
  if (proof['expires'] !== undefined) {
    const expiresAt = parseXsdDateTimeStamp(proof['expires']);
    if (expiresAt === undefined) {
      return {
        code: 'delegation_malformed',
        reason: `Proof expires ${describeValue(proof['expires'])} is not an xsd:dateTimeStamp`,
      };
    }
    if (expiresAt < (options.nowMs ?? Date.now())) {
      return { code: 'delegation_expired', reason: 'Delegation credential proof expired' };
    }
  }
  if (Object.hasOwn(proof, '@context') && proof['@context'] !== undefined) {
    try {
      if (options.requireExactContext) {
        if (canonicalizeJson(document['@context'], options.canonical) !== canonicalizeJson(proof['@context'], options.canonical)) {
          return { code: 'invalid_proof', reason: "The proof's @context does not match the delegation credential's entire @context" };
        }
      } else if (!proofContextStartsDocumentContext(document['@context'], proof['@context'], options.canonical)) {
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
  return { signature };
}

/** Key-free pre-resolution refusal for an embedded `eddsa-jcs-2022` proof, or `undefined` if valid. */
export function eddsaJcs2022EmbeddedProofRefusal(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  issuerDid?: string,
  options: EddsaJcs2022InspectionOptions = {},
): EddsaJcs2022ProofRefusal | undefined {
  const checked = inspectEddsaJcs2022Proof(document, proof, issuerDid, options);
  return 'code' in checked ? checked : undefined;
}

/** Validate key-free invariants, decode the signature, and compute the 64-byte verification input. */
export async function prepareEddsaJcs2022Verification(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  options: EddsaJcs2022InspectionOptions & {
    readonly issuerDid?: string;
    readonly sha256?: Sha256Bytes;
  } = {},
): Promise<EddsaJcs2022PreparedVerification | EddsaJcs2022ProofRefusal> {
  const checked = inspectEddsaJcs2022Proof(document, proof, options.issuerDid, options);
  if ('code' in checked) return checked;

  try {
    const data = await hashSplitInputs(
      alignInputs(document, proof),
      options.sha256 ?? webCryptoSha256Bytes,
      options.canonical,
    );
    return { data, signature: checked.signature };
  } catch (error) {
    if (error instanceof CanonicalJsonError) {
      return { code: 'invalid_proof', reason: `Unreadable credential content: ${error.message}` };
    }
    throw error;
  }
}
