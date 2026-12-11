/**
 * Opt-in W3C Data Integrity `eddsa-jcs-2022` signing helper for `DelegationCredentialIssuer`
 * and `StatusList2021Manager` (`VCSigningFunction`).
 *
 * Signs the dual-hash input specified by W3C vc-di-eddsa §3.3.1:
 * `SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsignedCredential))`, covering both the
 * credential and its proof metadata (`type`, `cryptosuite`, `created`, `verificationMethod`,
 * `proofPurpose`, optional `expires`, and the document's `@context`), encoding `proofValue`
 * as multibase `z`+base58btc.
 *
 * Pure: accepts either a `CryptoProvider` + private key or a raw-byte `signRaw` callback
 * (KMS, HSM, or non-extractable WebCrypto key).
 */

import type { CryptoProvider } from '../providers/base.js';
import type { Proof } from '../types/protocol.js';
import {
  concatEddsaJcs2022Hashes,
  copyContext,
  DATA_INTEGRITY_PROOF_TYPE,
  EDDSA_JCS_2022_CRYPTOSUITE,
  encodeEddsaJcs2022Signature,
  isValidXsdDateTimeStamp,
  jcsSha256,
  sha256BytesFromProvider,
} from '../utils/eddsa-jcs-2022.js';
import { isRecord } from '../utils/guards.js';
import { DATE_TIME_FORM, parseDateTime } from '../utils/rfc3339.js';
import type { VCSigningFunction } from './vc-issuer.js';
import { ASSERTION_METHOD } from './verification-relationship.js';

const encoder = new TextEncoder();

/** Signer input accepted by {@link createEddsaJcs2022SigningFunction}. */
export type EddsaJcs2022SignerInput =
  | {
      readonly crypto: Pick<CryptoProvider, 'sign'> & Partial<Pick<CryptoProvider, 'hash'>>;
      readonly privateKey: string;
    }
  | {
      /** Sign the 64-byte `eddsa-jcs-2022` hash data and return the 64-byte Ed25519 signature. */
      readonly signRaw: (data: Uint8Array) => Promise<Uint8Array>;
      /** Optional SHA-256 digest function returning `"sha256:<hex>"`; defaults to WebCrypto. */
      readonly hash?: (data: Uint8Array) => Promise<string>;
    };

/** Options for {@link createEddsaJcs2022SigningFunction}. */
export interface EddsaJcs2022SigningFunctionOptions {
  /** Proof purpose stated in the signed proof configuration (default: `"assertionMethod"`). */
  readonly proofPurpose?: string;
  /** Override `proof.created` (RFC 3339 date-time with UTC offset and upper-case `T`/`Z`). */
  readonly created?: string;
  /** Optional `proof.expires` (RFC 3339 date-time with UTC offset). */
  readonly expires?: string;
}

/**
 * Build a {@link VCSigningFunction} that emits W3C Data Integrity `eddsa-jcs-2022` proofs
 * (`DataIntegrityProof` with `cryptosuite: "eddsa-jcs-2022"` and multibase `z`+base58btc
 * `proofValue`). Compatible with both `DelegationCredentialIssuer` and `StatusList2021Manager`.
 *
 * Throws if `options.created` is not a valid `xsd:dateTimeStamp`, `options.expires` is not an
 * RFC 3339 date-time with a time zone, `kid` does not name a verification method of `issuerDid`,
 * or the signer does not return a 64-byte Ed25519 signature.
 */
export function createEddsaJcs2022SigningFunction(
  signer: EddsaJcs2022SignerInput,
  options: EddsaJcs2022SigningFunctionOptions = {},
): VCSigningFunction {
  if (options.created !== undefined && !isValidXsdDateTimeStamp(options.created)) {
    throw new TypeError(`eddsa-jcs-2022 created must be ${DATE_TIME_FORM} with upper-case T and Z`);
  }
  if (options.expires !== undefined && parseDateTime(options.expires) === undefined) {
    throw new TypeError(`eddsa-jcs-2022 expires must be ${DATE_TIME_FORM}`);
  }

  const proofPurpose = options.proofPurpose ?? ASSERTION_METHOD;
  const sha256 = sha256BytesFromProvider('crypto' in signer ? signer.crypto : { hash: signer.hash });
  const signBytes = (data: Uint8Array): Promise<Uint8Array> =>
    'crypto' in signer ? signer.crypto.sign(data, signer.privateKey) : signer.signRaw(data);

  return async (canonicalVC: string, issuerDid: string, kid: string): Promise<Proof> => {
    const validKid =
      typeof kid === 'string' &&
      (kid.startsWith('#')
        ? kid.length > 1
        : kid.startsWith(`${issuerDid}#`) && kid.length > issuerDid.length + 1);
    if (!validKid) {
      throw new Error(`signer key ${String(kid)} is not a verification method of issuer ${String(issuerDid)}`);
    }

    const parsed: unknown = JSON.parse(canonicalVC);
    const context = isRecord(parsed) ? parsed['@context'] : undefined;

    const proofConfig: Record<string, unknown> = {
      type: DATA_INTEGRITY_PROOF_TYPE,
      cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE,
      created: options.created ?? new Date().toISOString(),
      verificationMethod: kid,
      proofPurpose,
      ...(options.expires === undefined ? {} : { expires: options.expires }),
      ...(context === undefined ? {} : { '@context': copyContext(context) }),
    };

    const [configurationHash, documentHash] = await Promise.all([
      jcsSha256(proofConfig, sha256),
      sha256(encoder.encode(canonicalVC)),
    ]);
    const signature = await signBytes(concatEddsaJcs2022Hashes(configurationHash, documentHash));
    const proofValue = encodeEddsaJcs2022Signature(signature);

    return {
      ...proofConfig,
      proofValue,
    } as Proof;
  };
}
