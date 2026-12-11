/**
 * The check of a delegation credential's embedded signature: an Ed25519 signature
 * carried in `proof.proofValue` — supporting both W3C Data Integrity `eddsa-jcs-2022`
 * (`DataIntegrityProof` with `cryptosuite: "eddsa-jcs-2022"`) and the legacy
 * `Ed25519Signature2020` construction (SPEC.md §6.2).
 *
 * For legacy credentials, the signature is checked over the credential's signed form
 * (SPEC.md §7.8) so what verified and what is digested are one thing. For `eddsa-jcs-2022`
 * credentials, the signature is checked per W3C vc-di-eddsa §3.3.2 over
 * `SHA-256(JCS(proofConfig)) || SHA-256(JCS(unsecuredCredential))` with multibase
 * `z`+base58btc `proofValue`, covering both the credential and its proof metadata.
 *
 * Pure: no transport, no framework, no key material.
 */

import type { CryptoProvider } from '../providers/base.js';
import type { RefusalCode } from '../refusal-codes.js';
import {
  isSupportedCredentialProof,
  readCredentialProofValue,
  type DelegationCredential,
} from '../types/protocol.js';
import { bytesToBase64 } from '../utils/base64.js';
import { CanonicalJsonError } from '../utils/canonical-json.js';
import { ed25519KeyBytes, isSmallOrderEd25519Key } from '../utils/ed25519-public-key.js';
import {
  decodeEddsaJcs2022Signature,
  eddsaJcs2022EmbeddedProofRefusal,
  eddsaJcs2022HashData,
  sha256BytesFromProvider,
} from '../utils/eddsa-jcs-2022.js';
import { issuerOf } from '../utils/guards.js';
import { coded } from '../utils/refusal.js';
import {
  CredentialContentError,
  NoSignedFormError,
  signedCredential,
  signingInput,
  type SignedCredential,
} from './signed-form.js';
import type { SignatureVerificationFunction } from './vc-verifier.types.js';

/** What a legacy credential's signature is checked over, or why it cannot be. */
function signedOrReason(vc: DelegationCredential): { signed: SignedCredential; data: Uint8Array } | { reason: string } {
  try {
    const signed = signedCredential(vc);
    return { signed, data: signingInput(signed) };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // Only a refusal of the signature string is about the proofValue. What the
    // credential holds, and anything else that fails to read it, is about
    // its content.
    if (!(error instanceof NoSignedFormError) || error instanceof CredentialContentError) {
      return { reason: `Unreadable credential content: ${message}` };
    }
    return {
      reason: readCredentialProofValue(vc.proof as Record<string, unknown>)
        ? `Unreadable proofValue: ${message}`
        : 'Missing proofValue in proof',
    };
  }
}

/** Extract the base64-encoded 32-byte Ed25519 public key from `publicKeyJwk`, or return a refusal. */
function readEd25519PublicKey(
  publicKeyJwk: unknown,
): { publicKey: string } | { valid: false; reason: string; code: RefusalCode; transient?: boolean } {
  const jwk = (publicKeyJwk ?? {}) as { x?: unknown };
  if (!jwk.x) return { valid: false, reason: 'No x field in publicKeyJwk', code: 'did_invalid' };
  try {
    const keyBytes = ed25519KeyBytes(jwk);
    if (isSmallOrderEd25519Key(keyBytes)) {
      return { valid: false, reason: 'Verification method key is a small-order Ed25519 point', ...coded('did_invalid') };
    }
    return { publicKey: bytesToBase64(keyBytes) };
  } catch (error) {
    return { valid: false, reason: `Unreadable x in publicKeyJwk: ${(error as Error).message}`, code: 'did_invalid' };
  }
}

/**
 * The `signatureVerifier` of a `DelegationCredentialVerifier` for embedded
 * Ed25519 proofs, checking with `crypto`. Supports both W3C Data Integrity
 * `eddsa-jcs-2022` proofs and legacy `Ed25519Signature2020` proofs.
 *
 * A credential refused for what it carries is told why: it has no proof, an
 * unsupported suite, no `proofValue` in it or one that is no signature; what
 * its issuer signed has no canonical form or nests too deep; or the key has no
 * `x`, or one that is not a usable Ed25519 key as SPEC.md §7.4 reads one, which
 * is refused as `did_invalid`.
 */
export function embeddedSignatureVerifier(
  crypto: Pick<CryptoProvider, 'verify'> & Partial<Pick<CryptoProvider, 'hash'>>,
): SignatureVerificationFunction {
  const sha256 = sha256BytesFromProvider(crypto);

  return async (vc: DelegationCredential, publicKeyJwk: unknown) => {
    if (!vc.proof) return { valid: false, reason: 'Missing proof' };

    const suiteCheck = isSupportedCredentialProof(vc.proof);
    if (!suiteCheck.supported) {
      return { valid: false, reason: suiteCheck.reason, ...coded('invalid_proof') };
    }

    if (suiteCheck.suite === 'eddsa-jcs-2022') {
      const doc = vc as unknown as Record<string, unknown>;
      const proof = vc.proof as Record<string, unknown>;
      const preflight = eddsaJcs2022EmbeddedProofRefusal(doc, proof, issuerOf(vc.issuer));
      if (preflight !== undefined) {
        return { valid: false, reason: preflight.reason, ...coded(preflight.code) };
      }
      const signature = decodeEddsaJcs2022Signature(proof['proofValue']);
      if (signature === undefined) {
        return { valid: false, reason: 'Proof proofValue is not a base58btc multibase Ed25519 signature', ...coded('invalid_proof') };
      }

      let data: Uint8Array | undefined;
      try {
        data = await eddsaJcs2022HashData(doc, proof, { sha256 });
      } catch (error) {
        if (error instanceof CanonicalJsonError) {
          return { valid: false, reason: `Unreadable credential content: ${error.message}`, ...coded('invalid_proof') };
        }
        throw error;
      }
      if (data === undefined) {
        return { valid: false, reason: "The proof's @context is not the start of the document's @context", ...coded('invalid_proof') };
      }

      const key = readEd25519PublicKey(publicKeyJwk);
      if ('valid' in key) return key;

      const valid = (await crypto.verify(data, signature, key.publicKey)) === true;
      return { valid, reason: valid ? undefined : 'Signature verification failed' };
    }

    const read = signedOrReason(vc);
    if ('reason' in read) return { valid: false, reason: read.reason };

    const key = readEd25519PublicKey(publicKeyJwk);
    if ('valid' in key) return key;

    // The crypto provider is the host's: the signature holds only on the literal `true`.
    const valid = (await crypto.verify(read.data, read.signed.signature, key.publicKey)) === true;
    return { valid, reason: valid ? undefined : 'Signature verification failed' };
  };
}
