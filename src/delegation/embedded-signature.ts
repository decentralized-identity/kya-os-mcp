/**
 * Embedded Ed25519 signature verifier for delegation credentials, supporting
 * W3C Data Integrity `eddsa-jcs-2022` and legacy `Ed25519Signature2020` proofs.
 */

import type { CryptoProvider } from '../providers/base.js';
import type { RefusalCode } from '../refusal-codes.js';
import {
  isSupportedCredentialProof,
  readCredentialProofValue,
  type DelegationCredential,
} from '../types/protocol.js';
import { bytesToBase64 } from '../utils/base64.js';
import { ed25519KeyBytes, isSmallOrderEd25519Key } from '../utils/ed25519-public-key.js';
import {
  prepareEddsaJcs2022Verification,
  sha256BytesFromProvider,
} from '../utils/eddsa-jcs-2022.js';
import { issuerOf } from '../utils/guards.js';
import { coded } from '../utils/refusal.js';
import {
  CredentialContentError,
  NoSignedFormError,
  signedCredential,
  signingInput,
} from './signed-form.js';
import type { SignatureVerificationFunction } from './vc-verifier.types.js';

function readLegacyInput(
  vc: DelegationCredential,
): { readonly data: Uint8Array; readonly signature: Uint8Array } | { readonly reason: string } {
  try {
    const signed = signedCredential(vc);
    return { data: signingInput(signed), signature: signed.signature };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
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

function readEd25519PublicKey(
  publicKeyJwk: unknown,
): { readonly publicKey: string } | { valid: false; reason: string; code: RefusalCode; transient?: boolean } {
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

    let input: { readonly data: Uint8Array; readonly signature: Uint8Array };
    if (suiteCheck.suite === 'eddsa-jcs-2022') {
      const prepared = await prepareEddsaJcs2022Verification(
        vc as unknown as Record<string, unknown>,
        vc.proof as Record<string, unknown>,
        { issuerDid: issuerOf(vc.issuer), sha256, requireExactContext: true },
      );
      if ('code' in prepared) {
        return { valid: false, reason: prepared.reason, ...coded(prepared.code) };
      }
      input = prepared;
    } else {
      const legacy = readLegacyInput(vc);
      if ('reason' in legacy) return { valid: false, reason: legacy.reason };
      input = legacy;
    }

    const key = readEd25519PublicKey(publicKeyJwk);
    if ('valid' in key) return key;

    const valid = (await crypto.verify(input.data, input.signature, key.publicKey)) === true;
    return { valid, reason: valid ? undefined : 'Signature verification failed' };
  };
}
