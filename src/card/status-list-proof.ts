/**
 * KYA-OS Entity Card — status-list PROOF check (W3C Data Integrity, `eddsa-jcs-2022`).
 *
 * W3C Bitstring Status List v1.0 has a verifier check every proof on the status-list credential
 * before it reads a bit: the list is what says a credential is revoked, so a list nobody verified
 * lets whoever serves it clear a revocation. {@link createRevocationChecker} takes that check as
 * its `verifyStatusList` seam, the way the rest of the card layer takes credential proofs, and
 * {@link createStatusListProofVerifier} is a ready implementation for lists signed with
 * `DataIntegrityProof` / `eddsa-jcs-2022` by an Ed25519 key in the list issuer's DID document.
 *
 * The cryptosuite itself is in ./data-integrity; a status list is an assertion by its issuer, so
 * the proof purpose is `assertionMethod`, and the issuer's DID document must list the key under
 * `assertionMethod`. Every failure returns `false`, as on 1.22.0. The revocation checker asks the
 * same verifier for the code of why (`./coded-proof-verifier`), so a list whose issuer's DID
 * document cannot be read is refused there as `did_unavailable` or `deadline_exceeded`, an outage,
 * and never as a verdict on its proof.
 */

import type { DIDResolver } from '../delegation/vc-verifier.types.js';
import { ASSERTION_METHOD } from '../delegation/verification-relationship.js';
import { booleanProofVerifier } from './coded-proof-verifier.js';
import { checkEddsaJcs2022Proof, signEddsaJcs2022, type EddsaJcs2022Proof } from './data-integrity.js';
import { DeadlineExceededError, dependencyTimeout } from '../utils/deadline.js';
import { RefusalError, type Checked } from '../utils/refusal.js';
import type { ProofSigner } from './proof/types.js';

/**
 * Checks a fetched status-list credential's proof. Resolves `true` only when the proof verifies
 * under a key the list's `issuer` lists under `assertionMethod`, since the revocation checker
 * decides by that `issuer` whom the list speaks for; `false` or a throw rejects the list, and the
 * revocation checker then fails closed.
 */
export type StatusListProofVerifier = (credential: Record<string, unknown>) => boolean | Promise<boolean>;

/** Dependencies for {@link createStatusListProofVerifier}. */
export interface StatusListProofVerifierDeps {
  /** Resolves the list issuer's DID document, e.g. `createDidWebResolver` or `createDidKeyResolver`. */
  didResolver: DIDResolver;
  /**
   * How long, in milliseconds, the DID resolver may take to answer: a number greater than 0 and at most
   * 2,147,483,647. Default 5,000. Any other value throws a `TypeError` naming the option.
   */
  dependencyTimeoutMs?: number;
}

/**
 * Build a {@link StatusListProofVerifier} for `DataIntegrityProof` / `eddsa-jcs-2022` status lists.
 * Pass it to {@link createRevocationChecker} as `verifyStatusList`. It resolves `false` on every
 * failure, an issuer DID document that could not be read or was not read in time included; the
 * checker it is passed to, as it is, codes such an outage as one.
 *
 * It reads the signer's key as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads a credential's, since
 * Appendix D.6 holds a status list's signer to the same rule: from the first of `publicKeyJwk`,
 * `publicKeyMultibase` and `publicKeyBase58` its method states, a `publicKeyMultibase` as a
 * Multikey with its header. The checker it is passed to refuses a list whose proof names a key
 * that is not a usable Ed25519 key as `did_invalid`, as Appendix D.6 codes it, and not as a list
 * whose proof does not verify.
 */
export function createStatusListProofVerifier(deps: StatusListProofVerifierDeps): StatusListProofVerifier {
  const timeoutMs = dependencyTimeout(deps.dependencyTimeoutMs);
  return booleanProofVerifier(async (credential) => {
    let checked: Checked;
    try {
      checked = await checkEddsaJcs2022Proof(credential, deps.didResolver, ASSERTION_METHOD, timeoutMs, { statedKeys: true });
    } catch (error) {
      // A DID document that could not be read is coded by why, as verifyEddsaJcs2022Proof codes it.
      if (error instanceof RefusalError || error instanceof DeadlineExceededError) throw error;
      return false;
    }
    if (!checked.valid && checked.code === 'did_invalid') {
      throw new RefusalError('did_invalid', checked.reason ?? 'the status list\'s signer states no usable Ed25519 key');
    }
    return checked.valid;
  });
}

/**
 * Sign a status-list credential as its issuer, the publishing side of
 * {@link createStatusListProofVerifier}. `signer.kid` must be a verification method of the list's
 * `issuer` that its DID document lists under `assertionMethod`; any {@link ProofSigner} with
 * `signRaw` works.
 */
export function signStatusListCredential<T extends Record<string, unknown>>(
  credential: T,
  signer: ProofSigner,
  options: { created?: string } = {},
): Promise<T & { proof: EddsaJcs2022Proof }> {
  return signEddsaJcs2022(credential, signer, { proofPurpose: ASSERTION_METHOD, created: options.created });
}
