/**
 * The warning `verifyCard` gives, once per process, when it was given an `attestationVerifier` and
 * no requirement, and so left an attestation of a kind this version defines unchecked
 * (SPEC-ENTITY-CARD §4.1.2). A verifier is asked only about an attestation a requirement of
 * `requireAttestations` names, so one given with no requirement is never asked, and nothing else
 * tells a host that expects it to check every attestation, and to refuse the Card for one that
 * does not verify.
 */

import { warnOncePerProcess } from '../utils/warn-once.js';
import type { AttestationRequirement } from './attestation-requirements.js';
import type { CardAttestationResult } from './verify.js';

/** Where every copy of this package records the warning for this process. */
const UNASKED_ATTESTATION_VERIFIER_WARNED = Symbol.for('@kya-os/mcp/unasked-attestation-verifier-warned');

const UNASKED_ATTESTATION_VERIFIER_WARNING =
  "[kya-os] verifyCard was given an attestationVerifier and no requireAttestations, so it did not ask the verifier about the Card's attestations: " +
  'an attestation is checked, and can refuse the Card, only where a requirement names its kind. ' +
  'Set VerifyCardDeps.requireAttestations to the kinds, parties and issuers you require, or pass no attestationVerifier where you require none. ' +
  'See UPGRADING.md, "Attestations are checked against their own credential, and refuse the Card only where required".';

/**
 * Warn, in fixed words, when a call of `verifyCard` that was given `verifier` and `requirements`
 * reports `attestations`: `verifier` is a function, `requirements` is absent or empty, and one of
 * `attestations` is of a kind this version defines and was not checked. A call with a requirement,
 * or with no verifier, and a Card that carries no attestation of a known kind, warn of nothing, so
 * a host that requires attestations for some of its calls is warned only for a Card that carries
 * one it did not ask about.
 */
export function warnOfUnaskedAttestationVerifier(
  verifier: unknown,
  requirements: readonly AttestationRequirement[] | undefined,
  attestations: readonly CardAttestationResult[],
): void {
  if (typeof verifier !== 'function' || (requirements !== undefined && requirements.length > 0)) return;
  if (!attestations.some((attestation) => attestation.checked === false && attestation.recognized !== false)) return;
  warnOncePerProcess(UNASKED_ATTESTATION_VERIFIER_WARNED, UNASKED_ATTESTATION_VERIFIER_WARNING);
}
