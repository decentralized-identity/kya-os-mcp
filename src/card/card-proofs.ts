/**
 * Which proofs of a Card credential SPEC-ENTITY-CARD.md §4.1.2 reads. Internal to the card module,
 * and not exported from the package.
 */

import { isRecord } from '../utils/guards.js';

/**
 * The proofs of a Card credential as an object that rule 5(a) reads: each `DataIntegrityProof` of
 * the `eddsa-jcs-2022` cryptosuite its `proof` states, as one object or as a member of a proof
 * set, an array of objects. A proof of another type or cryptosuite is not read, as VC Data
 * Integrity 1.0 §4.5 lets a verifier verify a subset of a proof set, so an issuer may add one, such
 * as a post-quantum suite's, beside its `eddsa-jcs-2022` proof and this version still reads the
 * credential. `undefined` when `proof` is neither an object nor an array of objects.
 */
export function cardProofsRead(proof: unknown): Record<string, unknown>[] | undefined {
  const stated: unknown[] = Array.isArray(proof) ? proof : [proof];
  if (!stated.every(isRecord)) return undefined;
  return stated.filter((member) => member.type === 'DataIntegrityProof' && member.cryptosuite === 'eddsa-jcs-2022');
}
