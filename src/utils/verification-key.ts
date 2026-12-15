/**
 * The key a signature is verified under, and what a failed check says: the one rule every token
 * verifier of this package holds the keys it is handed to, and the one reading of what the JOSE
 * library throws.
 *
 * A key a lookup answers with is first held to what any key that verifies has to be: some
 * signature algorithm takes it, by its type, its curve and the algorithm it names; it names no
 * other use than the verifier's and no operations that leave out verifying; it is the public half
 * only; and it imports. A key that fails any of these cannot tell a forged token from a genuine
 * one. Only then is it held to the token: a usable key of another type, curve or named algorithm
 * than the token's `alg` takes did not sign it, which is the token's fault.
 *
 * Whose fault a key that fails the first test is depends on who chose it ({@link keyChosenBy}): the
 * token's, when the token named it by its `kid`, since a forger names whatever key of a set it
 * likes; the source of keys', when the token named none and the source chose it.
 */

import { errors, importJWK, type JWK } from 'jose';
import type { RefusalCode } from '../refusal-codes.js';
import { isRecord, isStringList } from './guards.js';

/** The key type, and for a curve the curves, each signature algorithm verifies with. */
const KEY_TYPES: Readonly<Record<string, { kty: string; crv?: readonly string[] }>> = {
  RS256: { kty: 'RSA' },
  RS384: { kty: 'RSA' },
  RS512: { kty: 'RSA' },
  PS256: { kty: 'RSA' },
  PS384: { kty: 'RSA' },
  PS512: { kty: 'RSA' },
  ES256: { kty: 'EC', crv: ['P-256'] },
  ES384: { kty: 'EC', crv: ['P-384'] },
  ES512: { kty: 'EC', crv: ['P-521'] },
  EdDSA: { kty: 'OKP', crv: ['Ed25519'] },
};
const ALGORITHMS = Object.keys(KEY_TYPES);
/** The members of a JWK that narrow what it may do: its use, its operations, its algorithm, and the private part a public key is without. */
const NARROWING: readonly string[] = ['use', 'key_ops', 'alg', 'd'];

/**
 * What a key lookup answered, read once: a copy of its members that are text, `true` or `false`,
 * or lists of text, which is every member a JWK has, and `undefined` when it is no object at all.
 * Every check and the import read the copy, so an answer that says one thing when it is checked
 * and another when it is imported is held to what it said first. A copy with no key type is no key
 * {@link verificationKey} verifies with.
 *
 * A member that narrows what a key may do, left out, would let it do more. So one of those given as
 * anything else, a number, an object, nothing, or a list with something other than text or a hole
 * in it, lets the copy do nothing: its `key_ops` is empty.
 *
 * @throws whatever reading a member throws: the lookup that answered with it has failed.
 */
export function jwkOf(answer: unknown): JWK | undefined {
  if (!isRecord(answer)) return undefined;
  const copy: Record<string, unknown> = {};
  let unfit = false;
  for (const name of Object.keys(answer)) {
    // No JWK member is named so, and assigning one would set the copy's prototype.
    if (name === '__proto__') continue;
    const value: unknown = answer[name];
    if (typeof value === 'string' || typeof value === 'boolean') copy[name] = value;
    else if (isStringList(value)) copy[name] = [...value];
    else if (NARROWING.includes(name)) unfit = true;
  }
  if (unfit) copy.key_ops = [];
  return copy as JWK;
}

/** Whether `alg` takes `jwk` by its type, its curve and the algorithm it names, if it names one. */
function takes(alg: string, jwk: JWK): boolean {
  const type = Object.hasOwn(KEY_TYPES, alg) ? KEY_TYPES[alg] : undefined;
  if (type === undefined || jwk.kty !== type.kty) return false;
  if (type.crv !== undefined && !type.crv.includes(jwk.crv as string)) return false;
  return jwk.alg === undefined || jwk.alg === alg;
}

/**
 * The algorithm a usable `jwk` is held to by itself, whatever token it is asked about: `alg` when
 * `alg` takes it, or else the first algorithm that does. `undefined` when the key says something no
 * key that verifies does: no algorithm takes it, it names another use than `use`, its `key_ops`
 * leave out verifying, or it carries a private part.
 */
function ownAlgorithm(jwk: JWK, alg: string, use: string): string | undefined {
  if (jwk.use !== undefined && jwk.use !== use) return undefined;
  if (jwk.key_ops !== undefined && !(isStringList(jwk.key_ops) && jwk.key_ops.includes('verify'))) return undefined;
  if (jwk.d !== undefined) return undefined;
  return takes(alg, jwk) ? alg : ALGORITHMS.find((other) => takes(other, jwk));
}

/**
 * Whether `jwk` says it is a public key that verifies a signature of `alg` for `use`: it is one
 * {@link verificationKey} would import for `alg`, if it imports.
 */
export function isKeyFor(jwk: JWK, alg: string, use: string): boolean {
  return ownAlgorithm(jwk, alg, use) === alg;
}

/**
 * Why a key verifies no signature of a token, when it does not:
 *
 * - `key`: the key is at fault itself, whatever the token: no algorithm takes it, it names another
 *   use, its `key_ops` leave out verifying, it carries a private part, or it does not import as a
 *   public key. Whose fault that is, {@link keyChosenBy} says.
 * - `algorithm`: a usable key, of a type, a curve or a named algorithm the token's `alg` does not
 *   take. The token's fault: it was not signed under this key.
 */
export type KeyMisfit = 'key' | 'algorithm';

/**
 * The key `jwk` verifies a signature of `alg` with, for `use`, or why there is none. The key is
 * held to itself first and to the token second: a key of another algorithm is imported, as one of
 * its own, all the same, so a key at fault is told from a usable one the token was not signed
 * under. Never rejects.
 */
export async function verificationKey(jwk: JWK, alg: string, use: string): Promise<CryptoKey | KeyMisfit> {
  const own = ownAlgorithm(jwk, alg, use);
  if (own === undefined) return 'key';
  try {
    const key = await importJWK(jwk, own);
    if (key instanceof Uint8Array || key.type !== 'public') return 'key';
    return own === alg ? key : 'algorithm';
  } catch {
    return 'key';
  }
}

/**
 * What verifying a JWS under a key from {@link verificationKey} threw, read the one way every
 * verifier reads it. The claims are checked only once the signature has held.
 *
 * - `expired`: its `exp` has passed, by more than the clock tolerance.
 * - `not-yet-valid`: its `nbf` is still to come, by more than the clock tolerance.
 * - `audience`: its `aud` does not name the verifier's audience, or it names none.
 * - `malformed`: another claim is not what it has to be, or a required one is missing; its header
 *   says its payload is unencoded, so the token is no JWT; or it is no JWS a verifier reads: a
 *   critical header it does not know or that is not there, or a part that is not what it has to be.
 * - `signature`: the key is usable, and the signature does not verify under it.
 * - `key`: anything else, the key that imported and still cannot verify for the algorithm (an RSA
 *   key too short for it, say) among it, and a thrown value that throws again when asked what it
 *   is. The key is at fault, as {@link KeyMisfit} `key` says.
 */
export type VerificationFailure = 'expired' | 'not-yet-valid' | 'audience' | 'malformed' | 'signature' | 'key';

/**
 * The refusal code of each {@link VerificationFailure}, for a workload token whose window,
 * audience, claims and signature are its own to answer for, as SPEC-WORKLOAD.md §3 codes them.
 * `key` is the code of a key the trust bundle chose, whose bundle is at fault and may serve a usable
 * one later; a verifier whose token chose the key ({@link keyChosenBy}) codes it as the token's own
 * fault instead.
 */
export const VERIFICATION_FAILURE_CODES: Readonly<Record<VerificationFailure, RefusalCode>> = {
  expired: 'workload_expired',
  'not-yet-valid': 'workload_not_yet_valid',
  audience: 'audience_mismatch',
  malformed: 'workload_malformed',
  signature: 'invalid_proof',
  key: 'bundle_unavailable',
};

/** Read what verifying a JWS threw, as {@link VerificationFailure} says. Never throws. */
export function verificationFailure(error: unknown): VerificationFailure {
  try {
    if (error instanceof errors.JWTExpired) return 'expired';
    if (error instanceof errors.JWTClaimValidationFailed) {
      if (error.claim === 'aud') return 'audience';
      return error.claim === 'nbf' && error.reason === 'check_failed' ? 'not-yet-valid' : 'malformed';
    }
    if (error instanceof errors.JWTInvalid) return 'malformed';
    if (error instanceof errors.JWSSignatureVerificationFailed) return 'signature';
    if (error instanceof errors.JWSInvalid || error instanceof errors.JOSENotSupported) return 'malformed';
  } catch {
    // What was thrown cannot be asked what it is: it is not a refusal jose explains.
  }
  return 'key';
}

/**
 * Who chose the key a token was checked under, and so whose fault it is when that key is at fault
 * itself ({@link KeyMisfit} `key`, or {@link VerificationFailure} `key`): the token, when it named
 * the key by its `kid`, and the source of keys, when it named none. A source's key set may hold
 * keys for other uses, or a key it serves wrongly: a forger names one of them, so a key the token
 * named that cannot verify is refused with the token, and never taken for an outage of the source.
 */
export function keyChosenBy(kid: string | undefined): 'token' | 'source' {
  return kid === undefined ? 'source' : 'token';
}
