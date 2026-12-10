/**
 * KYA-OS Entity Card: W3C Data Integrity `eddsa-jcs-2022` signing and verification, shared by the
 * status-list proof (./status-list-proof) and the delegation-hop proof (./delegation-proof).
 *
 * The construction is the cryptosuite's, step for step (W3C vc-di-eddsa §3.3): the proof states the
 * document's `@context` (§3.3.1 step 2), and the proof without `proofValue` and the document without
 * `proof` are each RFC 8785-canonicalized (../utils/canonical-json, which reads a member named
 * `toJSON` as data and refuses a value with no JSON form, such as an `undefined` member) and SHA-256
 * hashed; the signature is Ed25519 over the two hashes concatenated, `proofValue` is base58btc
 * multibase. A verifier puts `@context` in the configuration only when the proof states one, which
 * the document's must start with (§3.3.2 step 4), and during 1.x also accepts the shape 1.22.0 to
 * 1.25.0 issued ({@link verifiesAsLegacyProof}). The key is the issuer's verification method
 * `proof.verificationMethod` names, and that method must belong to the document's `issuer`, whose
 * DID document must list it under the verification relationship the proof purpose names
 * (../delegation/verification-relationship). A proof that does not verify returns `false`, or, from
 * {@link checkEddsaJcs2022Proof}, a refusal coded as the delegation verifier codes the same step; an
 * issuer DID document that cannot be read throws a coded refusal instead, as the delegation
 * verifier codes it, since that says nothing about the proof.
 */

import { resolveExplained, unresolvedIssuer, type ExplainedResolution } from '../delegation/did-resolution-failure.js';
import { logger } from '../logging/index.js';
import { DeadlineExceededError } from '../utils/deadline.js';
import { refusal, RefusalError, refusalCodeOf, type Checked } from '../utils/refusal.js';
import type { RefusalCode } from '../refusal-codes.js';
import { describeValue } from '../utils/describe-value.js';
import { isSmallOrderEd25519Key } from '../utils/ed25519-public-key.js';
import { loggedWords, WITHHELD_SUFFIX } from '../utils/thrown-words.js';
import { canonicalizeJson, canonicalizeJsonBytes, type CanonicalJsonOptions } from '../utils/canonical-json.js';
import { isRecord, issuerOf } from '../utils/guards.js';
import { DATE_TIME_FORM, parseDateTime } from '../utils/rfc3339.js';
import { isFragment } from '../utils/uri-syntax.js';
import { base58Decode, base58Encode } from '../utils/base58.js';
import { base64urlDecodeToBytes } from '../utils/base64.js';
import { verificationMethodJwk } from '../delegation/verification-method-key.js';
import { notADocumentOf } from '../delegation/verification-method-shape.js';
import { cardProofsRead } from './card-proofs.js';
import { statedEd25519Jwk } from './stated-key.js';
import type { DIDDocument, DIDResolver } from '../delegation/vc-verifier.types.js';
import {
  proofPurposeMismatch,
  retrieveVerificationMethod,
  type VerificationRelationship,
} from '../delegation/verification-relationship.js';
import { ed25519VerifyRaw, sha256, type RawSigningJwk } from './proof/canonical.js';
import type { ProofSigner } from './proof/types.js';

const ED25519_SIGNATURE_LENGTH = 64;
/** A 64-byte signature is at most 88 base58 characters; bound the decode before it runs. */
const MAX_PROOF_VALUE_BASE58 = 100;

/**
 * Verify a document's single `DataIntegrityProof` / `eddsa-jcs-2022` proof made for `proofPurpose`
 * by an Ed25519 key the issuer's DID document lists under the `proofPurpose` verification
 * relationship. Resolves `true` only when every check passes; a malformed proof, a key the document
 * does not list or lists only for other purposes resolves `false`. An issuer DID document that
 * cannot be read throws a {@link RefusalError} coded by why, as {@link issuerDocument} says, and one
 * not read within `timeoutMs`, by default 5,000 ms, a {@link DeadlineExceededError}, so a caller
 * that wants a boolean wraps the call, as {@link verifyEddsaJcs2022Proof} does.
 */
export async function verifyEddsaJcs2022(
  document: Record<string, unknown>,
  didResolver: DIDResolver,
  proofPurpose: VerificationRelationship,
  timeoutMs?: number,
): Promise<boolean> {
  return (await checkEddsaJcs2022Proof(document, didResolver, proofPurpose, timeoutMs)).valid;
}

/** How {@link checkEddsaJcs2022Proof} reads a proof. */
export interface EddsaJcs2022CheckOptions {
  /** How the document and the proof configuration are canonicalized; {@link canonicalizeJson} by default. */
  readonly canonical?: CanonicalJsonOptions;
  /**
   * Read the proof as SPEC-ENTITY-CARD.md §4.1.2 rule 5 reads a Card credential's, refusing before
   * the issuer is resolved: a proof that states `previousProof`, a member of a proof chain and not
   * one proof, whose chain VC Data Integrity 1.0 raises an error for when the proof it names is not
   * there (`invalid_proof`); a `verificationMethod` that is not the issuer's DID, then `#` and a
   * fragment of at least one character (`key_not_authorized`); and a `created` that is not an
   * RFC 3339 date-time with its zone (`invalid_proof`), since VC Data Integrity 1.0 §2.1 makes
   * `created` a `dateTimeStamp` and verifying an `eddsa-jcs-2022` proof runs its proof
   * configuration (Data Integrity EdDSA Cryptosuites v1.0 §3.3.2 step 6), which raises an error for
   * a `created` that is not a date-time (§3.3.5 step 3). It reads the key as `statedKeys` does.
   * Off by default, so the proofs of delegations and status lists are read as before.
   */
  readonly cardCredential?: boolean;
  /**
   * Read the key the proof names as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads it
   * ({@link statedEd25519Jwk}): from the first of `publicKeyJwk`, `publicKeyMultibase` and
   * `publicKeyBase58` the method states, a `publicKeyMultibase` as a Multikey with its header. On
   * for a Card credential, and for a status list the Card's checkers read, whose signer's key
   * Appendix D.6 holds to the same rule. Off by default, so a delegation's proof is read as before.
   */
  readonly statedKeys?: boolean;
  /**
   * Whether a proof that states no `@context` is also checked in the shape 1.22.0 to 1.25.0 wrote,
   * with the document's `@context` in its configuration ({@link verifiesAsLegacyProof}), during
   * 1.x. On by default, as SPEC.md §6.10 allows for a delegation and a status list; off for a
   * credential issued only in the shape the cryptosuite writes, such as an agent deployment
   * credential (SPEC-WORKLOAD.md §6.1 rule 3). A Card credential's proof is never read in it.
   */
  readonly legacyShape?: boolean;
}

/**
 * {@link verifyEddsaJcs2022}, with why a proof does not verify, coded as the delegation verifier
 * codes the same step: `invalid_proof` for a proof that is not one `eddsa-jcs-2022` proof or whose
 * signature does not verify; `key_not_authorized` for a proof made for another purpose than
 * `proofPurpose`, or by a key that is not one the issuer's DID document lists under it; and
 * `did_invalid` for a listed key that is not a usable Ed25519 key, a small-order one included. An
 * issuer DID document that cannot be read throws, as {@link verifyEddsaJcs2022} does. `options`
 * say how the document is canonicalized and whether the proof's `created` is read.
 */
export async function checkEddsaJcs2022Proof(
  document: Record<string, unknown>,
  didResolver: DIDResolver,
  proofPurpose: VerificationRelationship,
  timeoutMs?: number,
  options: EddsaJcs2022CheckOptions = {},
): Promise<Checked> {
  const card = options.cardCredential === true;
  const proofs = card ? cardCredentialProofs(document.proof, options.canonical) : oneProof(document.proof);
  if ('refusal' in proofs) return proofs.refusal;
  const issuer = issuerOf(document.issuer);
  // Rule 5 (a) to (e) for each proof read, before the issuer is resolved; where more than one
  // fails, the check the rule names first decides, so the code never turns on the set's order.
  const unresolved = proofs.read.map((proof) => unresolvedCheck(proof, issuer, proofPurpose, card));
  const before = firstRanked(unresolved);
  if (before !== undefined) return before;
  const passed = unresolved as UnresolvedPass[];
  const [first] = passed as [UnresolvedPass, ...UnresolvedPass[]];

  const didDocument = await issuerDocument(didResolver, first.did, first.verificationMethod, timeoutMs, card || options.statedKeys === true);
  // Rule 5 (k) and (l) for each proof, then (m), so a key no proof could be checked under decides
  // before any signature is checked.
  const keyed = passed.map((pass): Ranked | (UnresolvedPass & { jwk: RawSigningJwk }) => {
    const method = retrieveVerificationMethod(didDocument, pass.did, pass.verificationMethod, proofPurpose);
    if (method === undefined) {
      return ranked(5, 'key_not_authorized', `Verification method ${describeValue(pass.verificationMethod)} not found under ${proofPurpose} of ${describeValue(pass.did)}`);
    }
    const jwk = card || options.statedKeys === true ? statedEd25519Jwk(method) : verificationMethodJwk(method);
    if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !usableEd25519Key(jwk.x)) {
      return ranked(6, 'did_invalid', `Verification method ${describeValue(pass.verificationMethod)} has no usable Ed25519 public key`);
    }
    return { ...pass, jwk };
  });
  const unkeyed = firstRanked(keyed);
  if (unkeyed !== undefined) return unkeyed;
  for (const pass of keyed as (UnresolvedPass & { jwk: RawSigningJwk })[]) {
    if (!(await eddsaJcs2022Verifies(document, pass.proof, pass.signature, pass.jwk, options.canonical, !card && options.legacyShape !== false))) {
      return refusal('invalid_proof', 'The proof\'s signature does not verify');
    }
  }
  return { valid: true };
}

/**
 * What {@link checkEddsaJcs2022Proof} checks of a document's one proof before it resolves the
 * issuer, with the same codes, and the check of §3.3.2 step 4 that needs no key either: the proof
 * is one `eddsa-jcs-2022` proof (`invalid_proof`), made for `proofPurpose` by a key of the
 * document's `issuer` (`key_not_authorized`), whose `proofValue` is an Ed25519 signature
 * (`invalid_proof`), and whose `@context`, where it states one, the document's opens with
 * (`invalid_proof`). A caller that runs it first decides each of these before any DID is fetched;
 * {@link checkEddsaJcs2022Proof} still checks them all. Never throws for a document with an
 * RFC 8785 form.
 */
export function checkEddsaJcs2022ProofForm(
  document: Record<string, unknown>,
  proofPurpose: VerificationRelationship,
  canonical?: CanonicalJsonOptions,
): Checked {
  const proofs = oneProof(document.proof);
  if ('refusal' in proofs) return proofs.refusal;
  const [proof] = proofs.read as [Record<string, unknown>];
  const unresolved = unresolvedCheck(proof, issuerOf(document.issuer), proofPurpose, false);
  if ('rank' in unresolved) return unresolved.checked;
  if (proof['@context'] !== undefined && !startsWith(contexts(document['@context']), contexts(proof['@context']), canonical)) {
    return refusal('invalid_proof', "The proof's @context is not the start of the document's @context");
  }
  return { valid: true };
}

/** A refusal of one proof, with the place in rule 5 of the check that gave it. */
interface Ranked {
  readonly rank: number;
  readonly checked: Checked;
}

/** What a proof that passes rule 5 (a) to (e) gives the checks after resolution. */
interface UnresolvedPass {
  readonly proof: Record<string, unknown>;
  readonly did: string;
  readonly verificationMethod: string;
  readonly signature: Uint8Array;
}

function ranked(rank: number, code: RefusalCode, reason: string): Ranked {
  return { rank, checked: refusal(code, reason) };
}

/** The refusal of the check rule 5 names first among `results`, or `undefined` when none refused. */
function firstRanked(results: readonly (Ranked | object)[]): Checked | undefined {
  let first: Ranked | undefined;
  for (const result of results) {
    if ('rank' in result && (first === undefined || (result as Ranked).rank < first.rank)) first = result as Ranked;
  }
  return first?.checked;
}

/** The proofs a document whose `proof` is one object holds: that object, read as before. */
function oneProof(proof: unknown): { read: Record<string, unknown>[] } | { refusal: Checked } {
  // One proof object: a proof set or chain is not a shape this check reads.
  if (!isRecord(proof) || proof.type !== 'DataIntegrityProof' || proof.cryptosuite !== 'eddsa-jcs-2022') {
    return { refusal: refusal('invalid_proof', 'The proof is not one DataIntegrityProof of the eddsa-jcs-2022 cryptosuite') };
  }
  return { read: [proof] };
}

function cardCredentialProofs(proof: unknown, canonical: CanonicalJsonOptions | undefined): { read: Record<string, unknown>[] } | { refusal: Checked } {
  const read = distinctProofs(cardProofsRead(proof), canonical);
  if (read === undefined) {
    return { refusal: refusal('invalid_proof', 'The proof is neither an object nor a proof set of objects') };
  }
  if (read.length === 0) {
    return { refusal: refusal('invalid_proof', 'The credential carries no DataIntegrityProof of the eddsa-jcs-2022 cryptosuite') };
  }
  return { read };
}

/**
 * `proofs` with each proof that is the same JSON as an earlier one, member order aside, left out,
 * so a set that holds one proof many times costs one check of it (SPEC-ENTITY-CARD.md §12.12): a
 * proof's every member but its `proofValue` is signed, so no one but the key's holder can make two
 * proofs that differ and verify. A proof with no RFC 8785 form is kept, to be refused as it would be.
 */
function distinctProofs(proofs: Record<string, unknown>[] | undefined, canonical: CanonicalJsonOptions | undefined): Record<string, unknown>[] | undefined {
  if (proofs === undefined || proofs.length < 2) return proofs;
  const seen = new Set<string>();
  return proofs.filter((proof) => {
    let written: string;
    try {
      written = canonicalizeJson(proof, canonical);
    } catch {
      return true;
    }
    if (seen.has(written)) return false;
    seen.add(written);
    return true;
  });
}

/** Rule 5 (a) to (e) for one proof read, before the issuer is resolved. */
function unresolvedCheck(proof: Record<string, unknown>, issuer: string | undefined, proofPurpose: VerificationRelationship, card: boolean): Ranked | UnresolvedPass {
  if (card && proof.previousProof !== undefined) {
    return ranked(0, 'invalid_proof', `The proof states previousProof ${describeValue(proof.previousProof)}, so it is a member of a proof chain, not one proof`);
  }
  if (proof.proofPurpose !== proofPurpose) {
    return ranked(1, 'key_not_authorized', proofPurposeMismatch(proof, proofPurpose) ?? `Proof purpose is absent, not ${proofPurpose}`);
  }
  const { proofValue, verificationMethod } = proof;
  if (typeof verificationMethod !== 'string') {
    return ranked(2, 'key_not_authorized', `Proof verificationMethod ${describeValue(verificationMethod)} is not a DID URL`);
  }
  const did = verificationMethod.split('#')[0] as string;
  if (!issuer || did !== issuer || (card && !namesIssuerKey(verificationMethod, issuer, false))) {
    return ranked(2, 'key_not_authorized', `Proof verificationMethod ${describeValue(verificationMethod)} is not a key of the issuer ${describeValue(issuer)}`);
  }
  const signature = proofSignature(proofValue);
  if (signature === undefined) {
    return ranked(3, 'invalid_proof', 'Proof proofValue is not a base58btc multibase Ed25519 signature');
  }
  if (card && proof.created !== undefined && parseDateTime(proof.created) === undefined) {
    return ranked(4, 'invalid_proof', `Proof created ${describeValue(proof.created)} is not ${DATE_TIME_FORM}`);
  }
  // An xsd:dateTimeStamp writes its T and Z in upper case, and verifying an eddsa-jcs-2022 proof
  // raises an error for a created that is not one (VC-DI-EDDSA §3.3.5 step 3, rule 5(e)).
  if (card && typeof proof.created === 'string' && /[tz]/.test(proof.created)) {
    return ranked(4, 'invalid_proof', `Proof created ${describeValue(proof.created)} writes its T or Z in lower case, which an xsd:dateTimeStamp does not`);
  }
  return { proof, did, verificationMethod, signature };
}

/**
 * Whether `keyId` names a key of `issuer` in a form SPEC-ENTITY-CARD.md §4.1.2 rule 5 reads: the
 * issuer's DID as the same string, then `#` and a fragment of at least one character, written as
 * RFC 3986 §3.5 writes a `fragment`, so with no path or query; or, when `fragmentAlone`, as a JWT's
 * `kid` may, `#` and such a fragment alone.
 */
export function namesIssuerKey(keyId: string, issuer: string, fragmentAlone: boolean): boolean {
  const prefix = fragmentAlone && keyId.startsWith('#') ? '#' : `${issuer}#`;
  if (!keyId.startsWith(prefix)) return false;
  const fragment = keyId.slice(prefix.length);
  return fragment.length > 0 && isFragment(fragment);
}

/** The Ed25519 signature `proofValue` holds as base58btc multibase, or `undefined` when it holds none. */
function proofSignature(proofValue: unknown): Uint8Array | undefined {
  if (typeof proofValue !== 'string' || !proofValue.startsWith('z')) return undefined;
  try {
    const signature = base58Decode(proofValue.slice(1), MAX_PROOF_VALUE_BASE58);
    return signature.length === ED25519_SIGNATURE_LENGTH ? signature : undefined;
  } catch {
    return undefined;
  }
}

/** Whether the base64url `x` of an Ed25519 JWK is 32 bytes that encode a point not of small order. */
function usableEd25519Key(x: unknown): boolean {
  if (typeof x !== 'string') return false;
  try {
    const key = base64urlDecodeToBytes(x);
    return key.length === 32 && !isSmallOrderEd25519Key(key);
  } catch {
    return false;
  }
}

/**
 * The cryptosuite's check, W3C vc-di-eddsa §3.3.2, with the 1.x allowance beside it: whether
 * `signature`, decoded from `proof.proofValue`, is the Ed25519 signature of `jwk` over `document`
 * and its `proof`. A proof that states `@context` verifies only when the document's `@context`
 * starts with it, entry for entry, and is signed with it as the document's. One that states none
 * verifies when signed without it, as §3.3.2 reads it, or, until 2.0.0 and only when
 * `legacyShape` is not `false`, with the document's `@context` in its configuration
 * ({@link verifiesAsLegacyProof}). A Card credential's proof is read as §3.3.2 reads it alone, since
 * that shape is one the library's delegations and status lists had, and no Card credential
 * (SPEC-ENTITY-CARD.md §4.1.2 rule 5). Where the key comes from is the caller's to check, as
 * {@link verifyEddsaJcs2022} does.
 */
export async function eddsaJcs2022Verifies(
  document: Record<string, unknown>,
  proof: Record<string, unknown>,
  signature: Uint8Array,
  jwk: RawSigningJwk,
  canonical?: CanonicalJsonOptions,
  legacyShape = true,
): Promise<boolean> {
  const unsecured: Record<string, unknown> = { ...document };
  delete unsecured.proof;
  const options: Record<string, unknown> = { ...proof };
  delete options.proofValue;
  if (options['@context'] !== undefined) {
    if (!startsWith(contexts(document['@context']), contexts(options['@context']), canonical)) return false;
    unsecured['@context'] = options['@context'];
  }
  const documentHash = await jcsHash(unsecured, canonical);
  const signedWith = async (configuration: Record<string, unknown>): Promise<boolean> =>
    ed25519VerifyRaw(jwk, signature, hashData(await jcsHash(configuration, canonical), documentHash));
  if (await signedWith(options)) return true;
  return legacyShape && verifiesAsLegacyProof(options, unsecured['@context'], signedWith);
}

/**
 * LEGACY, for the 1.x line only; remove at 2.0.0 (DEPRECATIONS.md). From 1.22.0 to 1.25.0 the
 * library, like other issuers then, signed the document's `@context` in the proof configuration
 * but did not state it in the proof, so a proof that states no `@context` is checked once more
 * with the document's in its configuration. It checks only such a proof of a document that has a
 * `@context`, and only once the standard check has refused it: one more signature check, over the
 * document hash already taken, on a refusal alone.
 */
async function verifiesAsLegacyProof(
  options: Record<string, unknown>,
  documentContext: unknown,
  signedWith: (configuration: Record<string, unknown>) => Promise<boolean>,
): Promise<boolean> {
  if (options['@context'] !== undefined || documentContext === undefined) return false;
  return signedWith({ ...options, '@context': documentContext });
}

/**
 * {@link verifyEddsaJcs2022} as a proof verifier seam answers: `true` or `false` for the proof, a
 * refusal coded by why when the issuer's DID document cannot be read, and a
 * {@link DeadlineExceededError} when it is not read in time, both for the caller to code as it codes
 * any throw. Any other throw, from a proof the decoder or the signature check cannot read, is `false`.
 */
export async function verifyEddsaJcs2022Proof(
  document: Record<string, unknown>,
  didResolver: DIDResolver,
  proofPurpose: VerificationRelationship,
  timeoutMs?: number,
): Promise<boolean> {
  try {
    return await verifyEddsaJcs2022(document, didResolver, proofPurpose, timeoutMs);
  } catch (error) {
    if (error instanceof RefusalError || error instanceof DeadlineExceededError) throw error;
    return false;
  }
}

/**
 * The DID document of `did`, the proof's issuer, resolved within the limits for its key `key`. When
 * none is found it throws a {@link RefusalError} as the delegation verifier refuses the DID: `Could
 * not resolve issuer DID`, with the code of the cause the resolver reports and its detail where a
 * refusal shows it, or `did_invalid` when the limits refused it. A resolver that throws is
 * `did_unavailable`, unless its error carries a code of its own, and its words are logged, never
 * shown, the refusal saying the log has them; a deadline that passes rejects as it does. Where
 * `heldToDocumentOfDid`, as for a credential a Card carries and a status list read for one, a
 * document that is not one of `did` ({@link notADocumentOf}) is refused as `did_invalid` too.
 */
async function issuerDocument(
  didResolver: DIDResolver, did: string, key: string, timeoutMs: number | undefined, heldToDocumentOfDid = false,
): Promise<DIDDocument> {
  const unresolved = (why: string): string => `${unresolvedIssuer(did)}${why}`;
  let resolved: ExplainedResolution;
  try {
    resolved = await resolveExplained(didResolver, did, key, timeoutMs);
  } catch (error) {
    if (error instanceof RefusalError || error instanceof DeadlineExceededError) throw error;
    logger.warn(`[eddsa-jcs-2022] Resolving ${did} failed: ${loggedWords(error)}`);
    throw new RefusalError(refusalCodeOf(error, 'did_unavailable'), unresolved(WITHHELD_SUFFIX));
  }
  if (resolved.document === null) throw new RefusalError(resolved.code, unresolved(resolved.why));
  // SPEC-ENTITY-CARD.md Appendix D.6: what was read is not a document of the DID, whatever resolver read it.
  const notOfDid = heldToDocumentOfDid ? notADocumentOf(resolved.document, did) : undefined;
  if (notOfDid !== undefined) throw new RefusalError('did_invalid', unresolved(`; the document the resolver gave ${notOfDid}`));
  return resolved.document;
}

/**
 * A `DataIntegrityProof` / `eddsa-jcs-2022` proof as {@link signEddsaJcs2022} writes it. A type
 * alias, not an interface, so it stays assignable to the open `proof` member of a credential type.
 */
export type EddsaJcs2022Proof = {
  type: 'DataIntegrityProof';
  cryptosuite: 'eddsa-jcs-2022';
  created: string;
  verificationMethod: string;
  proofPurpose: string;
  /** The document's `@context` when it has one, which the signature covers (W3C vc-di-eddsa §3.3.1 step 2). */
  '@context'?: unknown;
  proofValue: string;
};

/** Options for {@link signEddsaJcs2022}. */
export interface EddsaJcs2022SignOptions {
  proofPurpose: string;
  /** The proof's `created` timestamp (default: the current time). */
  created?: string;
  /** How the document and the proof configuration are canonicalized; {@link canonicalizeJson} by default. */
  canonical?: CanonicalJsonOptions;
}

/**
 * Add an `eddsa-jcs-2022` proof to `document`, signed through `signer.signRaw` so a KMS, HSM or
 * non-extractable key works as well as an in-process one. The signer's `kid` becomes
 * `proof.verificationMethod`, so it must be a DID URL under the document's `issuer`: a proof a
 * verifier would reject is refused here instead. The proof states the document's `@context`, when
 * it has one, and the signature covers it there, as W3C vc-di-eddsa §3.3.1 step 2 has an issuer
 * do; the signature is the one 1.22.0 to 1.25.0 made, which did not state it. Throws when the
 * signer is not Ed25519, has no `signRaw`, or the document already carries a proof, and with a
 * `TypeError` when the document holds a value with no JSON form, such as an `undefined` member,
 * which is not dropped.
 */
export async function signEddsaJcs2022<T extends Record<string, unknown>>(
  document: T,
  signer: ProofSigner,
  options: EddsaJcs2022SignOptions,
): Promise<T & { proof: EddsaJcs2022Proof }> {
  if (signer.alg !== undefined && signer.alg !== 'EdDSA') {
    throw new Error(`eddsa-jcs-2022 needs an Ed25519 signer, got ${signer.alg}`);
  }
  if (!signer.signRaw) throw new Error('eddsa-jcs-2022 needs a signer with signRaw');
  if (document.proof !== undefined) throw new Error('document already carries a proof');
  const issuer = issuerOf(document.issuer);
  if (issuer === undefined || signer.kid.split('#')[0] !== issuer) {
    throw new Error(`signer key ${signer.kid} is not a verification method of the issuer ${String(issuer)}`);
  }

  const proof: Omit<EddsaJcs2022Proof, 'proofValue'> = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: options.created ?? new Date().toISOString(),
    verificationMethod: signer.kid,
    proofPurpose: options.proofPurpose,
    ...(document['@context'] === undefined ? {} : { '@context': copyOf(document['@context']) }),
  };
  const data = hashData(await jcsHash(proof, options.canonical), await jcsHash(document, options.canonical));
  const signature = base64urlDecodeToBytes(await signer.signRaw(data));
  if (signature.length !== ED25519_SIGNATURE_LENGTH) throw new Error('signer returned a malformed Ed25519 signature');
  return { ...document, proof: { ...proof, proofValue: `z${base58Encode(signature)}` } };
}

/** SHA-256 of `value`'s RFC 8785 form, as `options` say it is written. */
async function jcsHash(value: Record<string, unknown>, options?: CanonicalJsonOptions): Promise<Uint8Array> {
  return sha256(canonicalizeJsonBytes(value, options));
}

/** The cryptosuite's hash data: the proof configuration's hash, then the document's. */
function hashData(configurationHash: Uint8Array, documentHash: Uint8Array): Uint8Array {
  const data = new Uint8Array(configurationHash.length + documentHash.length);
  data.set(configurationHash, 0);
  data.set(documentHash, configurationHash.length);
  return data;
}

/**
 * The document's `@context` for its proof to state. An array is copied, so that a context appended
 * to the document in place after signing, as §3.3.2 step 4 allows, leaves the proof's as signed.
 */
function copyOf(context: unknown): unknown {
  return Array.isArray(context) ? [...context] : context;
}

function contexts(value: unknown): unknown[] {
  return Array.isArray(value) ? value : value === undefined ? [] : [value];
}

/**
 * Whether `whole` opens with `prefix`, each entry compared in the canonical form the proof is
 * checked in, so a context the proof's hash can read, such as one holding an integer beyond 2^53
 * under RFC 8785, is one this comparison can read too.
 */
function startsWith(whole: unknown[], prefix: unknown[], canonical?: CanonicalJsonOptions): boolean {
  return prefix.length <= whole.length && prefix.every((entry, i) => canonicalizeJson(entry, canonical) === canonicalizeJson(whole[i], canonical));
}
