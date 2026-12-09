/**
 * The claims of an Entity Card a verifier the host supplies decides: its capabilities, its
 * accountability edge, its attestations and the live per-request proof. Each verifier is asked under
 * the dependency deadline, and its answer is read as data, not trusted: only a literal `true`
 * verifies, an answer that is malformed or throws when read is a refusal with its reason, and one
 * that has not come in time is a refusal coded `deadline_exceeded`. Nothing a verifier answers
 * throws out of `verifyCard`, which weighs these verdicts into `ok` and the level (`./verify`); the
 * revocation claim is read in `./verify-revocation`.
 */

import {
  ATTESTATION_CONTEXT,
  KNOWN_ATTESTATION_TYPES,
  capabilityNames,
  isKnownAttestationType,
  type AttestationSubject,
  type EntityCard,
  type KnownAttestationType,
} from './schema.js';
import type { AttestationVerifier, CapabilityCheckResult, CardAttestationResult, VerifyCardDeps, VerifyCardResult } from './verify.js';
import { ATTESTATION_KIND_RULES, expectationRefusal, expiresAtOf, readCredential } from './attestation-credential.js';
import { issuersNamed, requirementsAsking, type AttestationRequirement, type CheckedAttestation } from './attestation-requirements.js';
import { sameDid, untrustedIssuerReason } from './same-did.js';
import { admitWithinBound, askOncePerCopy } from './once-per-copy.js';
import type { ProofAssurance, ProofVerifyResult } from './proof/index.js';
import { describeValue } from '../utils/describe-value.js';
import { answerWithinDeadline, DeadlineExceededError } from '../utils/deadline.js';
import { ownDeadlineOf } from './credential-verifier-mark.js';
import { coded, refusalCodeOf, type Coded } from '../utils/refusal.js';
import { thrownReason } from '../utils/thrown-words.js';
import { isRefusalCode, isTransientRefusal, type RefusalCode } from '../refusal-codes.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { WRAPPED_REASON_LENGTH } from '../utils/revocation-answer.js';

/** Run the capability seam (or floor everything to unverified when no seam is injected). */
export async function checkCapabilities(
  card: EntityCard,
  deps: VerifyCardDeps,
  trustedIssuers: readonly string[],
  timeoutMs: number,
): Promise<CapabilityCheckResult> {
  const capabilities = card.capabilities ?? [];
  const verifier = deps.capabilityVerifier;
  const unverified: CapabilityCheckResult = { verified: [], unverified: capabilityNames(capabilities) };
  if (!verifier) return unverified;
  const answer: unknown = await unlessUnanswered<unknown>('the capability verifier', unverified, () =>
    verifier(capabilities, { subjectDid: card.id, trustedIssuers }),
  verifierDeadline(verifier, timeoutMs));
  return readCapabilityCheck(answer) ?? unverified;
}

const isStringArray = (value: unknown): value is string[] =>
  Array.isArray(value) && value.every((entry) => typeof entry === 'string');

/**
 * The capability check `answer`, which the host's capability verifier gave, comes to, or `undefined`
 * when it is not one: `verified` and `unverified` must each be an array of strings, and a caller
 * then counts no capability verified.
 * `fresh` is read as the accountability verdict's is: left out or `undefined` it is unknown, and
 * any other value but the literal `true` is `false`. Each member is read once, and an answer whose
 * member throws when read is not a capability check.
 */
function readCapabilityCheck(answer: unknown): CapabilityCheckResult | undefined {
  let verified: unknown;
  let unverified: unknown;
  let fresh: unknown;
  try {
    // Reading a member of `undefined` or `null` throws, and any other value that is not an object has none.
    ({ verified, unverified, fresh } = answer as Record<string, unknown>);
  } catch {
    return undefined;
  }
  if (!isStringArray(verified) || !isStringArray(unverified)) return undefined;
  return { verified, unverified, ...(fresh === undefined ? {} : { fresh: fresh === true }) };
}

/**
 * What a seam the host supplies answers, asked under a deadline of `timeoutMs` (none when it is
 * `undefined`), or `unanswered`, the verdict of a claim that did not verify, when it has not answered by
 * then: `verifyCard` does not wait on, and does not throw for it. A seam that throws still throws, for its
 * caller to report or to throw.
 */
async function unlessUnanswered<T>(who: string, unanswered: T, ask: () => T | Promise<T>, timeoutMs: number | undefined): Promise<T> {
  try {
    return timeoutMs === undefined ? await ask() : await answerWithinDeadline(who, ask, timeoutMs);
  } catch (error) {
    if (error instanceof DeadlineExceededError) return unanswered;
    throw error;
  }
}

/**
 * The deadline `verifyCard` puts on a credential verifier it asks: `timeoutMs`, or none for one the
 * library built whose own deadline is no longer, since that verifier answers within its own of its
 * own accord and gives the code of why it could not decide, where a deadline of `verifyCard`'s,
 * started first, would end it with `deadline_exceeded` at about the same moment.
 */
function verifierDeadline(verifier: unknown, timeoutMs: number): number | undefined {
  const own = ownDeadlineOf(verifier);
  return own !== undefined && own <= timeoutMs ? undefined : timeoutMs;
}

/** What a seam the host supplies stands for when it has not answered in time. */
const UNANSWERED: unique symbol = Symbol('unanswered');

/** A claim of the Card as the result reports it, with the code of why when it did not verify. */
export interface CheckedClaim<T> {
  reported: T;
  refusal?: Coded;
}

/**
 * Recompute the accountability edge, threading `proofDid` for the leaf-invoker join and surfacing the
 * delegation-chain `fresh` signal the §9.3/§12.6 L3 gate needs. A bare boolean is the DEPRECATED alias.
 * A party that did not verify is refused with `configuration_error` when no verifier is supplied,
 * `deadline_exceeded` when it has not answered in time, `claim_unverified` when it answered no, and
 * `runtime_error` when its answer could not be read.
 */
export async function checkAccountability(
  card: EntityCard,
  deps: VerifyCardDeps,
  trustedIssuers: readonly string[],
  proofDid: string | undefined,
  timeoutMs: number,
): Promise<CheckedClaim<NonNullable<VerifyCardResult['accountability']>> | undefined> {
  if (!card.responsibleParty) return undefined;
  const verifier = deps.accountabilityVerifier;
  const read: AccountabilityRead = verifier
    ? readAccountability(
        await unlessUnanswered<unknown>('the accountability verifier', UNANSWERED, () =>
          verifier(card, { trustedIssuers, proofDid }),
        timeoutMs),
      )
    : { verified: false, fresh: undefined, ...coded('configuration_error') };
  const reported = { responsibleParty: card.responsibleParty, principal: card.principal };
  if (read.verified) return { reported: { ...reported, ...read } };
  const { code, transient, ...found } = read;
  return { reported: { ...reported, ...found }, refusal: { code, transient } };
}

const ACCOUNTABILITY_ANSWER = "the accountability verifier's answer";

/** What an accountability verdict comes to: verified, or not, with the code of why. */
type AccountabilityRead =
  | { verified: true; fresh: boolean | undefined; rootStatusList?: string }
  | ({ verified: false; fresh: boolean | undefined; reason?: string } & Coded);

/**
 * What the accountability verifier's `answer` comes to. A truthy string such as "false" must
 * neither grant status-list authority nor keep the Card's L3, so it verifies only as the literal
 * `true` (the DEPRECATED bare boolean) or an object whose `verified` is `true`, and is fresh only
 * as a literal `true`; a `fresh` left out or `undefined` stays unknown. An answer that is neither a
 * boolean nor an object, a `verified` that is not a boolean, and an answer that throws when looked
 * at do not verify, with a reason. The `rootStatusList` names what the responsible party may sign
 * for this Card, so it is kept only from the read that saw `verified: true`, and only as the
 * non-empty string it is. Each member is read once, inside the `try`, so nothing throws. A party
 * the verifier did not answer for in time does not verify, with no reason.
 */
function readAccountability(answer: unknown): AccountabilityRead {
  if (answer === UNANSWERED) return { verified: false, fresh: undefined, ...coded('deadline_exceeded') };
  if (typeof answer === 'boolean') {
    return answer ? { verified: true, fresh: undefined } : { verified: false, fresh: undefined, ...coded('claim_unverified') };
  }
  const unreadable = (reason: string, fresh?: boolean): AccountabilityRead => ({ verified: false, fresh, reason, ...coded('runtime_error') });
  try {
    if (typeof answer !== 'object' || answer === null) {
      return unreadable(`${ACCOUNTABILITY_ANSWER} (${describeValue(answer)}) is neither a boolean nor an object`);
    }
    const { verified, fresh: stated, rootStatusList: reported } = answer as Record<string, unknown>;
    const fresh = stated === undefined ? undefined : stated === true;
    if (verified === true) {
      const listed = typeof reported === 'string' && reported.length > 0 ? { rootStatusList: reported } : {};
      return { verified, fresh, ...listed };
    }
    if (verified === false) return { verified, fresh, ...coded('claim_unverified') };
    return unreadable(`the verified member of ${ACCOUNTABILITY_ANSWER} (${describeValue(verified)}) is neither true nor false`, fresh);
  } catch {
    return unreadable(`${ACCOUNTABILITY_ANSWER} threw when it was read`);
  }
}

/**
 * Whether the Card binds its `responsibleParty`, as its accountability and revocation checks found:
 * it does once the accountability check verified the party, and only while the Card's credential
 * is not revoked. When it does not, `why` says which check refused. A check that decided, such as
 * one that answered no or found the Card revoked, leaves the party unbound, whatever the other
 * check found. Only when every check that refused could not decide, its code transient,
 * `configuration_error` or `host_refused`, is nothing known of the party, and `undecided` carries the refusal of the
 * first of them, accountability then revocation, whose code is not transient, else of the first, as
 * a Card's own code is chosen: the party is bound only once both checks decide, so while one cannot
 * decide until the verifier's configuration changes, asking again will not bind it.
 */
export type ResponsiblePartyBinding = { readonly bound: true } | { readonly bound: false; readonly why: string; readonly undecided?: Coded };

/**
 * Whether `code` says a check could not decide, and so says nothing of the Entity (SPEC-ENTITY-CARD
 * §4.1.2): a transient code, an incomplete configuration, or the verifier's own policy on a host.
 */
const undecided = (code: RefusalCode): boolean => isTransientRefusal(code) || code === 'configuration_error' || code === 'host_refused';

/**
 * Whether the Card binds its `responsibleParty` ({@link ResponsiblePartyBinding}), from `party`, its
 * accountability as `checkAccountability` found it, and `revocation`, its revocation as
 * `checkCardRevocation` did. A Card that names no `responsibleParty` binds none.
 */
export function responsiblePartyBinding(
  party: CheckedClaim<unknown> | undefined,
  revocation: { readonly revoked: false } | ({ readonly revoked: true } & Coded),
): ResponsiblePartyBinding {
  if (party === undefined) return { bound: false, why: 'the Card names no responsibleParty' };
  const refusals: { why: string; refusal: Coded }[] = [];
  if (party.refusal) refusals.push({ why: `the accountability check refused it as ${party.refusal.code}`, refusal: party.refusal });
  if (revocation.revoked) refusals.push({ why: `the Card's revocation check refused the Card as ${revocation.code}`, refusal: coded(revocation.code) });
  const [first] = refusals;
  if (first === undefined) return { bound: true };
  const decided = refusals.find(({ refusal }) => !undecided(refusal.code));
  if (decided) return { bound: false, why: decided.why };
  const lasting = refusals.find(({ refusal }) => !refusal.transient) ?? first;
  return { bound: false, why: lasting.why, undecided: lasting.refusal };
}

/**
 * Why a credential of kind `type` about `subject` does not count for `card`, or `undefined` when it
 * does: it counts for the Entity, the Card's `id`, when its kind may be about an Entity of the
 * Card's `entityType`, and for the Card's `responsibleParty` while the Card binds it. One about the
 * responsible party whose binding was not decided carries the code of why, so a check that could
 * not decide never reads as a copied credential; any other is `attestation_subject_mismatch`.
 */
function subjectRefusal(type: KnownAttestationType, subject: string, card: EntityCard, binding: ResponsiblePartyBinding): (Coded & { reason: string }) | undefined {
  const rule = ATTESTATION_KIND_RULES[type];
  const isEntity = sameDid(subject, card.id);
  if (isEntity && rule.aboutEntity(card.entityType)) return undefined;
  // A credential about the Card's id is held to its kind's rule for the Entity, though the Card names that DID its responsibleParty too.
  if (!isEntity && card.responsibleParty !== undefined && sameDid(subject, card.responsibleParty)) {
    if (binding.bound) return undefined;
    if (binding.undecided) {
      return { reason: `the credential is about the Card's responsibleParty, whose binding to the Card was not decided: ${binding.why}`, ...binding.undecided };
    }
    return { reason: `the credential is about the Card's responsibleParty, which the Card does not bind: ${binding.why}`, ...coded('attestation_subject_mismatch') };
  }
  const reason = isEntity
    ? `the credential is a ${type}, about ${rule.about}, and the Card's entityType is ${card.entityType}`
    : `the credential is about ${describeValue(subject)}, which is neither the Card's id nor its responsibleParty`;
  return { reason, ...coded('attestation_subject_mismatch') };
}

/** The parties of `card` that `subject` is, as a requirement names them: the Entity, its `id`, and its `responsibleParty`. */
function partiesOf(subject: string, card: EntityCard): AttestationSubject[] {
  const parties: AttestationSubject[] = sameDid(subject, card.id) ? ['entity'] : [];
  return card.responsibleParty !== undefined && sameDid(subject, card.responsibleParty) ? [...parties, 'responsibleParty'] : parties;
}

/**
 * Hold each attestation to the Card and to the relying party's requirements, and recompute it via
 * the injected seam (SPEC-ENTITY-CARD §4.1.2). One the relying party does not ask for is not
 * checked, is reported with `checked: false` and no code, and has nothing resolved for it: one of a
 * kind this version does not define, also reported with `recognized: false`, and one of a kind no
 * requirement names, neither read; and one whose credential, once read and held to the rules of its
 * kind, is about a party of the Card no requirement of its kind names. Any other has its credential
 * read (`./attestation-credential`) and held, in this order, to the rules of §4.1.2 a Verifier
 * applies before any network: it lists the attestation's `type` as its own and no other kind, lists
 * {@link ATTESTATION_CONTEXT} right after a base context, and keeps the rule of its kind; it is
 * about a party the Card is bound to ({@link subjectRefusal}); and its issuer is one a requirement
 * of its kind about that party names, spelled in normal form. Only one that keeps
 * these rules is passed to the seam, with those issuers as `trustedIssuers`, which decides its
 * window, its proof and its status.
 * The seam is asked once about each attestation however many times the Card carries it, as the same
 * kind and the same credential JSON, member order aside, and each copy is reported with its answer.
 * It is asked about at most {@link MAX_ATTESTATIONS_CHECKED_PER_KIND} distinct credentials of one
 * kind, the first the Card carries that reach it; a later one of that kind is not checked, and is
 * reported with `checked: false`, no code and what its credential states, since the seam's signature
 * checks spend CPU that no deadline bounds (§12.12).
 * Each is reported with what its credential states and, when it did not verify, the code of why: the
 * rule it broke, `deadline_exceeded` when the verifier has not answered in time, the code its
 * verdict gives, `claim_unverified` when that gives none, and `runtime_error` when its answer could
 * not be read or it threw, or the code a thrown refusal carries. None refuses the Card, so a
 * verifier that throws costs only the attestation it was asked about. `verifyCard` requires an
 * `attestationVerifier` whenever a requirement names an issuer, so the seam is there whenever one
 * reaches it.
 */
/**
 * The most distinct credentials of one kind on one Card that `checkAttestations` passes to the
 * attestation verifier, which resolves, verifies and reads status (SPEC-ENTITY-CARD §12.12). An
 * honest Card carries one of a kind for each party and issuer a relying party may ask about, far
 * fewer than this.
 */
export const MAX_ATTESTATIONS_CHECKED_PER_KIND = 16;

export async function checkAttestations(
  card: EntityCard,
  deps: VerifyCardDeps,
  requirements: readonly AttestationRequirement[] | undefined,
  binding: ResponsiblePartyBinding,
  timeoutMs: number,
): Promise<CheckedAttestation[]> {
  const verifier = deps.attestationVerifier as AttestationVerifier;
  const answers = new Map<string, Promise<unknown>>();
  // Each attestation's checks up to its seam call run without waiting, so the Card's order decides which are admitted.
  const admitted = new Map<string, Set<string>>();
  return Promise.all(
    (card.attestations ?? []).map(async (attestation): Promise<CheckedAttestation> => {
      const { type } = attestation;
      if (!isKnownAttestationType(type)) return { report: { type, verified: false, recognized: false, checked: false } };
      // A kind no requirement names is not checked: its credential is not read, and nothing is resolved for it.
      if (!(requirements ?? []).some((requirement) => requirement.type === type)) return { report: { type, verified: false, checked: false } };
      const reading = readCredential(attestation.vc);
      if ('refused' in reading) return { report: unverifiedAttestation(type, {}, reading.refused) };
      const { stated } = reading;
      const expiresAt = expiresAtOf(stated);
      const stating: StatedParties = { issuer: stated.issuer, subject: stated.subject, ...(expiresAt === undefined ? {} : { expiresAt }) };
      const unverified = (why: Coded & { reason?: string }): CheckedAttestation => ({ report: unverifiedAttestation(type, stating, why), claims: stated.claims });
      const broken = expectationRefusal(stated, {
        type,
        exclusiveOf: KNOWN_ATTESTATION_TYPES,
        context: ATTESTATION_CONTEXT,
        claimsRefusal: ATTESTATION_KIND_RULES[type].claimsRefusal,
      });
      if (broken) return unverified(broken);
      const parties = partiesOf(stated.subject, card);
      const asking = requirementsAsking(requirements, type, parties);
      // One about a party of the Card no requirement of its kind names is not checked further. One
      // about no party of the Card is a copy, which subjectRefusal refuses.
      if (parties.length > 0 && asking.length === 0) return { report: { type, verified: false, checked: false, ...stating } };
      const unbound = subjectRefusal(type, stated.subject, card, binding);
      if (unbound) return unverified(unbound);
      const trustedIssuers = issuersNamed(asking);
      const untrusted = untrustedIssuerReason(trustedIssuers, stated.issuer, `a requirement of ${type} about its subject names`);
      if (untrusted !== undefined) return unverified({ reason: untrusted, ...coded('untrusted_issuer') });
      const ofKind = admitted.get(type) ?? new Set<string>();
      admitted.set(type, ofKind);
      if (!admitWithinBound(ofKind, attestation.vc, MAX_ATTESTATIONS_CHECKED_PER_KIND)) {
        return { report: { type, verified: false, checked: false, ...stating } };
      }
      let answer: unknown;
      try {
        answer = await askOncePerCopy(answers, [type, attestation.vc], () =>
          unlessUnanswered<unknown>('the attestation verifier', UNANSWERED, () =>
            verifier(attestation, { subjectDid: stated.subject, trustedIssuers }),
          verifierDeadline(verifier, timeoutMs)),
        );
      } catch (error) {
        const reason = thrownReason(error, {
          withheld: 'the attestation verifier threw',
          shown: (words) => `the attestation verifier threw: ${words}`,
          tag: '[kya-os]',
          maxLength: WRAPPED_REASON_LENGTH,
        });
        return unverified({ reason, ...coded(refusalCodeOf(error, 'runtime_error')) });
      }
      const verdict = readAttestationAnswer(answer);
      return verdict.verified
        ? { report: { type, verified: true, ...stating, claims: stated.claims }, claims: stated.claims }
        : unverified(verdict);
    }),
  );
}

/** What an attestation's credential states that the result reports: its issuer, subject and end. */
type StatedParties = Pick<CardAttestationResult, 'issuer' | 'subject' | 'expiresAt'>;

/** An attestation of kind `type` reported unverified, with what its credential states and why. */
function unverifiedAttestation(type: string, stating: StatedParties, why: Coded & { reason?: string }): CardAttestationResult {
  const { code, transient, reason } = why;
  return { type, verified: false, ...stating, code, transient, ...(reason === undefined ? {} : { reason }) };
}

const ATTESTATION_ANSWER = "the attestation verifier's answer";

/** What an attestation verdict comes to: verified, or not, with the code of why. */
type AttestationRead = { verified: true } | ({ verified: false; reason?: string } & Coded);

/**
 * What the attestation verifier's `answer` comes to. It verifies only as an object whose `verified`
 * is `true`. One whose `verified` is `false` does not, with its `code` when that is a code of the
 * catalog, else `claim_unverified`, and its `reason` when that is a non-empty string, carried as a
 * refusal's reason is, bounded and free of control characters. An answer that is not an object, a
 * boolean among them, one whose `verified` is not a boolean, and one whose `verified` is `true` and
 * that states a `code`, is no verdict, so the seam is misconfigured: it does not verify, with
 * `configuration_error` and a reason. A boolean is refused
 * because a verifier composed as `(await inner(...)) && other` answers `true` for `inner`'s refusal,
 * which is an object. An answer that throws when looked at does not verify, with `runtime_error`.
 * Each member is read once, inside the `try`, so nothing throws.
 */
function readAttestationAnswer(answer: unknown): AttestationRead {
  if (answer === UNANSWERED) return { verified: false, ...coded('deadline_exceeded') };
  const noVerdict = (reason: string): AttestationRead => ({ verified: false, reason, ...coded('configuration_error') });
  if (typeof answer === 'boolean') {
    return noVerdict(`${ATTESTATION_ANSWER} (${String(answer)}) is a boolean, not an AttestationVerdict, which is read by its verified member`);
  }
  try {
    if (typeof answer !== 'object' || answer === null) {
      return noVerdict(`${ATTESTATION_ANSWER} (${describeValue(answer)}) is not an AttestationVerdict, an object`);
    }
    const { verified, code, reason } = answer as Record<string, unknown>;
    if (verified === true && code !== undefined) {
      return noVerdict(`${ATTESTATION_ANSWER} states verified true and the code ${describeValue(code)}, which contradict each other`);
    }
    if (verified === true) return { verified };
    if (verified !== false) {
      return noVerdict(`the verified member of ${ATTESTATION_ANSWER} (${describeValue(verified)}) is neither true nor false`);
    }
    const given = typeof reason === 'string' && reason.length > 0 ? { reason: sanitizeForMessage(reason, WRAPPED_REASON_LENGTH) } : {};
    return { verified, ...given, ...coded(isRefusalCode(code) ? code : 'claim_unverified') };
  } catch {
    return { verified: false, reason: `${ATTESTATION_ANSWER} threw when it was read`, ...coded('runtime_error') };
  }
}

/**
 * Recompute the live per-request proof. Returns `undefined` when no proof/request/verifier was
 * supplied (the level then rests at the capability floor, no proof lift). Fail-closed: a throwing
 * verifier yields `{ ok:false }` (a demotion) rather than escaping `verifyCard`.
 */
export async function recomputeProof(deps: VerifyCardDeps, timeoutMs: number): Promise<ProofVerifyResult | undefined> {
  const { proofVerifier, proof, request } = deps;
  if (!proofVerifier || proof === undefined || request === undefined) return undefined;
  let answer: unknown;
  try {
    answer = await answerWithinDeadline('the proof verifier', () => proofVerifier(proof, request), timeoutMs);
  } catch (error) {
    return { ok: false, reasons: [error instanceof DeadlineExceededError ? error.message : 'proof_verifier_threw'] };
  }
  return readProofVerdict(answer);
}

/** What `verifyCard` reports for a proof verifier's answer that is not a proof verdict. */
const UNREADABLE_PROOF_VERDICT: ProofVerifyResult = { ok: false, reasons: ['proof_verdict_unreadable'] };
const PROOF_ASSURANCES: readonly unknown[] = ['L3', 'L3-minus'] satisfies readonly ProofAssurance[];

/**
 * The proof verdict `answer`, which the host's proof verifier gave, comes to. The proof verified
 * only when `answer` is an object whose `ok` is the literal `true` and whose `did` is a string; its
 * `level` is kept when it is one a proof can have. On the literal `false` it is a refusal with the
 * `reasons` the answer gave that are strings. Anything else is a refusal with the one reason
 * `proof_verdict_unreadable`: an answer that is not an object, an `ok` that is not a boolean, a
 * verified proof that names no DID, and an answer whose member throws when read. Each member is
 * read once.
 */
function readProofVerdict(answer: unknown): ProofVerifyResult {
  let ok: unknown;
  let did: unknown;
  let level: unknown;
  let reasons: unknown;
  try {
    // Reading a member of `undefined` or `null` throws, and any other value that is not an object has none.
    ({ ok, did, level, reasons } = answer as Record<string, unknown>);
  } catch {
    return UNREADABLE_PROOF_VERDICT;
  }
  if (ok === false) {
    return { ok, reasons: Array.isArray(reasons) ? reasons.filter((reason): reason is string => typeof reason === 'string') : [] };
  }
  if (ok !== true || typeof did !== 'string') return UNREADABLE_PROOF_VERDICT;
  return { ok, did, reasons: [], ...(PROOF_ASSURANCES.includes(level) ? { level: level as ProofAssurance } : {}) };
}
