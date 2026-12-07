/**
 * KYA-OS Entity Card: the attestations a relying party requires of a Card (SPEC-ENTITY-CARD
 * §4.1.2). No attestation refuses a Card by itself; one a relying party requires does, so that `ok`
 * covers it. A requirement names a kind this version defines, whose credential it asks for (the
 * Entity's, or the Card's responsible party's), the issuers the relying party trusts for it and, for
 * a `KYCCredential`, the lowest identity assurance level it takes. It is met when an attestation of
 * that kind on the Card, about that party and from one of those issuers, verified, at that level or
 * above where one is named. One marked `required: false` is checked and reported, and refuses
 * nothing. The issuers a relying party trusts for a kind and a party are the ones its requirements
 * of that kind and party name, and no others: an attestation no requirement asks for is not checked,
 * so nothing is resolved for it and it carries no code.
 */

import { isDid } from '../utils/did-syntax.js';
import { describeValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import { coded, type Coded } from '../utils/refusal.js';
import { isTransientRefusal } from '../refusal-codes.js';
import { ATTESTATION_KIND_RULES } from './attestation-credential.js';
import { issuerTrust, sameDid } from './same-did.js';
import {
  ATTESTATION_SUBJECTS,
  IDENTITY_ASSURANCE_LEVELS,
  KNOWN_ATTESTATION_TYPES,
  isKnownAttestationType,
  type AttestationSubject,
  type EntityCard,
  type IdentityAssuranceLevel,
  type KnownAttestationType,
} from './schema.js';
import type { CardAttestationResult } from './verify.js';
import type { ResponsiblePartyBinding } from './verify-claims.js';

/**
 * An attestation a relying party requires of a Card: one of kind `type`, about `subject`, issued by
 * one of `issuers`, that verifies, and, for a `KYCCredential` with `minLevel`, one whose
 * `verificationLevel` is `minLevel` or above, in the order of {@link IDENTITY_ASSURANCE_LEVELS}.
 */
export interface AttestationRequirement {
  /** The kind required. */
  readonly type: KnownAttestationType;
  /** Whose credential: the Entity's, or the Card's `responsibleParty`'s while the Card binds it. */
  readonly subject: AttestationSubject;
  /**
   * The DIDs of the issuers the relying party trusts for this requirement, at least one. A
   * credential's issuer is matched as the same DID, spelled as `didNormalForm` writes it.
   */
  readonly issuers: readonly string[];
  /** For a `KYCCredential`, the lowest `verificationLevel` it takes. */
  readonly minLevel?: IdentityAssuranceLevel;
  /**
   * Whether the Card must meet it to be `ok`: `true` when left out. One that is `false` names the
   * issuers trusted for its kind and party, and is checked and reported as any other is, so a
   * relying party can check an attestation where a Card carries one without refusing a Card that
   * carries none.
   */
  readonly required?: boolean;
}

/**
 * Whether a requirement was met and, when not, the code and reason of why: the code of an
 * attestation that did not verify and would have met it if it had, a transient one first, since
 * asking again may lift it; otherwise `attestation_required`, with the reason none could. A met
 * requirement says whether it speaks for the caller, as `forCaller`.
 */
export type AttestationRequirementResult = AttestationRequirement & (
  | {
      met: true;
      /**
       * Whether the met requirement speaks for the caller: `true` only when `verifyCard`'s `proof`
       * verified and its DID is the Card's `id`, compared as {@link sameDid} compares them. A Card is
       * public and any caller can present one, so a relying party that grants a caller anything for
       * a met requirement does so only when this is `true` (SPEC-ENTITY-CARD §4.1.2).
       */
      forCaller: boolean;
    }
  | ({ met: false; reason: string } & Coded)
);

/**
 * An attestation as `verifyCard` checked it: its entry in the report, and the members of its
 * credential's subject as the credential states them, whether or not it verified, when it could be
 * read. The report gives those members only for one that verified; the requirements read them for
 * the others too, only to tell whether one could have met a requirement had it verified.
 */
export interface CheckedAttestation {
  readonly report: CardAttestationResult;
  readonly claims?: Readonly<Record<string, unknown>>;
}

const REQUIREMENT_MEMBERS: readonly string[] = ['type', 'subject', 'issuers', 'minLevel', 'required'];

/**
 * Why `value` is not a list of requirements, or `undefined` when it is one. Each requirement must
 * name a kind this version defines, a `subject` of {@link ATTESTATION_SUBJECTS} and, as `issuers`,
 * at least one DID; its `minLevel`, when stated, must be a level and is taken only by a
 * `KYCCredential`, since a `KYBCredential` states none; its `required`, when stated, must be a
 * boolean; and it may have no other member, so a misspelt member is refused rather than read as
 * left out.
 */
export function attestationRequirementsRefusal(value: unknown): string | undefined {
  if (!Array.isArray(value)) return `requireAttestations must be an array of requirements, not ${describeValue(value)}`;
  for (const [index, requirement] of (value as unknown[]).entries()) {
    const at = `requireAttestations[${index}]`;
    if (!isRecord(requirement)) return `${at} must be an object, not ${describeValue(requirement)}`;
    const stray = Object.keys(requirement).find((member) => !REQUIREMENT_MEMBERS.includes(member));
    if (stray !== undefined) return `${at} has the member ${describeValue(stray)}, where a requirement has only type, subject, issuers, minLevel and required`;
    const { type, subject, issuers, minLevel, required } = requirement;
    if (typeof type !== 'string' || !isKnownAttestationType(type)) {
      return `${at}.type must be one of ${KNOWN_ATTESTATION_TYPES.join(', ')}, not ${describeValue(type)}`;
    }
    if (!(ATTESTATION_SUBJECTS as readonly unknown[]).includes(subject)) {
      return `${at}.subject must be one of ${ATTESTATION_SUBJECTS.join(', ')}, not ${describeValue(subject)}`;
    }
    if (!Array.isArray(issuers) || issuers.length === 0) {
      return `${at}.issuers must name at least one issuer DID the relying party trusts, not ${Array.isArray(issuers) ? 'an empty array' : describeValue(issuers)}`;
    }
    const notDid = (issuers as unknown[]).findIndex((issuer) => !isDid(issuer));
    if (notDid !== -1) return `${at}.issuers[${notDid}] must be a DID, not ${describeValue((issuers as unknown[])[notDid])}`;
    if (required !== undefined && typeof required !== 'boolean') return `${at}.required must be true or false, not ${describeValue(required)}`;
    if (minLevel === undefined) continue;
    if (type !== 'KYCCredential') return `${at}.minLevel is taken only by a KYCCredential, since a ${type} states no level`;
    if (!(IDENTITY_ASSURANCE_LEVELS as readonly unknown[]).includes(minLevel)) {
      return `${at}.minLevel must be one of ${IDENTITY_ASSURANCE_LEVELS.join(', ')}, not ${describeValue(minLevel)}`;
    }
  }
  return undefined;
}

/**
 * Throw a `TypeError` naming the option, as `[kya-os] <path>requireAttestations ...`, for a value
 * {@link attestationRequirementsRefusal} refuses. `undefined` requires nothing and passes.
 */
export function assertAttestationRequirements(value: unknown, path = ''): asserts value is readonly AttestationRequirement[] | undefined {
  const refusal = value === undefined ? undefined : attestationRequirementsRefusal(value);
  if (refusal !== undefined) throw new TypeError(`[kya-os] ${path}${refusal}`);
}

/**
 * The requirements of `requirements` that ask for an attestation of kind `type` about one of
 * `parties`, the parties of the Card its credential is about: none when the credential is about no
 * party a requirement of its kind names, or there are no requirements.
 */
export function requirementsAsking(
  requirements: readonly AttestationRequirement[] | undefined,
  type: KnownAttestationType,
  parties: readonly AttestationSubject[],
): AttestationRequirement[] {
  return (requirements ?? []).filter((requirement) => requirement.type === type && parties.includes(requirement.subject));
}

/** The issuers `requirements` name, each trusted for the kind and the party it names. */
export function issuersNamed(requirements: readonly AttestationRequirement[]): string[] {
  return requirements.flatMap((requirement) => [...requirement.issuers]);
}

/** The rank of a level in {@link IDENTITY_ASSURANCE_LEVELS}, or -1 for a value that is not one. */
const rank = (level: unknown): number => (IDENTITY_ASSURANCE_LEVELS as readonly unknown[]).indexOf(level);

/**
 * Whether `claims`, a KYC credential's subject as it states it, are at `minLevel` or above: `true`
 * with no `minLevel`, and `undefined` where they state no level, since such a credential is
 * malformed and says nothing of the level it would have stated.
 */
function atLevel(claims: Readonly<Record<string, unknown>> | undefined, minLevel: IdentityAssuranceLevel | undefined): boolean | undefined {
  if (minLevel === undefined) return true;
  const stated = rank(claims?.verificationLevel);
  return stated === -1 ? undefined : stated >= rank(minLevel);
}

/** How a reason names the party a requirement's `subject` is. */
const PARTY: Readonly<Record<AttestationSubject, string>> = { entity: 'Entity', responsibleParty: 'responsibleParty' };

/**
 * Whether each of `requirements` is met by `attestations`, the Card's attestations as `verifyCard`
 * checked them, in the order the requirements were given. A requirement of the `responsibleParty`
 * is met only while `binding` holds, and is refused with the code of the check that could not
 * decide it while it was not decided, or as `attestation_required` once a check decided it does not
 * hold, whatever the attestations about that DID. An attestation could have met a
 * requirement when, as far as its credential could be read, it is of the kind, about the party the
 * requirement names and that kind may be about, from an issuer the requirement names, and at its
 * level: the one that decides an unmet requirement's code is one of these that did not verify, a
 * transient one first, so a requirement is never refused as transient when asking again cannot
 * meet it. A met requirement carries `forCaller`, whether the caller's proof verified and its DID
 * is the Card's `id`.
 */
export function checkAttestationRequirements(
  requirements: readonly AttestationRequirement[],
  attestations: readonly CheckedAttestation[],
  card: Pick<EntityCard, 'id' | 'entityType' | 'responsibleParty'>,
  binding: ResponsiblePartyBinding,
  forCaller: boolean,
): AttestationRequirementResult[] {
  return requirements.map(({ type, subject, issuers, minLevel, required }) => {
    const echoed = { type, subject, issuers: [...issuers], ...(minLevel === undefined ? {} : { minLevel }), ...(required === undefined ? {} : { required }) };
    const party = subject === 'entity' ? card.id : card.responsibleParty;
    // A party the Card names but does not bind can be met by nothing; one whose binding was not decided may be, asked again.
    if (subject === 'responsibleParty' && party !== undefined && !binding.bound) {
      return binding.undecided
        ? { ...echoed, met: false, reason: `the Card's binding of its responsibleParty, whose ${type} it requires, was not decided: ${binding.why}`, ...binding.undecided }
        : { ...echoed, met: false, reason: `the Card does not bind its responsibleParty, whose ${type} it requires: ${binding.why}`, ...coded('attestation_required') };
    }
    // The kind may be about the party: for the Entity, or a responsibleParty that is the Entity, its kind must be what the Entity is.
    const possible = party !== undefined
      && (ATTESTATION_KIND_RULES[type].aboutEntity(card.entityType) || (subject === 'responsibleParty' && !sameDid(party, card.id)));
    // Each fact is true, false, or undefined where the credential could not be read to say. No
    // credential is about a party the requirement cannot have, however little of it could be read.
    const facts = attestations
      .map(({ report, claims }, index) => ({ report, index, claims }))
      .filter(({ report }) => report.type === type)
      .map(({ report, index, claims }) => ({
        report,
        index,
        about: !possible ? false : report.subject === undefined ? undefined : sameDid(report.subject, party as string),
        listed: report.issuer === undefined ? undefined : issuerTrust(issuers, report.issuer) === 'trusted',
        atLevel: atLevel(claims, minLevel),
      }));
    if (facts.some(({ report, about, listed, atLevel }) => report.verified && about === true && listed === true && atLevel === true)) {
      return { ...echoed, met: true, forCaller };
    }
    const could = (fact: boolean | undefined): boolean => fact !== false;
    const refused = facts.filter(({ report, about, listed, atLevel }) => !report.verified && could(about) && could(listed) && could(atLevel));
    // A transient refusal first, since asking again may meet the requirement; then one whose
    // credential was read; then one that could not be read; each in the Card's order.
    const read = ({ about, listed, atLevel }: (typeof facts)[number]): boolean => about === true && listed === true && atLevel === true;
    const deciding = refused.find(({ report }) => isTransientRefusal(report.code)) ?? refused.find(read) ?? refused[0];
    const code = deciding?.report.code ?? 'attestation_required';
    const named = `${type}${minLevel === undefined ? '' : ` at ${minLevel} or above`} about the ${PARTY[subject]}`;
    let reason: string;
    if (deciding !== undefined) reason = `no ${named} verified: attestation ${deciding.index} was refused as ${code}`;
    else if (party === undefined) reason = `the Card names no responsibleParty, whose ${type} it requires`;
    else if (!possible) reason = `a ${type} is about ${ATTESTATION_KIND_RULES[type].about}, and the Card's entityType is ${card.entityType}`;
    else if (!facts.some(({ about }) => about)) reason = `the Card carries no ${type} about the ${PARTY[subject]}`;
    else if (!facts.some(({ about, listed }) => about && listed)) reason = `no ${type} about the ${PARTY[subject]} is from an issuer the requirement names`;
    else reason = `each ${type} about the ${PARTY[subject]} from an issuer the requirement names states a level below ${minLevel}`;
    return { ...echoed, met: false, reason, ...coded(code) };
  });
}
