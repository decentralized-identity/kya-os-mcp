/**
 * KYA-OS Entity Card: the attestations a relying party requires of a Card (SPEC-ENTITY-CARD
 * §4.1.2). No attestation refuses a Card by itself; one a relying party requires does, so that `ok`
 * covers it. A requirement names a kind this version defines and, for a `KYCCredential`, the lowest
 * identity assurance level it takes. It is met when an attestation of that kind on the Card
 * verified, at that level or above where one is named.
 */

import { describeValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import { coded, type Coded } from '../utils/refusal.js';
import { isTransientRefusal } from '../refusal-codes.js';
import {
  IDENTITY_ASSURANCE_LEVELS,
  KNOWN_ATTESTATION_TYPES,
  isKnownAttestationType,
  type IdentityAssuranceLevel,
  type KnownAttestationType,
} from './schema.js';
import type { CardAttestationResult } from './verify.js';

/**
 * An attestation a relying party requires of a Card: one of kind `type` that verifies, and, for a
 * `KYCCredential` with `minLevel`, one whose `verificationLevel` is `minLevel` or above, in the
 * order of {@link IDENTITY_ASSURANCE_LEVELS}.
 */
export interface AttestationRequirement {
  readonly type: KnownAttestationType;
  readonly minLevel?: IdentityAssuranceLevel;
}

/**
 * Whether a requirement was met and, when not, the code and reason of why: the code of an
 * attestation of its kind that did not verify, a transient one first, since asking again may lift
 * it; otherwise `attestation_required`, for a Card that carries none of its kind, or whose verified
 * ones are below its `minLevel`.
 */
export type AttestationRequirementResult = AttestationRequirement & ({ met: true } | ({ met: false; reason: string } & Coded));

const REQUIREMENT_MEMBERS: readonly string[] = ['type', 'minLevel'];

/**
 * Why `value` is not a list of requirements, or `undefined` when it is one. Each requirement must
 * name a kind this version defines; its `minLevel`, when stated, must be a level and is taken only
 * by a `KYCCredential`, since a `KYBCredential` states none; and it may have no other member, so a
 * misspelt `minLevel` is refused rather than read as no level.
 */
export function attestationRequirementsRefusal(value: unknown): string | undefined {
  if (!Array.isArray(value)) return `requireAttestations must be an array of requirements, not ${describeValue(value)}`;
  for (const [index, requirement] of (value as unknown[]).entries()) {
    const at = `requireAttestations[${index}]`;
    if (!isRecord(requirement)) return `${at} must be an object, not ${describeValue(requirement)}`;
    const stray = Object.keys(requirement).find((member) => !REQUIREMENT_MEMBERS.includes(member));
    if (stray !== undefined) return `${at} has the member ${describeValue(stray)}, where a requirement has only type and minLevel`;
    const { type, minLevel } = requirement;
    if (typeof type !== 'string' || !isKnownAttestationType(type)) {
      return `${at}.type must be one of ${KNOWN_ATTESTATION_TYPES.join(', ')}, not ${describeValue(type)}`;
    }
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

/** The rank of a level in {@link IDENTITY_ASSURANCE_LEVELS}, or -1 for a value that is not one. */
const rank = (level: unknown): number => (IDENTITY_ASSURANCE_LEVELS as readonly unknown[]).indexOf(level);

/**
 * Whether each of `requirements` is met by `attestations`, the Card's attestations as `verifyCard`
 * reported them, in the order the requirements were given.
 */
export function checkAttestationRequirements(
  requirements: readonly AttestationRequirement[],
  attestations: readonly CardAttestationResult[],
): AttestationRequirementResult[] {
  return requirements.map(({ type, minLevel }) => {
    const required = { type, ...(minLevel === undefined ? {} : { minLevel }) };
    const named = minLevel === undefined ? type : `${type} at ${minLevel} or above`;
    const ofKind = attestations.map((entry, index) => ({ entry, index })).filter(({ entry }) => entry.type === type);
    const meets = ({ entry }: { entry: CardAttestationResult }): boolean =>
      entry.verified && (minLevel === undefined || rank(entry.claims?.verificationLevel) >= rank(minLevel));
    if (ofKind.some(meets)) return { ...required, met: true };
    // With none of its kind refused, each of its kind verified below the level, or there is none.
    const refused = ofKind.filter(({ entry }) => !entry.verified);
    const deciding = refused.find(({ entry }) => isTransientRefusal(entry.code)) ?? refused[0];
    const code = deciding?.entry.code ?? 'attestation_required';
    const reason =
      deciding !== undefined
        ? `no ${named} verified: attestation ${deciding.index} was refused as ${code}`
        : ofKind.length === 0
          ? `the Card carries no ${type}`
          : `no ${named} verified: each ${type} that verified is below ${minLevel}`;
    return { ...required, met: false, reason, ...coded(code) };
  });
}
