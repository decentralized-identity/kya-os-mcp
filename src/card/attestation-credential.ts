/**
 * KYA-OS Entity Card: what a credential on a Card states, an attestation's or a capability's, read
 * before anything verifies it, and the rules that hold it to the Card (SPEC-ENTITY-CARD §4.1.2,
 * §9.2). Reading touches no network and checks no signature: it decodes a compact JWT's payload or
 * reads an object's members. What it reads is the issuer's word only once the credential's proof
 * verifies, so `verifyCard` uses it to refuse early, to hold the credential to the Card and to
 * report, and a verifier then checks the proof of the very credential it was read from.
 *
 * A credential is a W3C Verifiable Credential in one of two forms. As an object it is secured by an
 * embedded `proof`. As a compact JWT it is a VC-JWT, with the credential in its `vc` claim (VC Data
 * Model 1.1 §6.3.1), or a credential secured with JOSE, the credential being the payload
 * (VC-JOSE-COSE §3.1.1); the JWS signature is its proof. Either way it names one issuer DID and
 * exactly one subject, whose `id` is a DID.
 *
 * Every time it states is a date as `../utils/rfc3339.ts` reads one, or, in a JWT's `exp` and
 * `nbf`, a NumericDate, and one that is not makes the credential malformed. Its window is every
 * start and every end it states, the latest start and the earliest end deciding, as a delegation
 * hop's is (`./hop-window.ts`), each held with the default clock tolerance of 120 seconds
 * (`../utils/validity-window.ts`).
 */

import { CanonicalJsonError, canonicalizeJson } from '../utils/canonical-json.js';
import { isDid } from '../utils/did-syntax.js';
import { describeValue } from '../utils/describe-value.js';
import { isRecord, issuerOf } from '../utils/guards.js';
import { DATE_TIME_FORM, parseDateTime } from '../utils/rfc3339.js';
import { refusal, type Refusal } from '../utils/refusal.js';
import { DEFAULT_MAX_CLOCK_SKEW_MS, windowBreach } from '../utils/validity-window.js';
import { parseVCJWT } from '../delegation/utils.js';
import { sameDid } from './same-did.js';
import { IDENTITY_ASSURANCE_LEVELS, type EntityType, type KnownAttestationType } from './schema.js';

/** The type of the credential that attests a capability (SPEC-ENTITY-CARD §9.2). */
export const CAPABILITY_ATTESTATION_CREDENTIAL_TYPE = 'CapabilityAttestationCredential';

/** How a credential is secured, and what its proof is checked over. */
export type SecuredCredential =
  | { readonly form: 'data-integrity'; readonly document: Record<string, unknown> }
  | { readonly form: 'jwt'; readonly jwt: string; readonly kid?: string };

/** One bound of a credential's window: the member that states it, what it states, and the instant. */
export interface WindowBound {
  readonly member: string;
  readonly stated: unknown;
  readonly ms: number;
}

/** What a credential states, as {@link readCredential} reads it. None of it is verified. */
export interface StatedCredential {
  /** The entries of its `@context`, in order: none when it states none, and one when it states one that is not an array. */
  readonly contexts: readonly unknown[];
  /** The types it lists for itself. */
  readonly types: readonly string[];
  /** The DID of its issuer. */
  readonly issuer: string;
  /** The DID its one subject has as its `id`. */
  readonly subject: string;
  /** The members of its one subject, `id` among them. */
  readonly claims: Readonly<Record<string, unknown>>;
  /** The latest start it states, when it states one. */
  readonly start?: WindowBound;
  /** The earliest end it states, when it states one. */
  readonly end?: WindowBound;
  /** Its status entries, each an object: none, the one it states, or each of an array it states. */
  readonly statusEntries: readonly Record<string, unknown>[];
  /** How it is secured. */
  readonly secured: SecuredCredential;
}

/** What reading a credential comes to: what it states, or why it is malformed. */
export type CredentialReading = { readonly stated: StatedCredential } | { readonly refused: MalformedCredential };

/** A credential refused as malformed, with the reason. */
export type MalformedCredential = Refusal & { readonly reason: string };

const malformed = (reason: string): { refused: MalformedCredential } => ({ refused: refusal('attestation_malformed', reason) });

/** A start or an end a credential states: the member, and what it states there. */
interface StatedTime {
  member: string;
  stated: unknown;
  /** How `stated` is read: as an RFC 3339 date-time, or as a JWT NumericDate, in seconds. */
  read: 'date-time' | 'numeric-date';
}

/**
 * Read `vc`, a credential as a Card carries it: a compact JWT, or an object. What it states, or,
 * when it is not a credential of either form that names one issuer DID and one subject DID and
 * states each time as a date, why it is malformed (`attestation_malformed`). A credential as an
 * object must have an RFC 8785 form, the JSON its proof signs ({@link noCanonicalForm}).
 */
export function readCredential(vc: unknown): CredentialReading {
  if (typeof vc === 'string') return readJwtCredential(vc);
  if (!isRecord(vc)) return malformed(`the credential (${describeValue(vc)}) is neither an object nor a compact JWT`);
  if (vc.proof === undefined) return malformed('the credential carries no proof');
  const proof: unknown = vc.proof;
  const ends: StatedTime[] = isRecord(proof) && proof.expires !== undefined
    ? [{ member: 'proof.expires', stated: proof.expires, read: 'date-time' }]
    : [];
  const reading = readCredentialMembers(vc, { form: 'data-integrity', document: vc }, { ends });
  if ('refused' in reading) return reading;
  const unwritable = noCanonicalForm(vc);
  return unwritable === undefined ? reading : malformed(unwritable);
}

/**
 * Why `vc` has no RFC 8785 form, or `undefined` when it has one. The `eddsa-jcs-2022` proof of a
 * credential as an object signs that form, so one without it can carry no proof that verifies: a
 * number that is not finite or not a safe integer, a string that is not well-formed Unicode, or
 * nesting deeper than the canonicalizer can write. Such a credential is refused when it is read,
 * after the reasons that name a member and before its issuer is resolved, so it is
 * `attestation_malformed` and never a check that could not decide. The reason names the kind of
 * value only, never a member the credential names.
 */
function noCanonicalForm(vc: Record<string, unknown>): string | undefined {
  try {
    canonicalizeJson(vc);
    return undefined;
  } catch (error) {
    // A CanonicalJsonError reads "Cannot canonicalize <kind> at <path>"; the stack running out is any other error.
    const kind = error instanceof CanonicalJsonError ? error.message.replace(/^Cannot canonicalize /, '').split(' at ')[0] : 'nesting too deep to write';
    return `the credential has no RFC 8785 form, which its proof would sign (${kind})`;
  }
}

/** A compact JWT's credential, read from its `vc` claim or, when it has none, from its payload. */
function readJwtCredential(jwt: string): CredentialReading {
  const parsed = parseVCJWT(jwt);
  if (!parsed || !isRecord(parsed.header) || !isRecord(parsed.payload)) {
    return malformed('the credential is a string that is not a compact JWT with a JSON object as its header and payload');
  }
  const { header, payload } = parsed;
  if (header.kid !== undefined && typeof header.kid !== 'string') return malformed(`the JWT kid ${describeValue(header.kid)} is not a string`);
  const credential: unknown = isRecord(payload.vc) ? payload.vc : payload.vc === undefined ? payload : undefined;
  if (!isRecord(credential)) return malformed(`the JWT vc claim (${describeValue(payload.vc)}) is not an object`);
  for (const claim of ['iss', 'sub'] as const) {
    if (payload[claim] !== undefined && typeof payload[claim] !== 'string') {
      return malformed(`the JWT ${claim} ${describeValue(payload[claim])} is not a string`);
    }
  }
  const secured: SecuredCredential = { form: 'jwt', jwt, ...(header.kid === undefined ? {} : { kid: header.kid as string }) };
  const timeOf = (claim: 'exp' | 'nbf'): StatedTime[] =>
    payload[claim] === undefined ? [] : [{ member: `JWT ${claim}`, stated: payload[claim], read: 'numeric-date' }];
  return readCredentialMembers(credential, secured, {
    iss: payload.iss as string | undefined,
    sub: payload.sub as string | undefined,
    ends: timeOf('exp'),
    starts: timeOf('nbf'),
  });
}

/** What a JWT states beside its credential, which the credential must agree with. */
interface Envelope {
  iss?: string;
  sub?: string;
  /** The ends its secured form states: a JWT's `exp`, or a proof's `expires`. */
  ends: StatedTime[];
  starts?: StatedTime[];
}

/** The members of `credential` read as {@link readCredential} says, with what its `envelope` states. */
function readCredentialMembers(credential: Record<string, unknown>, secured: SecuredCredential, envelope: Envelope): CredentialReading {
  const types = typesOf(credential.type);
  if (types === undefined) return malformed(`the credential's type ${describeValue(credential.type)} is neither a string nor an array of strings`);

  const named = issuerOf(credential.issuer);
  if (credential.issuer !== undefined && named === undefined) {
    return malformed(`the credential's issuer (${describeValue(credential.issuer)}) is neither a string nor an object with a string id`);
  }
  if (named !== undefined && envelope.iss !== undefined && named !== envelope.iss) {
    return malformed(`the credential's issuer ${describeValue(named)} is not the JWT iss ${describeValue(envelope.iss)}`);
  }
  const issuer = envelope.iss ?? named;
  if (!isDid(issuer)) return malformed(`the credential names no issuer DID (${describeValue(issuer)})`);

  const claims = subjectOf(credential.credentialSubject);
  if (claims === undefined) return malformed('the credential does not have exactly one credentialSubject, an object');
  const id: unknown = claims.id;
  if (id !== undefined && envelope.sub !== undefined && id !== envelope.sub) {
    return malformed(`the credential's subject ${describeValue(id)} is not the JWT sub ${describeValue(envelope.sub)}`);
  }
  const subject = id ?? envelope.sub;
  if (!isDid(subject)) return malformed(`the credential's subject has no DID as its id (${describeValue(subject)})`);

  const statusEntries = statusEntriesOf(credential.credentialStatus);
  if (statusEntries === undefined) return malformed('the credential\'s credentialStatus is neither an object nor an array of objects');

  const ends = [
    ...statedTimes(credential, ['validUntil', 'expirationDate']),
    ...envelope.ends,
  ];
  const starts = [
    ...statedTimes(credential, ['validFrom', 'issuanceDate']),
    ...(envelope.starts ?? []),
  ];
  const bounds = { ends: [] as WindowBound[], starts: [] as WindowBound[] };
  for (const [side, times] of [['ends', ends], ['starts', starts]] as const) {
    for (const time of times) {
      const ms = time.read === 'date-time' ? parseDateTime(time.stated) : numericDate(time.stated);
      if (ms === undefined) {
        const form = time.read === 'date-time' ? DATE_TIME_FORM : 'a finite NumericDate';
        return malformed(`the credential's ${time.member} ${describeValue(time.stated)} is not ${form}`);
      }
      bounds[side].push({ member: time.member, stated: time.stated, ms });
    }
  }
  const end = bounds.ends.reduce<WindowBound | undefined>((soonest, bound) => (soonest === undefined || bound.ms < soonest.ms ? bound : soonest), undefined);
  const start = bounds.starts.reduce<WindowBound | undefined>((latest, bound) => (latest === undefined || bound.ms > latest.ms ? bound : latest), undefined);

  const context: unknown = credential['@context'];
  return {
    stated: {
      contexts: Array.isArray(context) ? [...(context as unknown[])] : context === undefined ? [] : [context],
      types,
      issuer,
      subject,
      claims: { ...claims, id: subject },
      ...(start === undefined ? {} : { start }),
      ...(end === undefined ? {} : { end }),
      statusEntries,
      secured,
    },
  };
}

/** The types `type` lists: a string is one, an array of strings is each; anything else, an empty array included, is none. */
function typesOf(type: unknown): string[] | undefined {
  if (typeof type === 'string') return [type];
  if (Array.isArray(type) && type.length > 0 && type.every((entry) => typeof entry === 'string')) return type as string[];
  return undefined;
}

/** The one subject `credentialSubject` names: an object, or the object an array of one holds. */
function subjectOf(credentialSubject: unknown): Record<string, unknown> | undefined {
  if (isRecord(credentialSubject)) return credentialSubject;
  if (Array.isArray(credentialSubject) && credentialSubject.length === 1 && isRecord(credentialSubject[0])) return credentialSubject[0];
  return undefined;
}

/** The status entries `credentialStatus` states: none, the object it is, or each object of an array. */
function statusEntriesOf(credentialStatus: unknown): Record<string, unknown>[] | undefined {
  if (credentialStatus === undefined) return [];
  if (isRecord(credentialStatus)) return [credentialStatus];
  if (Array.isArray(credentialStatus) && credentialStatus.every(isRecord)) return credentialStatus;
  return undefined;
}

/** Each of `members` that `credential` states, as a date-time it states. */
function statedTimes(credential: Record<string, unknown>, members: readonly string[]): StatedTime[] {
  return members
    .filter((member) => credential[member] !== undefined)
    .map((member) => ({ member, stated: credential[member], read: 'date-time' }));
}

/** The instant, in epoch milliseconds, of a JWT NumericDate: a finite number of seconds. */
function numericDate(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value * 1000 : undefined;
}

/**
 * The instant a credential's window ends, as an ISO 8601 date-time in UTC, when it states an end
 * that a date-time can write: a JWT `exp` past the year 275760, the last a date-time reaches, is
 * an end the credential's window keeps, and has no date-time to report.
 */
export function expiresAtOf(stated: StatedCredential): string | undefined {
  if (stated.end === undefined) return undefined;
  const at = new Date(stated.end.ms);
  return Number.isNaN(at.getTime()) ? undefined : at.toISOString();
}

/** What a credential on a Card is held to, beyond being well formed. */
export interface CredentialExpectation {
  /** The type the credential must list for itself: the attestation's `type`, or the capability credential's. */
  readonly type: string;
  /** Types of which the credential may list only `type`: the attestation kinds, so that one credential is of one kind. */
  readonly exclusiveOf?: readonly string[];
  /** A context the credential's `@context` must list, after the base context of its data model. */
  readonly context?: string;
  /** Why the members of its subject break the rule of its kind, or `undefined` when they keep it. */
  readonly claimsRefusal?: (claims: Readonly<Record<string, unknown>>) => string | undefined;
  /** The parties the credential may be about, as DIDs; any party when left out. */
  readonly parties?: readonly string[];
}

/**
 * The base contexts of the Verifiable Credentials data models, one of which a credential lists
 * first in its `@context`: VC Data Model 2.0's, and 1.1's, whose VC-JWT form a credential may take.
 */
export const VC_BASE_CONTEXTS: readonly string[] = ['https://www.w3.org/ns/credentials/v2', 'https://www.w3.org/2018/credentials/v1'];

/**
 * Why `stated` is not a credential the Card may carry as `expectation` says, or `undefined` when it
 * is, asked in this order, each refused as `attestation_malformed` but the last: it does not list
 * the type; it lists another type of `exclusiveOf`; its `@context` does not list a base context
 * first, or does not list `context`; the members of its subject break its kind's rule; or it is
 * about none of the parties (`attestation_subject_mismatch`).
 */
export function expectationRefusal(stated: StatedCredential, expectation: CredentialExpectation): (Refusal & { readonly reason: string }) | undefined {
  const { type, exclusiveOf, context, parties } = expectation;
  if (!stated.types.includes(type)) {
    return refusal('attestation_malformed', `the credential's type ${describeValue(stated.types)} does not list ${describeValue(type)}`);
  }
  const kinds = exclusiveOf === undefined ? [] : stated.types.filter((listed, at) => exclusiveOf.includes(listed) && stated.types.indexOf(listed) === at);
  if (kinds.length > 1) {
    return refusal('attestation_malformed', `the credential's type lists more than one kind, ${kinds.join(' and ')}, where a credential is of one kind`);
  }
  if (context !== undefined && !(VC_BASE_CONTEXTS.includes(stated.contexts[0] as string) && stated.contexts.includes(context))) {
    return refusal(
      'attestation_malformed',
      `the credential's @context does not list a base context, ${VC_BASE_CONTEXTS.join(' or ')}, first and ${context}, which defines ${type}`,
    );
  }
  const broken = expectation.claimsRefusal?.(stated.claims);
  if (broken !== undefined) return refusal('attestation_malformed', broken);
  if (parties !== undefined && !parties.some((party) => sameDid(party, stated.subject))) {
    return refusal('attestation_subject_mismatch', `the credential is about ${describeValue(stated.subject)}, which is not the party it was expected to be about`);
  }
  return undefined;
}

/**
 * Why `stated` is not valid at `nowMs`, in epoch milliseconds, or `undefined` when it is: `nowMs`
 * is past its end (`attestation_expired`) or before its start (`attestation_not_yet_valid`), each
 * held with the default clock tolerance.
 */
export function windowRefusal(stated: StatedCredential, nowMs: number): (Refusal & { readonly reason: string }) | undefined {
  const breach = windowBreach(stated.start?.ms, stated.end?.ms, nowMs, DEFAULT_MAX_CLOCK_SKEW_MS);
  if (breach === 'expired' && stated.end) {
    return refusal('attestation_expired', `the credential expired: its ${stated.end.member} ${describeValue(stated.end.stated)} is in the past`);
  }
  if (breach === 'not_yet_valid' && stated.start) {
    return refusal('attestation_not_yet_valid', `the credential is not yet valid: its ${stated.start.member} ${describeValue(stated.start.stated)} is in the future`);
  }
  return undefined;
}

/**
 * The rule of each attestation kind this version defines (SPEC-ENTITY-CARD §4.1.2, SPEC.md §6.10):
 * what it is about, and so whether it may be about the Entity, given the Card's `entityType`, and
 * what the members of its subject must hold: a KYC credential's `verificationLevel` is one of
 * {@link IDENTITY_ASSURANCE_LEVELS}, and either kind's `provider`, when stated, a non-empty string.
 * Its subject may state other members. Either kind may be about the Card's `responsibleParty`
 * while the Card binds it, since the Card does not say what that party is.
 */
export interface AttestationKindRule {
  /** What a credential of the kind is about, as the reason a credential is refused names it. */
  readonly about: string;
  /** Whether a credential of the kind may be about an Entity of `entityType`: one that is not what the kind is about may not. */
  readonly aboutEntity: (entityType: EntityType) => boolean;
  /** Why the members of the credential's subject break the kind's rule, or `undefined`. */
  readonly claimsRefusal: (claims: Readonly<Record<string, unknown>>) => string | undefined;
}

export const ATTESTATION_KIND_RULES: Readonly<Record<KnownAttestationType, AttestationKindRule>> = Object.freeze({
  // A KYC check is of a person, and only a human Entity is one.
  KYCCredential: {
    about: 'a person',
    aboutEntity: (entityType) => entityType === 'human',
    claimsRefusal: (claims) =>
      (IDENTITY_ASSURANCE_LEVELS as readonly unknown[]).includes(claims.verificationLevel)
        ? providerRefusal('KYCCredential', claims)
        : `a KYCCredential states its verificationLevel as one of ${IDENTITY_ASSURANCE_LEVELS.join(', ')}, not ${describeValue(claims.verificationLevel)}`,
  },
  // A KYB check is of an organisation, and a human Entity is a person, not one.
  KYBCredential: {
    about: 'an organisation',
    aboutEntity: (entityType) => entityType !== 'human',
    claimsRefusal: (claims) => providerRefusal('KYBCredential', claims),
  },
});

/** Why a KYC or KYB credential's `provider`, which it may leave out, is not a non-empty string. */
function providerRefusal(kind: KnownAttestationType, claims: Readonly<Record<string, unknown>>): string | undefined {
  const { provider } = claims;
  return provider === undefined || (typeof provider === 'string' && provider.length > 0)
    ? undefined
    : `a ${kind} states its provider, when it states one, as a non-empty string, not ${describeValue(provider)}`;
}

/** Why the members of a capability credential's subject break its rule: it must name `name` as its `capability`. */
export function capabilityClaimsRefusal(name: string): (claims: Readonly<Record<string, unknown>>) => string | undefined {
  return (claims) =>
    claims.capability === name
      ? undefined
      : `the credential attests the capability ${describeValue(claims.capability)}, not ${describeValue(name)}`;
}
