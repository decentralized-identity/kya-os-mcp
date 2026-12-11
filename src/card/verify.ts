/**
 * KYA-OS Entity Card — VERIFY (the proof half).
 *
 * Verify a resolved card's claims via injected, level-AGNOSTIC crypto seams (the pattern
 * `validateLevel2` uses for its `signatureVerifier`, keeping `@kya-os/mcp` free of any mcp-i-core
 * runtime dep) and RECOMPUTE the conformance level — the self-declared `conformanceLevel` is NEVER
 * trusted; the LEVEL is derived here, never baked into a function name. Four fail-closed seams the
 * SPEC §9/§11 ladder needs:
 *   - `capabilityVerifier`  — per-capability attestation check (L1 floor if omitted);
 *   - `accountabilityVerifier` — delegation edge: `responsibleParty === issuer(rootVC)`, `leaf-invoker
 *     === proof.did` (via `ctx.proofDid`), AND the chain `fresh` L3 gate (./delegation);
 *   - `proofVerifier` + `proof`/`request` — the live per-request holder-of-key proof (./proof);
 *   - `statusListChecker` — W3C Bitstring Status List v1.0 liveness (./revocation).
 *     A card that declares `revocation` is refused without it.
 * Fail-closed everywhere: a missing/expired/revoked artifact DEMOTES the level (L3→L2→L1) and never
 * errors open; an unreachable/stale status list OR stale delegation chain demotes L3→L2.
 * This module weighs the verdicts into `ok` and the level. Each verifier is asked, and its answer
 * read, in `./verify-claims`, and the status list in `./verify-revocation`.
 */

import {
  EntityTypeSchema,
  type EntityCard,
  type EntityType,
  type ConformanceLevel,
  type Capability,
  type Attestation,
} from './schema.js';
import type { BitstringRevocationChecker } from './revocation.js';
import { dependencyTimeout } from '../utils/deadline.js';
import { coded, decidingRefusal } from '../utils/refusal.js';
import type { RefusalCoding } from '../delegation/vc-verifier.types.js';
import type { RefusalCode } from '../refusal-codes.js';
import {
  checkCardRevocation,
  demoteOnRevocation,
  reportedRevocation,
  verifiedRoot,
  type CardRevocation,
} from './verify-revocation.js';
import type { ProofAssurance, ProofVerifyResult } from './proof/index.js';
import { sameDid } from './same-did.js';
import { checkAccountability, checkAttestations, checkCapabilities, recomputeProof, responsiblePartyBinding } from './verify-claims.js';
import { assertTrustedRootIssuers } from '../delegation/root-admission.js';
import {
  assertAttestationRequirements,
  checkAttestationRequirements,
  type AttestationRequirement,
  type AttestationRequirementResult,
} from './attestation-requirements.js';
import { warnOfUnaskedAttestationVerifier } from './unasked-verifier-warning.js';
import type { ToolRequest } from '../proof/generator.js';

export const ENTITY_TYPES: readonly EntityType[] = EntityTypeSchema.options;

export const DEFAULT_TRUSTED_ISSUERS = ['did:web:example.com'] as const;

// ── Pluggable verification seams (level-AGNOSTIC; crypto lives in the runtime) ─

export interface CapabilityCheckResult {
  /** Capability names whose attestation verified (eligible for L2). */
  verified: string[];
  /** Capability names that were self-declared (bare string) or failed. */
  unverified: string[];
  /**
   * True iff every attested capability's status was read from a LIVE list (§9.3 L3 gate). Omitted ⇒ unknown ⇒ no demotion;
   * any other value but the literal `true` reads as `false`.
   */
  fresh?: boolean;
}

/**
 * Verifies capability attestations. Deliberately NOT named for a level — the level is DERIVED
 * downstream (see `deriveConformanceLevel`). `createCapabilityVerifier` builds the library's, which
 * checks each capability's `CapabilityAttestationCredential` (SPEC-ENTITY-CARD §9.2); a runtime may
 * supply its own.
 */
export type CapabilityVerifier = (
  capabilities: Capability[],
  ctx: { subjectDid: string; trustedIssuers: readonly string[] },
) => Promise<CapabilityCheckResult>;

/**
 * An attestation verifier's verdict on one attestation. `verified` is `true` only when its
 * credential's issuer is on `trustedIssuers`, it is inside its window, its proof verifies under that
 * issuer's key and its status, when it states one, is read and not revoked. One that did not verify
 * may say why: `code`,
 * a code of `REFUSAL_CODES` (`claim_unverified` when it gives none, or gives a value that is not
 * one), and `reason`, text for people, carried bounded and stripped of control characters.
 * A verdict is an object, so a refusal is truthy: read `verified === true`, and never test a
 * verdict itself, as `if (verdict)` or `verdict && other` would, which reads a refusal as verified.
 */
export interface AttestationVerdict {
  verified: boolean;
  code?: RefusalCode;
  reason?: string;
}

/**
 * Verifies a single attestation's credential: its issuer is on `trustedIssuers`, it is inside its
 * window at the verifier's clock, its proof verifies under that issuer's key, and its status, when it
 * states one, is not revoked. `verifyCard` asks it only about an attestation of a kind this version
 * defines whose credential it has read and held to the Card and to the relying party's requirements
 * (SPEC-ENTITY-CARD §4.1.2): its own type is the attestation's `type` and no other kind, it lists the
 * attestation context, it is about `ctx.subjectDid`, a party the Card is bound to, and its issuer is
 * one a requirement of its kind about that party names, as are all of `ctx.trustedIssuers`. It answers an
 * {@link AttestationVerdict}, and only `{ verified: true }` verifies. A boolean is not a verdict: a
 * verifier composed as `(await inner(...)) && other` answers `true` for `inner`'s refusal, since that
 * is an object, so a boolean answer, or any other that is not a verdict, does not verify and is
 * reported with `configuration_error`. One that throws does not verify that attestation, which is
 * reported with `runtime_error`, or the code a thrown refusal carries, and `verifyCard` still
 * resolves. `createAttestationVerifier` builds one.
 */
export type AttestationVerifier = (
  attestation: Attestation,
  ctx: { subjectDid: string; trustedIssuers: readonly string[] },
) => Promise<AttestationVerdict>;

/**
 * One attestation on the Card as {@link verifyCard} reports it (SPEC-ENTITY-CARD §4.1.2). `type` is
 * the attestation's. `checked: false` marks one the relying party did not ask for, which was not
 * checked and carries no code: one of a kind this version does not define, also marked
 * `recognized: false`; one of a kind no requirement of `requireAttestations` names; and one whose
 * credential is about a party of the Card no requirement of its kind names. For one of a kind this
 * version defines, `issuer`, `subject` and `expiresAt` are what its credential states, when it was
 * read, and are the issuer's word only when `verified` is `true`; `claims`, the members of the
 * credential's subject, is reported only then. One that was checked and did not verify carries the
 * `code` of why, whether it is `transient`, and a `reason`. A display shows as verified only an
 * entry whose `verified` is `true`.
 */
export interface CardAttestationResult extends RefusalCoding {
  type: string;
  verified: boolean;
  /** `false` for an attestation that was not checked, since the relying party did not ask for it. */
  checked?: false;
  /** `false` for an attestation of a kind this version does not define. */
  recognized?: false;
  /** The DID of the credential's issuer. */
  issuer?: string;
  /** The DID of the party the credential is about. */
  subject?: string;
  /** When the credential's window ends, as an ISO 8601 date-time in UTC: the earliest end it states, when a date-time can write it. */
  expiresAt?: string;
  /** The members of the credential's subject, its `id` among them; only on a verified entry. */
  claims?: Readonly<Record<string, unknown>>;
  /** Why it did not verify. */
  reason?: string;
}

/**
 * The accountability seam's verdict. `fresh` is the freshness channel a bare boolean cannot express
 * (SPEC §9.3/§12.6): a stale-but-non-revoked chain stays `verified:true` (keeps §10.6's cached L2)
 * yet `fresh:false` demotes L3→L2; omitted `fresh` ⇒ freshness UNKNOWN so no demotion (back-compat).
 * `verifyCard` reads only a literal `true` as verified, and a `fresh` that is present and not a
 * boolean as `false`, so a malformed verdict neither grants authority nor keeps L3.
 */
export interface AccountabilityResult {
  /** True iff the delegation edge verified (`responsibleParty === issuer(rootVC)`, leaf-invoker join). */
  verified: boolean;
  /**
   * True iff every leaf/chain delegation credential status was read from a LIVE list (drives L2→L3).
   * Omitted or `undefined`, freshness is unknown; any other value but `true` reads as `false`.
   */
  fresh?: boolean;
  /**
   * The `statusListCredential` URL that the status entry of the chain's root credential names, read
   * from the credential whose proof the verifier checked. The responsible party keeps the list at
   * that URL, so its list there counts for the Card's `revocation` entry. It is read only from a
   * verdict whose `verified` is `true`, and only when it is a non-empty string; omitted, the
   * responsible party keeps only the URLs the checker's `statusListIssuers` binds to it.
   */
  rootStatusList?: string;
}

/**
 * Verifies the accountability edge: resolve `card.delegationRef` → the signed
 * DelegationCredential chain and confirm `card.responsibleParty === issuerDid(rootVC)` AND —
 * when a live proof accompanies the request — the leaf invoker `=== ctx.proofDid` (the
 * delegation/accountability JOIN of ./delegation, recomputed, asserted nowhere). `proofDid` is
 * OPTIONAL and additive: implementations that ignore it keep the L2 offline check unchanged.
 * Returns a bare boolean (DEPRECATED alias) or an {@link AccountabilityResult} carrying `fresh`.
 * A verified responsible party's status list also counts for the Card's `revocation` entry, at the
 * URL the verdict reports as `rootStatusList` or one the configuration binds to it (see
 * `statusListChecker`). Reporting `verified: true` is an authority grant: the host must verify
 * every hop's proof, continuity, attenuation, expiry and revocation under its policy, bind the
 * resolved chain to this Card and its leaf, and confirm the root equality. A structural check or
 * a Card-supplied root alone is insufficient. The host must authorize that root for this Card;
 * `trustedIssuers` is attestation policy, not an automatic root pin. See SPEC-ENTITY-CARD §10.3.
 */
export type AccountabilityVerifier = (
  card: EntityCard,
  ctx: { trustedIssuers: readonly string[]; proofDid?: string },
) => Promise<boolean | AccountabilityResult>;

/**
 * Recompute a live per-request holder-of-key proof against the request it must bind. The
 * caller pre-binds the crypto seams (e.g. `verifyCardProof(proof, req, deps)` from ./proof);
 * `@kya-os/mcp` ships only this interface. Fail-closed: a rejected promise DEMOTES, never throws
 * out of `verifyCard`.
 */
export type CardProofVerifier = (
  proof: unknown,
  request: ToolRequest,
) => Promise<ProofVerifyResult>;

export interface VerifyCardDeps {
  /** Verifies capability attestations, e.g. `createCapabilityVerifier`. If omitted, capabilities are L1. */
  capabilityVerifier?: CapabilityVerifier;
  /**
   * Verifies an attestation's credential (a KYC or KYB credential), e.g. `createAttestationVerifier`.
   * Required when `requireAttestations` requires anything. It is asked only about one of a kind this
   * version defines ({@link KNOWN_ATTESTATION_TYPES}) whose credential `verifyCard` has read and held
   * to the Card, and whose issuer a requirement of its kind about its subject names. An attestation
   * that does not verify is reported with its code, and refuses the Card only when a requirement
   * that is not `required: false` needs it (SPEC-ENTITY-CARD §4.1.2). Given with no requirement, it
   * is never asked, and `verifyCard` warns once per process, the first time that leaves an
   * attestation of a kind this version defines unchecked.
   */
  attestationVerifier?: AttestationVerifier;
  /**
   * The attestations the relying party requires, such as
   * `[{ type: 'KYCCredential', subject: 'entity', minLevel: 'IAL2', issuers: ['did:web:kyc.example'] }]`.
   * Each names a kind of {@link KNOWN_ATTESTATION_TYPES}; whose credential it asks for, as `subject`:
   * the Entity's, or the Card's `responsibleParty`'s while the Card binds it; as `issuers`, the DIDs
   * of the issuers it trusts for it; for a `KYCCredential` only, `minLevel`; and, as `required:
   * false`, that the Card need not meet it. The Card is then `ok` only when, for each requirement
   * that is not `required: false`, an attestation of its kind about that party, from one of those
   * issuers, verified, at `minLevel` or above where it names one; otherwise it is refused with the
   * code of an attestation that would have met it had it verified, a transient one first, or
   * `attestation_required` when none would. `requiredAttestations` says of each requirement whether
   * it was met and, when not, why. The level is not changed. The issuers the requirements of a kind
   * and a party name are the only ones trusted for that kind and party: `trustedIssuers` never is.
   * An attestation no requirement asks for, of a kind none names or about a party of the Card none
   * of its kind names, is reported `checked: false`, with no code and nothing resolved for it. A
   * requirement with a member missing, another member, or a value it cannot take, and any
   * requirement without an `attestationVerifier`, make `verifyCard` reject with a `TypeError`.
   * Without it, or with none in it, no attestation is checked and none refuses the Card, whether or
   * not an `attestationVerifier` is given.
   */
  requireAttestations?: readonly AttestationRequirement[];
  /** Verifies the accountability edge (delegationRef → responsibleParty, leaf-invoker join). */
  accountabilityVerifier?: AccountabilityVerifier;
  /** The per-request holder-of-key proof that rode `_meta['org.kya-os/request-proof']` (recomputed here). */
  proof?: unknown;
  /** The request the proof must bind (`method` + `params`); required alongside `proof`. */
  request?: ToolRequest;
  /**
   * Recomputes `proof` against `request` (pre-bound ./proof `verifyCardProof`). Lifts L2 → L3 only
   * when the proof's DID is the Card's own `id`.
   */
  proofVerifier?: CardProofVerifier;
  /**
   * Live W3C Bitstring Status List v1.0 check for `card.revocation` (fail-closed), e.g.
   * `createRevocationChecker`. Required for a card that declares `revocation`: without it such a card
   * is refused as `configuration_error`, since nothing shows it is not revoked. A card that declares
   * no `revocation` is not checked, so it needs none. It is called with
   * `{ credentialIssuer: card.id }`, the Card being its Entity's own statement, and, once the
   * accountability check has verified the Card's `responsibleParty` as the root issuer of the Card's
   * delegation chain, with that party as `trustedRootIssuer` and, when the verdict reported it, the
   * list URL the root credential names as `trustedRootStatusList`. A checker that verifies the list
   * then reads the party's list for the Card only at that URL or at one its `statusListIssuers`
   * binds to the party, and otherwise the Card's own (`acceptStatusList`). A responsible party
   * that did not verify is not named, and neither is a URL it reported.
   */
  statusListChecker?: BitstringRevocationChecker;
  /** True iff the caller independently proved CIMD L1 key possession (private_key_jwt ↔ jwks_uri). */
  cimdKeyProven?: boolean;
  /**
   * The issuers trusted for capability credentials, given to the capability and accountability
   * verifiers. Default: `DEFAULT_TRUSTED_ISSUERS`. It is not trusted for attestations: a KYC or KYB
   * credential is trusted only from the issuers a requirement of its kind about its subject names
   * (`requireAttestations`).
   */
  trustedIssuers?: readonly string[];
  /**
   * The DIDs the verifier pins as roots, as `verifyRequestDelegation`'s `trustedRootIssuers` names
   * them. When the accountability check has verified the Card's `responsibleParty` and it is one of
   * these, the list URL the verdict reports as `rootStatusList` is that pinned root's own, and the
   * checker reads it, still pinned, on a private host where that host is the root's own: the https
   * origin, host and port, its did:web DID names. Otherwise that URL is read
   * as one the presenter named, under the private-network rule, since a host that accepts any root
   * lets the presenter be the root and choose the URL. It is not an allowlist for accountability
   * itself, which the `accountabilityVerifier` decides. Each entry is a string that starts with
   * `did:` and has no white space around it; any other value makes `verifyCard` reject with a
   * `TypeError`.
   */
  trustedRootIssuers?: readonly string[];
  /**
   * How long, in milliseconds, each seam `verifyCard` asks may take to answer: a number greater than 0 and at most
   * 2,147,483,647. Default 5,000. Any other value makes `verifyCard` reject with a `TypeError`.
   */
  dependencyTimeoutMs?: number;
}

/**
 * What {@link verifyCard} finds. A Card that is not `ok` carries the `code` of why, and whether it is
 * `transient`: with several refused, the code of the first that is not transient, else of the first,
 * in the order accountability, revocation, then each requirement of `requireAttestations` not met
 * that is not `required: false`.
 * An `ok` Card carries neither. An attestation that does not verify carries its own code in
 * `attestations`, and leaves `ok` as it is unless a requirement needs its kind.
 */
export interface VerifyCardResult extends RefusalCoding {
  /** True iff every trust-bearing claim *present* on the card verified (proof is per-request, not a card claim). */
  ok: boolean;
  entityType: EntityType;
  /** RECOMPUTED — the card's self-declared `conformanceLevel` is never trusted. */
  conformanceLevel: ConformanceLevel;
  verifiedCapabilities: string[];
  accountability?: {
    responsibleParty?: string;
    principal?: string;
    verified: boolean;
    fresh?: boolean;
    /** Why the party did not verify, when the accountability verifier's answer could not be read. */
    reason?: string;
    /** The list URL a verified verdict reported the root credential names ({@link AccountabilityResult.rootStatusList}). */
    rootStatusList?: string;
  };
  /**
   * One entry per attestation on the Card, in the Card's order ({@link CardAttestationResult}). None
   * affects the level, and none affects `ok` unless a requirement of `requireAttestations` that is
   * not `required: false` needs it (SPEC-ENTITY-CARD §4.1.2).
   */
  attestations: CardAttestationResult[];
  /**
   * Present when `requireAttestations` was given: one entry per requirement, in its order, saying
   * whether it was met and, when not, the code and reason of why ({@link AttestationRequirementResult}).
   * One that is `required: false` and not met leaves `ok` as it is.
   * A met requirement says the Card's Entity or responsible party passed the check. A Card is public
   * and any caller can present it, so a met requirement speaks for the caller only when `proof`
   * verified and its `did` is the Card's `id`, which its `forCaller` says (SPEC-ENTITY-CARD §4.1.2).
   */
  requiredAttestations?: AttestationRequirementResult[];
  /** Present when a proof was recomputed: the live holder-of-key verdict. */
  proof?: { verified: boolean; did?: string; level?: ProofAssurance; reasons: string[] };
  /**
   * Present when the card declares `revocation`. The checker's answer is read as
   * `evaluateRevocationChain` reads one: only a literal `revoked: false` passes and only a literal
   * `fresh: true` is fresh. An answer that could not be read is reported as revoked and not fresh,
   * with the `reason`; a revoked Card carries the `reason` its checker gave, when it gave one, bounded
   * as `evaluateRevocationChain` bounds it, and the `code` of why it is revoked: the checker's own,
   * `delegation_revoked` when it gave none, `deadline_exceeded` for a checker that did not answer in
   * time, `status_unavailable` for one whose answer could not be read or that threw, and
   * `configuration_error`, with the `reason`, when no `statusListChecker` was supplied.
   */
  revocation?: CardRevocation;
  /** Echoes `deps.cimdKeyProven` — the caller's L1 CIMD key-possession evidence. */
  cimdKeyProven?: boolean;
}

/**
 * Verify a resolved card: recompute capabilities + accountability + attestations + the live proof
 * + revocation via the injected seams, and RECOMPUTE the conformance level. The card's
 * self-declared `conformanceLevel` is ignored. `ok` is true iff the Card's accountability, when it
 * names a `responsibleParty`, verified and its credential is not revoked (a card with only
 * self-declared capabilities is still `ok`, just L1). A per-request proof affects the LEVEL, not `ok`;
 * a revoked card credential fails closed (`ok:false`, L1), and so does a card that declares
 * `revocation` when no `statusListChecker` is supplied to check it. An attestation never affects the
 * level, and affects `ok` only when a requirement of `requireAttestations` needs it: each is reported
 * with its verdict and, when it was checked and did not verify, its code, and a Card that does not
 * meet a requirement that is not `required: false` is not `ok` (SPEC-ENTITY-CARD §4.1.2).
 */
export async function verifyCard(card: EntityCard, deps: VerifyCardDeps): Promise<VerifyCardResult> {
  const trustedIssuers = deps.trustedIssuers ?? DEFAULT_TRUSTED_ISSUERS;
  const timeoutMs = dependencyTimeout(deps.dependencyTimeoutMs);
  assertTrustedRootIssuers(deps.trustedRootIssuers, 'VerifyCardDeps.');
  const requirements: unknown = deps.requireAttestations;
  assertAttestationRequirements(requirements, 'VerifyCardDeps.');
  if (requirements !== undefined && requirements.length > 0 && typeof deps.attestationVerifier !== 'function') {
    throw new TypeError(
      '[kya-os] VerifyCardDeps.requireAttestations needs an attestationVerifier, such as createAttestationVerifier, to check the credentials it requires',
    );
  }
  const check = await checkCapabilities(card, deps, trustedIssuers, timeoutMs);
  const proof = await recomputeProof(deps, timeoutMs);
  const proofDid = proof?.ok ? proof.did : undefined;
  // A proof lifts the level only when the Card's own DID signed it: a valid proof by any other DID
  // shows possession of that DID's key, not the Card's. The join still gets the signer's DID.
  const holderProven = proofDid !== undefined && sameDid(proofDid, card.id);

  const party = await checkAccountability(card, deps, trustedIssuers, proofDid, timeoutMs);
  const accountability = party?.reported;
  const revocation = await checkCardRevocation(card, deps.statusListChecker, verifiedRoot(accountability, deps.trustedRootIssuers), timeoutMs);
  // An attestation may be about the responsible party only while the Card binds it: once the
  // accountability check verified it, and only while the Card's credential is not revoked.
  const binding = responsiblePartyBinding(party, revocation);
  const checked = await checkAttestations(card, deps, requirements, binding, timeoutMs);
  const attestations = checked.map(({ report }) => report);
  // A verifier given with no requirement is never asked: the host is told once, the first time that leaves an attestation unchecked.
  warnOfUnaskedAttestationVerifier(deps.attestationVerifier, requirements, attestations);
  const required = requirements === undefined ? undefined : checkAttestationRequirements(requirements, checked, card, binding, holderProven);

  // The Card is ok exactly when neither its accountability nor its revocation was refused and every
  // attestation the relying party requires verified, and each refusal carries its code. Any other
  // attestation that did not verify reports its own code and refuses nothing.
  const refused = decidingRefusal([
    ...(party?.refusal ? [party.refusal] : []),
    ...(revocation.revoked ? [revocation] : []),
    ...(required ?? []).flatMap((requirement) => (requirement.met || requirement.required === false ? [] : [requirement])),
  ]);

  return {
    ok: refused === undefined,
    ...(refused === undefined ? {} : coded(refused.code)),
    entityType: card.entityType,
    conformanceLevel: deriveConformanceLevel(
      demoteOnRevocation(check, revocation.revoked),
      holderProven,
      (!revocation.checked || revocation.fresh) && (accountability?.fresh ?? true) && (check.fresh ?? true),
    ),
    verifiedCapabilities: check.verified,
    accountability,
    attestations,
    ...(required === undefined ? {} : { requiredAttestations: required }),
    proof: proof
      ? { verified: proof.ok, did: proof.did, level: proof.level, reasons: proof.reasons }
      : undefined,
    revocation: revocation.checked ? reportedRevocation(revocation) : undefined,
    cimdKeyProven: deps.cimdKeyProven,
  };
}

/**
 * Derive the conformance FLOOR from verified capabilities, live-proof validity, and freshness.
 * L3 ⊇ L2 ⊇ L1: all declared capabilities attested ⇒ L2; plus a valid holder-of-key proof (`proofOk`)
 * AND a fresh (live) status check ⇒ L3. Any self-declared (unverified) capability keeps the floor at
 * L1. `revocationFresh` (the AND of card / delegation-chain / capability status liveness) defaults to
 * `true` so 2-arg calls still compile; a `false` (unreachable/stale list) demotes L3 → L2.
 */
export function deriveConformanceLevel(
  check: CapabilityCheckResult,
  proofOk: boolean,
  revocationFresh = true,
): ConformanceLevel {
  const allAttested = check.verified.length > 0 && check.unverified.length === 0;
  if (!allAttested) return 'L1';
  return proofOk && revocationFresh ? 'L3' : 'L2';
}
