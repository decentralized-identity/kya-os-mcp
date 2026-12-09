/**
 * `verifyCard` with the library's verifiers, over credentials a real issuer signed: an attestation
 * counts only for a party the Card is bound to (SPEC-ENTITY-CARD §4.1.2). That is the Entity, where
 * its kind may be about an Entity of the Card's `entityType`, or the Card's `responsibleParty` once
 * the accountability check has verified it and while the Card's credential is not revoked; never
 * the `principal`, which nothing on the Card verifies, and never a party a credential copied from
 * another Card is about. A check that could not decide the responsible party gives an attestation
 * about it its own code, never a copied credential's. An attestation is trusted only from an issuer
 * a requirement of its kind names, never from `trustedIssuers`. One that does not count is reported
 * with its code, and refuses the Card only where a requirement needs it.
 */
import { describe, expect, it, vi } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import { createAttestationVerifier, createCapabilityVerifier, verifyCard, type EntityCard, type VerifyCardDeps } from '../index.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { RefusalError } from '../../utils/refusal.js';
import type { RefusalCode } from '../../refusal-codes.js';
import type { BitstringRevocationChecker } from '../revocation.js';
import {
  ATTESTATION_V1,
  DAY_MS,
  VC_V2,
  capabilityCredential,
  iso,
  jwtCredential,
  kybCredential,
  kycCredential,
  unsignedCredential,
} from './attestation-helpers.js';
import { identity } from './signed-chain-helpers.js';

const didResolver = createDidKeyResolver();
const issuer = identity();
const ENTITY = 'did:web:example.com:agents:pay';
const ORG = 'did:web:example.com';
const PERSON = 'did:web:example.com:people:dana';

const KYB = kybCredential(issuer, ORG);
const CARD: EntityCard = {
  id: ENTITY,
  entityType: 'agent',
  name: 'Pay',
  responsibleParty: ORG,
  principal: PERSON,
  attestations: [{ type: 'KYBCredential', vc: KYB }],
};
const HUMAN: EntityCard = { id: PERSON, entityType: 'human', name: 'Dana' };
const REVOCATION = { statusListCredential: 'https://example.com/status/cards', statusListIndex: '7' };

/** The requirement of a KYB credential about the responsible party, from `issuers`. */
const kybOfParty = (issuers: readonly string[] = [issuer.did]) => ({ type: 'KYBCredential', subject: 'responsibleParty', issuers }) as const;

/** Seams that verify the Card's accountability and check its attestations with the library verifier, requiring a KYB of its responsible party. */
const deps = (overrides: Partial<VerifyCardDeps> = {}): VerifyCardDeps => ({
  accountabilityVerifier: async () => ({ verified: true }),
  attestationVerifier: createAttestationVerifier({ didResolver }),
  requireAttestations: [kybOfParty()],
  ...overrides,
});

describe('verifyCard, with the library attestation verifier', () => {
  it('verifies a KYB credential about the verified responsible party, reporting what it states', async () => {
    const result = await verifyCard(CARD, deps());
    expect(result.ok).toBe(true);
    expect(result.attestations).toEqual([
      {
        type: 'KYBCredential',
        verified: true,
        issuer: issuer.did,
        subject: ORG,
        expiresAt: KYB.validUntil,
        claims: { id: ORG, provider: 'kyb.example' },
      },
    ]);
    expect(result.requiredAttestations).toEqual([{ ...kybOfParty(), met: true, forCaller: false }]);
  });

  it('does not count a credential about the responsible party when accountability refused it, nor ask the verifier', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const result = await verifyCard(CARD, deps({ accountabilityVerifier: async () => false, attestationVerifier }));
    expect(result.ok).toBe(false);
    expect(result.code).toBe('claim_unverified');
    expect(result.attestations).toEqual([
      {
        type: 'KYBCredential',
        verified: false,
        issuer: issuer.did,
        subject: ORG,
        expiresAt: KYB.validUntil,
        reason: "the credential is about the Card's responsibleParty, which the Card does not bind: the accountability check refused it as claim_unverified",
        ...codedAs('attestation_subject_mismatch'),
      },
    ]);
    expect(attestationVerifier).not.toHaveBeenCalled();
  });

  it.each<[string, Partial<VerifyCardDeps>, RefusalCode, string]>([
    ['whose answer it could not read', { accountabilityVerifier: async () => ({ verified: 'yes' }) as never }, 'runtime_error', 'the accountability check refused it as runtime_error'],
    ['that did not answer in time', { accountabilityVerifier: () => new Promise(() => {}), dependencyTimeoutMs: 20 }, 'deadline_exceeded', 'the accountability check refused it as deadline_exceeded'],
    ['that it was given no verifier for', { accountabilityVerifier: undefined }, 'configuration_error', 'the accountability check refused it as configuration_error'],
  ])('gives a credential about the responsible party the code of an accountability check %s, never a copied one', async (_name, overrides, code, why) => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const result = await verifyCard(CARD, deps({ attestationVerifier, ...overrides }));
    const reason = `the credential is about the Card's responsibleParty, whose binding to the Card was not decided: ${why}`;
    expect(result.attestations[0]).toMatchObject({ verified: false, subject: ORG, reason, ...codedAs(code) });
    expect(result.requiredAttestations?.[0]).toMatchObject({ met: false, ...codedAs(code) });
    expect(result).toMatchObject({ ok: false, ...codedAs(code) });
    expect(attestationVerifier).not.toHaveBeenCalled();
  });

  it('gives a credential about the responsible party the code of the accountability check where neither check could decide and both codes are transient', async () => {
    const unreadable: BitstringRevocationChecker = async () => {
      throw new Error('status host down');
    };
    const result = await verifyCard({ ...CARD, revocation: REVOCATION }, deps({ accountabilityVerifier: () => new Promise(() => {}), statusListChecker: unreadable, dependencyTimeoutMs: 20 }));
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is about the Card's responsibleParty, whose binding to the Card was not decided: the accountability check refused it as deadline_exceeded",
      ...codedAs('deadline_exceeded'),
    });
  });

  it('gives a credential about the responsible party the code that is not transient where neither check could decide, whichever check gave it, since asking again cannot bind the party', async () => {
    const unreadable: BitstringRevocationChecker = async () => {
      throw new Error('status host down');
    };
    // The accountability check could not decide for want of configuration, the revocation check for now.
    const misconfigured = await verifyCard(
      { ...CARD, revocation: REVOCATION },
      deps({ accountabilityVerifier: undefined, statusListChecker: unreadable }),
    );
    expect(misconfigured.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is about the Card's responsibleParty, whose binding to the Card was not decided: the accountability check refused it as configuration_error",
      ...codedAs('configuration_error'),
    });
    expect(misconfigured.requiredAttestations?.[0]).toMatchObject({ met: false, ...codedAs('configuration_error') });
    // The accountability check could not decide for now, the revocation check for want of a checker.
    const unchecked = await verifyCard(
      { ...CARD, revocation: REVOCATION },
      deps({ accountabilityVerifier: () => new Promise(() => {}), statusListChecker: undefined, dependencyTimeoutMs: 20 }),
    );
    expect(unchecked.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is about the Card's responsibleParty, whose binding to the Card was not decided: the Card's revocation check refused the Card as configuration_error",
      ...codedAs('configuration_error'),
    });
    expect(unchecked.requiredAttestations?.[0]).toMatchObject({ met: false, ...codedAs('configuration_error') });
  });

  it('gives a credential about the responsible party the code of a revocation check that could not read the Card status', async () => {
    const unreadable: BitstringRevocationChecker = async () => {
      throw new Error('status host down');
    };
    const result = await verifyCard({ ...CARD, revocation: REVOCATION }, deps({ statusListChecker: unreadable }));
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is about the Card's responsibleParty, whose binding to the Card was not decided: the Card's revocation check refused the Card as status_unavailable",
      ...codedAs('status_unavailable'),
    });
    expect(result).toMatchObject({ ok: false, ...codedAs('status_unavailable') });
  });

  it('asks the attestation verifier once about each attestation however many times the Card carries it, member order aside, and once per Card', async () => {
    const reads = vi.fn(async () => ({ revoked: false as const, fresh: true }));
    const verifier = vi.fn(createAttestationVerifier({ didResolver, statusListChecker: reads }));
    const entry = { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://kyb.example/status' };
    const vc = kybCredential(issuer, ORG, { credentialStatus: entry });
    const copies = [
      ...Array.from({ length: 50 }, () => ({ type: 'KYBCredential', vc })),
      { type: 'KYBCredential', vc: Object.fromEntries(Object.entries(vc).reverse()) },
    ];
    const result = await verifyCard({ ...CARD, attestations: copies }, deps({ attestationVerifier: verifier }));
    expect(result.ok).toBe(true);
    expect(result.attestations.filter(({ verified }) => verified)).toHaveLength(51);
    expect(verifier).toHaveBeenCalledTimes(1);
    expect(reads).toHaveBeenCalledTimes(1);

    const distinct = { type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: { ...entry, statusListIndex: '8' } }) };
    await verifyCard({ ...CARD, attestations: [...copies.slice(0, 2), distinct] }, deps({ attestationVerifier: verifier }));
    expect(verifier).toHaveBeenCalledTimes(3);
    expect(reads).toHaveBeenCalledTimes(3);
  });

  it('takes a JWT as one string, refusing each other spelling of its parts before asking about it, so its spellings cost one check', async () => {
    const reads = vi.fn(async () => ({ revoked: false as const, fresh: true }));
    const verifier = vi.fn(createAttestationVerifier({ didResolver, statusListChecker: reads }));
    const entry = { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://kyb.example/status' };
    const jwt = jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, members: { credentialStatus: entry } }));
    const [header, payload, signature] = jwt.split('.') as [string, string, string];
    expect(signature).toHaveLength(86);
    // An 86-character part leaves four bits past its last byte: 15 other spellings carry its bytes.
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = alphabet.indexOf(signature.at(-1) as string);
    const respelled = Array.from({ length: 15 }, (_, bits) => `${header}.${payload}.${signature.slice(0, -1)}${alphabet[last | (bits + 1)]}`);
    const attestations = [jwt, ...respelled, `${jwt}==`].map((vc) => ({ type: 'KYBCredential', vc }));
    const result = await verifyCard({ ...CARD, attestations }, deps({ attestationVerifier: verifier }));
    expect(result.attestations[0]).toMatchObject({ verified: true });
    for (const report of result.attestations.slice(1)) expect(report).toMatchObject({ verified: false, ...codedAs('attestation_malformed') });
    expect(verifier).toHaveBeenCalledTimes(1);
    expect(reads).toHaveBeenCalledTimes(1);
  });

  it('does not count a credential about the responsible party of a Card found revoked, though the accountability check could not decide', async () => {
    const revoked: BitstringRevocationChecker = async () => ({ revoked: true, fresh: true, code: 'delegation_revoked' });
    const undecidedParty = { accountabilityVerifier: async () => ({ verified: 'yes' }) as never, statusListChecker: revoked };
    const result = await verifyCard({ ...CARD, revocation: REVOCATION }, deps(undecidedParty));
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is about the Card's responsibleParty, which the Card does not bind: the Card's revocation check refused the Card as delegation_revoked",
      ...codedAs('attestation_subject_mismatch'),
    });
    expect(result.requiredAttestations?.[0]).toMatchObject({
      met: false,
      reason: "the Card does not bind its responsibleParty, whose KYBCredential it requires: the Card's revocation check refused the Card as delegation_revoked",
      ...codedAs('attestation_required'),
    });
    expect(result).toMatchObject({ ok: false, ...codedAs('delegation_revoked') });
  });

  describe('on a Card that names its own id as its responsibleParty', () => {
    const self = (type: 'KYCCredential' | 'KYBCredential', vc: Record<string, unknown>): EntityCard => ({ id: PERSON, entityType: 'human', name: 'Dana', responsibleParty: PERSON, attestations: [{ type, vc }] });
    const ofParty = (type: 'KYCCredential' | 'KYBCredential') => [{ type, subject: 'responsibleParty', issuers: [issuer.did] }] as const;

    it('meets a requirement of the responsibleParty only while the Card binds it, though the credential counts for the Entity', async () => {
      const card = self('KYCCredential', kycCredential(issuer, PERSON, 'IAL3'));
      const refused = await verifyCard(card, deps({ accountabilityVerifier: async () => ({ verified: false }), requireAttestations: ofParty('KYCCredential') }));
      expect(refused.attestations[0]).toMatchObject({ verified: true });
      expect(refused.requiredAttestations?.[0]).toMatchObject({
        met: false,
        reason: 'the Card does not bind its responsibleParty, whose KYCCredential it requires: the accountability check refused it as claim_unverified',
        ...codedAs('attestation_required'),
      });
      const undecided = await verifyCard(card, deps({ accountabilityVerifier: () => new Promise(() => {}), dependencyTimeoutMs: 20, requireAttestations: ofParty('KYCCredential') }));
      expect(undecided.requiredAttestations?.[0]).toMatchObject({ met: false, ...codedAs('deadline_exceeded') });
      const bound = await verifyCard(card, deps({ requireAttestations: ofParty('KYCCredential') }));
      expect(bound).toMatchObject({ ok: true, requiredAttestations: [{ met: true }] });
    });

    it('holds a credential about it to the rule of its kind for the Entity, so a KYB credential about a human meets nothing', async () => {
      const result = await verifyCard(self('KYBCredential', kybCredential(issuer, PERSON)), deps({ requireAttestations: ofParty('KYBCredential') }));
      expect(result.attestations[0]).toMatchObject({
        verified: false,
        reason: "the credential is a KYBCredential, about an organisation, and the Card's entityType is human",
        ...codedAs('attestation_subject_mismatch'),
      });
      expect(result.requiredAttestations?.[0]).toMatchObject({
        met: false,
        reason: "a KYBCredential is about an organisation, and the Card's entityType is human",
        ...codedAs('attestation_required'),
      });
    });
  });

  it('does not count a credential about a party the Card names nowhere, and leaves the Card ok where the requirement is not required', async () => {
    const { responsibleParty: _rp, ...unaccountable } = CARD;
    const result = await verifyCard(unaccountable, deps({ requireAttestations: [{ ...kybOfParty(), required: false }] }));
    expect(result.ok).toBe(true);
    expect(result.requiredAttestations).toEqual([{ ...kybOfParty(), required: false, met: false, reason: 'the Card names no responsibleParty, whose KYBCredential it requires', ...codedAs('attestation_required') }]);
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: `the credential is about "${ORG}", which is neither the Card's id nor its responsibleParty`,
      ...codedAs('attestation_subject_mismatch'),
    });
  });

  it('refuses a Card that names no responsible party, where the KYB of one is required', async () => {
    const { responsibleParty: _rp, ...unaccountable } = CARD;
    const result = await verifyCard(unaccountable, deps());
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: 'the Card names no responsibleParty, whose KYBCredential it requires' });
  });

  it('does not count a credential about the responsible party once the Card is revoked, though accountability verified it', async () => {
    const revoked: BitstringRevocationChecker = async () => ({ revoked: true, fresh: true, code: 'delegation_revoked' });
    const result = await verifyCard({ ...CARD, revocation: REVOCATION }, deps({ statusListChecker: revoked }));
    expect(result).toMatchObject({ ok: false, code: 'delegation_revoked' });
    expect(result.attestations[0]).toMatchObject({
      subject: ORG,
      verified: false,
      reason: "the credential is about the Card's responsibleParty, which the Card does not bind: the Card's revocation check refused the Card as delegation_revoked",
      ...codedAs('attestation_subject_mismatch'),
    });
  });

  it('still counts a credential about the Entity itself on a revoked Card, which ok refuses', async () => {
    const revoked: BitstringRevocationChecker = async () => ({ revoked: true, fresh: true, code: 'delegation_revoked' });
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ENTITY) }], revocation: REVOCATION };
    const result = await verifyCard(card, deps({ statusListChecker: revoked, requireAttestations: [{ type: 'KYBCredential', subject: 'entity', issuers: [issuer.did] }] }));
    expect(result).toMatchObject({ ok: false, code: 'delegation_revoked' });
    expect(result.attestations[0]).toMatchObject({ subject: ENTITY, verified: true });
    expect(result.requiredAttestations?.[0]?.met).toBe(true);
  });

  it('never counts a credential about the principal, which nothing on the Card verifies', async () => {
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYCCredential', vc: kycCredential(issuer, PERSON) }] };
    const result = await verifyCard(card, deps({ requireAttestations: [{ type: 'KYCCredential', subject: 'responsibleParty', issuers: [issuer.did] }] }));
    expect(result.attestations[0]).toMatchObject({ subject: PERSON, verified: false, ...codedAs('attestation_subject_mismatch') });
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
  });

  it('does not count a credential copied from another Card', async () => {
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, 'did:web:other.example') }] };
    const result = await verifyCard(card, deps());
    expect(result.attestations[0]).toMatchObject({ verified: false, ...codedAs('attestation_subject_mismatch') });
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: 'the Card carries no KYBCredential about the responsibleParty' });
  });

  it('verifies a KYC credential about a human Entity itself, reporting its level', async () => {
    const human: EntityCard = { ...HUMAN, attestations: [{ type: 'KYCCredential', vc: kycCredential(issuer, PERSON, 'IAL3') }] };
    const result = await verifyCard(human, deps({ requireAttestations: [{ type: 'KYCCredential', subject: 'entity', issuers: [issuer.did] }] }));
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ verified: true, subject: PERSON, claims: { verificationLevel: 'IAL3' } });
  });

  it('does not count a KYC credential about an Entity that is not a person, nor a KYB one about a human Entity', async () => {
    const agentKyc: EntityCard = { ...CARD, attestations: [{ type: 'KYCCredential', vc: kycCredential(issuer, ENTITY) }] };
    const humanKyb: EntityCard = { ...HUMAN, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, PERSON) }] };
    const ofEntity = (type: 'KYCCredential' | 'KYBCredential') => deps({ requireAttestations: [{ type, subject: 'entity', issuers: [issuer.did] }] });
    const [agent, human] = await Promise.all([verifyCard(agentKyc, ofEntity('KYCCredential')), verifyCard(humanKyb, ofEntity('KYBCredential'))]);
    expect(agent.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is a KYCCredential, about a person, and the Card's entityType is agent",
      ...codedAs('attestation_subject_mismatch'),
    });
    expect(human.attestations[0]).toMatchObject({
      verified: false,
      reason: "the credential is a KYBCredential, about an organisation, and the Card's entityType is human",
      ...codedAs('attestation_subject_mismatch'),
    });
  });

  it('reports no expiresAt for a credential that states no end, and counts it while its verifier finds it valid', async () => {
    const { validUntil: _end, ...unending } = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: { ...unending, proof: { type: 'DataIntegrityProof' } } }] };
    const result = await verifyCard(card, deps({ attestationVerifier: async () => ({ verified: true }) }));
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ verified: true, issuer: issuer.did, subject: ORG });
    expect(result.attestations[0]).not.toHaveProperty('expiresAt');
  });

  it('reports an expired credential as attestation_expired, as its verifier finds it', async () => {
    const expired = kybCredential(issuer, ORG, { validUntil: iso(-DAY_MS) });
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYBCredential', vc: expired }] }, deps());
    expect(result.attestations[0]).toMatchObject({ verified: false, expiresAt: expired.validUntil, ...codedAs('attestation_expired') });
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_expired') });
  });

  it('reads the window at the verifier clock alone, never at one of its own', async () => {
    const past = kybCredential(issuer, ORG, { validFrom: iso(-10 * DAY_MS), validUntil: iso(-DAY_MS) });
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: past }, { type: 'KYBCredential', vc: KYB }] };
    const then = createAttestationVerifier({ didResolver, now: () => Date.now() - 2 * DAY_MS });
    const later = createAttestationVerifier({ didResolver, now: () => Date.now() + 40 * DAY_MS });
    const [atThen, atLater] = await Promise.all([verifyCard(card, deps({ attestationVerifier: then })), verifyCard(card, deps({ attestationVerifier: later }))]);
    expect(atThen.attestations.map((entry) => entry.code)).toEqual([undefined, 'attestation_not_yet_valid']);
    expect(atThen.attestations[0]?.verified).toBe(true);
    expect(atLater.attestations.map((entry) => entry.code)).toEqual(['attestation_expired', 'attestation_expired']);
  });

  it('reports a credential it cannot read as attestation_malformed, stating nothing of it', async () => {
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYBCredential', vc: 'garbage' }] }, deps());
    expect(result.attestations).toEqual([
      {
        type: 'KYBCredential',
        verified: false,
        reason: 'the credential is a string that is not a compact JWT with a JSON object as its header and payload',
        ...codedAs('attestation_malformed'),
      },
    ]);
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_malformed') });
  });

  it('reports a credential whose own type is not its label as attestation_malformed', async () => {
    const requireAttestations = [{ type: 'KYCCredential', subject: 'responsibleParty', issuers: [issuer.did] }] as const;
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYCCredential', vc: KYB }] }, deps({ requireAttestations }));
    expect(result.attestations[0]).toMatchObject({ verified: false, ...codedAs('attestation_malformed') });
  });

  it('counts a credential of two kinds as neither, so one credential never meets a requirement of each', async () => {
    const both = kybCredential(issuer, ORG, { type: ['VerifiableCredential', 'KYCCredential', 'KYBCredential'] });
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: both }, { type: 'KYCCredential', vc: both }] };
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const requireAttestations = [kybOfParty(), { type: 'KYCCredential', subject: 'responsibleParty', issuers: [issuer.did] }] as const;
    const result = await verifyCard(card, deps({ attestationVerifier, requireAttestations }));
    for (const entry of result.attestations) {
      expect(entry).toMatchObject({
        verified: false,
        reason: "the credential's type lists more than one kind, KYCCredential and KYBCredential, where a credential is of one kind",
        ...codedAs('attestation_malformed'),
      });
    }
    expect(result.requiredAttestations?.map(({ met }) => met)).toEqual([false, false]);
    expect(attestationVerifier).not.toHaveBeenCalled();
  });

  it('reports a credential that does not list the attestation context as attestation_malformed', async () => {
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { '@context': [VC_V2] }) }] }, deps());
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: `the credential's @context does not list ${ATTESTATION_V1}, which defines KYBCredential, right after its base context`,
      ...codedAs('attestation_malformed'),
    });
  });

  it('trusts an attestation only from an issuer a requirement of its kind names, never from trustedIssuers', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const result = await verifyCard(CARD, deps({ trustedIssuers: [issuer.did], attestationVerifier, requireAttestations: [kybOfParty(['did:web:kyb.example'])] }));
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: `the credential's issuer "${issuer.did}" is not one a requirement of KYBCredential about its subject names`,
      ...codedAs('untrusted_issuer'),
    });
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: 'no KYBCredential about the responsibleParty is from an issuer the requirement names' });
    expect(attestationVerifier).not.toHaveBeenCalled();
  });

  it('checks no attestation of a kind no requirement names, though trustedIssuers names its issuer, leaving the Card ok and asking nothing', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const result = await verifyCard(CARD, deps({ trustedIssuers: [issuer.did], attestationVerifier, requireAttestations: undefined }));
    expect(result.ok).toBe(true);
    expect(result).not.toHaveProperty('code');
    expect(result.attestations).toEqual([{ type: 'KYBCredential', verified: false, checked: false }]);
    expect(attestationVerifier).not.toHaveBeenCalled();
  });

  it('checks no attestation of a kind no requirement names, though a requirement of another kind names its issuer, nor reads its credential', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYCCredential', vc: 'garbage' }, { type: 'KYBCredential', vc: KYB }] };
    const result = await verifyCard(card, deps({ attestationVerifier }));
    expect(result.attestations[0]).toEqual({ type: 'KYCCredential', verified: false, checked: false });
    expect(result.attestations[1]).toMatchObject({ verified: true });
    expect(result.ok).toBe(true);
    expect(attestationVerifier).toHaveBeenCalledTimes(1);
  });

  it('checks no attestation about a party of the Card no requirement of its kind names, though one of its kind names the other party', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ENTITY) }, { type: 'KYBCredential', vc: KYB }] };
    const result = await verifyCard(card, deps({ attestationVerifier }));
    expect(result.attestations[0]).toEqual({ type: 'KYBCredential', verified: false, checked: false, issuer: issuer.did, subject: ENTITY, expiresAt: expect.any(String) });
    expect(result).toMatchObject({ ok: true, attestations: [{ checked: false }, { verified: true }], requiredAttestations: [{ met: true }] });
    expect(attestationVerifier).toHaveBeenCalledTimes(1);
  });

  it('trusts an issuer only for the party the requirement names it for, so one named for the responsibleParty verifies nothing about the Entity', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ENTITY) }, { type: 'KYBCredential', vc: KYB }] };
    const ofEntity = { type: 'KYBCredential', subject: 'entity', issuers: ['did:web:other.example'] } as const;
    const result = await verifyCard(card, deps({ attestationVerifier, requireAttestations: [kybOfParty(), ofEntity] }));
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      subject: ENTITY,
      reason: `the credential's issuer "${issuer.did}" is not one a requirement of KYBCredential about its subject names`,
      ...codedAs('untrusted_issuer'),
    });
    expect(result.attestations[1]).toMatchObject({ verified: true, subject: ORG });
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations).toMatchObject([
      { subject: 'responsibleParty', met: true },
      { subject: 'entity', met: false, reason: 'no KYBCredential about the Entity is from an issuer the requirement names', ...codedAs('attestation_required') },
    ]);
    expect(attestationVerifier).toHaveBeenCalledTimes(1);
  });

  it("gives the verifier, as trustedIssuers, the issuers each requirement of the kind about the credential's subject names, and no other's", async () => {
    const seen: (readonly string[])[] = [];
    const attestationVerifier = vi.fn(async (_attestation: unknown, ctx: { trustedIssuers: readonly string[] }) => {
      seen.push(ctx.trustedIssuers);
      return { verified: true };
    });
    const requireAttestations = [
      kybOfParty(['did:web:kyb.example', issuer.did]),
      { type: 'KYBCredential', subject: 'entity', issuers: ['did:web:other.example'] },
      { ...kybOfParty(['did:web:third.example']), required: false },
    ] as const;
    await verifyCard(CARD, deps({ trustedIssuers: ['did:web:capabilities.example'], attestationVerifier, requireAttestations }));
    expect(seen).toEqual([['did:web:kyb.example', issuer.did, 'did:web:third.example']]);
  });

  it('trusts an issuer only as didNormalForm spells it, whatever spelling the requirement uses', async () => {
    const credential = (iss: string) => ({ ...unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, members: { issuer: iss, '@context': [VC_V2, ATTESTATION_V1] } }), proof: { type: 'DataIntegrityProof' } });
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: credential('did:web:KYB.example') }, { type: 'KYBCredential', vc: credential('did:web:kyb.example') }] };
    const attestationVerifier = vi.fn(async () => ({ verified: true }));
    const result = await verifyCard(card, deps({ attestationVerifier, requireAttestations: [kybOfParty(['did:web:Kyb.Example'])] }));
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: 'the credential spells its issuer "did:web:KYB.example", and an issuer is trusted only as "did:web:kyb.example"',
      ...codedAs('untrusted_issuer'),
    });
    expect(result.attestations[1]).toMatchObject({ verified: true, issuer: 'did:web:kyb.example' });
    expect(result.ok).toBe(true);
    expect(attestationVerifier).toHaveBeenCalledTimes(1);
    const misspeltOnly = await verifyCard({ ...card, attestations: card.attestations?.slice(0, 1) }, deps({ attestationVerifier, requireAttestations: [kybOfParty(['did:web:Kyb.Example'])] }));
    expect(misspeltOnly).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(misspeltOnly.requiredAttestations?.[0]).toMatchObject({ reason: 'no KYBCredential about the responsibleParty is from an issuer the requirement names' });
  });

  it('verifies a credential issued as a VC-JWT, reporting what its claims state', async () => {
    const jwt = jwtCredential(
      issuer,
      unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, claims: { provider: 'kyb.example' }, members: { '@context': [VC_V2, ATTESTATION_V1] } }),
    );
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYBCredential', vc: jwt }] }, deps());
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ type: 'KYBCredential', verified: true, issuer: issuer.did, subject: ORG, claims: { id: ORG, provider: 'kyb.example' } });
  });

  it('reports an attestation whose verifier throws as runtime_error, keeping the words only the operator log sees, and still resolves', async () => {
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: KYB }, { type: 'KYBCredential', vc: kybCredential(issuer, ORG) }] };
    let asked = 0;
    const attestationVerifier = async () => {
      asked += 1;
      if (asked === 1) throw new Error('secret transport words');
      return { verified: true };
    };
    const result = await verifyCard(card, deps({ attestationVerifier }));
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: "the attestation verifier threw; the verifier's log says why",
      ...codedAs('runtime_error'),
    });
    expect(JSON.stringify(result)).not.toContain('secret transport words');
    expect(result.attestations[1]).toMatchObject({ verified: true });
  });

  it('reports a thrown refusal with its own code and words', async () => {
    const attestationVerifier = async () => {
      throw new RefusalError('did_unavailable', 'the issuer registry is down');
    };
    const result = await verifyCard(CARD, deps({ attestationVerifier }));
    expect(result).toMatchObject({ ok: false, ...codedAs('did_unavailable') });
    expect(result.attestations[0]).toMatchObject({
      verified: false,
      reason: 'the attestation verifier threw: the issuer registry is down',
      ...codedAs('did_unavailable'),
    });
  });

  it('reports each attestation on its own', async () => {
    const card: EntityCard = {
      ...CARD,
      attestations: [
        { type: 'KYBCredential', vc: KYB },
        { type: 'KYCCredential', vc: kycCredential(issuer, PERSON) },
        { type: 'AgentDeploymentCredential', vc: KYB },
      ],
    };
    const optionalKyc = { type: 'KYCCredential', subject: 'responsibleParty', issuers: [issuer.did], required: false } as const;
    const result = await verifyCard(card, deps({ requireAttestations: [kybOfParty(), optionalKyc] }));
    expect(result.attestations.map(({ type, verified, code, checked, recognized }) => ({ type, verified, code, checked, recognized }))).toEqual([
      { type: 'KYBCredential', verified: true, code: undefined, checked: undefined, recognized: undefined },
      { type: 'KYCCredential', verified: false, code: 'attestation_subject_mismatch', checked: undefined, recognized: undefined },
      { type: 'AgentDeploymentCredential', verified: false, code: undefined, checked: false, recognized: false },
    ]);
    expect(result).toMatchObject({ ok: true, requiredAttestations: [{ met: true }, { required: false, met: false, ...codedAs('attestation_required') }] });
  });
});

describe('verifyCard, with the library capability verifier', () => {
  it('derives L2 from capabilities attested by trusted credentials about the Entity', async () => {
    const card: EntityCard = {
      id: ENTITY,
      entityType: 'agent',
      name: 'Pay',
      capabilities: [{ name: 'payments.transfer', attestations: [{ vc: capabilityCredential(issuer, ENTITY, 'payments.transfer') }] }],
    };
    const result = await verifyCard(card, { capabilityVerifier: createCapabilityVerifier({ didResolver }), trustedIssuers: [issuer.did] });
    expect(result).toMatchObject({ ok: true, conformanceLevel: 'L2', verifiedCapabilities: ['payments.transfer'] });
  });

  it('leaves the level at L1 when a capability credential is about another Entity', async () => {
    const card: EntityCard = {
      id: ENTITY,
      entityType: 'agent',
      name: 'Pay',
      capabilities: [{ name: 'payments.transfer', attestations: [{ vc: capabilityCredential(issuer, 'did:web:other.example', 'payments.transfer') }] }],
    };
    const result = await verifyCard(card, { capabilityVerifier: createCapabilityVerifier({ didResolver }), trustedIssuers: [issuer.did] });
    expect(result).toMatchObject({ conformanceLevel: 'L1', verifiedCapabilities: [] });
  });
});
