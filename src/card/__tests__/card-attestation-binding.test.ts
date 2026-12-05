/**
 * `verifyCard` with the library's verifiers, over credentials a real issuer signed: an attestation
 * counts only for a party the Card is bound to (SPEC-ENTITY-CARD §4.1.2). That is the Entity, or the
 * Card's `responsibleParty` once the accountability check has verified it; never the `principal`,
 * which nothing on the Card verifies, and never a party a credential copied from another Card is
 * about. An attestation that does not count is reported with its code and leaves `ok` as it is.
 */
import { describe, expect, it, vi } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import { createAttestationVerifier, createCapabilityVerifier, verifyCard, type EntityCard, type VerifyCardDeps } from '../index.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { RefusalError } from '../../utils/refusal.js';
import type { BitstringRevocationChecker } from '../revocation.js';
import { DAY_MS, capabilityCredential, iso, jwtCredential, kybCredential, kycCredential, unsignedCredential } from './attestation-helpers.js';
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

/** Seams that verify the Card's accountability and check its attestations with the library verifier. */
const deps = (overrides: Partial<VerifyCardDeps> = {}): VerifyCardDeps => ({
  accountabilityVerifier: async () => ({ verified: true }),
  attestationVerifier: createAttestationVerifier({ didResolver }),
  trustedIssuers: [issuer.did],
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
  });

  it('does not count a credential about the responsible party when accountability did not verify it, nor ask the verifier', async () => {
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
        reason: `the credential is about "${ORG}", which is not a party the Card is bound to`,
        ...codedAs('attestation_subject_mismatch'),
      },
    ]);
    expect(attestationVerifier).not.toHaveBeenCalled();
  });

  it('does not count a credential about a party the Card names nowhere, though it is ok without one', async () => {
    const { responsibleParty: _rp, ...unaccountable } = CARD;
    const result = await verifyCard(unaccountable, deps());
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ verified: false, ...codedAs('attestation_subject_mismatch') });
  });

  it('does not count a credential about the responsible party once the Card is revoked, though accountability verified it', async () => {
    const revoked: BitstringRevocationChecker = async () => ({ revoked: true, fresh: true, code: 'delegation_revoked' });
    const card: EntityCard = { ...CARD, revocation: { statusListCredential: 'https://example.com/status/cards', statusListIndex: '7' } };
    const result = await verifyCard(card, deps({ statusListChecker: revoked }));
    expect(result).toMatchObject({ ok: false, code: 'delegation_revoked' });
    expect(result.attestations[0]).toMatchObject({ subject: ORG, verified: false, ...codedAs('attestation_subject_mismatch') });
  });

  it('still counts a credential about the Entity itself on a revoked Card, which ok refuses', async () => {
    const revoked: BitstringRevocationChecker = async () => ({ revoked: true, fresh: true, code: 'delegation_revoked' });
    const card: EntityCard = {
      ...CARD,
      attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ENTITY) }],
      revocation: { statusListCredential: 'https://example.com/status/cards', statusListIndex: '7' },
    };
    const result = await verifyCard(card, deps({ statusListChecker: revoked }));
    expect(result.ok).toBe(false);
    expect(result.attestations[0]).toMatchObject({ subject: ENTITY, verified: true });
  });

  it('never counts a credential about the principal, which nothing on the Card verifies', async () => {
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYCCredential', vc: kycCredential(issuer, PERSON) }] };
    const result = await verifyCard(card, deps());
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ subject: PERSON, verified: false, ...codedAs('attestation_subject_mismatch') });
  });

  it('does not count a credential copied from another Card', async () => {
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, 'did:web:other.example') }] };
    expect((await verifyCard(card, deps())).attestations[0]).toMatchObject({ verified: false, ...codedAs('attestation_subject_mismatch') });
  });

  it('verifies a KYC credential about the Entity itself, reporting its level', async () => {
    const human: EntityCard = { id: PERSON, entityType: 'human', name: 'Dana', attestations: [{ type: 'KYCCredential', vc: kycCredential(issuer, PERSON, 'IAL3') }] };
    const result = await verifyCard(human, deps());
    expect(result.attestations[0]).toMatchObject({ verified: true, subject: PERSON, claims: { verificationLevel: 'IAL3' } });
  });

  it('reports an expired credential as attestation_expired, with when it expired, without asking the verifier', async () => {
    const attestationVerifier = vi.fn(createAttestationVerifier({ didResolver }));
    const expired = kybCredential(issuer, ORG, { validUntil: iso(-DAY_MS) });
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYBCredential', vc: expired }] }, deps({ attestationVerifier }));
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ verified: false, expiresAt: expired.validUntil, ...codedAs('attestation_expired') });
    expect(attestationVerifier).not.toHaveBeenCalled();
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
  });

  it('reports a credential whose own type is not its label as attestation_malformed', async () => {
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYCCredential', vc: KYB }] }, deps());
    expect(result.attestations[0]).toMatchObject({ verified: false, ...codedAs('attestation_malformed') });
  });

  it('reports a credential from an issuer it does not trust as untrusted_issuer, and leaves the Card ok', async () => {
    const result = await verifyCard(CARD, deps({ trustedIssuers: ['did:web:example.com'] }));
    expect(result.ok).toBe(true);
    expect(result).not.toHaveProperty('code');
    expect(result.attestations[0]).toMatchObject({ verified: false, ...codedAs('untrusted_issuer') });
  });

  it('verifies a credential issued as a VC-JWT, reporting what its claims state', async () => {
    const jwt = jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, claims: { provider: 'kyb.example' } }));
    const result = await verifyCard({ ...CARD, attestations: [{ type: 'KYBCredential', vc: jwt }] }, deps());
    expect(result.ok).toBe(true);
    expect(result.attestations[0]).toMatchObject({ type: 'KYBCredential', verified: true, issuer: issuer.did, subject: ORG, claims: { id: ORG, provider: 'kyb.example' } });
  });

  it('reports an attestation whose verifier throws as runtime_error, keeping the words only the operator log sees, and still resolves', async () => {
    const card: EntityCard = { ...CARD, attestations: [{ type: 'KYBCredential', vc: KYB }, { type: 'KYBCredential', vc: KYB }] };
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
    expect(result.ok).toBe(true);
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
    const result = await verifyCard(card, deps());
    expect(result.attestations.map(({ type, verified, code, recognized }) => ({ type, verified, code, recognized }))).toEqual([
      { type: 'KYBCredential', verified: true, code: undefined, recognized: undefined },
      { type: 'KYCCredential', verified: false, code: 'attestation_subject_mismatch', recognized: undefined },
      { type: 'AgentDeploymentCredential', verified: false, code: undefined, recognized: false },
    ]);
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
