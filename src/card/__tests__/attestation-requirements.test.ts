/**
 * `requireAttestations`: no attestation refuses a Card by itself, and one the relying party requires
 * does (SPEC-ENTITY-CARD §4.1.2). The Card is `ok` only when, for each requirement, an attestation of
 * its kind verified, at its `minLevel` or above; otherwise it is refused with the code of one of that
 * kind that did not verify, a transient one first, or `attestation_required`. The level never moves.
 */
import { describe, expect, it } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import { createAttestationVerifier, verifyCard, type AttestationVerifier, type EntityCard, type VerifyCardDeps } from '../index.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { DAY_MS, iso, kybCredential, kycCredential } from './attestation-helpers.js';
import { identity } from './signed-chain-helpers.js';

const didResolver = createDidKeyResolver();
const issuer = identity();
const PERSON = 'did:web:example.com:people:dana';
const ORG = 'did:web:example.com';

/** A person's Card carrying `attestations`. */
const human = (...attestations: EntityCard['attestations'] & object): EntityCard => ({ id: PERSON, entityType: 'human', name: 'Dana', attestations });
const kyc = (level: string, members?: Record<string, unknown>) => ({ type: 'KYCCredential', vc: kycCredential(issuer, PERSON, level, members) });
const expired = () => kyc('IAL3', { validUntil: iso(-DAY_MS) });

const deps = (requireAttestations: unknown, overrides: Partial<VerifyCardDeps> = {}): VerifyCardDeps => ({
  attestationVerifier: createAttestationVerifier({ didResolver }),
  trustedIssuers: [issuer.did],
  requireAttestations: requireAttestations as VerifyCardDeps['requireAttestations'],
  ...overrides,
});

describe('verifyCard with requireAttestations', () => {
  it('is ok when a required KYC credential verified at the level required or above', async () => {
    for (const level of ['IAL2', 'IAL3']) {
      const result = await verifyCard(human(kyc(level)), deps([{ type: 'KYCCredential', minLevel: 'IAL2' }]));
      expect(result.ok).toBe(true);
      expect(result).not.toHaveProperty('code');
      expect(result.requiredAttestations).toEqual([{ type: 'KYCCredential', minLevel: 'IAL2', met: true }]);
    }
  });

  it('is ok when one attestation of the kind verified, though another did not', async () => {
    const result = await verifyCard(human(expired(), kyc('IAL2')), deps([{ type: 'KYCCredential' }]));
    expect(result.ok).toBe(true);
    expect(result.attestations.map((entry) => entry.verified)).toEqual([false, true]);
  });

  it('refuses a Card that carries none of the kind required as attestation_required', async () => {
    const result = await verifyCard(human(), deps([{ type: 'KYCCredential', minLevel: 'IAL2' }]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations).toEqual([
      { type: 'KYCCredential', minLevel: 'IAL2', met: false, reason: 'the Card carries no KYCCredential', ...codedAs('attestation_required') },
    ]);
  });

  it('refuses a Card whose verified KYC credential is below the level required as attestation_required', async () => {
    const result = await verifyCard(human(kyc('IAL1')), deps([{ type: 'KYCCredential', minLevel: 'IAL2' }]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]?.reason).toBe('no KYCCredential at IAL2 or above verified: each KYCCredential that verified is below IAL2');
  });

  it('refuses with the code of an attestation of the kind that did not verify, naming which', async () => {
    const result = await verifyCard(human(expired()), deps([{ type: 'KYCCredential' }]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_expired') });
    expect(result.requiredAttestations?.[0]).toMatchObject({
      met: false,
      reason: 'no KYCCredential verified: attestation 0 was refused as attestation_expired',
      ...codedAs('attestation_expired'),
    });
  });

  it('refuses with a transient code first, since asking again may meet the requirement', async () => {
    const answers: AttestationVerifier = async (attestation) => {
      const level = (attestation.vc as { credentialSubject: { verificationLevel: string } }).credentialSubject.verificationLevel;
      return level === 'IAL2' ? { verified: false, code: 'did_unavailable' } : { verified: false, code: 'invalid_proof' };
    };
    const result = await verifyCard(human(kyc('IAL3'), kyc('IAL2')), deps([{ type: 'KYCCredential' }], { attestationVerifier: answers }));
    expect(result).toMatchObject({ ok: false, ...codedAs('did_unavailable') });
    expect(result.requiredAttestations?.[0]?.reason).toBe('no KYCCredential verified: attestation 1 was refused as did_unavailable');
  });

  it('refuses as runtime_error, transient, when the verifier of a required kind throws', async () => {
    const throwing: AttestationVerifier = async () => {
      throw new Error('attestationVerifier offline');
    };
    const result = await verifyCard(human(kyc('IAL3')), deps([{ type: 'KYCCredential' }], { attestationVerifier: throwing }));
    expect(result).toMatchObject({ ok: false, ...codedAs('runtime_error') });
    expect(result.transient).toBe(true);
  });

  it('refuses for a required KYB credential, which takes no level', async () => {
    const org: EntityCard = { id: ORG, entityType: 'organization', name: 'Example' };
    expect(await verifyCard(org, deps([{ type: 'KYBCredential' }]))).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    const verified = await verifyCard({ ...org, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }] }, deps([{ type: 'KYBCredential' }]));
    expect(verified).toMatchObject({ ok: true, requiredAttestations: [{ type: 'KYBCredential', met: true }] });
  });

  it('reports each requirement in order, and gives the Card the code of the first not transient', async () => {
    const answers: AttestationVerifier = async () => ({ verified: false, code: 'deadline_exceeded' });
    const result = await verifyCard(human(kyc('IAL2')), deps([{ type: 'KYCCredential' }, { type: 'KYBCredential' }], { attestationVerifier: answers }));
    expect(result.requiredAttestations?.map(({ type, met, code }) => ({ type, met, code }))).toEqual([
      { type: 'KYCCredential', met: false, code: 'deadline_exceeded' },
      { type: 'KYBCredential', met: false, code: 'attestation_required' },
    ]);
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
  });

  it('puts the accountability refusal first, and never moves the level', async () => {
    const agent: EntityCard = {
      id: 'did:web:example.com:agents:pay',
      entityType: 'agent',
      name: 'Pay',
      responsibleParty: ORG,
      capabilities: [{ name: 'plan', attestations: [{ vc: 'cap-jwt' }] }],
    };
    const capabilityVerifier = async () => ({ verified: ['plan'], unverified: [] });
    const without = await verifyCard(agent, { capabilityVerifier, accountabilityVerifier: async () => true });
    const refused = await verifyCard(agent, { capabilityVerifier, accountabilityVerifier: async () => false, requireAttestations: [{ type: 'KYBCredential' }] });
    expect(refused).toMatchObject({ ok: false, ...codedAs('claim_unverified'), conformanceLevel: without.conformanceLevel });
  });

  it('requires nothing, and reports no requirement, without the option; an empty list requires nothing', async () => {
    const plain = await verifyCard(human(expired()), deps(undefined));
    expect(plain.ok).toBe(true);
    expect(plain).not.toHaveProperty('requiredAttestations');
    expect(await verifyCard(human(), deps([]))).toMatchObject({ ok: true, requiredAttestations: [] });
  });

  it.each<[string, unknown, string]>([
    ['a value that is not an array', { type: 'KYCCredential' }, 'requireAttestations must be an array of requirements, not of type object'],
    ['an entry that is not an object', ['KYCCredential'], 'requireAttestations[0] must be an object, not "KYCCredential"'],
    ['a kind this version does not define', [{ type: 'IdentityVerification' }], 'requireAttestations[0].type must be one of KYCCredential, KYBCredential, not "IdentityVerification"'],
    ['a level for a KYB credential', [{ type: 'KYBCredential', minLevel: 'IAL2' }], 'requireAttestations[0].minLevel is taken only by a KYCCredential, since a KYBCredential states no level'],
    ['a level that is not one', [{ type: 'KYCCredential', minLevel: 'loa3' }], 'requireAttestations[0].minLevel must be one of IAL1, IAL2, IAL3, not "loa3"'],
    ['a misspelt member, which would otherwise read as no level', [{ type: 'KYCCredential', level: 'IAL3' }], 'requireAttestations[0] has the member "level", where a requirement has only type and minLevel'],
  ])('rejects with a TypeError for %s, before asking anything', async (_name, requireAttestations, words) => {
    let asked = false;
    const attestationVerifier: AttestationVerifier = async () => {
      asked = true;
      return true;
    };
    await expect(verifyCard(human(kyc('IAL3')), deps(requireAttestations, { attestationVerifier }))).rejects.toThrow(
      new TypeError(`[kya-os] VerifyCardDeps.${words}`),
    );
    expect(asked).toBe(false);
  });
});
