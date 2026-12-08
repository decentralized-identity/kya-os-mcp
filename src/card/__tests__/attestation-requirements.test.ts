/**
 * `requireAttestations`: no attestation refuses a Card by itself, and one the relying party requires
 * does (SPEC-ENTITY-CARD §4.1.2). A requirement names a kind, whose credential it asks for, the
 * issuers it trusts for it and, for a KYC credential, the lowest level it takes. The Card is `ok`
 * only when, for each requirement, an attestation of its kind about that party, from one of those
 * issuers, verified, at its `minLevel` or above; otherwise it is refused with the code of one that
 * would have met it had it verified, a transient one first, or `attestation_required`. The level
 * never moves.
 */
import { describe, expect, it } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import { createAttestationVerifier, verifyCard, type AttestationVerifier, type EntityCard, type VerifyCardDeps } from '../index.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { DAY_MS, iso, kybCredential, kycCredential } from './attestation-helpers.js';
import { identity } from './signed-chain-helpers.js';

const didResolver = createDidKeyResolver();
const issuer = identity();
const other = identity();
const PERSON = 'did:web:example.com:people:dana';
const GUARDIAN = 'did:web:example.com:people:sam';
const ORG = 'did:web:example.com';
const AGENT = 'did:web:example.com:agents:pay';

/** A person's Card carrying `attestations`. */
const human = (...attestations: EntityCard['attestations'] & object): EntityCard => ({ id: PERSON, entityType: 'human', name: 'Dana', attestations });
const kyc = (level: string, members?: Record<string, unknown>, subject = PERSON, by = issuer) => ({ type: 'KYCCredential', vc: kycCredential(by, subject, level, members) });
const expired = () => kyc('IAL3', { validUntil: iso(-DAY_MS) });
/** A requirement of a KYC credential about the Entity from `issuer`, with `extra` members. */
const kycOfEntity = (extra: Record<string, unknown> = {}) => ({ type: 'KYCCredential', subject: 'entity', issuers: [issuer.did], ...extra });
/** The level the stub verifiers below read from an attestation's credential. */
const levelOf = (attestation: { vc: unknown }): string => (attestation.vc as { credentialSubject: { verificationLevel: string } }).credentialSubject.verificationLevel;

const deps = (requireAttestations: unknown, overrides: Partial<VerifyCardDeps> = {}): VerifyCardDeps => ({
  attestationVerifier: createAttestationVerifier({ didResolver }),
  requireAttestations: requireAttestations as VerifyCardDeps['requireAttestations'],
  ...overrides,
});

describe('verifyCard with requireAttestations', () => {
  it('is ok when a required KYC credential verified at the level required or above, reporting the requirement met', async () => {
    for (const level of ['IAL2', 'IAL3']) {
      const result = await verifyCard(human(kyc(level)), deps([kycOfEntity({ minLevel: 'IAL2' })]));
      expect(result.ok).toBe(true);
      expect(result).not.toHaveProperty('code');
      expect(result.requiredAttestations).toEqual([{ type: 'KYCCredential', subject: 'entity', issuers: [issuer.did], minLevel: 'IAL2', met: true, forCaller: false }]);
    }
  });

  describe('whether a met requirement speaks for the caller', () => {
    const proved = (did: string, ok = true): Partial<VerifyCardDeps> => ({
      proof: { stub: true },
      request: { method: 'tools/call', params: {} },
      proofVerifier: async () => (ok ? { ok, did, reasons: [] } : { ok, reasons: ['expired'] }),
    });

    it.each<[string, Partial<VerifyCardDeps>, boolean]>([
      ['no proof was given', {}, false],
      ["the proof verified and its DID is the Card's id", proved(PERSON), true],
      ["the proof verified and its DID is the Card's id in another spelling", proved('did:web:EXAMPLE.com:people:dana'), true],
      ['the proof verified and its DID is another', proved(GUARDIAN), false],
      ['the proof did not verify', proved(PERSON, false), false],
    ])('says whether it speaks for the caller where %s', async (_name, overrides, forCaller) => {
      const result = await verifyCard(human(kyc('IAL3')), deps([kycOfEntity()], overrides));
      expect(result.ok).toBe(true);
      expect(result.requiredAttestations).toEqual([{ ...kycOfEntity(), met: true, forCaller }]);
    });

    it('gives an unmet requirement no forCaller', async () => {
      const result = await verifyCard(human(expired()), deps([kycOfEntity()], proved(PERSON)));
      expect(result.requiredAttestations?.[0]).not.toHaveProperty('forCaller');
    });
  });

  describe('a requirement that is required: false', () => {
    it('checks an attestation it asks for and reports it met, the Card ok', async () => {
      const result = await verifyCard(human(kyc('IAL3')), deps([kycOfEntity({ required: false })]));
      expect(result.attestations[0]).toMatchObject({ verified: true });
      expect(result.ok).toBe(true);
      expect(result.requiredAttestations).toEqual([{ type: 'KYCCredential', subject: 'entity', issuers: [issuer.did], required: false, met: true, forCaller: false }]);
    });

    it('reports itself unmet with the code of why and leaves the Card ok, where a Card carries no attestation it asks for or one that did not verify', async () => {
      for (const card of [human(), human(expired())]) {
        const result = await verifyCard(card, deps([kycOfEntity({ required: false })]));
        expect(result.ok).toBe(true);
        expect(result).not.toHaveProperty('code');
        expect(result.requiredAttestations?.[0]).toMatchObject({ required: false, met: false });
      }
      const expiredOnly = await verifyCard(human(expired()), deps([kycOfEntity({ required: false })]));
      expect(expiredOnly.requiredAttestations?.[0]).toMatchObject(codedAs('attestation_expired'));
    });

    it('leaves the Card refused with the code of a requirement that is required, and required: true is the default', async () => {
      for (const required of [undefined, true]) {
        const extra = required === undefined ? {} : { required };
        const result = await verifyCard(human(expired()), deps([kycOfEntity({ required: false, minLevel: 'IAL3' }), { type: 'KYBCredential', subject: 'entity', issuers: [issuer.did], ...extra }]));
        expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
        expect(result.requiredAttestations?.map((requirement) => [requirement.met, 'code' in requirement ? requirement.code : undefined])).toEqual([
          [false, 'attestation_expired'],
          [false, 'attestation_required'],
        ]);
      }
    });
  });

  it('is ok when one attestation of the kind verified, though another did not', async () => {
    const result = await verifyCard(human(expired(), kyc('IAL2')), deps([kycOfEntity()]));
    expect(result.ok).toBe(true);
    expect(result.attestations.map((entry) => entry.verified)).toEqual([false, true]);
  });

  it('refuses a Card that carries none of the kind required as attestation_required', async () => {
    const result = await verifyCard(human(), deps([kycOfEntity({ minLevel: 'IAL2' })]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations).toEqual([
      {
        type: 'KYCCredential',
        subject: 'entity',
        issuers: [issuer.did],
        minLevel: 'IAL2',
        met: false,
        reason: 'the Card carries no KYCCredential about the Entity',
        ...codedAs('attestation_required'),
      },
    ]);
  });

  it('refuses a Card whose verified KYC credential is below the level required as attestation_required', async () => {
    const result = await verifyCard(human(kyc('IAL1')), deps([kycOfEntity({ minLevel: 'IAL2' })]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: 'each KYCCredential about the Entity from an issuer the requirement names states a level below IAL2' });
  });

  it('refuses with the code of an attestation that would have met it, naming which', async () => {
    const result = await verifyCard(human(expired()), deps([kycOfEntity()]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_expired') });
    expect(result.requiredAttestations?.[0]).toMatchObject({
      met: false,
      reason: 'no KYCCredential about the Entity verified: attestation 0 was refused as attestation_expired',
      ...codedAs('attestation_expired'),
    });
  });

  it('refuses with a transient code first, since asking again may meet the requirement', async () => {
    const answers: AttestationVerifier = async (attestation) =>
      levelOf(attestation) === 'IAL2' ? { verified: false, code: 'did_unavailable' } : { verified: false, code: 'invalid_proof' };
    const result = await verifyCard(human(kyc('IAL3'), kyc('IAL2')), deps([kycOfEntity()], { attestationVerifier: answers }));
    expect(result).toMatchObject({ ok: false, ...codedAs('did_unavailable') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: 'no KYCCredential about the Entity verified: attestation 1 was refused as did_unavailable' });
  });

  it('never refuses as transient for an attestation whose stated level could not meet the requirement', async () => {
    const answers: AttestationVerifier = async (attestation) =>
      levelOf(attestation) === 'IAL1' ? { verified: false, code: 'did_unavailable' } : { verified: false, code: 'invalid_proof' };
    const below = await verifyCard(human(kyc('IAL1'), kyc('IAL3')), deps([kycOfEntity({ minLevel: 'IAL3' })], { attestationVerifier: answers }));
    expect(below).toMatchObject({ ok: false, ...codedAs('invalid_proof') });
    expect(below.requiredAttestations?.[0]).toMatchObject({ reason: 'no KYCCredential at IAL3 or above about the Entity verified: attestation 1 was refused as invalid_proof' });
    const alone = await verifyCard(human(kyc('IAL1')), deps([kycOfEntity({ minLevel: 'IAL3' })], { attestationVerifier: answers }));
    expect(alone).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(alone.requiredAttestations?.[0]).toMatchObject({ reason: 'each KYCCredential about the Entity from an issuer the requirement names states a level below IAL3' });
  });

  it('refuses as runtime_error, transient, when the verifier of a required kind throws', async () => {
    const throwing: AttestationVerifier = async () => {
      throw new Error('attestationVerifier offline');
    };
    const result = await verifyCard(human(kyc('IAL3')), deps([kycOfEntity()], { attestationVerifier: throwing }));
    expect(result).toMatchObject({ ok: false, ...codedAs('runtime_error') });
    expect(result.transient).toBe(true);
  });

  it('meets a requirement only with a credential about the party it names', async () => {
    const card: EntityCard = { ...human(kyc('IAL2', {}, GUARDIAN)), responsibleParty: GUARDIAN };
    const accountable = { accountabilityVerifier: async () => ({ verified: true }) };
    const ofEntity = await verifyCard(card, deps([kycOfEntity()], accountable));
    expect(ofEntity).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(ofEntity.requiredAttestations?.[0]).toMatchObject({ reason: 'the Card carries no KYCCredential about the Entity' });
    const ofParty = await verifyCard(card, deps([kycOfEntity({ subject: 'responsibleParty' })], accountable));
    expect(ofParty).toMatchObject({ ok: true, requiredAttestations: [{ subject: 'responsibleParty', met: true }] });
  });

  it('meets a requirement only with a credential from an issuer it names, though another requirement of the kind names its issuer', async () => {
    const result = await verifyCard(human(kyc('IAL2')), deps([kycOfEntity({ issuers: [other.did] }), kycOfEntity()]));
    expect(result.attestations[0]).toMatchObject({ verified: true });
    expect(result.requiredAttestations?.map(({ met }) => met)).toEqual([false, true]);
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: 'no KYCCredential about the Entity is from an issuer the requirement names' });
  });

  it('refuses a requirement of the Entity a kind cannot be about, naming why', async () => {
    const agent: EntityCard = { id: AGENT, entityType: 'agent', name: 'Pay', attestations: [kyc('IAL3', {}, AGENT)] };
    const result = await verifyCard(agent, deps([kycOfEntity()]));
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(result.requiredAttestations?.[0]).toMatchObject({ reason: "a KYCCredential is about a person, and the Card's entityType is agent" });
  });

  it('refuses as attestation_required, not with the code of a credential it could not read, where no attestation could meet the requirement', async () => {
    const agent: EntityCard = { id: AGENT, entityType: 'agent', name: 'Pay', attestations: [{ type: 'KYCCredential', vc: 'garbage' }] };
    const ofEntity = await verifyCard(agent, deps([kycOfEntity()]));
    expect(ofEntity.attestations[0]).toMatchObject(codedAs('attestation_malformed'));
    expect(ofEntity).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(ofEntity.requiredAttestations?.[0]).toMatchObject({ reason: "a KYCCredential is about a person, and the Card's entityType is agent" });
    const ofParty = await verifyCard(agent, deps([kycOfEntity({ subject: 'responsibleParty' })]));
    expect(ofParty).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    expect(ofParty.requiredAttestations?.[0]).toMatchObject({ reason: 'the Card names no responsibleParty, whose KYCCredential it requires' });
  });

  it('refuses with the first code of a credential that was read where none is transient, configuration_error among them', async () => {
    const unchecked = kyc('IAL3', { credentialStatus: { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://kyc.example/status' } });
    const result = await verifyCard(human(expired(), unchecked), deps([kycOfEntity()]));
    expect(result.attestations.map(({ code }) => code)).toEqual(['attestation_expired', 'configuration_error']);
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_expired') });
  });

  it('meets a requirement with a credential about the Entity in another spelling of its DID', async () => {
    const result = await verifyCard(human(kyc('IAL3', undefined, 'did:web:EXAMPLE.com:people:dana')), deps([kycOfEntity()]));
    expect(result.attestations[0]).toMatchObject({ verified: true, subject: 'did:web:EXAMPLE.com:people:dana' });
    expect(result).toMatchObject({ ok: true, requiredAttestations: [{ met: true }] });
  });

  it('refuses with the code of a credential that was read before one that could not be read, whatever their order on the Card', async () => {
    const unreadable = { type: 'KYCCredential', vc: 'garbage' };
    for (const [attestations, index] of [[[unreadable, expired()], 1], [[expired(), unreadable], 0]] as const) {
      const result = await verifyCard(human(...attestations), deps([kycOfEntity()]));
      expect(result).toMatchObject({ ok: false, ...codedAs('attestation_expired') });
      expect(result.requiredAttestations?.[0]).toMatchObject({ reason: `no KYCCredential about the Entity verified: attestation ${index} was refused as attestation_expired` });
    }
  });

  it('refuses a forged credential that has no RFC 8785 form as attestation_malformed, never as a check that could not decide, resolving nothing for it', async () => {
    const forged = (vc: unknown): Record<string, unknown> => JSON.parse(JSON.stringify(vc).replace('"credentialSubject":{', '"credentialSubject":{"x":1e400,')) as Record<string, unknown>;
    let resolutions = 0;
    const counting = { resolve: (did: string) => ((resolutions += 1), didResolver.resolve(did)) };
    const only = await verifyCard(human({ type: 'KYCCredential', vc: forged(kyc('IAL3').vc) }), deps([kycOfEntity()], { attestationVerifier: createAttestationVerifier({ didResolver: counting }) }));
    expect(only).toMatchObject({ ok: false, ...codedAs('attestation_malformed') });
    expect(only.attestations[0]).toMatchObject({ reason: 'the credential has no RFC 8785 form, which its proof would sign (non-finite number)', ...codedAs('attestation_malformed') });
    expect(resolutions).toBe(0);
    const beside = await verifyCard(human({ type: 'KYCCredential', vc: forged(kyc('IAL3').vc) }, expired()), deps([kycOfEntity()]));
    expect(beside).toMatchObject({ ok: false, ...codedAs('attestation_expired') });
  });

  it('refuses with the code of a credential that states no level, whatever level the requirement names', async () => {
    for (const [extra, named] of [[{}, 'KYCCredential'], [{ minLevel: 'IAL2' }, 'KYCCredential at IAL2 or above']] as const) {
      const result = await verifyCard(human(kyc('basic')), deps([kycOfEntity(extra)]));
      expect(result).toMatchObject({ ok: false, ...codedAs('attestation_malformed') });
      expect(result.requiredAttestations?.[0]).toMatchObject({ reason: `no ${named} about the Entity verified: attestation 0 was refused as attestation_malformed` });
    }
  });

  it('meets a requirement only with an attestation of its kind, though one of another kind from its issuer verified', async () => {
    const agent: EntityCard = { id: AGENT, entityType: 'agent', name: 'Pay', responsibleParty: ORG, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }] };
    const require = [
      { type: 'KYBCredential', subject: 'responsibleParty', issuers: [issuer.did] },
      { type: 'KYCCredential', subject: 'responsibleParty', issuers: [issuer.did] },
    ];
    const result = await verifyCard(agent, deps(require, { accountabilityVerifier: async () => ({ verified: true }) }));
    expect(result.requiredAttestations?.map(({ met }) => met)).toEqual([true, false]);
    expect(result.requiredAttestations?.[1]).toMatchObject({ reason: 'the Card carries no KYCCredential about the responsibleParty', ...codedAs('attestation_required') });
  });

  it('refuses for a required KYB credential of the responsible party, which takes no level', async () => {
    const agent: EntityCard = { id: AGENT, entityType: 'agent', name: 'Pay', responsibleParty: ORG };
    const require = [{ type: 'KYBCredential', subject: 'responsibleParty', issuers: [issuer.did] }];
    const accountable = { accountabilityVerifier: async () => ({ verified: true }) };
    expect(await verifyCard(agent, deps(require, accountable))).toMatchObject({ ok: false, ...codedAs('attestation_required') });
    const verified = await verifyCard({ ...agent, attestations: [{ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }] }, deps(require, accountable));
    expect(verified).toMatchObject({ ok: true, requiredAttestations: [{ type: 'KYBCredential', subject: 'responsibleParty', met: true }] });
  });

  it('reports each requirement in order, and gives the Card the code of the first not transient', async () => {
    const answers: AttestationVerifier = async () => ({ verified: false, code: 'deadline_exceeded' });
    const result = await verifyCard(
      human(kyc('IAL2')),
      deps([kycOfEntity(), { type: 'KYBCredential', subject: 'responsibleParty', issuers: [issuer.did] }], { attestationVerifier: answers }),
    );
    expect(result.requiredAttestations?.map((requirement) => ({ type: requirement.type, met: requirement.met, code: requirement.met ? undefined : requirement.code }))).toEqual([
      { type: 'KYCCredential', met: false, code: 'deadline_exceeded' },
      { type: 'KYBCredential', met: false, code: 'attestation_required' },
    ]);
    expect(result).toMatchObject({ ok: false, ...codedAs('attestation_required') });
  });

  it('puts the accountability refusal first, and never moves the level', async () => {
    const agent: EntityCard = {
      id: AGENT,
      entityType: 'agent',
      name: 'Pay',
      responsibleParty: ORG,
      capabilities: [{ name: 'plan', attestations: [{ vc: 'cap-jwt' }] }],
    };
    const capabilityVerifier = async () => ({ verified: ['plan'], unverified: [] });
    const without = await verifyCard(agent, { capabilityVerifier, accountabilityVerifier: async () => true });
    const refused = await verifyCard(agent, {
      capabilityVerifier,
      accountabilityVerifier: async () => false,
      attestationVerifier: createAttestationVerifier({ didResolver }),
      requireAttestations: [{ type: 'KYBCredential', subject: 'responsibleParty', issuers: [issuer.did] }],
    });
    expect(refused).toMatchObject({ ok: false, ...codedAs('claim_unverified'), conformanceLevel: without.conformanceLevel });
  });

  it('requires nothing, and reports no requirement, without the option; an empty list requires nothing, and no verifier', async () => {
    const plain = await verifyCard(human(expired()), deps(undefined));
    expect(plain.ok).toBe(true);
    expect(plain).not.toHaveProperty('requiredAttestations');
    expect(await verifyCard(human(), { requireAttestations: [] })).toMatchObject({ ok: true, requiredAttestations: [] });
  });

  it('rejects with a TypeError for a requirement given without an attestationVerifier to check it', async () => {
    await expect(verifyCard(human(kyc('IAL3')), { requireAttestations: [kycOfEntity()] as never })).rejects.toThrow(
      new TypeError('[kya-os] VerifyCardDeps.requireAttestations needs an attestationVerifier, such as createAttestationVerifier, to check the credentials it requires'),
    );
  });

  const misspelt: unknown = { ...kycOfEntity(), level: 'IAL3' };
  const { issuers: _issuers, ...noIssuers } = kycOfEntity();
  const { subject: _subject, ...noSubject } = kycOfEntity();
  it.each<[string, unknown, string]>([
    ['a value that is not an array', kycOfEntity(), 'requireAttestations must be an array of requirements, not of type object'],
    ['an entry that is not an object', ['KYCCredential'], 'requireAttestations[0] must be an object, not "KYCCredential"'],
    ['a misspelt member, which would otherwise read as no level', [misspelt], 'requireAttestations[0] has the member "level", where a requirement has only type, subject, issuers, minLevel and required'],
    ['a kind this version does not define', [{ ...kycOfEntity(), type: 'IdentityVerification' }], 'requireAttestations[0].type must be one of KYCCredential, KYBCredential, not "IdentityVerification"'],
    ['no subject', [noSubject], 'requireAttestations[0].subject must be one of entity, responsibleParty, not of type undefined'],
    ['a subject that is not one', [{ ...kycOfEntity(), subject: 'principal' }], 'requireAttestations[0].subject must be one of entity, responsibleParty, not "principal"'],
    ['no issuers', [noIssuers], 'requireAttestations[0].issuers must name at least one issuer DID the relying party trusts, not of type undefined'],
    ['no issuer among its issuers', [{ ...kycOfEntity(), issuers: [] }], 'requireAttestations[0].issuers must name at least one issuer DID the relying party trusts, not an empty array'],
    ['an issuer that is not a DID', [{ ...kycOfEntity(), issuers: [issuer.did, 'https://kyc.example'] }], 'requireAttestations[0].issuers[1] must be a DID, not "https://kyc.example"'],
    ['a level for a KYB credential', [{ type: 'KYBCredential', subject: 'responsibleParty', issuers: [issuer.did], minLevel: 'IAL2' }], 'requireAttestations[0].minLevel is taken only by a KYCCredential, since a KYBCredential states no level'],
    ['a level that is not one', [kycOfEntity({ minLevel: 'loa3' })], 'requireAttestations[0].minLevel must be one of IAL1, IAL2, IAL3, not "loa3"'],
    ['a required that is not a boolean', [kycOfEntity({ required: 'no' })], 'requireAttestations[0].required must be true or false, not "no"'],
    ['a second requirement it cannot take', [kycOfEntity(), { ...kycOfEntity(), issuers: ['kyc'] }], 'requireAttestations[1].issuers[0] must be a DID, not "kyc"'],
  ])('rejects with a TypeError for %s, before asking anything', async (_name, requireAttestations, words) => {
    let asked = false;
    const attestationVerifier: AttestationVerifier = async () => {
      asked = true;
      return { verified: true };
    };
    await expect(verifyCard(human(kyc('IAL3')), deps(requireAttestations, { attestationVerifier }))).rejects.toThrow(
      new TypeError(`[kya-os] VerifyCardDeps.${words}`),
    );
    expect(asked).toBe(false);
  });

  describe('how many credentials of one kind it checks (SPEC-ENTITY-CARD §12.12)', () => {
    /** Distinct KYC credentials about the Entity, `count` of them, at `level` from the last on. */
    const many = (count: number, last = 'IAL2') =>
      Array.from({ length: count }, (_, index) => kyc(index === count - 1 ? last : 'IAL1', { validUntil: iso(DAY_MS * (index + 1)) }));

    it('asks the attestation verifier about at most 16 distinct credentials of one kind, and reports the rest unchecked', async () => {
      let asked = 0;
      const counting: AttestationVerifier = async () => {
        asked += 1;
        return { verified: false, code: 'invalid_proof' };
      };
      const result = await verifyCard(human(...many(20)), deps([kycOfEntity()], { attestationVerifier: counting }));
      expect(asked).toBe(16);
      expect(result.attestations?.slice(0, 16).every((attestation) => attestation.code === 'invalid_proof')).toBe(true);
      for (const attestation of result.attestations?.slice(16) ?? []) {
        expect(attestation).toMatchObject({ type: 'KYCCredential', verified: false, checked: false, subject: PERSON, issuer: issuer.did });
        expect(attestation).not.toHaveProperty('code');
      }
      expect(result).toMatchObject({ ok: false, ...codedAs('invalid_proof') });
    });

    it('leaves a requirement only a credential past the bound could meet unmet', async () => {
      const within = await verifyCard(human(...many(16, 'IAL3')), deps([kycOfEntity({ minLevel: 'IAL3' })]));
      expect(within.ok).toBe(true);
      const past = await verifyCard(human(...many(17, 'IAL3')), deps([kycOfEntity({ minLevel: 'IAL3' })]));
      expect(past).toMatchObject({ ok: false, ...codedAs('attestation_required') });
      expect(past.attestations?.[16]).toMatchObject({ checked: false });
    });

    it('counts copies of one credential once, and credentials refused before the verifier is asked not at all', async () => {
      let asked = 0;
      const counting: AttestationVerifier = async () => {
        asked += 1;
        return { verified: true };
      };
      const one = kyc('IAL2');
      const copies = Array.from({ length: 40 }, () => one);
      const untrusted = Array.from({ length: 20 }, (_, index) => kyc('IAL2', { validUntil: iso(DAY_MS * (index + 1)) }, PERSON, other));
      const result = await verifyCard(human(...copies, ...untrusted, kyc('IAL3')), deps([kycOfEntity()], { attestationVerifier: counting }));
      expect(asked).toBe(2);
      expect(result.ok).toBe(true);
      expect(result.attestations?.at(-1)).toMatchObject({ verified: true });
    });
  });
});
