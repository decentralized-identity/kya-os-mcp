/**
 * What a credential on a Card states, read before anything verifies it, and the rules that hold it
 * to the Card (SPEC-ENTITY-CARD §4.1.2, §9.2): its form, the issuer and the one subject it names, its
 * window, its status entries, and why one is malformed, about another party, or out of its window.
 */
import { describe, expect, it } from 'vitest';
import {
  ATTESTATION_KIND_RULES,
  attestationParties,
  expectationRefusal,
  expiresAtOf,
  readCredential,
  type CredentialExpectation,
  type StatedCredential,
} from '../attestation-credential.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { DAY_MS, iso, jwtCredential, kycCredential, unsignedCredential } from './attestation-helpers.js';
import { identity } from './signed-chain-helpers.js';

const issuer = identity();
const PERSON = 'did:web:example.com:people:dana';
const ORG = 'did:web:example.com';
const ENTITY = 'did:web:example.com:agents:pay';

/** What `vc` states, failing the test when it is refused. */
function stated(vc: unknown): StatedCredential {
  const reading = readCredential(vc);
  if ('refused' in reading) throw new Error(`refused: ${reading.refused.reason}`);
  return reading.stated;
}

/** Why `vc` is refused, failing the test when it is read. */
function refused(vc: unknown): string {
  const reading = readCredential(vc);
  if (!('refused' in reading)) throw new Error('read');
  expect(reading.refused).toMatchObject(codedAs('attestation_malformed'));
  return reading.refused.reason;
}

/** An object credential with `members` added or replaced, carrying a placeholder proof. */
const credential = (members: Record<string, unknown> = {}): Record<string, unknown> => ({
  ...unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, claims: { provider: 'kyb.example' } }),
  proof: { type: 'DataIntegrityProof' },
  ...members,
});

describe('readCredential, a credential as an object', () => {
  it('reads its types, issuer, one subject, claims, window and how it is secured', () => {
    const vc = credential();
    const read = stated(vc);
    expect(read).toMatchObject({
      types: ['VerifiableCredential', 'KYBCredential'],
      issuer: issuer.did,
      subject: ORG,
      claims: { id: ORG, provider: 'kyb.example' },
      start: { member: 'validFrom', stated: vc.validFrom },
      end: { member: 'validUntil', stated: vc.validUntil },
      statusEntries: [],
      secured: { form: 'data-integrity', document: vc },
    });
    expect(expiresAtOf(read)).toBe(vc.validUntil);
  });

  it('reads an issuer stated as an object, a subject as an array of one, and a type as a string', () => {
    const read = stated(credential({ issuer: { id: issuer.did, name: 'KYB Co' }, credentialSubject: [{ id: ORG }], type: 'KYBCredential' }));
    expect(read).toMatchObject({ issuer: issuer.did, subject: ORG, types: ['KYBCredential'] });
  });

  it('reads one status entry or each of an array', () => {
    const entry = { type: 'BitstringStatusListEntry', statusListIndex: '7', statusListCredential: 'https://kyb.example/status' };
    expect(stated(credential({ credentialStatus: entry })).statusEntries).toEqual([entry]);
    expect(stated(credential({ credentialStatus: [entry, entry] })).statusEntries).toEqual([entry, entry]);
  });

  it('decides its window by the latest start and the earliest end, its proof.expires among the ends', () => {
    const vc = credential({
      issuanceDate: iso(-2 * DAY_MS),
      expirationDate: iso(10 * DAY_MS),
      proof: { type: 'DataIntegrityProof', expires: iso(3 * DAY_MS) },
    });
    const read = stated(vc);
    expect(read.start?.member).toBe('validFrom');
    expect(read.end?.member).toBe('proof.expires');
    expect(expiresAtOf(read)).toBe((vc.proof as { expires: string }).expires);
  });

  it('states no window when it states no time', () => {
    const { validFrom: _from, validUntil: _until, ...timeless } = credential();
    const read = stated(timeless);
    expect(read.start).toBeUndefined();
    expect(read.end).toBeUndefined();
    expect(expiresAtOf(read)).toBeUndefined();
  });

  it.each<[string, unknown, string]>([
    ['a number', 7, 'the credential (of type number) is neither an object nor a compact JWT'],
    ['null', null, 'the credential (of type null) is neither an object nor a compact JWT'],
    ['an object with no proof', { ...credential(), proof: undefined }, 'the credential carries no proof'],
    ['an empty type', credential({ type: [] }), "the credential's type of type array is neither a string nor an array of strings"],
    ['a type that is a number', credential({ type: 1 }), "the credential's type of type number is neither a string nor an array of strings"],
    ['an issuer that is a number', credential({ issuer: 1 }), "the credential's issuer (of type number) is neither a string nor an object with a string id"],
    ['no issuer', credential({ issuer: undefined }), 'the credential names no issuer DID (of type undefined)'],
    ['an issuer that is not a DID', credential({ issuer: 'https://kyb.example' }), 'the credential names no issuer DID ("https://kyb.example")'],
    ['no subject', credential({ credentialSubject: undefined }), 'the credential does not have exactly one credentialSubject, an object'],
    ['two subjects', credential({ credentialSubject: [{ id: ORG }, { id: PERSON }] }), 'the credential does not have exactly one credentialSubject, an object'],
    ['a subject with no id', credential({ credentialSubject: { provider: 'kyb.example' } }), "the credential's subject has no DID as its id (of type undefined)"],
    ['a subject whose id is a DID URL', credential({ credentialSubject: { id: `${ORG}#key-1` } }), `the credential's subject has no DID as its id ("${ORG}#key-1")`],
    ['a credentialStatus that is a string', credential({ credentialStatus: 'revoked' }), "the credential's credentialStatus is neither an object nor an array of objects"],
  ])('refuses %s as attestation_malformed', (_name, vc, reason) => {
    expect(refused(vc)).toBe(reason);
  });

  it.each([
    ['validUntil', 'tomorrow'],
    ['validUntil', '2027-01-01T00:00:00'],
    ['validFrom', 1_700_000_000],
    ['expirationDate', '2027-02-30T00:00:00Z'],
  ])('refuses a %s of %j as attestation_malformed, naming the member', (member, value) => {
    expect(refused(credential({ [member]: value }))).toMatch(new RegExp(`^the credential's ${member} .* is not an RFC 3339 date-time`));
  });

  it('refuses a proof.expires that is not a date', () => {
    expect(refused(credential({ proof: { expires: 'soon' } }))).toMatch(/^the credential's proof\.expires "soon" is not/);
  });
});

describe('readCredential, a credential as a compact JWT', () => {
  const unsigned = unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, claims: { verificationLevel: 'IAL2' } });

  it('reads the credential in its vc claim, with iss, sub and exp beside it, as secured by its signature', () => {
    const jwt = jwtCredential(issuer, unsigned);
    const read = stated(jwt);
    expect(read).toMatchObject({
      types: ['VerifiableCredential', 'KYCCredential'],
      issuer: issuer.did,
      subject: PERSON,
      claims: { id: PERSON, verificationLevel: 'IAL2' },
      secured: { form: 'jwt', jwt, kid: issuer.method },
    });
    expect(read.end?.member).toBe('JWT exp');
  });

  it('reads the payload as the credential when it has no vc claim (VC-JOSE-COSE)', () => {
    expect(stated(jwtCredential(issuer, unsigned, { form: 'payload' }))).toMatchObject({ issuer: issuer.did, subject: PERSON });
  });

  it('takes the issuer from iss and the subject from sub when the credential leaves them out', () => {
    const { issuer: _issuer, credentialSubject: _subject, ...bare } = unsigned;
    const read = stated(jwtCredential(issuer, { ...bare, credentialSubject: { verificationLevel: 'IAL1' } }, { claims: { sub: PERSON } }));
    expect(read).toMatchObject({ issuer: issuer.did, subject: PERSON, claims: { id: PERSON, verificationLevel: 'IAL1' } });
  });

  it('counts exp and nbf as an end and a start', () => {
    const exp = Math.floor((Date.now() + DAY_MS) / 1000);
    const nbf = Math.floor(Date.now() / 1000);
    const read = stated(jwtCredential(issuer, unsigned, { claims: { exp, nbf } }));
    expect(read.end).toEqual({ member: 'JWT exp', stated: exp, ms: exp * 1000 });
    expect(read.start).toEqual({ member: 'JWT nbf', stated: nbf, ms: nbf * 1000 });
  });

  it('reads a JWT with no kid, leaving the key to the issuer DID document', () => {
    const read = stated(jwtCredential(issuer, unsigned, { header: { kid: undefined } }));
    expect(read.secured).toEqual({ form: 'jwt', jwt: expect.any(String) });
  });

  it.each<[string, () => string, RegExp]>([
    ['a string that is not a JWT', () => 'not-a-jwt', /^the credential is a string that is not a compact JWT/],
    ['a kid that is not a string', () => jwtCredential(issuer, unsigned, { header: { kid: 7 } }), /^the JWT kid of type number is not a string$/],
    ['a vc claim that is not an object', () => jwtCredential(issuer, unsigned, { claims: { vc: 'x' } }), /^the JWT vc claim \("x"\) is not an object$/],
    ['an iss that is not a string', () => jwtCredential(issuer, unsigned, { claims: { iss: 1 } }), /^the JWT iss of type number is not a string$/],
    ['a credential issuer that is not iss', () => jwtCredential(issuer, unsigned, { claims: { iss: identity().did } }), /^the credential's issuer .* is not the JWT iss /],
    ['a credential subject that is not sub', () => jwtCredential(issuer, unsigned, { claims: { sub: ORG } }), /^the credential's subject .* is not the JWT sub /],
    ['an exp that is not a NumericDate', () => jwtCredential(issuer, unsigned, { claims: { exp: '2027' } }), /^the credential's JWT exp "2027" is not a finite NumericDate$/],
  ])('refuses %s as attestation_malformed', (_name, jwt, reason) => {
    expect(refused(jwt())).toMatch(reason);
  });
});

describe('expectationRefusal', () => {
  const kyc = stated(kycCredential(issuer, PERSON));
  const expecting = (overrides: Partial<CredentialExpectation> = {}): CredentialExpectation => ({
    type: 'KYCCredential',
    parties: [PERSON],
    claimsRefusal: ATTESTATION_KIND_RULES.KYCCredential.claimsRefusal,
    nowMs: Date.now(),
    ...overrides,
  });

  it('accepts a credential of the type, keeping its kind rule, about a party, inside its window', () => {
    expect(expectationRefusal(kyc, expecting())).toBeUndefined();
  });

  it('refuses a credential that does not list the type, before anything else', () => {
    expect(expectationRefusal(kyc, expecting({ type: 'KYBCredential', parties: [ORG] }))).toEqual({
      valid: false,
      reason: `the credential's type of type array does not list "KYBCredential"`,
      ...codedAs('attestation_malformed'),
    });
  });

  it.each<[string, Record<string, unknown>]>([
    ['basic', { verificationLevel: 'basic' }],
    ['ial2', { verificationLevel: 'ial2' }],
    ['2', { verificationLevel: 2 }],
    ['left out', {}],
  ])('refuses a KYCCredential whose verificationLevel is %s', (_name, claims) => {
    const read = stated({ ...credential({ type: ['VerifiableCredential', 'KYCCredential'] }), credentialSubject: { id: PERSON, ...claims } });
    expect(expectationRefusal(read, expecting())).toMatchObject({
      reason: expect.stringMatching(/^a KYCCredential states its verificationLevel as one of IAL1, IAL2, IAL3, not /),
      ...codedAs('attestation_malformed'),
    });
  });

  it.each(['IAL1', 'IAL2', 'IAL3'])('accepts a KYCCredential at %s', (level) => {
    expect(expectationRefusal(stated(kycCredential(issuer, PERSON, level)), expecting())).toBeUndefined();
  });

  it('asks no level of a KYBCredential, and admits members the table does not name', () => {
    const kyb = stated({ ...credential(), credentialSubject: { id: ORG, jurisdiction: 'US-DE' } });
    const kybRule = ATTESTATION_KIND_RULES.KYBCredential.claimsRefusal;
    expect(expectationRefusal(kyb, expecting({ type: 'KYBCredential', parties: [ORG], claimsRefusal: kybRule }))).toBeUndefined();
  });

  it.each<[string, Record<string, unknown>, boolean]>([
    ['left out', {}, true],
    ['a name', { provider: 'kyc.example' }, true],
    ['empty', { provider: '' }, false],
    ['a number', { provider: 7 }, false],
    ['an object', { provider: { name: 'kyc.example' } }, false],
  ])('holds the provider of either kind, %s, to a non-empty string', (_name, claims, admitted) => {
    const kyc = stated({ ...credential({ type: ['VerifiableCredential', 'KYCCredential'] }), credentialSubject: { id: PERSON, verificationLevel: 'IAL2', ...claims } });
    const kyb = stated({ ...credential(), credentialSubject: { id: ORG, ...claims } });
    const refusals = [
      expectationRefusal(kyc, expecting()),
      expectationRefusal(kyb, expecting({ type: 'KYBCredential', parties: [ORG], claimsRefusal: ATTESTATION_KIND_RULES.KYBCredential.claimsRefusal })),
    ];
    for (const [kind, refused] of [['KYCCredential', refusals[0]], ['KYBCredential', refusals[1]]] as const) {
      if (admitted) expect(refused).toBeUndefined();
      else {
        expect(refused).toMatchObject({
          reason: expect.stringMatching(new RegExp(`^a ${kind} states its provider, when it states one, as a non-empty string, not `)),
          ...codedAs('attestation_malformed'),
        });
      }
    }
  });

  it('refuses a credential about no party the Card is bound to', () => {
    expect(expectationRefusal(kyc, expecting({ parties: [ENTITY, ORG] }))).toEqual({
      valid: false,
      reason: `the credential is about "${PERSON}", which is not a party the Card is bound to`,
      ...codedAs('attestation_subject_mismatch'),
    });
  });

  it('compares the subject with a party as a Card compares DIDs, a did:web host in any case', () => {
    expect(expectationRefusal(kyc, expecting({ parties: ['did:web:EXAMPLE.com:people:dana'] }))).toBeUndefined();
  });

  it('refuses a credential past its end by more than 120 seconds, naming the member', () => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { validUntil: iso(-121_000) });
    expect(expectationRefusal(stated(vc), expecting())).toEqual({
      valid: false,
      reason: `the credential expired: its validUntil "${vc.validUntil as string}" is in the past`,
      ...codedAs('attestation_expired'),
    });
  });

  it('refuses a credential before its start by more than 120 seconds, naming the member', () => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { validFrom: iso(121_000) });
    expect(expectationRefusal(stated(vc), expecting())).toEqual({
      valid: false,
      reason: `the credential is not yet valid: its validFrom "${vc.validFrom as string}" is in the future`,
      ...codedAs('attestation_not_yet_valid'),
    });
  });

  it('holds each bound with the 120 seconds a clock may be off', () => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { validFrom: iso(60_000), validUntil: iso(-60_000) });
    expect(expectationRefusal(stated(vc), expecting())).toBeUndefined();
  });

  it('reads the window at the now it is given', () => {
    expect(expectationRefusal(kyc, expecting({ nowMs: Date.now() + 31 * DAY_MS }))).toMatchObject(codedAs('attestation_expired'));
  });
});

describe('attestationParties', () => {
  const card = { id: ENTITY, responsibleParty: ORG, principal: PERSON };

  it('binds a credential of either kind to the Entity, and to the responsible party once verified', () => {
    for (const kind of ['KYCCredential', 'KYBCredential'] as const) {
      expect(attestationParties(kind, card, false)).toEqual([ENTITY]);
      expect(attestationParties(kind, card, true)).toEqual([ENTITY, ORG]);
    }
  });

  it('never binds one to the principal, which nothing on the Card verifies', () => {
    expect(attestationParties('KYCCredential', card, true)).not.toContain(PERSON);
  });

  it('binds one to the Entity alone on a Card with no responsible party', () => {
    expect(attestationParties('KYBCredential', { id: ENTITY }, true)).toEqual([ENTITY]);
  });
});
