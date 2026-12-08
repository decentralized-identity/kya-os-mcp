/**
 * What a credential on a Card states, read before anything verifies it, and the rules that hold it
 * to the Card (SPEC-ENTITY-CARD §4.1.2, §9.2): its form, the issuer and the one subject it names, its
 * window, its status entries, and why one is malformed, about another party, or out of its window.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  ATTESTATION_KIND_RULES,
  VC_BASE_CONTEXTS,
  expectationRefusal,
  expiresAtOf,
  readCredential,
  windowRefusal,
  type CredentialExpectation,
  type StatedCredential,
} from '../attestation-credential.js';
import { ATTESTATION_CONTEXT, ATTESTATION_CONTEXT_DOCUMENT, CAPABILITY_CONTEXT, CAPABILITY_CONTEXT_DOCUMENT, KNOWN_ATTESTATION_TYPES } from '../schema.js';
import { ENTITY_TYPES } from '../verify.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { DAY_MS, VC_V1, VC_V2, asVc11, capabilityCredential, iso, jwtCredential, kycCredential, resigned, unsignedCredential } from './attestation-helpers.js';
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

/** An object credential of VC Data Model 2.0 with `members` added or replaced, carrying a placeholder proof. */
const credential = (members: Record<string, unknown> = {}): Record<string, unknown> => ({
  ...unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, claims: { provider: 'kyb.example' } }),
  proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022' },
  ...members,
});

/** The credential of {@link credential} as VC Data Model 1.1 states it, with `members` added or replaced. */
const credential11 = (members: Record<string, unknown> = {}): Record<string, unknown> => ({ ...asVc11(credential()), ...members });

/** The reason a credential that lists no base context first is refused. */
const NO_BASE_CONTEXT = `the credential's @context does not list a base context first, ${VC_BASE_CONTEXTS.join(' or ')}`;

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

  it('reads its @context in order: an array as it is, and one that is not an array as one entry', () => {
    const contexts = [VC_V2, ATTESTATION_CONTEXT, { term: 'https://example.com/term' }];
    expect(stated(credential({ '@context': contexts })).contexts).toEqual(contexts);
    expect(stated(credential({ '@context': VC_V2 })).contexts).toEqual([VC_V2]);
  });

  it('reads a credential of either data model, each with the members of its own window', () => {
    expect(stated(credential())).toMatchObject({ start: { member: 'validFrom' }, end: { member: 'validUntil' } });
    expect(stated(credential11())).toMatchObject({ start: { member: 'issuanceDate' }, end: { member: 'expirationDate' } });
  });

  it('reads an issuer stated as an object, a subject as an array of one, and a type as a string', () => {
    const read = stated(credential({ issuer: { id: issuer.did, name: 'KYB Co' }, credentialSubject: [{ id: ORG }], type: 'VerifiableCredential' }));
    expect(read).toMatchObject({ issuer: issuer.did, subject: ORG, types: ['VerifiableCredential'] });
  });

  it('reads a credential whose proof states the @context it states, or none', () => {
    const contexts = [VC_V2, ATTESTATION_CONTEXT];
    expect(stated(credential({ '@context': contexts, proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', '@context': [...contexts] } })).contexts).toEqual(contexts);
    expect(stated(credential({ '@context': contexts, proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022' } })).contexts).toEqual(contexts);
  });

  it('reads one status entry or each of an array', () => {
    const entry = { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://kyb.example/status' };
    const suspension = { ...entry, statusPurpose: 'suspension' };
    expect(stated(credential({ credentialStatus: entry })).statusEntries).toEqual([{ entry, purpose: 'revocation' }]);
    expect(stated(credential({ credentialStatus: [entry, suspension] })).statusEntries).toEqual([
      { entry, purpose: 'revocation' },
      { entry: suspension, purpose: 'suspension' },
    ]);
  });

  it('reads an entry of a purpose beyond the four Bitstring Status List v1.0 defines, and one of another type with no purpose, leaving them to the verifier', () => {
    const other = { type: 'BitstringStatusListEntry', statusPurpose: 'hold', statusListIndex: '7', statusListCredential: 'https://kyb.example/status' };
    const legacy = { type: 'StatusList2021Entry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: 'https://kyb.example/status' };
    expect(stated(credential({ credentialStatus: [other, legacy] })).statusEntries).toEqual([{ entry: other, purpose: 'hold' }, { entry: legacy }]);
  });

  it('reads an integer beyond 2^53, which RFC 8785 writes as any finite number', () => {
    expect(stated(credential({ evidence: 2 ** 60 })).claims).toBeDefined();
  });

  it('decides its window by the latest start and the earliest end, its proof.expires among the ends', () => {
    for (const vc of [
      credential({ validUntil: iso(10 * DAY_MS), proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', expires: iso(3 * DAY_MS) } }),
      credential11({ expirationDate: iso(10 * DAY_MS), proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', expires: iso(3 * DAY_MS) } }),
    ]) {
      const read = stated(vc);
      expect(read.end?.member).toBe('proof.expires');
      expect(expiresAtOf(read)).toBe((vc.proof as { expires: string }).expires);
    }
  });

  it('reads the end of each proof rule 5(a) reads, and not that of a proof of another suite', () => {
    const read = (expires: string) => ({ type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', expires });
    // Each date is taken once, since iso() reads the clock and a later call may fall a millisecond on.
    const [day, threeDays, fiveDays, tenDays, twentyDays] = [DAY_MS, 3 * DAY_MS, 5 * DAY_MS, 10 * DAY_MS, 20 * DAY_MS].map(iso);
    const vc = credential({
      validUntil: tenDays,
      proof: [read(fiveDays!), { type: 'DataIntegrityProof', cryptosuite: 'ecdsa-rdfc-2019', expires: 'never' }, read(threeDays!)],
    });
    expect(expiresAtOf(stated(vc))).toBe(threeDays);
    // A proof it does not read bounds nothing, so its end is neither read nor held to be a date.
    expect(expiresAtOf(stated(credential({ validUntil: tenDays, proof: [read(twentyDays!), { cryptosuite: 'other', expires: day }] })))).toBe(tenDays);
  });

  it('refuses a proof set in which a proof it reads signs another @context, and reads past one of another suite', () => {
    const contexts = [VC_V2, ATTESTATION_CONTEXT];
    const proof = (cryptosuite: string, context: unknown[]) => ({ type: 'DataIntegrityProof', cryptosuite, '@context': context });
    expect(refused(credential({ '@context': contexts, proof: [proof('eddsa-jcs-2022', contexts), proof('eddsa-jcs-2022', [VC_V2])] })))
      .toBe("the credential's proof signs an @context other than the one the credential states, so a context the credential lists is not signed");
    expect(stated(credential({ '@context': contexts, proof: [proof('eddsa-jcs-2022', contexts), proof('ecdsa-rdfc-2019', [VC_V2])] })).contexts).toEqual(contexts);
  });

  it('keeps the earliest end, whichever member states it first', () => {
    const vc = credential({ validUntil: iso(2 * DAY_MS), proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', expires: iso(20 * DAY_MS) } });
    expect(stated(vc).end?.member).toBe('validUntil');
    expect(expiresAtOf(stated(vc))).toBe(vc.validUntil);
    const jwt = stated(jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), { claims: { exp: Math.floor((Date.now() + 40 * DAY_MS) / 1000) } }));
    expect(jwt.end?.member).toBe('expirationDate');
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
    ['a type that does not list VerifiableCredential', credential({ type: ['KYBCredential'] }), 'the credential\'s type does not list "VerifiableCredential"'],
    ['a type that is one string other than VerifiableCredential', credential({ type: 'KYBCredential' }), 'the credential\'s type does not list "VerifiableCredential"'],
    ['no @context', credential({ '@context': undefined }), NO_BASE_CONTEXT],
    ['an @context that lists another context first', credential({ '@context': ['https://example.com/credentials/v1', ATTESTATION_CONTEXT] }), NO_BASE_CONTEXT],
    ['an @context that lists the attestation context alone', credential({ '@context': [ATTESTATION_CONTEXT] }), NO_BASE_CONTEXT],
    ['an @context that lists the attestation context before the base context', credential({ '@context': [ATTESTATION_CONTEXT, VC_V2] }), NO_BASE_CONTEXT],
    ['a VC 2.0 credential that states an issuanceDate', credential({ issuanceDate: iso(-DAY_MS) }), 'a VC Data Model 2.0 credential states its window as validFrom and validUntil, not issuanceDate'],
    ['a VC 2.0 credential that states an expirationDate', credential({ expirationDate: iso(DAY_MS) }), 'a VC Data Model 2.0 credential states its window as validFrom and validUntil, not expirationDate'],
    ['a VC 1.1 credential that states a validFrom', credential11({ validFrom: iso(-DAY_MS) }), 'a VC Data Model 1.1 credential states its window as issuanceDate and expirationDate, not validFrom'],
    ['a VC 1.1 credential that states a validUntil', credential11({ validUntil: iso(DAY_MS) }), 'a VC Data Model 1.1 credential states its window as issuanceDate and expirationDate, not validUntil'],
    ['a VC 1.1 credential that states no issuanceDate', credential11({ issuanceDate: undefined }), 'a VC Data Model 1.1 credential states its issuanceDate'],
    ['an issuer that is a number', credential({ issuer: 1 }), "the credential's issuer (of type number) is neither a string nor an object with a string id"],
    ['no issuer', credential({ issuer: undefined }), 'the credential names no issuer DID (of type undefined)'],
    ['an issuer that is not a DID', credential({ issuer: 'https://kyb.example' }), 'the credential names no issuer DID ("https://kyb.example")'],
    ['no subject', credential({ credentialSubject: undefined }), 'the credential does not have exactly one credentialSubject, an object'],
    ['two subjects', credential({ credentialSubject: [{ id: ORG }, { id: PERSON }] }), 'the credential does not have exactly one credentialSubject, an object'],
    ['a subject with no id', credential({ credentialSubject: { provider: 'kyb.example' } }), "the credential's subject has no DID as its id (of type undefined)"],
    ['a subject whose id is a DID URL', credential({ credentialSubject: { id: `${ORG}#key-1` } }), `the credential's subject has no DID as its id ("${ORG}#key-1")`],
    ['a credentialStatus that is a string', credential({ credentialStatus: 'revoked' }), "the credential's credentialStatus is neither an object nor an array of objects"],
    ['a credentialStatus array that holds a string', credential({ credentialStatus: [{ type: 'BitstringStatusListEntry' }, 'revoked'] }), "the credential's credentialStatus is neither an object nor an array of objects"],
    [
      'a status entry that states no type',
      credential({ credentialStatus: [{ type: 'BitstringStatusListEntry', statusPurpose: 'revocation' }, { statusPurpose: 'suspension' }] }),
      'the credential states a status entry whose type (of type undefined) is neither a string nor an array of strings',
    ],
    [
      'a status entry whose type is an empty array',
      credential({ credentialStatus: { type: [], statusPurpose: 'revocation' } }),
      'the credential states a status entry whose type (of type array) is neither a string nor an array of strings',
    ],
    [
      'a BitstringStatusListEntry that states no statusPurpose',
      credential({ credentialStatus: { type: 'BitstringStatusListEntry' } }),
      'the credential states a BitstringStatusListEntry whose statusPurpose (of type undefined) is not a string',
    ],
    [
      'an entry whose type array lists BitstringStatusListEntry and that states no statusPurpose',
      credential({ credentialStatus: { type: ['ExtraStatusEntry', 'BitstringStatusListEntry'] } }),
      'the credential states a BitstringStatusListEntry whose statusPurpose (of type undefined) is not a string',
    ],
    [
      'a proof that signs an @context the credential appended to',
      credential({ '@context': [VC_V2, ATTESTATION_CONTEXT], proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', '@context': [VC_V2] } }),
      "the credential's proof signs an @context other than the one the credential states, so a context the credential lists is not signed",
    ],
    [
      'a proof that signs the @context the credential states in another order',
      credential({ '@context': [VC_V2, ATTESTATION_CONTEXT], proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', '@context': [ATTESTATION_CONTEXT, VC_V2] } }),
      "the credential's proof signs an @context other than the one the credential states, so a context the credential lists is not signed",
    ],
    ['a number that is not finite', JSON.parse(JSON.stringify(credential()).replace('"credentialSubject":{', '"credentialSubject":{"x":1e400,')), 'the credential has no RFC 8785 form, which its proof would sign (non-finite number)'],
    ['a string that is not well-formed Unicode', credential({ name: 'a\uD800' }), 'the credential has no RFC 8785 form, which its proof would sign (string with lone surrogate)'],
    ['a proof that holds a number that is not finite', credential({ proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', x: Number.NaN } }), 'the credential has no RFC 8785 form, which its proof would sign (non-finite number)'],
    ['nesting deeper than SPEC.md §7.8 allows', JSON.parse(JSON.stringify(credential()).replace('"credentialSubject":{', `"credentialSubject":{"x":${'{"a":'.repeat(20_000)}1${'}'.repeat(20_000)},`)), "the credential's arrays and objects nest more than 64 levels deep"],
  ])('refuses %s as attestation_malformed', (_name, vc, reason) => {
    expect(refused(vc)).toBe(reason);
  });

  it('reads a credential whose arrays and objects nest exactly 64 levels deep, and refuses one that nests 65', () => {
    // The credential is level 1 and its credentialSubject level 2, so the objects of `x` reach 2 + `levels`.
    const nested = (levels: number): unknown =>
      JSON.parse(JSON.stringify(credential()).replace('"credentialSubject":{', `"credentialSubject":{"x":${'{"a":'.repeat(levels)}1${'}'.repeat(levels)},`));
    expect(readCredential(nested(62))).not.toHaveProperty('refused');
    expect(refused(nested(63))).toBe("the credential's arrays and objects nest more than 64 levels deep");
  });

  it.each([
    ['validUntil', 'tomorrow', credential],
    ['validUntil', '2027-01-01T00:00:00', credential],
    ['validFrom', 1_700_000_000, credential],
    ['issuanceDate', 'yesterday', credential11],
    ['expirationDate', '2027-02-30T00:00:00Z', credential11],
  ])('refuses a %s of %j as attestation_malformed, naming the member', (member, value, of) => {
    expect(refused(of({ [member]: value }))).toMatch(new RegExp(`^the credential's ${member} .* is not an RFC 3339 date-time`));
  });

  it('refuses a proof.expires that is not a date', () => {
    expect(refused(credential({ proof: { type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022', expires: 'soon' } }))).toMatch(/^the credential's proof\.expires "soon" is not/);
  });
});

describe('readCredential, a credential as a compact JWT', () => {
  const unsigned = unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, claims: { verificationLevel: 'IAL2' } });

  it('reads the credential in its vc claim, with iss, sub and exp beside it, as secured by its signature', () => {
    // An end with a fraction of a second, so exp, which drops the fraction, is the earlier end whatever the clock reads.
    const validUntil = new Date(Math.floor(Date.now() / 1000) * 1000 + DAY_MS + 500).toISOString();
    const jwt = jwtCredential(issuer, { ...unsigned, validUntil });
    const read = stated(jwt);
    expect(read).toMatchObject({
      types: ['VerifiableCredential', 'KYCCredential'],
      issuer: issuer.did,
      subject: PERSON,
      claims: { id: PERSON, verificationLevel: 'IAL2' },
      secured: { form: 'jwt', jwt, kid: issuer.method },
    });
    expect(read.end?.member).toBe('JWT exp');
    expect(read.start?.member).toBe('issuanceDate');
    expect(read.contexts[0]).toBe(VC_V1);
  });

  it('reads a VC 1.1 credential in a vc claim whose nbf states its issuanceDate, and refuses one that states neither', () => {
    const { validFrom: _from, ...unstarted } = unsigned;
    const nbf = Math.floor(Date.now() / 1000);
    expect(stated(jwtCredential(issuer, unstarted, { claims: { nbf } })).start).toEqual({ member: 'JWT nbf', stated: nbf, ms: nbf * 1000 });
    expect(refused(jwtCredential(issuer, unstarted))).toBe('a VC Data Model 1.1 credential states its issuanceDate, or as a VC-JWT its nbf');
  });

  it('keeps an exp later than a date-time can write as its end, inside which it is valid, and reports no expiresAt for it', () => {
    const { validUntil: _until, ...unbounded } = unsigned;
    const read = stated(jwtCredential(issuer, unbounded, { claims: { exp: 1e13 } }));
    expect(read.end).toEqual({ member: 'JWT exp', stated: 1e13, ms: 1e16 });
    expect(expiresAtOf(read)).toBeUndefined();
    expect(windowRefusal(read, Date.now())).toBeUndefined();
  });

  it('reads the @context of the credential in its vc claim, or of the payload that is the credential', () => {
    const credentialMembers = unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, members: { '@context': [VC_V2, ATTESTATION_CONTEXT] } });
    expect(stated(jwtCredential(issuer, credentialMembers)).contexts).toEqual([VC_V1, ATTESTATION_CONTEXT]);
    expect(stated(jwtCredential(issuer, credentialMembers, { form: 'payload' })).contexts).toEqual([VC_V2, ATTESTATION_CONTEXT]);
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
    expect(read.secured).toEqual({ form: 'jwt', jwt: expect.any(String), alg: 'EdDSA' });
  });

  it.each<[string, () => string, RegExp]>([
    ['a string that is not a JWT', () => 'not-a-jwt', /^the credential is a string that is not a compact JWT/],
    ['a JWT whose signature is padded', () => `${jwtCredential(issuer, unsigned)}==`, /^the credential is a compact JWT with a part that is not base64url as RFC 7515 §2 writes it/],
    ['a JWT whose header has white space in it', () => jwtCredential(issuer, unsigned).replace('.', ' .'), /^the credential is a compact JWT with a part that is not base64url as RFC 7515 §2 writes it/],
    ['a kid that is not a string', () => jwtCredential(issuer, unsigned, { header: { kid: 7 } }), /^the JWT kid of type number is not a string$/],
    ['a vc claim that is not an object', () => jwtCredential(issuer, unsigned, { claims: { vc: 'x' } }), /^the JWT vc claim \("x"\) is not an object$/],
    ['an iss that is not a string', () => jwtCredential(issuer, unsigned, { claims: { iss: 1 } }), /^the JWT iss of type number is not a string$/],
    ['a credential issuer that is not iss', () => jwtCredential(issuer, unsigned, { claims: { iss: identity().did } }), /^the credential's issuer .* is not the JWT iss /],
    ['a credential subject that is not sub', () => jwtCredential(issuer, unsigned, { claims: { sub: ORG } }), /^the credential's subject .* is not the JWT sub /],
    ['an exp that is not a NumericDate', () => jwtCredential(issuer, unsigned, { claims: { exp: '2027' } }), /^the credential's JWT exp "2027" is not a finite NumericDate$/],
    [
      'a VC 2.0 credential in a vc claim',
      () => jwtCredential(issuer, unsigned, { asGiven: true }),
      /^the credential is the vc claim of a VC-JWT, which holds a VC Data Model 1\.1 credential, and its @context lists https:\/\/www\.w3\.org\/ns\/credentials\/v2 first$/,
    ],
    [
      'a VC 1.1 credential as the payload',
      () => jwtCredential(issuer, asVc11(unsigned), { form: 'payload' }),
      /^the credential is a JWT's payload, which VC-JOSE-COSE secures for a VC Data Model 2\.0 credential only, and its @context lists https:\/\/www\.w3\.org\/2018\/credentials\/v1 first$/,
    ],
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
    ...overrides,
  });
  const attestation = { exclusiveOf: KNOWN_ATTESTATION_TYPES, context: ATTESTATION_CONTEXT };

  it('accepts a credential of the type, keeping its kind rule, about a party', () => {
    expect(expectationRefusal(kyc, expecting())).toBeUndefined();
    expect(expectationRefusal(kyc, expecting(attestation))).toBeUndefined();
  });

  it('holds a capability credential to list the capability context right after its base context', () => {
    const capabilityExpectation = { type: 'CapabilityAttestationCredential', parties: [PERSON], context: CAPABILITY_CONTEXT };
    expect(expectationRefusal(stated(capabilityCredential(issuer, PERSON, 'plan')), capabilityExpectation)).toBeUndefined();
    for (const context of [[VC_V2], [VC_V2, ATTESTATION_CONTEXT], [VC_V2, 'https://example.com/ns/v1', CAPABILITY_CONTEXT]]) {
      expect(expectationRefusal(stated(capabilityCredential(issuer, PERSON, 'plan', { '@context': context })), capabilityExpectation)).toEqual({
        valid: false,
        reason: `the credential's @context does not list ${CAPABILITY_CONTEXT}, which defines CapabilityAttestationCredential, right after its base context`,
        ...codedAs('attestation_malformed'),
      });
    }
  });

  it('asks nothing of the window, which windowRefusal decides', () => {
    expect(expectationRefusal(stated(kycCredential(issuer, PERSON, 'IAL2', { validUntil: iso(-DAY_MS) })), expecting())).toBeUndefined();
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

  it('refuses a credential that lists another kind of exclusiveOf as well, whichever is the type', () => {
    const both = stated(kycCredential(issuer, PERSON, 'IAL2', { type: ['VerifiableCredential', 'KYCCredential', 'KYBCredential'] }));
    for (const type of KNOWN_ATTESTATION_TYPES) {
      expect(expectationRefusal(both, expecting({ ...attestation, type }))).toEqual({
        valid: false,
        reason: "the credential's type lists more than one kind, KYCCredential and KYBCredential, where a credential is of one kind",
        ...codedAs('attestation_malformed'),
      });
    }
  });

  it('reads a kind listed twice as one, and a type outside exclusiveOf as no kind', () => {
    for (const type of [
      ['VerifiableCredential', 'KYCCredential', 'KYCCredential'],
      ['VerifiableCredential', 'KYCCredential', 'IdentityCredential'],
    ]) {
      expect(expectationRefusal(stated(kycCredential(issuer, PERSON, 'IAL2', { type })), expecting(attestation))).toBeUndefined();
    }
  });

  it('reads a type that lists a kind many times in time comparable to one that lists it once', () => {
    const read = stated(kycCredential(issuer, PERSON, 'IAL2'));
    const length = 100_000;
    const once: StatedCredential = { ...read, types: ['VerifiableCredential', ...Array<string>(length - 2).fill(''), 'KYCCredential'] };
    const many: StatedCredential = { ...read, types: ['VerifiableCredential', ...Array<string>(length / 2).fill(''), ...Array<string>(length / 2 - 1).fill('KYCCredential')] };
    const timed = (credential: StatedCredential): number => {
      const start = performance.now();
      const refusal = expectationRefusal(credential, expecting(attestation));
      const spent = performance.now() - start;
      expect(refusal).toBeUndefined();
      return spent;
    };
    timed(once); // warm up
    const baseline = timed(once);
    // Generous: a scan that looked each listed kind up from the start of the list took seconds here.
    expect(timed(many)).toBeLessThan(10 * baseline + 100);
  });

  it('accepts the context right after the base context of either data model, other contexts after it', () => {
    for (const vc of [
      kycCredential(issuer, PERSON, 'IAL2'),
      resigned(asVc11(kycCredential(issuer, PERSON, 'IAL2')), issuer),
      kycCredential(issuer, PERSON, 'IAL2', { '@context': [VC_V2, ATTESTATION_CONTEXT, 'https://w3id.org/security/data-integrity/v2', { extra: 'https://example.com/extra#' }] }),
    ]) {
      expect(expectationRefusal(stated(vc), expecting(attestation))).toBeUndefined();
    }
  });

  it.each<[string, unknown]>([
    ['the base context alone', [VC_V2]],
    ['the base context alone, as a string', VC_V2],
    ['the attestation context of another version', [VC_V2, 'https://kya-os.org/ns/attestation/v2']],
    ['another context between the base context and the attestation context, which could give its terms another meaning', [VC_V2, 'https://example.com/kyc/v1', ATTESTATION_CONTEXT]],
  ])('refuses a credential whose @context is %s', (_name, context) => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { '@context': context });
    expect(expectationRefusal(stated(vc), expecting(attestation))).toEqual({
      valid: false,
      reason: `the credential's @context does not list ${ATTESTATION_CONTEXT}, which defines KYCCredential, right after its base context`,
      ...codedAs('attestation_malformed'),
    });
  });

  it('asks the rules in their order: the type, one kind, the context, the kind rule, then the party', () => {
    const broken = (members: Record<string, unknown>) =>
      expectationRefusal(stated(kycCredential(issuer, ORG, 'basic', { '@context': [VC_V2], ...members })), expecting(attestation))?.reason;
    expect(broken({ type: ['VerifiableCredential', 'KYBCredential', 'KYCCredential'] })).toMatch(/more than one kind/);
    expect(broken({})).toMatch(/@context/);
    expect(broken({ '@context': [VC_V2, ATTESTATION_CONTEXT] })).toMatch(/verificationLevel/);
    expect(expectationRefusal(stated(kycCredential(issuer, ORG)), expecting(attestation))).toMatchObject(codedAs('attestation_subject_mismatch'));
  });

  it('refuses a credential about none of the parties', () => {
    expect(expectationRefusal(kyc, expecting({ parties: [ENTITY, ORG] }))).toEqual({
      valid: false,
      reason: `the credential is about "${PERSON}", which is not the party it was expected to be about`,
      ...codedAs('attestation_subject_mismatch'),
    });
  });

  it('asks nothing of the party when it names none', () => {
    expect(expectationRefusal(kyc, expecting({ parties: undefined }))).toBeUndefined();
  });

  it('compares the subject with a party as a Card compares DIDs, a did:web host in any case', () => {
    expect(expectationRefusal(kyc, expecting({ parties: ['did:web:EXAMPLE.com:people:dana'] }))).toBeUndefined();
  });
});

describe('windowRefusal', () => {
  it('refuses a credential past its end by more than 120 seconds, naming the member', () => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { validUntil: iso(-121_000) });
    expect(windowRefusal(stated(vc), Date.now())).toEqual({
      valid: false,
      reason: `the credential expired: its validUntil "${vc.validUntil as string}" is in the past`,
      ...codedAs('attestation_expired'),
    });
  });

  it('refuses a credential before its start by more than 120 seconds, naming the member', () => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { validFrom: iso(121_000) });
    expect(windowRefusal(stated(vc), Date.now())).toEqual({
      valid: false,
      reason: `the credential is not yet valid: its validFrom "${vc.validFrom as string}" is in the future`,
      ...codedAs('attestation_not_yet_valid'),
    });
  });

  it('names a JWT credential\'s exp and nbf by the NumericDate it states', () => {
    const now = Math.floor(Date.now() / 1000);
    const expired = stated(jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, claims: { verificationLevel: 'IAL2' } }), { claims: { exp: now - 300 } }));
    expect(windowRefusal(expired, Date.now())).toMatchObject({ reason: `the credential expired: its JWT exp ${now - 300} is in the past` });
    const early = stated(jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, claims: { verificationLevel: 'IAL2' } }), { claims: { nbf: now + 300 } }));
    expect(windowRefusal(early, Date.now())).toMatchObject({ reason: `the credential is not yet valid: its JWT nbf ${now + 300} is in the future` });
  });

  it('holds each bound with the 120 seconds a clock may be off', () => {
    const vc = kycCredential(issuer, PERSON, 'IAL2', { validFrom: iso(60_000), validUntil: iso(-60_000) });
    expect(windowRefusal(stated(vc), Date.now())).toBeUndefined();
  });

  it('reads the window at the now it is given', () => {
    const vc = stated(kycCredential(issuer, PERSON));
    expect(windowRefusal(vc, Date.now())).toBeUndefined();
    expect(windowRefusal(vc, Date.now() + 31 * DAY_MS)).toMatchObject(codedAs('attestation_expired'));
  });
});

describe('ATTESTATION_KIND_RULES, what each kind is about', () => {
  it('lets a KYCCredential, about a person, be about a human Entity alone', () => {
    expect(ATTESTATION_KIND_RULES.KYCCredential.about).toBe('a person');
    expect(ENTITY_TYPES.filter((entityType) => ATTESTATION_KIND_RULES.KYCCredential.aboutEntity(entityType))).toEqual(['human']);
  });

  it('lets a KYBCredential, about an organisation, be about any Entity but a human, who is a person', () => {
    expect(ATTESTATION_KIND_RULES.KYBCredential.about).toBe('an organisation');
    expect(ENTITY_TYPES.filter((entityType) => !ATTESTATION_KIND_RULES.KYBCredential.aboutEntity(entityType))).toEqual(['human']);
  });
});

describe('ATTESTATION_CONTEXT_DOCUMENT and CAPABILITY_CONTEXT_DOCUMENT, the contexts the library defines', () => {
  it('are the documents SPEC-ENTITY-CARD §14.3 states, in its order, byte for byte as JSON', () => {
    const spec = readFileSync(new URL('../../../SPEC-ENTITY-CARD.md', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
    const section = spec.slice(spec.indexOf('### 14.3 '), spec.indexOf('### 14.4 '));
    const stated = [...section.matchAll(/```json\n([\s\S]*?)\n```/g)].map((match) => match[1]);
    expect(stated).toEqual([JSON.stringify(ATTESTATION_CONTEXT_DOCUMENT, null, 2), JSON.stringify(CAPABILITY_CONTEXT_DOCUMENT, null, 2)]);
  });

  it('defines the capability type and the member of its subject as full IRIs under its URL, protected', () => {
    const terms = CAPABILITY_CONTEXT_DOCUMENT['@context'];
    expect(terms).toEqual({
      '@version': 1.1,
      '@protected': true,
      CapabilityAttestationCredential: `${CAPABILITY_CONTEXT}#CapabilityAttestationCredential`,
      capability: `${CAPABILITY_CONTEXT}#capability`,
    });
    expect(CAPABILITY_CONTEXT).toBe('https://kya-os.org/ns/capability/v1');
    expect(Object.isFrozen(CAPABILITY_CONTEXT_DOCUMENT) && Object.isFrozen(terms)).toBe(true);
  });

  it('defines each kind and each member of a kind subject as a full IRI under its URL, protected', () => {
    const terms = ATTESTATION_CONTEXT_DOCUMENT['@context'];
    expect(terms).toMatchObject({ '@version': 1.1, '@protected': true });
    for (const term of [...KNOWN_ATTESTATION_TYPES, 'verificationLevel', 'provider']) {
      expect(terms[term as keyof typeof terms]).toBe(`${ATTESTATION_CONTEXT}#${term}`);
    }
    expect(Object.isFrozen(ATTESTATION_CONTEXT_DOCUMENT) && Object.isFrozen(terms)).toBe(true);
  });
});
