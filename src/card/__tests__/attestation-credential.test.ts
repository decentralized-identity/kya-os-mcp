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
import { ATTESTATION_CONTEXT, ATTESTATION_CONTEXT_DOCUMENT, KNOWN_ATTESTATION_TYPES } from '../schema.js';
import { ENTITY_TYPES } from '../verify.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { DAY_MS, VC_V2, iso, jwtCredential, kycCredential, unsignedCredential } from './attestation-helpers.js';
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

  it('reads its @context in order: an array as it is, one that is not an array as one entry, and none as none', () => {
    const contexts = [VC_V2, ATTESTATION_CONTEXT, { term: 'https://example.com/term' }];
    expect(stated(credential({ '@context': contexts })).contexts).toEqual(contexts);
    expect(stated(credential({ '@context': VC_V2 })).contexts).toEqual([VC_V2]);
    const { '@context': _context, ...without } = credential();
    expect(stated(without).contexts).toEqual([]);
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

  it('keeps the earliest end, whichever member states it first', () => {
    const vc = credential({ validUntil: iso(2 * DAY_MS), expirationDate: iso(10 * DAY_MS), proof: { type: 'DataIntegrityProof', expires: iso(20 * DAY_MS) } });
    expect(stated(vc).end?.member).toBe('validUntil');
    expect(expiresAtOf(stated(vc))).toBe(vc.validUntil);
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
    ['a credentialStatus array that holds a string', credential({ credentialStatus: [{ type: 'BitstringStatusListEntry' }, 'revoked'] }), "the credential's credentialStatus is neither an object nor an array of objects"],
    ['a number that is not finite', JSON.parse(JSON.stringify(credential()).replace('"credentialSubject":{', '"credentialSubject":{"x":1e400,')), 'the credential has no RFC 8785 form, which its proof would sign (non-finite number)'],
    ['an integer past the safe range', credential({ evidence: 2 ** 60 }), 'the credential has no RFC 8785 form, which its proof would sign (unsafe integer)'],
    ['a string that is not well-formed Unicode', credential({ name: 'a\uD800' }), 'the credential has no RFC 8785 form, which its proof would sign (string with lone surrogate)'],
    ['a proof that holds a number that is not finite', credential({ proof: { type: 'DataIntegrityProof', x: Number.NaN } }), 'the credential has no RFC 8785 form, which its proof would sign (non-finite number)'],
    ['nesting deeper than can be written', JSON.parse(JSON.stringify(credential()).replace('"credentialSubject":{', `"credentialSubject":{"x":${'{"a":'.repeat(20_000)}1${'}'.repeat(20_000)},`)), 'the credential has no RFC 8785 form, which its proof would sign (nesting too deep to write)'],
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

  it('keeps an exp later than a date-time can write as its end, inside which it is valid, and reports no expiresAt for it', () => {
    const { validUntil: _until, ...unbounded } = unsigned;
    const read = stated(jwtCredential(issuer, unbounded, { claims: { exp: 1e13 } }));
    expect(read.end).toEqual({ member: 'JWT exp', stated: 1e13, ms: 1e16 });
    expect(expiresAtOf(read)).toBeUndefined();
    expect(windowRefusal(read, Date.now())).toBeUndefined();
  });

  it('reads the @context of the credential in its vc claim, or of the payload that is the credential', () => {
    const credentialMembers = unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, members: { '@context': [VC_V2, ATTESTATION_CONTEXT] } });
    expect(stated(jwtCredential(issuer, credentialMembers)).contexts).toEqual([VC_V2, ATTESTATION_CONTEXT]);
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
    ...overrides,
  });
  const attestation = { exclusiveOf: KNOWN_ATTESTATION_TYPES, context: ATTESTATION_CONTEXT };

  it('accepts a credential of the type, keeping its kind rule, about a party', () => {
    expect(expectationRefusal(kyc, expecting())).toBeUndefined();
    expect(expectationRefusal(kyc, expecting(attestation))).toBeUndefined();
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

  it('accepts the context after the base context of either data model, among other contexts', () => {
    for (const context of [
      [VC_V2, ATTESTATION_CONTEXT],
      ['https://www.w3.org/2018/credentials/v1', ATTESTATION_CONTEXT],
      [VC_V2, 'https://w3id.org/security/data-integrity/v2', ATTESTATION_CONTEXT, { extra: 'https://example.com/extra#' }],
    ]) {
      expect(expectationRefusal(stated(kycCredential(issuer, PERSON, 'IAL2', { '@context': context })), expecting(attestation))).toBeUndefined();
    }
  });

  it.each<[string, unknown]>([
    ['none', undefined],
    ['the base context alone', [VC_V2]],
    ['the base context alone, as a string', VC_V2],
    ['the attestation context alone', [ATTESTATION_CONTEXT]],
    ['the attestation context before the base context', [ATTESTATION_CONTEXT, VC_V2]],
    ['another first context', ['https://example.com/credentials/v1', ATTESTATION_CONTEXT]],
    ['the attestation context of another version', [VC_V2, 'https://kya-os.org/ns/attestation/v2']],
  ])('refuses a credential whose @context is %s', (_name, context) => {
    const { '@context': _context, ...bare } = kycCredential(issuer, PERSON, 'IAL2');
    const vc = context === undefined ? bare : { ...bare, '@context': context };
    expect(expectationRefusal(stated(vc), expecting(attestation))).toEqual({
      valid: false,
      reason: `the credential's @context does not list a base context, ${VC_BASE_CONTEXTS.join(' or ')}, first and ${ATTESTATION_CONTEXT}, which defines KYCCredential`,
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

describe('ATTESTATION_CONTEXT_DOCUMENT, the attestation context', () => {
  it('is the document SPEC-ENTITY-CARD §14.3 states, byte for byte as JSON', () => {
    const spec = readFileSync(new URL('../../../SPEC-ENTITY-CARD.md', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
    const section = spec.slice(spec.indexOf('### 14.3 '), spec.indexOf('### 14.4 '));
    const stated = /```json\n([\s\S]*?)\n```/.exec(section)?.[1];
    expect(stated).toBeDefined();
    expect(JSON.parse(stated as string)).toEqual(ATTESTATION_CONTEXT_DOCUMENT);
    expect(stated).toBe(JSON.stringify(ATTESTATION_CONTEXT_DOCUMENT, null, 2));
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
