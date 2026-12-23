/**
 * What a server reads of a showing (REFERENCE-IMPLEMENTATION.md, "Asking for a checked person"): whom
 * it is about, for whom and for which grant it was made, and the credential it carries, held to its
 * issuer, its level, its end and its status at each check. The caller is told none of it.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ShowingKey, ShownWith } from '../../delegation/attestations-asked.js';
import type { DIDDocument, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import { WALLET } from '../../delegation/__tests__/helpers/grant-requests.js';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import { documentOf } from '../../__tests__/utils/did-documents.js';
import type { TestIdentity } from '../../card/__tests__/signed-chain-helpers.js';
import { asVc11, iso, DAY_MS, kycCredential, resigned } from '../../card/__tests__/attestation-helpers.js';
import { logger } from '../../logging/index.js';
import type { AgentIdentity } from '../../providers/base.js';
import { RefusalError } from '../../utils/refusal.js';
import { checkedPerson, type CheckedPersonOptions } from '../index.js';
import {
  answering, checkedIdentity, checkedPersonAt, encryptedTo, grantEnding, ISSUER, issuerAt, PERSON, presentationBy, showingOf,
  type CheckedPerson, type CredentialChanges, type ShowingChanges, type Shown,
} from './helpers/showings.js';

const SHOP = 'did:web:shop.example';
const REQUEST = 'AAECAwQFBgcICQoLDA0ODxAR';
const GRANT = grantEnding(Math.floor(Date.now() / 1000) + 3600);
const OPTIONS: CheckedPersonOptions = { issuers: [ISSUER], minLevel: 'IAL2', purpose: 'We sell medicine to checked people only.' };
const LIST = 'https://checks.example/status/1';
const STATUS = { credentialStatus: { id: `${LIST}#7`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: LIST } };

let server: AgentIdentity;
let person: CheckedPerson;
let issuer: TestIdentity;
let issuerDocument: DIDDocument;
let encryptTo: ShowingKey;

beforeAll(async () => {
  server = await keyOf(SHOP, 'key-1');
  person = await checkedPersonAt();
  ({ issuer, document: issuerDocument } = issuerAt());
  encryptTo = await checkedPerson(OPTIONS).keyFor(server, REQUEST);
});

let warned: string[];
beforeEach(() => {
  warned = [];
  for (const level of ['warn', 'error'] as const) vi.spyOn(logger, level).mockImplementation((...words: unknown[]) => void warned.push(String(words[0])));
});
afterEach(() => void vi.restoreAllMocks());

const credentialOf = (changes: CredentialChanges = {}): string => checkedIdentity(issuer, person.did, changes);
const shown = (changed: Partial<Shown> = {}): Shown => ({
  person, server: SHOP, requestId: REQUEST, encryptTo, grant: GRANT, credentials: [credentialOf()], ...changed,
});
const by = (changed: Partial<ShownWith> = {}): ShownWith => ({
  server, grant: GRANT, person: person.did, didResolver: answering(person.document, issuerDocument), dependencyTimeoutMs: 5_000, ...changed,
});
/** What the check says of a showing by hand, with what a case changes of it and of the call it came with. */
const check = async (of: Partial<Shown> = {}, changes: ShowingChanges = {}, call: Partial<ShownWith> = {}, options: Partial<CheckedPersonOptions> = {}) =>
  checkedPerson({ ...OPTIONS, ...options }).check(await showingOf(shown(of), changes), by(call));

/** A status list resolver that answers `answer`, and says how often it was asked. */
const statuses = (answer: () => boolean): StatusListResolver & { readonly asked: string[] } => {
  const asked: string[] = [];
  return { asked, checkStatus: async (status) => (asked.push(status.statusListCredential), answer()) };
};

describe('checkedPerson', () => {
  it('says what a request asks', () => {
    expect(checkedPerson(OPTIONS).asks).toEqual([{ type: 'KYCCredential', ...OPTIONS }]);
    expect(checkedPerson({ issuers: [ISSUER], purpose: 'Why' }).asks).toEqual([{ type: 'KYCCredential', issuers: [ISSUER], purpose: 'Why' }]);
    expect(checkedPerson({ ...OPTIONS, maxAgeSeconds: 86_400 }).asks).toEqual([{ type: 'KYCCredential', ...OPTIONS, maxAgeSeconds: 86_400 }]);
  });

  it.each<[string, Record<string, unknown>, RegExp]>([
    ['no issuer', { issuers: [] }, /issuers/],
    ['an issuer that is no DID', { issuers: ['checks.example'] }, /issuers/],
    ['a level that is none', { minLevel: 'IAL9' }, /minLevel/],
    ['an age of nothing', { maxAgeSeconds: 0 }, /maxAgeSeconds/],
    ['an age that is no whole number', { maxAgeSeconds: 1.5 }, /maxAgeSeconds/],
    ['an age in words', { maxAgeSeconds: '86400' }, /maxAgeSeconds/],
    ['no purpose', { purpose: undefined }, /purpose/],
    ['a purpose of two lines', { purpose: 'a\nb' }, /purpose/],
    ['an option it does not know', { minimumLevel: 'IAL2' }, /minimumLevel/],
  ])('throws as the server starts for %s', (_what, changed, words) => {
    const make = () => checkedPerson({ ...OPTIONS, ...changed } as CheckedPersonOptions);
    expect(make).toThrow(TypeError);
    expect(make).toThrow(words);
  });
});

describe('what a showing proves', () => {
  it.each(['vc-claim', 'payload'] as const)('is the issuer, the level and the date of a credential whose form is %s', async (form) => {
    const at = iso(-3 * DAY_MS);
    const members = { validFrom: at };
    expect(await check({ credentials: [credentialOf({ form, members })] })).toEqual({
      valid: true, attestations: [{ type: 'KYCCredential', issuer: ISSUER, level: 'IAL2', issued: at }],
    });
  });

  it.each([['1.1', asVc11], ['2.0', (credential: Record<string, unknown>) => credential]] as const)('is the same of a credential of data model %s whose issuer signed it as an object', async (_model, form) => {
    const at = iso(-3 * DAY_MS);
    const credential = resigned(form(kycCredential(issuer, person.did, 'IAL2', { validFrom: at })), issuer);
    expect(await check({ credentials: [credential] })).toEqual({ valid: true, attestations: [{ type: 'KYCCredential', issuer: ISSUER, level: 'IAL2', issued: at }] });
    expect(await check({ credentials: [{ ...credential, name: 'changed since' }] })).toMatchObject({ valid: false, code: 'invalid_proof' });
  });

  it('dates the check by the credential, also where the person collected it later', async () => {
    const [checkedAt, collected] = [iso(-9 * DAY_MS), Math.floor(Date.now() / 1000) - 60];
    const credential = credentialOf({ members: { validFrom: checkedAt }, claims: { nbf: collected, iat: collected } });
    expect(await check({ credentials: [credential] })).toMatchObject({ valid: true, attestations: [{ issued: checkedAt }] });
  });

  it('dates one that states its start as the nbf of its JWT alone, as data model 1.1 lets it', async () => {
    const nbf = Math.floor(Date.now() / 1000) - 600;
    const credential = credentialOf({ members: { validFrom: undefined }, claims: { nbf } });
    expect(await check({ credentials: [credential] })).toMatchObject({ valid: true, attestations: [{ issued: new Date(nbf * 1000).toISOString() }] });
  });

  it('takes a level above the lowest, and any level where the server names none', async () => {
    const at = (level: string) => ({ credentials: [credentialOf({ level })] });
    expect(await check(at('IAL3'))).toMatchObject({ valid: true, attestations: [{ level: 'IAL3' }] });
    expect(await check(at('IAL1'), {}, {}, { minLevel: undefined })).toMatchObject({ valid: true, attestations: [{ level: 'IAL1' }] });
  });

  it('reads the credential of the kind asked, wherever it is, and nothing of the others', async () => {
    const other = checkedIdentity(issuerAt('did:web:other.example').issuer, person.did, { type: 'OverEighteenCredential', members: STATUS });
    const didResolver = answering(person.document, issuerDocument);
    const statusListResolver = statuses(() => false);
    for (const credentials of [[other, 'nonsense', credentialOf()], [credentialOf(), 'nonsense', other]]) {
      expect(await check({ credentials }, {}, { didResolver, statusListResolver })).toMatchObject({ valid: true, attestations: [{ issuer: ISSUER }] });
    }
    expect(didResolver.asked).not.toContain('did:web:other.example');
    expect(statusListResolver.asked).toEqual([]);
  });
});

describe('what a showing does not prove', () => {
  /** A refusal with this code for the log, which tells the caller nothing of the person. */
  const refused = (verdict: Awaited<ReturnType<typeof check>>, code: string): void => {
    expect(verdict).toMatchObject({ valid: false, code });
    if (verdict.valid) return;
    expect(verdict.why).not.toBe('');
    for (const word of ['revoked', 'expired', 'level IAL1', PERSON, code]) expect(verdict.reason.includes(word)).toBe(false);
  };

  it('asks for one where the call has none', async () => {
    for (const none of [undefined, null, 7, '', 'a.b.c', 'a..b.c.d'.repeat(4_000)]) {
      const verdict = await checkedPerson(OPTIONS).check(none, by());
      refused(verdict, 'attestation_required');
      expect(verdict).not.toHaveProperty('unchecked');
      expect(verdict).toMatchObject({ reason: expect.stringMatching(/KYCCredential.*IAL2.*did:web:checks\.example/) });
    }
  });

  it('is nothing with a grant that is no JWT, which it could not name', async () => {
    refused(await check({}, {}, { grant: { id: 'urn:uuid:1' } }), 'attestation_required');
  });

  it('is nothing when it was made for another server', async () => {
    const other = await keyOf('did:web:other.example', 'key-1');
    const theirs = await checkedPerson(OPTIONS).keyFor(other, REQUEST);
    refused(await check({ encryptTo: theirs, server: other.did }), 'attestation_required');
  });

  it('is nothing when the server it was made for encrypts it again for this one', async () => {
    refused(await check({ server: 'did:web:other.example' }), 'audience_mismatch');
  });

  it('is nothing with another grant', async () => {
    refused(await check({}, {}, { grant: grantEnding(Math.floor(Date.now() / 1000) + 7200) }), 'invalid_proof');
  });

  it('is nothing with one letter changed, wherever it is', async () => {
    const showing = await showingOf(shown());
    const marks = [...showing].flatMap((letter, at) => (letter === '.' ? [at] : []));
    for (const at of [5, marks[1]! + 3, marks[2]! + 40, showing.length - 5]) {
      const changed = `${showing.slice(0, at)}${showing[at] === 'A' ? 'B' : 'A'}${showing.slice(at + 1)}`;
      expect((await checkedPerson(OPTIONS).check(changed, by())).valid).toBe(false);
    }
    expect((await checkedPerson(OPTIONS).check(showing, by())).valid).toBe(true);
  });

  it.each<[string, Record<string, unknown>]>([
    ['another algorithm', { alg: 'ECDH-ES+A256KW' }],
    ['a compressed text', { zip: 'DEF' }],
    ['no word that it is a JWT', { cty: undefined }],
    ['a party of its own', { apu: 'AA' }],
    ['another cipher', { enc: 'A128GCM' }],
  ])('is nothing in an envelope with %s', async (_what, envelope) => {
    const text = await presentationBy(shown());
    const made = await encryptedTo(encryptTo, REQUEST, text, envelope).catch(() => undefined);
    // What jose will not write is not a case it can be sent.
    if (made !== undefined) refused(await checkedPerson(OPTIONS).check(made, by()), 'attestation_required');
  });

  it.each<[string, ShowingChanges]>([
    ['another type', { header: { typ: 'JWT' } }],
    ['another algorithm', { header: { alg: 'ES256' } }],
    ['a member of its own in the header', { header: { crit: ['b64'] } }],
    ['a member of its own in the payload', { payload: { more: true } }],
    ['no pad', { payload: { pad: undefined } }],
    ['a pad that is no text', { payload: { pad: 0 } }],
    ['a pad that says something', { payload: { pad: '0001000' } }],
    ['a pad that ends its line', { payload: { pad: '000\n' } }],
    ['the id of another request', { payload: { nonce: 'BAECAwQFBgcICQoLDA0ODxAR' } }],
    ['no list of credentials', { payload: { vp: { type: ['VerifiablePresentation'] } } }],
    ['no presentation', { payload: { vp: null } }],
    ['another kind of thing as its presentation', { payload: { vp: { type: ['VerifiableCredential'], verifiableCredential: [] } } }],
    ['a time that is none', { payload: { iat: 'now' } }],
    ['no end', { payload: { exp: undefined } }],
  ])('is malformed with %s', async (_what, changes) => {
    refused(await check({}, changes), 'attestation_malformed');
  });

  it('is malformed where the envelope holds no JWT', async () => {
    refused(await checkedPerson(OPTIONS).check(await encryptedTo(encryptTo, REQUEST, 'text'), by()), 'attestation_malformed');
  });

  it("is about somebody else unless the root of the grant's chain made it", async () => {
    refused(await check({}, {}, { person: 'did:web:wallet.example:u:other' }), 'attestation_subject_mismatch');
  });

  it("holds only under the person's own key for it", async () => {
    refused(await check({}, { signer: await keyOf(person.did, 'presentation') }), 'invalid_proof');
    const both = await checkedPersonAt(PERSON, await keyOf(PERSON, 'key-1'));
    const grantKey = await keyOf(PERSON, 'key-1');
    refused(await check({ person: both }, { header: { kid: grantKey.kid }, signer: grantKey }, { didResolver: answering(both.document, issuerDocument) }), 'key_not_authorized');
    const unlisted = { ...person.document, assertionMethod: [], authentication: [person.presentation.kid] } as DIDDocument;
    refused(await check({}, {}, { didResolver: answering(unlisted, issuerDocument) }), 'key_not_authorized');
  });

  it('ends with the grant, give or take the two minutes two clocks may differ', async () => {
    const now = Math.floor(Date.now() / 1000);
    expect(await check({}, { payload: { iat: now - 900, exp: now - 60 } })).toMatchObject({ valid: true });
    refused(await check({}, { payload: { iat: now - 900, exp: now - 180 } }), 'attestation_expired');
    refused(await check({}, { payload: { iat: now + 180 } }), 'attestation_not_yet_valid');
  });

  it('is not enough with no credential of the kind, or one of too low a level', async () => {
    refused(await check({ credentials: [] }), 'attestation_required');
    refused(await check({ credentials: [checkedIdentity(issuer, person.did, { type: 'OverEighteenCredential' })] }), 'attestation_required');
    refused(await check({ credentials: [credentialOf({ level: 'IAL1' })] }), 'attestation_required');
  });

  it('is not enough with a check older than the server takes, give or take the two minutes two clocks may differ', async () => {
    const aged = (seconds: number, options: Partial<CheckedPersonOptions> = { maxAgeSeconds: 600 }) =>
      check({ credentials: [credentialOf({ members: { validFrom: iso(-seconds * 1000) } })] }, {}, {}, options);
    expect(await aged(600 + 110)).toMatchObject({ valid: true });
    const old = await aged(600 + 130);
    refused(old, 'attestation_required');
    expect(old).toMatchObject({ reason: expect.stringContaining('KYCCredential of level IAL2 or above, issued in the last 600 seconds, from did:web:checks.example') });
    expect(old).not.toHaveProperty('unchecked');
    expect(await aged(600 + 130, {})).toMatchObject({ valid: true });
  });

  it('counts the age from the date of the check, also where the person collected the credential later', async () => {
    const collected = Math.floor(Date.now() / 1000) - 60;
    const credential = credentialOf({ members: { validFrom: iso(-9 * DAY_MS) }, claims: { nbf: collected, iat: collected } });
    refused(await check({ credentials: [credential] }, {}, {}, { maxAgeSeconds: 86_400 }), 'attestation_required');
  });

  it('is not enough with a check of no date, where the server asks for an age', async () => {
    const undated = { credentials: [credentialOf({ form: 'payload', members: { validFrom: undefined } })] };
    expect(await check(undated)).toMatchObject({ valid: true });
    refused(await check(undated, {}, {}, { maxAgeSeconds: 86_400 }), 'attestation_required');
  });

  it('holds the check to its age each time, so one that was enough stops being so', async () => {
    const asks = checkedPerson({ ...OPTIONS, maxAgeSeconds: 600 });
    const showing = await showingOf(shown({ credentials: [credentialOf({ members: { validFrom: iso(-300_000) } })] }));
    expect(await asks.check(showing, by())).toMatchObject({ valid: true });
    const later = Date.now() + 480_000;
    vi.spyOn(Date, 'now').mockReturnValue(later);
    refused(await asks.check(showing, by()), 'attestation_required');
  });

  it('is malformed with two of the kind, so their order never decides', async () => {
    const [low, high] = [credentialOf({ level: 'IAL1' }), credentialOf({ level: 'IAL3' })];
    refused(await check({ credentials: [low, high] }), 'attestation_malformed');
    refused(await check({ credentials: [high, low] }), 'attestation_malformed');
  });

  it('holds the credential to its subject, its issuer, its signature and its end', async () => {
    refused(await check({ credentials: [checkedIdentity(issuer, 'did:web:wallet.example:u:other')] }), 'attestation_subject_mismatch');
    refused(await check({ credentials: [checkedIdentity(issuerAt('did:web:other.example').issuer, person.did)] }), 'untrusted_issuer');
    refused(await check({ credentials: [credentialOf({ signer: issuerAt().issuer })] }), 'invalid_proof');
    refused(await check({ credentials: [credentialOf({ members: { validUntil: iso(-DAY_MS / 24) } })] }), 'attestation_expired');
  });

  it('holds the credential to its status each time it is checked', async () => {
    let withdrawn = false;
    const statusListResolver = statuses(() => withdrawn);
    const showing = await showingOf(shown({ credentials: [credentialOf({ members: STATUS })] }));
    const again = () => checkedPerson(OPTIONS).check(showing, by({ statusListResolver }));
    expect(await again()).toMatchObject({ valid: true });
    withdrawn = true;
    refused(await again(), 'attestation_revoked');
    expect(await again()).not.toHaveProperty('unchecked');
    expect(statusListResolver.asked).toEqual([LIST, LIST, LIST]);
  });

  it('never takes a status it has no way to read for a good one', async () => {
    refused(await check({ credentials: [credentialOf({ members: STATUS })] }), 'configuration_error');
  });
});

describe('what could not be checked', () => {
  const undecided = (verdict: Awaited<ReturnType<typeof check>>, code: string): void => {
    expect(verdict).toMatchObject({ valid: false, code, unchecked: true });
  };

  it("says so where the person's or the issuer's document could not be read", async () => {
    undecided(await check({}, {}, { didResolver: answering(issuerDocument) }), 'did_unavailable');
    undecided(await check({}, {}, { didResolver: answering(person.document) }), 'did_unavailable');
  });

  it("says so where the status could not be read, and keeps the network's words to the log", async () => {
    const throwing = (error: Error): StatusListResolver => ({ checkStatus: () => Promise.reject(error) });
    const of = { credentials: [credentialOf({ members: STATUS })] };
    const verdict = await check(of, {}, { statusListResolver: throwing(new Error('connect ECONNREFUSED 10.0.0.7')) });
    undecided(verdict, 'status_unavailable');
    expect(JSON.stringify(verdict)).not.toContain('10.0.0.7');
    undecided(await check(of, {}, { statusListResolver: throwing(new RefusalError('status_unavailable', 'the list ended')) }), 'status_unavailable');
  });
});

describe('the wallets a request may name', () => {
  const OTHER = 'did:web:other-wallet.example';
  const document = (did: string, attestations?: unknown): DIDDocument =>
    documentOf({
      service: [{
        id: '#grant-requests', type: 'KyaOsGrantRequests',
        serviceEndpoint: { requests: 'https://wallet.example/a', sheet: 'https://wallet.example/b', ...(attestations === undefined ? {} : { attestations }) },
      }],
    }, did);
  const reads = (didResolver: ReturnType<typeof answering>) => ({ didResolver, dependencyTimeoutMs: 5_000 });

  it('are those that show the kind, in the order given', async () => {
    const both = answering(document(WALLET, ['KYCCredential']), document(OTHER, ['OverEighteenCredential', 'KYCCredential']));
    expect(await checkedPerson(OPTIONS).walletsTaking([OTHER, WALLET], reads(both))).toEqual([OTHER, WALLET]);
    expect(warned).toEqual([]);
  });

  it('leave out one that does not show it, and the log says why when none is left', async () => {
    const one = answering(document(WALLET, ['KYCCredential']), document(OTHER));
    expect(await checkedPerson(OPTIONS).walletsTaking([OTHER, WALLET], reads(one))).toEqual([WALLET]);
    const none = answering(document(WALLET, ['OverEighteenCredential']), document(OTHER));
    expect(await checkedPerson(OPTIONS).walletsTaking([OTHER, WALLET], reads(none))).toEqual([]);
    expect(warned.filter((line) => line.includes('KYCCredential') && line.includes(OTHER) && line.includes(WALLET))).toHaveLength(1);
  });

  it('keep one whose document cannot be read, since it refuses by itself what it cannot read', async () => {
    expect(await checkedPerson(OPTIONS).walletsTaking([WALLET], reads(answering()))).toEqual([WALLET]);
    expect(warned.filter((line) => line.includes(WALLET))).toHaveLength(1);
  });

  it('are read each time, so one that learns a kind is asked with no restart', async () => {
    const documents = [document(WALLET)];
    const didResolver = { resolve: async () => documents[0]! };
    const asks = checkedPerson(OPTIONS);
    expect(await asks.walletsTaking([WALLET], { didResolver, dependencyTimeoutMs: 5_000 })).toEqual([]);
    documents[0] = document(WALLET, ['KYCCredential']);
    expect(await asks.walletsTaking([WALLET], { didResolver, dependencyTimeoutMs: 5_000 })).toEqual([WALLET]);
  });

  it('are named in the log as the server starts, one line for each that lacks a kind, with nobody waiting', async () => {
    const some = answering(document(WALLET, ['KYCCredential']), document(OTHER));
    expect(checkedPerson(OPTIONS).lookAhead([WALLET, OTHER], reads(some))).toBeUndefined();
    await vi.waitFor(() => expect(warned).toHaveLength(1));
    expect(warned[0]).toContain(OTHER);
    checkedPerson(OPTIONS).lookAhead([WALLET], { didResolver: { resolve: () => { throw new Error('no'); } }, dependencyTimeoutMs: 5_000 });
    await vi.waitFor(() => expect(warned).toHaveLength(2));
  });
});
