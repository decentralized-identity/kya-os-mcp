/**
 * The grant report (REFERENCE-IMPLEMENTATION.md, "A server reports a grant"): what the signer writes,
 * what the reader takes and passes over, what a wallet holds a report to before it reads anything, and
 * the signature by the key of the server's DID document.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { AgentIdentity } from '../../providers/base.js';
import {
  GRANT_REPORT_REASONS,
  grantReportFault,
  readGrantReport,
  signGrantReport,
  verifyGrantReportSignature,
  type GrantReportInput,
} from '../grant-report.js';
import { readGrantRequest } from '../grant-request.js';
import type { DIDDocument, DIDResolver } from '../vc-verifier.types.js';
import { documentOf, issuerDidDocument, methodOf } from '../../__tests__/utils/did-documents.js';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import { forgedJws, IDENTITY } from '../../__tests__/utils/small-order.js';
import { anAgent, headerOf, NOW, payloadFor, segment, serverAt, SHOP, signedBy, WALLET } from './helpers/grant-requests.js';
import { EVENT, GRANT, PERSON, reportHeader, reportPayload } from './helpers/grant-reports.js';

let key: AgentIdentity;
let document: DIDDocument;

beforeAll(async () => {
  ({ key, document } = await serverAt());
});

const decoded = (jws: string): unknown[] =>
  jws.split('.').slice(0, 2).map((part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')));

const input = (changed: Partial<GrantReportInput> = {}): GrantReportInput => ({
  identity: key, wallet: WALLET, person: PERSON, grantId: GRANT, reason: 'too_many_calls', now: NOW, ...changed,
});

/** What a wallet reads of a report made by hand, its payload changed. */
const readOf = async (changed: Record<string, unknown>) => readGrantReport(await signedBy(key, reportHeader(key), reportPayload(changed)));

/** What {@link reportPayload} says, as a wallet reads it. */
const READ = { iss: SHOP, aud: [WALLET], jti: 'AAECAwQFBgcICQoLDA0ODxAR', iat: NOW, person: PERSON, grantId: GRANT, reason: 'too_many_calls', kid: `${SHOP}#key-1` };

describe('signGrantReport', () => {
  it('writes exactly the header and the payload of the format, and no end', async () => {
    const [header, payload] = decoded(await signGrantReport(input()));
    expect(header).toEqual({ alg: 'EdDSA', typ: 'secevent+jwt', kid: `${SHOP}#key-1` });
    expect(payload).toEqual({
      iss: SHOP,
      aud: WALLET,
      jti: expect.stringMatching(/^[A-Za-z0-9_-]{24}$/),
      iat: NOW,
      sub_id: { format: 'jwt_id', iss: PERSON, jti: GRANT },
      events: { [EVENT]: { reason: 'too_many_calls' } },
    });
  });

  it('has a reason for each of four things, and no words of the server', async () => {
    expect(GRANT_REPORT_REASONS).toEqual(['too_many_calls', 'not_allowed', 'key_at_risk', 'other']);
    for (const reason of GRANT_REPORT_REASONS) expect(readGrantReport(await signGrantReport(input({ reason })))).toMatchObject({ reason });
  });

  it('gives each report an id of its own', async () => {
    const ids = await Promise.all(Array.from({ length: 8 }, async () => readGrantReport(await signGrantReport(input()))!.jti));
    expect(new Set(ids).size).toBe(8);
  });

  it.each<[string, () => Partial<GrantReportInput>, RegExp]>([
    ['a server whose DID names no host', () => ({ identity: { ...key, did: 'did:key:z6Mk', kid: 'did:key:z6Mk#z6Mk' } }), /iss/],
    ["a key of another DID's", () => ({ identity: { ...key, kid: 'did:web:other.example#key-1' } }), /kid/],
    ['a wallet that is no DID', () => ({ wallet: 'https://wallet.example' }), /aud/],
    ['a person who is no DID', () => ({ person: 'person@example.com' }), /sub_id/],
    ['a grant with no id', () => ({ grantId: '' }), /sub_id/],
    ['a reason of its own', () => ({ reason: 'The agent was rude' as 'other' }), /reason/],
    ['a time that is no whole number', () => ({ now: NOW + 0.5 }), /iat/],
    ['more characters than a reader takes', () => ({ person: `did:web:${'a'.repeat(2000)}`, grantId: 'a'.repeat(2000) }), /4096/],
  ])('throws, naming what is wrong, for %s', async (_what, changed, member) => {
    await expect(signGrantReport(input(changed()))).rejects.toThrow(TypeError);
    await expect(signGrantReport(input(changed()))).rejects.toThrow(member);
  });
});

describe('readGrantReport', () => {
  it('reads what the signer writes, and one made by hand', async () => {
    expect(readGrantReport(await signGrantReport(input()))).toEqual({ ...READ, jti: expect.any(String) });
    expect(await readOf({})).toEqual(READ);
  });

  it('reads a list of audiences as well as one', async () => {
    expect(await readOf({ aud: ['did:web:other.example', WALLET] })).toEqual({ ...READ, aud: ['did:web:other.example', WALLET] });
  });

  it.each<[string, Record<string, unknown>]>([
    ['a claim it does not know', { more: { deep: [1] } }],
    ['the claims a security event token may have beside', { txn: 'a', toe: NOW, sub: 'did:web:somebody.example' }],
    ['a time before which a token of another kind is not to be used', { nbf: NOW + 600 }],
    ['another event about the same', { events: { [EVENT]: { reason: 'too_many_calls' }, 'https://other.example/event': {} } }],
    ['a member of the event it does not know', { events: { [EVENT]: { reason: 'too_many_calls', count: 7 } } }],
  ])('passes over %s', async (_what, changed) => {
    expect(await readOf(changed)).toEqual(READ);
  });

  it('takes a reason of a later release as another, and gives nobody the text of it', async () => {
    for (const reason of ['sent_too_much', 'Call 555 0100', 'constructor', 'OTHER', 'a'.repeat(64)]) {
      const read = await readOf({ events: { [EVENT]: { reason } } });
      expect(read).toEqual({ ...READ, reason: 'other' });
      expect(JSON.stringify(read)).not.toContain(reason);
    }
  });

  it.each<[string, Record<string, unknown>]>([
    ['another algorithm', { alg: 'ES256' }],
    ['another type', { typ: 'JWT' }],
    ['no type', { typ: undefined }],
    ["a key of another DID's", { kid: 'did:web:other.example#key-1' }],
    ['a key with no name', { kid: `${SHOP}#` }],
    ['a member more', { crit: ['b64'] }],
  ])('refuses a header with %s', async (_what, changed) => {
    expect(readGrantReport(await signedBy(key, reportHeader(key, changed), reportPayload()))).toBeUndefined();
  });

  it.each<[string, Record<string, unknown>]>([
    ['a server whose DID names no host', { iss: 'did:key:z6Mk' }],
    ['no audience', { aud: undefined }],
    ['a list of no audience', { aud: [] }],
    ['an audience that is no text', { aud: 7 }],
    ['one audience that is no DID', { aud: 'https://wallet.example' }],
    ['a list with an audience that is no text', { aud: [WALLET, 7] }],
    ['no id', { jti: undefined }],
    ['a short id', { jti: 'AAECAwQFBgcICQoLDA0ODxA' }],
    ['a long id', { jti: 'AAECAwQFBgcICQoLDA0ODxARE' }],
    ['no time', { iat: undefined }],
    ['a time that is no whole number', { iat: NOW + 0.5 }],
    ['a time before there was one', { iat: -1 }],
    ['a time that is text', { iat: String(NOW) }],
    ['an end', { exp: NOW + 300 }],
    ['an end of no value', { exp: null }],
    ['no subject', { sub_id: undefined }],
    ['a subject that is text', { sub_id: GRANT }],
    ['a subject of another form', { sub_id: { format: 'iss_sub', iss: PERSON, sub: GRANT } }],
    ['a subject that names another form than it has', { sub_id: { format: 'iss_sub', iss: PERSON, jti: GRANT } }],
    ['a subject that names no form', { sub_id: { id: 'a', iss: PERSON, jti: GRANT } }],
    ['a subject with no person', { sub_id: { format: 'jwt_id', jti: GRANT } }],
    ['a subject with a person who is no DID', { sub_id: { format: 'jwt_id', iss: 'https://people.example/7', jti: GRANT } }],
    ['a subject with no grant', { sub_id: { format: 'jwt_id', iss: PERSON } }],
    ['a subject with an empty grant', { sub_id: { format: 'jwt_id', iss: PERSON, jti: '' } }],
    ['a subject with a member more', { sub_id: { format: 'jwt_id', iss: PERSON, jti: GRANT, sub: 'did:web:agent.example' } }],
    ['no events', { events: undefined }],
    ['no event', { events: {} }],
    ['events that are a list', { events: [EVENT] }],
    ['another event alone', { events: { 'https://other.example/event': { reason: 'other' } } }],
    ['an event that is text', { events: { [EVENT]: 'other' } }],
    ['no reason', { events: { [EVENT]: {} } }],
    ['an empty reason', { events: { [EVENT]: { reason: '' } } }],
    ['a reason longer than one is', { events: { [EVENT]: { reason: 'a'.repeat(65) } } }],
    ['a list for a reason', { events: { [EVENT]: { reason: ['other'] } } }],
    ['a reason that is nothing', { events: { [EVENT]: { reason: null } } }],
  ])('refuses a payload with %s', async (_what, changed) => {
    expect(await readOf(changed)).toBeUndefined();
  });

  it('refuses a member named twice, which two readers would read as two reports', async () => {
    const text = JSON.stringify(reportPayload()).replace('"sub_id":', '"sub_id":{"format":"jwt_id","iss":"did:web:a.example","jti":"b"},"sub_id":');
    expect(JSON.parse(text)).toEqual(reportPayload());
    expect(readGrantReport(await signedBy(key, reportHeader(key), text))).toBeUndefined();
  });

  it('refuses what is no compact JWS of two objects and a 64-byte signature', async () => {
    const jws = await signedBy(key, reportHeader(key), reportPayload());
    const [header, payload, signature] = jws.split('.') as [string, string, string];
    expect(readGrantReport(jws)).toEqual(READ);
    for (const other of [
      undefined, null, 7, {}, '', 'a.b', '..', `${jws}.x`, `${header}.${payload}.`,
      `${header}.${payload}.${signature.slice(0, -2)}`,
      `${header}.${segment([reportPayload()])}.${signature}`,
      `${segment('null')}.${payload}.${signature}`,
      ` ${jws}`,
    ]) expect(readGrantReport(other)).toBeUndefined();
  });

  it('reads 4,096 characters and no more', async () => {
    const ofLength = (length: number) => signedBy(key, reportHeader(key), reportPayload({ more: 'a'.repeat(length) }));
    let length = 2_400;
    while ((await ofLength(length + 1)).length <= 4_096) length += 1;
    const longest = await ofLength(length);
    expect(longest.length).toBeGreaterThan(4_094);
    expect(readGrantReport(longest)).toEqual(READ);
    expect(readGrantReport(await ofLength(length + 1))).toBeUndefined();
  });

  it('takes no grant request for a report, and no report for a request', async () => {
    const request = await signedBy(key, headerOf(key), payloadFor(await anAgent()));
    const report = await signGrantReport(input());
    expect(readGrantRequest(request)).toBeDefined();
    expect(readGrantReport(request)).toBeUndefined();
    expect(readGrantRequest(report)).toBeUndefined();
  });
});

describe('grantReportFault', () => {
  const faultOf = async (changed: Record<string, unknown>, now: number = NOW) => grantReportFault((await readOf(changed))!, { wallet: WALLET, now });

  it('finds none in a report for this wallet, from 30 seconds ahead of its clock to a day behind', async () => {
    expect(await faultOf({})).toBeUndefined();
    expect(await faultOf({ aud: ['did:web:other.example', WALLET] })).toBeUndefined();
    expect(await faultOf({}, NOW - 30)).toBeUndefined();
    expect(await faultOf({}, NOW + 86_400)).toBeUndefined();
  });

  it('names what the wallet may not act on', async () => {
    expect(await faultOf({ aud: 'did:web:other.example' })).toBe('for another wallet');
    expect(await faultOf({}, NOW - 31)).toBe('not yet valid');
    expect(await faultOf({}, NOW + 86_401)).toBe('too old');
  });

  it('reads the clock where it is told no time', async () => {
    const now = Math.floor(Date.now() / 1000);
    const at = async (iat: number) => grantReportFault((await readOf({ iat }))!, { wallet: WALLET });
    expect([await at(now), await at(now + 600), await at(now - 90_000)]).toEqual([undefined, 'not yet valid', 'too old']);
  });
});

describe('verifyGrantReportSignature', () => {
  const asked: string[] = [];
  const resolving = (found: DIDDocument | null): DIDResolver => ({
    resolve: async (did) => {
      asked.push(did);
      return found;
    },
  });
  const report = () => signGrantReport(input());

  it('holds under the key the server lists under assertionMethod, read from the DID the report names', async () => {
    asked.length = 0;
    expect(await verifyGrantReportSignature(await report(), { didResolver: resolving(document) })).toEqual({ valid: true });
    expect(asked).toEqual([SHOP]);
  });

  it('holds for a report with a reason of a later release, so that a wallet of this one still acts on it', async () => {
    const later = await signedBy(key, reportHeader(key), reportPayload({ events: { [EVENT]: { reason: 'sent_too_much' } } }));
    expect(await verifyGrantReportSignature(later, { didResolver: resolving(document) })).toEqual({ valid: true });
  });

  it('refuses a report another key signed, and one changed after it was signed', async () => {
    const other = await keyOf(SHOP, 'key-1');
    const [header, , signature] = (await report()).split('.');
    const changed = `${header}.${segment(reportPayload({ sub_id: { format: 'jwt_id', iss: PERSON, jti: 'urn:uuid:another' } }))}.${signature}`;
    for (const forged of [await signedBy(other, reportHeader(key), reportPayload()), changed]) {
      expect(await verifyGrantReportSignature(forged, { didResolver: resolving(document) })).toMatchObject({
        valid: false, code: 'invalid_proof', transient: false, reason: expect.stringContaining('The grant report is not signed by the key of'),
      });
    }
  });

  it('refuses a key the server keeps for signing in, and one of small order', async () => {
    const login = documentOf({ verificationMethod: [methodOf(key)], authentication: [key.kid] }, SHOP);
    expect(await verifyGrantReportSignature(await report(), { didResolver: resolving(login) })).toMatchObject({ valid: false, code: 'key_not_authorized' });
    const small = issuerDidDocument(methodOf({ ...key, publicKey: Buffer.from(IDENTITY).toString('base64') }));
    const forged = forgedJws(reportHeader(key), JSON.stringify(reportPayload()));
    expect(readGrantReport(forged)).toBeDefined();
    expect(await verifyGrantReportSignature(forged, { didResolver: resolving(small) })).toMatchObject({ valid: false, code: 'did_invalid' });
  });

  it('refuses what is no report, reading no document', async () => {
    asked.length = 0;
    expect(await verifyGrantReportSignature('a.b.c', { didResolver: resolving(document) })).toMatchObject({
      valid: false, code: 'invalid_proof', reason: 'It is not a grant report in the format',
    });
    expect(asked).toEqual([]);
  });

  it('says a document that could not be read, or came too late, may be read later', async () => {
    expect(await verifyGrantReportSignature(await report(), { didResolver: resolving(null) })).toMatchObject({ valid: false, code: 'did_unavailable', transient: true });
    const never: DIDResolver = { resolve: () => new Promise(() => {}) };
    expect(await verifyGrantReportSignature(await report(), { didResolver: never, timeoutMs: 20 })).toMatchObject({ valid: false, code: 'deadline_exceeded', transient: true });
  });

  it('keeps the words of a resolver that throws to the log', async () => {
    const didResolver: DIDResolver = { resolve: async () => { throw new Error('connect ECONNREFUSED 10.0.0.7'); } };
    const verdict = await verifyGrantReportSignature(await report(), { didResolver });
    expect(verdict).toMatchObject({ valid: false, code: 'did_unavailable', transient: true });
    expect(JSON.stringify(verdict)).not.toContain('10.0.0.7');
  });

  it('reads the document anew for a key the kept copy does not have', async () => {
    const before = issuerDidDocument(methodOf(await keyOf(SHOP, 'key-0')));
    const didResolver: DIDResolver = { resolve: async () => before, resolveAnew: async () => document };
    expect(await verifyGrantReportSignature(await report(), { didResolver })).toEqual({ valid: true });
  });
});
