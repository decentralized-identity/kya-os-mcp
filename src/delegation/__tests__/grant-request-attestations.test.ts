/**
 * Version two of the signed grant request (REFERENCE-IMPLEMENTATION.md, "Asking for a checked
 * person"): what it has beyond version one, that version one stays as it was, and that a wallet
 * answers one only where it can show what it asks.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { AgentIdentity } from '../../providers/base.js';
import type { AttestationAsked, ShowingKey } from '../attestations-asked.js';
import { grantRequestFault, readGrantRequest, signGrantRequest, verifyGrantRequestSignature, type GrantRequestInput } from '../grant-request.js';
import type { DIDDocument } from '../vc-verifier.types.js';
import { anAgent, headerOf, NOW, payloadFor, serverAt, signedBy, WALLET } from './helpers/grant-requests.js';

const TYPE = 'kya-grant-request-2+jwt';
const ISSUER = 'did:web:checks.example';
const ASKED: AttestationAsked = { type: 'KYCCredential', issuers: [ISSUER], minLevel: 'IAL2', purpose: 'We sell medicine to checked people only.' };

let key: AgentIdentity;
let document: DIDDocument;
let agent: string;
let encryptTo: ShowingKey;

beforeAll(async () => {
  ({ key, document } = await serverAt());
  agent = await anAgent();
  const pair = (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])) as { privateKey: CryptoKey; publicKey: CryptoKey };
  const { x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  encryptTo = { kty: 'EC', crv: 'P-256', x: x!, y: y! };
});

const decoded = (jws: string): Record<string, unknown>[] =>
  jws.split('.').slice(0, 2).map((part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')));

const input = (changed: Partial<GrantRequestInput> = {}): GrantRequestInput => ({
  identity: key, wallets: [WALLET], agentDid: agent, scopes: ['notes:read'], now: NOW, ...changed,
});

/** A version two request made by hand, with its two members as a case has them. */
const request = (members: Record<string, unknown> = {}, typ: string = TYPE) =>
  signedBy(key, headerOf(key, { typ }), payloadFor(agent, { attestations: [ASKED], encryptTo, ...members }));

describe('signGrantRequest', () => {
  it('writes version two only where it asks, with the key made for that request', async () => {
    const madeFor: unknown[] = [];
    const attestations = {
      asks: [ASKED],
      keyFor: async (...given: unknown[]) => {
        madeFor.push(given);
        return encryptTo;
      },
    };
    const jws = await signGrantRequest(input({ attestations }));
    const [header, payload] = decoded(jws);
    expect(header).toEqual({ alg: 'EdDSA', typ: TYPE, kid: key.kid });
    expect(payload).toEqual({
      iss: key.did, aud: [WALLET], sub: agent, jti: expect.stringMatching(/^[A-Za-z0-9_-]{24}$/), iat: NOW, exp: NOW + 600,
      scopes: ['notes:read'], maxGrantSeconds: 2_592_000, assurance: [], rules: 'kya-person-grant-1', attestations: [ASKED], encryptTo,
    });
    expect(madeFor).toEqual([[key, payload!.jti]]);
    expect(await verifyGrantRequestSignature(jws, { didResolver: { resolve: async () => document } })).toEqual({ valid: true });
  });

  it('writes version one as before where it asks nothing', async () => {
    const [header, payload] = decoded(await signGrantRequest(input()));
    expect(header!.typ).toBe('kya-grant-request+jwt');
    expect(Object.keys(payload!)).toEqual(['iss', 'aud', 'sub', 'jti', 'iat', 'exp', 'scopes', 'maxGrantSeconds', 'assurance', 'rules']);
  });

  it('throws, naming the member, for what the format does not take', async () => {
    const asking = (asks: readonly AttestationAsked[], made: unknown = encryptTo) =>
      signGrantRequest(input({ attestations: { asks, keyFor: async () => made as ShowingKey } }));
    await expect(asking([])).rejects.toThrow(/attestations/);
    await expect(asking([{ ...ASKED, purpose: 'two\nlines' }])).rejects.toThrow(/attestations/);
    await expect(asking([ASKED], { ...encryptTo, d: 'secret' })).rejects.toThrow(/encryptTo/);
  });
});

describe('readGrantRequest', () => {
  it('reads version two', async () => {
    expect(readGrantRequest(await request())).toEqual({ kid: key.kid, ...payloadFor(agent), attestations: [ASKED], encryptTo });
    const recent = [{ ...ASKED, maxAgeSeconds: 2_592_000 }];
    expect(readGrantRequest(await request({ attestations: recent }))?.attestations).toEqual(recent);
  });

  it('refuses the two members in version one, and version two without either', async () => {
    expect(readGrantRequest(await request({}, 'kya-grant-request+jwt'))).toBeUndefined();
    expect(readGrantRequest(await signedBy(key, headerOf(key, { typ: TYPE }), payloadFor(agent, { attestations: [ASKED] })))).toBeUndefined();
    expect(readGrantRequest(await signedBy(key, headerOf(key, { typ: TYPE }), payloadFor(agent, { encryptTo })))).toBeUndefined();
    expect(readGrantRequest(await request({}, 'kya-grant-request-3+jwt'))).toBeUndefined();
  });

  const dids = (count: number) => Array.from({ length: count }, (_, n) => `did:web:i${n}.example`);
  const kinds = (count: number) => Array.from({ length: count }, (_, n) => ({ type: `Kind${n}`, issuers: [ISSUER], purpose: 'Why' }));
  const at = (point: number) => `a${String.fromCodePoint(point)}b`;

  it.each<[string, unknown]>([
    ['no list', ASKED],
    ['an empty list', []],
    ['five kinds', kinds(5)],
    ['one kind twice', [ASKED, { ...ASKED, minLevel: 'IAL3' }]],
    ['an entry that is no object', ['KYCCredential']],
    ['an entry with a member of its own', [{ ...ASKED, required: true }]],
    ['no type', [{ issuers: [ISSUER], purpose: 'Why' }]],
    ['a type with a small first letter', [{ type: 'overEighteen', issuers: [ISSUER], purpose: 'Why' }]],
    ['a type with a space', [{ type: 'Over Eighteen', issuers: [ISSUER], purpose: 'Why' }]],
    ['a type of 65 characters', [{ type: 'A'.repeat(65), issuers: [ISSUER], purpose: 'Why' }]],
    ['no issuer', [{ ...ASKED, issuers: [] }]],
    ['nine issuers', [{ ...ASKED, issuers: dids(9) }]],
    ['one issuer twice', [{ ...ASKED, issuers: [ISSUER, ISSUER] }]],
    ['an issuer that is no DID', [{ ...ASKED, issuers: ['https://checks.example'] }]],
    ['an issuer with a fragment', [{ ...ASKED, issuers: [`${ISSUER}#key-1`] }]],
    ['a level that is none', [{ ...ASKED, minLevel: 'IAL4' }]],
    ['a level that is none, for a kind this library does not know', [{ type: 'OverEighteenCredential', issuers: [ISSUER], minLevel: 'IAL4', purpose: 'Why' }]],
    ['an age of nothing', [{ ...ASKED, maxAgeSeconds: 0 }]],
    ['an age below nothing', [{ ...ASKED, maxAgeSeconds: -60 }]],
    ['an age that is no whole number', [{ ...ASKED, maxAgeSeconds: 1.5 }]],
    ['an age in words', [{ ...ASKED, maxAgeSeconds: '86400' }]],
    ['no purpose', [{ type: 'KYCCredential', issuers: [ISSUER] }]],
    ['an empty purpose', [{ ...ASKED, purpose: '' }]],
    ['a purpose of 141 characters', [{ ...ASKED, purpose: 'a'.repeat(141) }]],
    ['a purpose with a space before', [{ ...ASKED, purpose: ' Why' }]],
    ['a purpose that is no text', [{ ...ASKED, purpose: ['Why'] }]],
    ['a purpose with a line feed', [{ ...ASKED, purpose: at(0xa) }]],
    ['a purpose with a carriage return', [{ ...ASKED, purpose: at(0xd) }]],
    ['a purpose with a tab', [{ ...ASKED, purpose: at(0x9) }]],
    ['a purpose with an escape', [{ ...ASKED, purpose: at(0x1b) }]],
    ['a purpose with a delete', [{ ...ASKED, purpose: at(0x7f) }]],
    ['a purpose with a next line', [{ ...ASKED, purpose: at(0x85) }]],
    ['a purpose with a line separator', [{ ...ASKED, purpose: at(0x2028) }]],
    ['a purpose with a paragraph separator', [{ ...ASKED, purpose: at(0x2029) }]],
    ['a purpose with a right-to-left override', [{ ...ASKED, purpose: at(0x202e) }]],
    ['a purpose with an embedding', [{ ...ASKED, purpose: at(0x202a) }]],
    ['a purpose with a first isolate', [{ ...ASKED, purpose: at(0x2066) }]],
    ['a purpose with a pop of an isolate', [{ ...ASKED, purpose: at(0x2069) }]],
    ['a purpose with a left-to-right mark', [{ ...ASKED, purpose: at(0x200e) }]],
    ['a purpose with a right-to-left mark', [{ ...ASKED, purpose: at(0x200f) }]],
    ['a purpose with an Arabic letter mark', [{ ...ASKED, purpose: at(0x61c) }]],
    ['a purpose with half a character', [{ ...ASKED, purpose: at(0xd83d) }]],
  ])('refuses attestations with %s', async (_what, attestations) => {
    expect(readGrantRequest(await request({ attestations }))).toBeUndefined();
  });

  it.each<[string, unknown]>([
    ['four kinds', kinds(4)],
    ['eight issuers', [{ ...ASKED, issuers: dids(8) }]],
    ['no level', [{ type: 'KYCCredential', issuers: [ISSUER], purpose: 'Why' }]],
    ['a kind this library does not know', [{ type: 'OverEighteenCredential', issuers: [ISSUER], purpose: 'You must be over 18.' }]],
    // An agent of this release carries a request for a kind that a later one defines, so what such a kind can be asked is not refused here.
    ['a kind this library does not know, with a level and an age', [{ type: 'OverEighteenCredential', issuers: [ISSUER], minLevel: 'IAL2', maxAgeSeconds: 86_400, purpose: 'You must be over 18.' }]],
    ['a purpose of 140 characters', [{ ...ASKED, purpose: 'a'.repeat(140) }]],
    ['a purpose of 140 characters outside the first plane', [{ ...ASKED, purpose: String.fromCodePoint(0x1f48a).repeat(140) }]],
    ['a purpose in Arabic', [{ ...ASKED, purpose: String.fromCodePoint(0x645, 0x631, 0x62d, 0x628, 0x627) }]],
    ['a purpose in Persian, with a joiner', [{ ...ASKED, purpose: String.fromCodePoint(0x645, 0x6cc, 0x200c, 0x62e, 0x648, 0x627, 0x647, 0x645) }]],
  ])('reads attestations with %s', async (_what, attestations) => {
    expect(readGrantRequest(await request({ attestations }))).toMatchObject({ attestations });
  });

  it('refuses a key that is no bare public P-256 key', async () => {
    for (const changed of [
      undefined, null, 'key', [encryptTo], { ...encryptTo, d: encryptTo.x }, { ...encryptTo, kid: 'one' }, { ...encryptTo, crv: 'P-384' },
      { ...encryptTo, kty: 'OKP' }, { ...encryptTo, x: encryptTo.x.slice(1) }, { ...encryptTo, y: `${encryptTo.y}=` },
      { kty: 'EC', crv: 'P-256', x: encryptTo.x }, { ...encryptTo, x: 7 },
    ]) expect(readGrantRequest(await request({ encryptTo: changed }))).toBeUndefined();
  });
});

describe('grantRequestFault', () => {
  const faultOf = async (jws: Promise<string>, attestations?: readonly string[]) =>
    grantRequestFault(readGrantRequest(await jws)!, { wallet: WALLET, assurance: [], now: NOW, ...(attestations && { attestations }) });

  it('has a wallet answer version two only where it can show each kind', async () => {
    const two = [ASKED, { type: 'OverEighteenCredential', issuers: [ISSUER], purpose: 'You must be over 18.' }];
    expect(await faultOf(request(), ['KYCCredential'])).toBeUndefined();
    expect(await faultOf(request({ attestations: two }), ['KYCCredential', 'OverEighteenCredential'])).toBeUndefined();
    expect(await faultOf(request({ attestations: two }), ['KYCCredential'])).toBe('attestation not shown');
  });

  it('has a wallet that names no kind refuse version two, so an upgrade alone never drops what is asked', async () => {
    expect(await faultOf(request())).toBe('attestation not shown');
    expect(await faultOf(signedBy(key, headerOf(key), payloadFor(agent)))).toBeUndefined();
  });
});
