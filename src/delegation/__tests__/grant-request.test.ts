/**
 * The signed grant request (REFERENCE-IMPLEMENTATION.md, "A grant request a server signs"): what the
 * signer writes, what the reader takes, what a wallet holds a request to before it reads anything,
 * and the signature by the key of the server's DID document.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { AgentIdentity } from '../../providers/base.js';
import {
  grantRequestFault,
  isGrantScope,
  readGrantRequest,
  signGrantRequest,
  verifyGrantRequestSignature,
  type GrantRequestInput,
} from '../grant-request.js';
import type { DIDDocument, DIDResolver } from '../vc-verifier.types.js';
import { documentOf, methodOf } from '../../__tests__/utils/did-documents.js';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import { forgedJws, IDENTITY } from '../../__tests__/utils/small-order.js';
import { anAgent, headerOf, NOW, payloadFor, segment, serverAt, SHOP, signedBy, WALLET } from './helpers/grant-requests.js';

let key: AgentIdentity;
let document: DIDDocument;
let agent: string;

beforeAll(async () => {
  ({ key, document } = await serverAt());
  agent = await anAgent();
});

/** The two JSON segments of `jws`, as any reader of JOSE would decode them. */
const decoded = (jws: string): unknown[] =>
  jws.split('.').slice(0, 2).map((part) => JSON.parse(Buffer.from(part, 'base64url').toString('utf8')));

const input = (changed: Partial<GrantRequestInput> = {}): GrantRequestInput => ({
  identity: key,
  wallets: [WALLET],
  agentDid: agent,
  scopes: ['notes:write', 'notes:read'],
  now: NOW,
  ...changed,
});

/** The longest half a scope has. */
const LONGEST = 'a'.repeat(128);

describe('isGrantScope', () => {
  it.each([
    'notes:read', 'place_order:execute', 'getUser:execute', 'notes.write:execute', 'a-b:c-d', 'A:Z', '0:9', '_:.', `${LONGEST}:${LONGEST}`,
  ])('takes %s', (scope) => {
    expect(isGrantScope(scope)).toBe(true);
  });

  it.each<[string, unknown]>([
    ['a wildcard resource', '*:x'],
    ['a wildcard action', 'x:*'],
    ['two colons', 'a:b:c'],
    ['no colon', 'notes'],
    ['no resource', ':x'],
    ['no action', 'x:'],
    ['nothing', ''],
    ['a colon alone', ':'],
    ['a resource of 129 characters', `${LONGEST}a:x`],
    ['an action of 129 characters', `x:${LONGEST}a`],
    ['a space inside', 'place order:execute'],
    ['a space before', ' a:b'],
    ['a line end after', 'a:b\n'],
    ['a slash', 'notes/a:read'],
    ['a Cyrillic letter that looks like a', `${String.fromCodePoint(0x430)}:b`],
    ['the Kelvin sign, whose small letter is k', `${String.fromCodePoint(0x212a)}:b`],
    ['a full-width colon', `a${String.fromCodePoint(0xff1a)}b`],
    ['a letter with an accent', `${String.fromCodePoint(0xe9)}:b`],
    ['a list of one', ['a:b']],
    ['no value', undefined],
  ])('refuses %s', (_what, scope) => {
    expect(isGrantScope(scope)).toBe(false);
  });
});

describe('signGrantRequest', () => {
  it('writes exactly the header and the payload of the format, for five minutes and a grant of at most thirty days', async () => {
    const [header, payload] = decoded(await signGrantRequest(input()));
    expect(header).toEqual({ alg: 'EdDSA', typ: 'kya-grant-request+jwt', kid: `${SHOP}#key-1` });
    expect(payload).toEqual({
      iss: SHOP,
      aud: [WALLET],
      sub: agent,
      jti: expect.stringMatching(/^[A-Za-z0-9_-]{24}$/),
      iat: NOW,
      exp: NOW + 300,
      scopes: ['notes:read', 'notes:write'],
      maxGrantSeconds: 2_592_000,
      assurance: [],
      rules: 'kya-person-grant-1',
    });
  });

  it('writes the terms the server sets', async () => {
    const [, payload] = decoded(
      await signGrantRequest(input({ maxGrantSeconds: 3600, assurance: ['passkey:webauthn'], returnTo: 'https://shop.example/orders' })),
    );
    expect(payload).toMatchObject({ maxGrantSeconds: 3600, assurance: ['passkey:webauthn'], returnTo: 'https://shop.example/orders' });
  });

  it('asks each scope once, in ascending order, whatever order the server names them in', async () => {
    const [, payload] = decoded(await signGrantRequest(input({ scopes: ['b:b', 'a:z', 'b:b', 'a:a'] })));
    expect(payload).toMatchObject({ scopes: ['a:a', 'a:z', 'b:b'] });
  });

  it('asks for the scope a tool has by default, its name and execute, and orders scopes by their character codes', async () => {
    const jws = await signGrantRequest(input({ scopes: ['place_order:execute', 'a:b', 'notes.write:execute', 'getUser:execute', 'a-b:c', 'Z:a'] }));
    const scopes = ['Z:a', 'a-b:c', 'a:b', 'getUser:execute', 'notes.write:execute', 'place_order:execute'];
    expect(decoded(jws)[1]).toMatchObject({ scopes });
    expect(readGrantRequest(jws)).toMatchObject({ scopes });
  });

  it('writes a return in the one spelling a URL has', async () => {
    const [, payload] = decoded(await signGrantRequest(input({ returnTo: 'HTTPS://Shop.example' })));
    expect(payload).toMatchObject({ returnTo: 'https://shop.example/' });
  });

  it('signs no request longer than a reader takes', async () => {
    const wallets = [1, 2, 3, 4].map((n) => `did:web:w${n}.example:${'a'.repeat(1900)}`);
    await expect(signGrantRequest(input({ wallets }))).rejects.toThrow(/8192/);
    expect(readGrantRequest(await signGrantRequest(input({ wallets: wallets.slice(0, 2) })))).toBeDefined();
  });

  it('gives each request an id of its own', async () => {
    const ids = await Promise.all(Array.from({ length: 8 }, async () => (decoded(await signGrantRequest(input()))[1] as { jti: string }).jti));
    expect(new Set(ids).size).toBe(8);
  });

  it('signs with a key handle that gives no key bytes away', async () => {
    const { privateKey, publicKey } = (await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])) as CryptoKeyPair;
    const raw = Buffer.from(await crypto.subtle.exportKey('raw', publicKey)).toString('base64');
    const jws = await signGrantRequest(input({ identity: { did: SHOP, kid: `${SHOP}#key-1`, privateKey } }));
    const published = documentOf({ verificationMethod: [methodOf({ ...key, publicKey: raw })], assertionMethod: [key.kid] }, SHOP);
    expect(await verifyGrantRequestSignature(jws, { didResolver: { resolve: async () => published } })).toEqual({ valid: true });
  });

  it.each<[string, () => Partial<GrantRequestInput>, RegExp]>([
    ['a server whose DID names no host', () => ({ identity: { ...key, did: agent, kid: `${agent}#key-1` } }), /iss/],
    ["a key of another DID's", () => ({ identity: { ...key, kid: 'did:web:other.example#key-1' } }), /kid/],
    ['no wallet', () => ({ wallets: [] }), /aud/],
    ['an agent that is no did:key', () => ({ agentDid: 'did:web:agent.example' }), /sub/],
    ['no scope', () => ({ scopes: [] }), /scopes/],
    ['a scope with no action', () => ({ scopes: ['notes'] }), /scopes/],
    ['seventeen scopes', () => ({ scopes: Array.from({ length: 17 }, (_, n) => `notes:a${n}`) }), /scopes/],
    ['a grant of no time', () => ({ maxGrantSeconds: 0 }), /maxGrantSeconds/],
    ['a return to another host', () => ({ returnTo: 'https://other.example/' }), /returnTo/],
  ])('throws, naming the member, for %s', async (_what, changed, member) => {
    await expect(signGrantRequest(input(changed()))).rejects.toThrow(TypeError);
    await expect(signGrantRequest(input(changed()))).rejects.toThrow(member);
  });
});

describe('readGrantRequest', () => {
  it('reads what the signer writes', async () => {
    const jws = await signGrantRequest(input({ returnTo: 'https://shop.example/orders' }));
    expect(readGrantRequest(jws)).toMatchObject({
      kid: `${SHOP}#key-1`, iss: SHOP, aud: [WALLET], sub: agent, scopes: ['notes:read', 'notes:write'], returnTo: 'https://shop.example/orders',
    });
  });

  it('reads one made by hand, and says nothing of a return it does not name', async () => {
    const read = readGrantRequest(await signedBy(key, headerOf(key), payloadFor(agent)));
    expect(read).toEqual({ kid: key.kid, ...payloadFor(agent) });
    expect(read).not.toHaveProperty('returnTo');
  });

  it.each<[string, Record<string, unknown>]>([
    ['another algorithm', { alg: 'ES256' }],
    ['another type', { typ: 'kya-entry-note+jwt' }],
    ["a key of another DID's", { kid: 'did:web:other.example#key-1' }],
    ['a key with no name', { kid: `${SHOP}#` }],
    ['a member of its own', { crit: ['b64'] }],
  ])('refuses a header with %s', async (_what, changed) => {
    expect(readGrantRequest(await signedBy(key, headerOf(key, changed), payloadFor(agent)))).toBeUndefined();
  });

  it.each<[string, Record<string, unknown>]>([
    ['an iss that names no host', { iss: 'did:key:z6Mk' }],
    ['an aud that is no list', { aud: WALLET }],
    ['no wallet', { aud: [] }],
    ['nine wallets', { aud: Array.from({ length: 9 }, (_, n) => `did:web:w${n}.example`) }],
    ['one wallet twice', { aud: [WALLET, WALLET] }],
    ['a wallet that is no DID', { aud: ['https://wallet.example'] }],
    ['an agent that is no did:key', { sub: 'did:web:agent.example' }],
    ['an agent whose key does not decode', { sub: 'did:key:z6Mknonsense' }],
    ['a short id', { jti: 'AAECAwQFBgcICQoLDA0ODxA' }],
    ['a long id', { jti: 'AAECAwQFBgcICQoLDA0ODxARE' }],
    ['a time that is no whole number', { iat: NOW + 0.5 }],
    ['an end at its start', { exp: NOW }],
    ['an end 601 seconds after its start', { exp: NOW + 601 }],
    ['no scope', { scopes: [] }],
    ['scopes out of order', { scopes: ['notes:write', 'notes:read'] }],
    ['a scope twice', { scopes: ['notes:read', 'notes:read'] }],
    ['a scope with a wildcard', { scopes: ['notes:*'] }],
    ['a small letter before a capital', { scopes: ['a:b', 'B:a'] }],
    ['seventeen scopes', { scopes: Array.from({ length: 17 }, (_, n) => `notes:${String.fromCharCode(97 + n)}`) }],
    ['a grant of no time', { maxGrantSeconds: 0 }],
    ['a grant time that is text', { maxGrantSeconds: '3600' }],
    ['an assurance that is no list', { assurance: 'passkey:webauthn' }],
    ['an assurance twice', { assurance: ['passkey:webauthn', 'passkey:webauthn'] }],
    ['an assurance with a capital', { assurance: ['Passkey:webauthn'] }],
    ['an assurance with an underscore', { assurance: ['pass_key:webauthn'] }],
    ['an assurance with a dot', { assurance: ['passkey:web.authn'] }],
    ['an assurance of 33 characters', { assurance: [`${'a'.repeat(33)}:webauthn`] }],
    ['rules that are no name', { rules: '' }],
    ['rules with a capital', { rules: 'Kya-person-grant-1' }],
    ['rules with an underscore', { rules: 'kya_person-grant-1' }],
    ['rules with a dot', { rules: 'kya-person-grant-1.1' }],
    ['an http return', { returnTo: 'http://shop.example/' }],
    ['a return to another host', { returnTo: 'https://other.example/' }],
    ['a return to another port', { returnTo: 'https://shop.example:8443/' }],
    ['a return with a user', { returnTo: 'https://a@shop.example/' }],
    ['a return with a password', { returnTo: 'https://:b@shop.example/' }],
    ['a return with a fragment', { returnTo: 'https://shop.example/#a' }],
    ['a return with an empty fragment', { returnTo: 'https://shop.example/#' }],
    ['a return spelled another way', { returnTo: 'https://SHOP.example/' }],
    ['a member the format does not name', { maxAmount: '10' }],
    ['a member with no value', { maxGrantSeconds: undefined }],
  ])('refuses a payload with %s', async (_what, changed) => {
    expect(readGrantRequest(await signedBy(key, headerOf(key), payloadFor(agent, changed)))).toBeUndefined();
  });

  it.each<[string, Record<string, unknown>]>([
    ['eight wallets', { aud: Array.from({ length: 8 }, (_, n) => `did:web:w${n}.example`) }],
    ['sixteen scopes', { scopes: Array.from({ length: 16 }, (_, n) => `notes:${String.fromCharCode(97 + n)}`) }],
    ['sixteen scopes of the longest form', { scopes: Array.from({ length: 16 }, (_, n) => `${String.fromCharCode(97 + n)}${'a'.repeat(127)}:${LONGEST}`) }],
    ['a capital before a small letter', { scopes: ['B:a', 'a:b'] }],
    ['an end 600 seconds after its start', { exp: NOW + 600 }],
    ['a grant of one second', { maxGrantSeconds: 1 }],
    ['an assurance word this library does not know', { assurance: ['hardware:key'] }],
    ['rules this library does not know', { rules: 'kya-person-grant-2' }],
    ['a return with a query', { returnTo: 'https://shop.example/orders?id=7' }],
  ])('reads a payload with %s', async (_what, changed) => {
    expect(readGrantRequest(await signedBy(key, headerOf(key), payloadFor(agent, changed)))).toMatchObject(changed);
  });

  it('holds a return to the host a did:webvh server names, its port included', async () => {
    const iss = 'did:webvh:QmShopScid12345678912345678912345678912345678912:shop.example%3A8443:stores:7';
    const header = headerOf(key, { kid: `${iss}#key-1` });
    const at = async (returnTo: string) => readGrantRequest(await signedBy(key, header, payloadFor(agent, { iss, returnTo })));
    expect(await at('https://shop.example:8443/done')).toMatchObject({ iss, returnTo: 'https://shop.example:8443/done' });
    expect(await at('https://shop.example/done')).toBeUndefined();
  });

  it('refuses a member named twice, which two readers would read as two requests', async () => {
    const text = JSON.stringify(payloadFor(agent)).replace('"scopes":', '"scopes":["notes:delete"],"scopes":');
    expect(JSON.parse(text)).toEqual(payloadFor(agent));
    expect(readGrantRequest(await signedBy(key, headerOf(key), text))).toBeUndefined();
  });

  it('refuses what is no compact JWS of two objects and a 64-byte signature', async () => {
    const jws = await signedBy(key, headerOf(key), payloadFor(agent));
    const [header, payload, signature] = jws.split('.') as [string, string, string];
    expect(readGrantRequest(jws)).toBeDefined();
    for (const other of [
      undefined, null, 7, '', 'a.b', `${jws}.x`, `${header}.${payload}.`,
      `${header}.${payload}.${signature.slice(0, -2)}`,
      `${header}.${payload}.${signature}==`,
      `${header}.${segment([payloadFor(agent)])}.${signature}`,
      `${segment('null')}.${payload}.${signature}`,
      ` ${jws}`,
    ]) expect(readGrantRequest(other)).toBeUndefined();
  });

  it('reads 8,192 characters and no more', async () => {
    const wallet = (n: number, length: number) => `did:web:w${n}.example:${'a'.repeat(length)}`;
    const ofLength = (length: number) =>
      signedBy(key, headerOf(key), payloadFor(agent, { aud: [wallet(1, 1900), wallet(2, 1900), wallet(3, length)] }));
    let length = 1500;
    while ((await ofLength(length + 1)).length <= 8192) length += 1;
    const longest = await ofLength(length);
    expect(longest.length).toBeGreaterThan(8190);
    expect(readGrantRequest(longest)).toBeDefined();
    expect(readGrantRequest(await ofLength(length + 1))).toBeUndefined();
  });

  it('reads a name of 2,048 characters and no more', async () => {
    const at = async (length: number) => {
      const returnTo = 'https://shop.example/'.padEnd(length, 'a');
      return readGrantRequest(await signedBy(key, headerOf(key), payloadFor(agent, { returnTo })));
    };
    expect(await at(2048)).toBeDefined();
    expect(await at(2049)).toBeUndefined();
  });
});

describe('grantRequestFault', () => {
  const faultOf = async (changed: Record<string, unknown>, at: number = NOW, assurance: readonly string[] = ['passkey:webauthn']) => {
    const request = readGrantRequest(await signedBy(key, headerOf(key), payloadFor(agent, changed)));
    expect(request).toBeDefined();
    return grantRequestFault(request!, { wallet: WALLET, assurance, now: at });
  };

  it('finds none in a request for this wallet, in its time, under rules and an assurance the wallet knows', async () => {
    expect(await faultOf({})).toBeUndefined();
    expect(await faultOf({ assurance: ['passkey:webauthn'] })).toBeUndefined();
    expect(await faultOf({ aud: ['did:web:other.example', WALLET] })).toBeUndefined();
  });

  it('takes a request until its end, and not at it', async () => {
    expect(await faultOf({}, NOW + 299)).toBeUndefined();
    expect(await faultOf({}, NOW + 300)).toBe('expired');
  });

  it('takes a clock 30 seconds ahead of its own, and not 31', async () => {
    expect(await faultOf({}, NOW - 30)).toBeUndefined();
    expect(await faultOf({}, NOW - 31)).toBe('not yet valid');
  });

  it('names what the wallet may not answer', async () => {
    expect(await faultOf({ aud: ['did:web:other.example'] })).toBe('for another wallet');
    expect(await faultOf({ rules: 'kya-person-grant-2' })).toBe('unknown rules');
    expect(await faultOf({ assurance: ['hardware:key'] })).toBe('assurance not met');
    expect(await faultOf({ assurance: ['passkey:webauthn', 'hardware:key'] })).toBe('assurance not met');
    expect(await faultOf({ assurance: ['passkey:webauthn'] }, NOW, [])).toBe('assurance not met');
  });
});

describe('verifyGrantRequestSignature', () => {
  const asked: string[] = [];
  const resolving = (found: DIDDocument | null): DIDResolver => ({
    resolve: async (did) => {
      asked.push(did);
      return found;
    },
  });
  const request = () => signedBy(key, headerOf(key), payloadFor(agent));

  it('holds under the key the server lists under assertionMethod, read from the DID the request names', async () => {
    asked.length = 0;
    expect(await verifyGrantRequestSignature(await request(), { didResolver: resolving(document) })).toEqual({ valid: true });
    expect(asked).toEqual([SHOP]);
  });

  it('refuses a request another key signed', async () => {
    const other = await keyOf(SHOP, 'key-1');
    const verdict = await verifyGrantRequestSignature(await signedBy(other, headerOf(key), payloadFor(agent)), { didResolver: resolving(document) });
    expect(verdict).toMatchObject({ valid: false, code: 'invalid_proof', transient: false });
  });

  it('refuses a request changed after it was signed', async () => {
    const [header, , signature] = (await request()).split('.');
    const changed = `${header}.${segment(payloadFor(agent, { scopes: ['notes:delete'] }))}.${signature}`;
    expect(await verifyGrantRequestSignature(changed, { didResolver: resolving(document) })).toMatchObject({ valid: false, code: 'invalid_proof' });
  });

  it('refuses a key the server keeps for signing in', async () => {
    const login = documentOf({ verificationMethod: [methodOf(key)], authentication: [key.kid] }, SHOP);
    expect(await verifyGrantRequestSignature(await request(), { didResolver: resolving(login) })).toMatchObject({
      valid: false, code: 'key_not_authorized', transient: false,
    });
  });

  it('refuses a key of small order, under which one signature holds for every request', async () => {
    const small = documentOf(
      { verificationMethod: [methodOf({ ...key, publicKey: Buffer.from(IDENTITY).toString('base64') })], assertionMethod: [key.kid] },
      SHOP,
    );
    const forged = forgedJws(headerOf(key), JSON.stringify(payloadFor(agent)));
    expect(readGrantRequest(forged)).toBeDefined();
    expect(await verifyGrantRequestSignature(forged, { didResolver: resolving(small) })).toMatchObject({ valid: false, code: 'did_invalid' });
  });

  it('refuses what is no request, reading no document', async () => {
    asked.length = 0;
    expect(await verifyGrantRequestSignature('a.b.c', { didResolver: resolving(document) })).toMatchObject({ valid: false, code: 'invalid_proof' });
    expect(asked).toEqual([]);
  });

  it('says a document that could not be read may be read later', async () => {
    expect(await verifyGrantRequestSignature(await request(), { didResolver: resolving(null) })).toMatchObject({
      valid: false, code: 'did_unavailable', transient: true,
    });
  });

  it('keeps the words of a resolver that throws to the log', async () => {
    const didResolver: DIDResolver = { resolve: async () => { throw new Error('connect ECONNREFUSED 10.0.0.7'); } };
    const verdict = await verifyGrantRequestSignature(await request(), { didResolver });
    expect(verdict).toMatchObject({ valid: false, code: 'did_unavailable', transient: true });
    expect(JSON.stringify(verdict)).not.toContain('10.0.0.7');
  });

  it('stops waiting for a document at its deadline', async () => {
    const didResolver: DIDResolver = { resolve: () => new Promise(() => {}) };
    expect(await verifyGrantRequestSignature(await request(), { didResolver, timeoutMs: 20 })).toMatchObject({
      valid: false, code: 'deadline_exceeded', transient: true,
    });
  });
});
