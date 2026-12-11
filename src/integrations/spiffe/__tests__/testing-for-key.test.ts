/**
 * Issuance for a key its holder made: what the test trust domain issues over a public key handed
 * to it is over that key, carries no private key and is taken by the verifier of its form; a key
 * handed in wrongly is refused with words that say what to pass; and the members that write what
 * no SPIRE server does stay as they were.
 */
import { KeyObject, X509Certificate } from 'node:crypto';
import { decodeJwt, exportJWK, generateKeyPair, type JWK } from 'jose';
import { describe, expect, it } from 'vitest';
import { MemoryNonceCacheProvider } from '../../../providers/index.js';
import { createWorkloadIdentityVerifier, tokenHash } from '../../wimse/index.js';
import { presentWorkloadProof } from '../../wimse/testing.js';
import { createTestTrustDomain, testTlsPeer, testTrustBundles, type TestTrustDomain } from '../testing.js';
import { WIT_RSA_MIN_BITS } from '../testing-for-key.js';
import { verifyX509Svid } from '../x509-svid.js';

const T0 = Date.parse('2026-11-24T09:00:00Z');
const PATH = '/ns/agents/sa/planner';
const SPIFFE_ID = `spiffe://prod.example${PATH}`;
const GATEWAY = 'spiffe://prod.example/ns/mesh/sa/gateway';
const GATEWAY_URL = 'https://gateway.prod.example';

const domainAtT0 = (): Promise<TestTrustDomain> => createTestTrustDomain('prod.example', { now: () => T0 });

/** A key pair as WebCrypto makes one, and its public half as WebCrypto exports it, `key_ops` and `ext` among its members. */
async function webCryptoKey(params: Parameters<typeof crypto.subtle.generateKey>[0]): Promise<{ privateKey: CryptoKey; publicJwk: JWK }> {
  const pair = (await crypto.subtle.generateKey(params, true, ['sign', 'verify'])) as CryptoKeyPair;
  return { privateKey: pair.privateKey, publicJwk: (await crypto.subtle.exportKey('jwk', pair.publicKey)) as JWK };
}

const workloadVerifier = (domain: TestTrustDomain): ReturnType<typeof createWorkloadIdentityVerifier> =>
  createWorkloadIdentityVerifier({
    bundles: testTrustBundles(domain),
    audience: GATEWAY,
    workloadProofs: { targets: [GATEWAY_URL], replay: new MemoryNonceCacheProvider() },
    now: () => T0,
  });

const RSA = (modulusLength: number) => ({ name: 'RSASSA-PKCS1-v1_5', modulusLength, publicExponent: Uint8Array.from([1, 0, 1]), hash: 'SHA-256' });

describe('an X.509-SVID issued for a key its holder made', () => {
  it.each<[string, Parameters<typeof crypto.subtle.generateKey>[0]]>([
    ['EC on P-256', { name: 'ECDSA', namedCurve: 'P-256' }],
    ['EC on P-384', { name: 'ECDSA', namedCurve: 'P-384' }],
    ['EC on P-521', { name: 'ECDSA', namedCurve: 'P-521' }],
    ['RSA', RSA(2048)],
    ['OKP on Ed25519', { name: 'Ed25519' }],
  ])('is over the holder’s key of type %s, carries no private key, and is taken by the X.509-SVID verifier', async (_type, params) => {
    const domain = await domainAtT0();
    const holder = await webCryptoKey(params);
    const svid = await domain.issueX509SvidForKey({ path: PATH, publicJwk: holder.publicJwk });
    expect(svid.chain).toHaveLength(1);
    expect(Object.keys(svid)).toEqual(['chain']);
    const leaf = new X509Certificate(svid.chain[0] ?? new Uint8Array());
    expect(leaf.checkPrivateKey(KeyObject.from(holder.privateKey))).toBe(true);
    expect(leaf.subjectAltName).toBe(`URI:${SPIFFE_ID}`);
    expect(await verifyX509Svid(testTlsPeer(svid.chain), { bundles: testTrustBundles(domain), now: () => T0 })).toMatchObject({
      ok: true,
      svid: { spiffeId: { id: SPIFFE_ID }, expiresAt: T0 / 1000 + 3600 },
    });
  });

  it('lives as long as it is asked to, and is signed through the intermediate when it is asked to be', async () => {
    const domain = await domainAtT0();
    const holder = await webCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' });
    const svid = await domain.issueX509SvidForKey({ path: PATH, publicJwk: holder.publicJwk, ttlSec: 600, viaIntermediate: true });
    expect(svid.chain).toHaveLength(2);
    expect(new X509Certificate(svid.chain[0] ?? new Uint8Array()).checkPrivateKey(KeyObject.from(holder.privateKey))).toBe(true);
    expect(await verifyX509Svid(testTlsPeer(svid.chain), { bundles: testTrustBundles(domain), now: () => T0 })).toMatchObject({
      ok: true,
      svid: { spiffeId: { id: SPIFFE_ID }, expiresAt: T0 / 1000 + 600 },
    });
  });

  it('is not issued on a clock that gave no instant when the trust domain was made', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => Number.NaN });
    const holder = await webCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' });
    await expect(domain.issueX509SvidForKey({ path: PATH, publicJwk: holder.publicJwk })).rejects.toThrow(
      new RangeError('The clock this test trust domain was made by gave no instant, so it has no root CA to issue an X.509-SVID with'),
    );
  });
});

describe('a WIT issued for a key its holder made', () => {
  it.each<[string, Parameters<typeof generateKeyPair>[0], boolean]>([
    ['ES256', 'ES256', false],
    ['ES384', 'ES384', false],
    ['RS256', 'RS256', true],
    ['PS256', 'PS256', true],
  ])('confirms the holder’s key for %s, carries no private key, and the holder’s own proof is taken', async (alg, keyAlg, namesAlg) => {
    const domain = await domainAtT0();
    const holder = await generateKeyPair(keyAlg, { extractable: true });
    const exported = await exportJWK(holder.publicKey);
    const wit = await domain.issueWitForKey({ path: PATH, publicJwk: namesAlg ? { ...exported, alg } : exported });
    expect(wit).toMatchObject({ spiffeId: SPIFFE_ID, alg, publicJwk: { ...exported, alg } });
    expect(Object.keys(wit).sort()).toEqual(['alg', 'publicJwk', 'spiffeId', 'token']);
    expect(decodeJwt(wit.token)).toMatchObject({ sub: SPIFFE_ID, iat: T0 / 1000, exp: T0 / 1000 + 3600, cnf: { jwk: { ...exported, alg } } });
    const held = { token: wit.token, alg: wit.alg, privateKey: holder.privateKey };
    const presented = await presentWorkloadProof(held, { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
    expect(await workloadVerifier(domain).verify(presented)).toMatchObject({ ok: true, identity: { spiffeId: SPIFFE_ID, form: 'wit' } });
  });

  it('lives as long as it is asked to, and writes the key’s public members alone', async () => {
    const domain = await domainAtT0();
    const holder = await webCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' });
    const { kty, crv, x, y } = holder.publicJwk;
    const wit = await domain.issueWitForKey({ path: PATH, publicJwk: { ...holder.publicJwk, kid: 'held-1', use: 'sig' }, ttlSec: 600 });
    expect(wit.publicJwk).toEqual({ kty, crv, x, y, alg: 'ES256' });
    expect(decodeJwt(wit.token)).toMatchObject({ exp: T0 / 1000 + 600 });
    expect(decodeJwt(wit.token).cnf).toEqual({ jwk: { kty, crv, x, y, alg: 'ES256' } });
  });

  it('is not issued on a clock that gives no instant', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => Number.NaN });
    const holder = await webCryptoKey({ name: 'ECDSA', namedCurve: 'P-256' });
    await expect(domain.issueWitForKey({ path: PATH, publicJwk: holder.publicJwk })).rejects.toThrow(
      new RangeError('The clock a test WIT is dated by gives no instant: got NaN'),
    );
  });
});

const NOT_A_KEY = 'publicJwk is not a key: pass the public half of the key the workload made, as exportJWK gives it';
const PRIVATE_KEY = 'publicJwk holds a private key: pass its public half alone, with no d';
const NO_X509_OVER = (type: string): string =>
  `publicJwk is a key of type ${type}, which this test trust domain issues no X.509-SVID over: pass a key of type EC on P-256, P-384 or P-521, RSA, or OKP on Ed25519`;
const NO_WIT_FOR = (type: string): string =>
  `publicJwk is a key of type ${type}, which this test trust domain issues no WIT for: pass a key of type EC on P-256 or P-384, or RSA with alg RS256 or PS256`;
/** What the X.509-SVID verifier asks of an RSA leaf's key, said whole (`isTakenRsaKey`). */
const NO_RSA_LEAF =
  'publicJwk is a key of type RSA that the X.509-SVID verifier does not take for a leaf: pass one of 2048 to 8192 bits, with an odd public exponent from 3 to 65537';
/** An Ed25519 public key of small order: the identity point, which a forged signature verifies under. */
const SMALL_ORDER_ED25519 = { kty: 'OKP', crv: 'Ed25519', x: 'AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' };

describe('a key handed in wrongly', () => {
  const notKeys: [string, unknown][] = [
    ['text', 'a key'],
    ['null', null],
    ['an object with no kty', {}],
    ['an EC key with no curve', { kty: 'EC', x: 'AAAA', y: 'AAAA' }],
    ['an EC key with no y', { kty: 'EC', crv: 'P-256', x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU' }],
    ['a point not on its curve', { kty: 'EC', crv: 'P-256', x: 'AAAA', y: 'AAAA' }],
  ];

  it.each(notKeys)('is refused for an X.509-SVID when it is not a key: %s', async (_name, publicJwk) => {
    await expect((await domainAtT0()).issueX509SvidForKey({ path: PATH, publicJwk: publicJwk as JWK })).rejects.toThrow(new TypeError(NOT_A_KEY));
  });

  it.each(notKeys)('is refused for a WIT when it is not a key: %s', async (_name, publicJwk) => {
    await expect((await domainAtT0()).issueWitForKey({ path: PATH, publicJwk: publicJwk as JWK })).rejects.toThrow(new TypeError(NOT_A_KEY));
  });

  it('is refused for either form when it is a private key, and nothing is issued', async () => {
    const domain = await domainAtT0();
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const privateJwk = await exportJWK(privateKey);
    await expect(domain.issueX509SvidForKey({ path: PATH, publicJwk: privateJwk })).rejects.toThrow(new TypeError(PRIVATE_KEY));
    await expect(domain.issueWitForKey({ path: PATH, publicJwk: privateJwk })).rejects.toThrow(new TypeError(PRIVATE_KEY));
  });

  it.each<[string, JWK]>([
    ['OKP on X25519', { kty: 'OKP', crv: 'X25519', x: 'hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo' }],
    ['EC on secp256k1', { kty: 'EC', crv: 'secp256k1', x: 'AAAA', y: 'AAAA' }],
    ['oct', { kty: 'oct' }],
  ])('is refused for an X.509-SVID when this trust domain issues none over its type: %s', async (type, publicJwk) => {
    await expect((await domainAtT0()).issueX509SvidForKey({ path: PATH, publicJwk })).rejects.toThrow(new TypeError(NO_X509_OVER(type)));
  });

  it('is refused for an X.509-SVID when the X.509-SVID verifier would not take it for a leaf', async () => {
    const domain = await domainAtT0();
    const short = await webCryptoKey(RSA(1024));
    await expect(domain.issueX509SvidForKey({ path: PATH, publicJwk: short.publicJwk })).rejects.toThrow(new TypeError(NO_RSA_LEAF));
    await expect(domain.issueX509SvidForKey({ path: PATH, publicJwk: SMALL_ORDER_ED25519 })).rejects.toThrow(
      new TypeError('publicJwk is a key of type OKP on Ed25519 that the X.509-SVID verifier does not take for a leaf: pass one that is not of small order'),
    );
  });

  it('is refused for an X.509-SVID over an RSA key of 2048 bits with an even exponent, with words that say what to pass', async () => {
    // WebCrypto imports it; the verifier refuses it, for an exponent of 4.
    const even = { ...(await webCryptoKey(RSA(2048))).publicJwk, e: 'BA' };
    await expect((await domainAtT0()).issueX509SvidForKey({ path: PATH, publicJwk: even })).rejects.toThrow(new TypeError(NO_RSA_LEAF));
  });

  it.each<[string, () => Promise<JWK>]>([
    ['EC on P-521', async () => exportJWK((await generateKeyPair('ES512', { extractable: true })).publicKey)],
    ['OKP on Ed25519', async () => exportJWK((await generateKeyPair('EdDSA', { extractable: true })).publicKey)],
    ['RSA with no alg', async () => exportJWK((await generateKeyPair('RS256', { extractable: true })).publicKey)],
    ['RSA with alg RS512', async () => ({ ...(await exportJWK((await generateKeyPair('RS256', { extractable: true })).publicKey)), alg: 'RS512' })],
    ['EC on P-256 with alg ES384', async () => ({ ...(await exportJWK((await generateKeyPair('ES256', { extractable: true })).publicKey)), alg: 'ES384' })],
  ])('is refused for a WIT when this trust domain issues none for its type: %s', async (type, publicJwk) => {
    await expect((await domainAtT0()).issueWitForKey({ path: PATH, publicJwk: await publicJwk() })).rejects.toThrow(new TypeError(NO_WIT_FOR(type)));
  });
});

/**
 * A WPT for `wit` to POST /mcp, with the claims signWorkloadProof writes, signed with WebCrypto by hand, since jose signs
 * with no RSA key under its floor.
 */
async function handSignedProof(wit: string, privateKey: CryptoKey): Promise<string> {
  const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');
  const jti = Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString('base64url');
  const claims = { aud: `${GATEWAY_URL}/mcp`, exp: T0 / 1000 + 60, jti, wth: await tokenHash(wit), htm: 'POST' };
  const signed = `${part({ alg: 'RS256', typ: 'wpt+jwt' })}.${part(claims)}`;
  const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', privateKey, new TextEncoder().encode(signed));
  return `${signed}.${Buffer.from(signature).toString('base64url')}`;
}

describe('the fewest bits of an RSA key a WIT is issued for', () => {
  it('is given by ./spiffe/testing, whose docs name it', async () => {
    const entry: Record<string, unknown> = await import('../testing.js');
    expect(entry.WIT_RSA_MIN_BITS, 'WIT_RSA_MIN_BITS, read from the entry').toBe(WIT_RSA_MIN_BITS);
  });

  it('is refused one bit below, with words that say what to pass', async () => {
    const holder = await webCryptoKey(RSA(WIT_RSA_MIN_BITS - 1));
    await expect((await domainAtT0()).issueWitForKey({ path: PATH, publicJwk: holder.publicJwk })).rejects.toThrow(
      new TypeError(`publicJwk is a key of type RSA of ${WIT_RSA_MIN_BITS - 1} bits, which the WIT verifier does not take: pass one of ${WIT_RSA_MIN_BITS} bits or more`),
    );
  });

  it('is jose’s: the workload verifier refuses a proof under a key one bit below it, and takes one under a key at it', async () => {
    const domain = await domainAtT0();
    const verifier = workloadVerifier(domain);
    const verdicts = [];
    for (const bits of [WIT_RSA_MIN_BITS - 1, WIT_RSA_MIN_BITS]) {
      const holder = await webCryptoKey(RSA(bits));
      const { n, e } = holder.publicJwk;
      // A WIT the trust domain should not have issued, for the key under the floor: claims.cnf writes it all the same.
      const wit = await domain.issueWit({ path: PATH, claims: { cnf: { jwk: { kty: 'RSA', n, e, alg: 'RS256' } } } });
      verdicts.push(await verifier.verify({ wit: wit.token, proof: await handSignedProof(wit.token, holder.privateKey), request: { method: 'POST', path: '/mcp' } }));
    }
    // The proof checker reads a key jose will not verify with as a signature that does not verify (wpt.ts); the same
    // proof under a key at the floor is taken, so the key's size is all that differs.
    expect(verdicts[0]).toMatchObject({ ok: false, reason: 'proof-signature', code: 'invalid_proof' });
    expect(verdicts[1]).toMatchObject({ ok: true, identity: { spiffeId: SPIFFE_ID, form: 'wit' } });
  });
});

describe('the members that write what no SPIRE server does', () => {
  it('still write a leaf over the key leaf.spki states, with a private key that is not the leaf’s', async () => {
    const domain = await domainAtT0();
    const other = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', other.publicKey));
    const svid = await domain.issueX509Svid({ path: PATH, leaf: { spki } });
    const leaf = new X509Certificate(svid.chain[0] ?? new Uint8Array());
    expect(new Uint8Array(leaf.publicKey.export({ type: 'spki', format: 'der' }))).toEqual(spki);
    expect(leaf.checkPrivateKey(KeyObject.from(svid.privateKey))).toBe(false);
  });

  it('still write the cnf that claims.cnf states, with a key that is not the one it confirms', async () => {
    const domain = await domainAtT0();
    const stated = await exportJWK((await generateKeyPair('ES256', { extractable: true })).publicKey);
    const wit = await domain.issueWit({ path: PATH, claims: { cnf: { jwk: { ...stated, alg: 'ES256' } } } });
    expect(decodeJwt(wit.token).cnf).toEqual({ jwk: { ...stated, alg: 'ES256' } });
    expect(wit.publicJwk).not.toEqual({ ...stated, alg: 'ES256' });
    expect(wit.privateKey.type).toBe('private');
  });
});
