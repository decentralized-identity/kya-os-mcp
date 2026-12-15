/**
 * Post-quantum keys and signatures: ML-DSA (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), as RFC
 * 9964 and the W3C quantum-resistant cryptosuites publish them.
 *
 * The RFC 9964 Appendix A.1 example is the known answer for ML-DSA-44: a key derived from a seed
 * of 32 zero bytes by another implementation, and a JWS signed with it. Each suite also has a
 * detached JWS signed by node:crypto on Node 24. The checks that run `node:crypto` run where the
 * runtime can read the suite (Node 24, and Node 22 built with OpenSSL 3.5); the rest run on every
 * runtime, with a verifier the test supplies.
 */

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  POST_QUANTUM_ALGORITHMS,
  POST_QUANTUM_SUITES,
  isPostQuantumAlgorithm,
  nodePostQuantumVerifier,
  postQuantumJwk,
  postQuantumJwkThumbprint,
  readPostQuantumJwk,
  readPostQuantumMethodKey,
  readPostQuantumMultikey,
  supportedPostQuantumAlgorithms,
  verifyPostQuantumJws,
  type PostQuantumAlgorithm,
  type PostQuantumKeyReading,
  type PostQuantumPublicKey,
  type PostQuantumVerifier,
} from '../index.js';
import { subjectPublicKeyInfo } from '../suites.js';

interface SignedFixture {
  pub: string;
  payload: string;
  jws: string;
}

const fixtures = JSON.parse(readFileSync(new URL('./fixtures/post-quantum-signatures.json', import.meta.url), 'utf8')) as {
  rfc9964A1: { kid: string; pub: string; priv: string; jws: string };
  suites: Record<PostQuantumAlgorithm, SignedFixture>;
};

const supported = await supportedPostQuantumAlgorithms();
const bytes = (base64url: string): Uint8Array => new Uint8Array(Buffer.from(base64url, 'base64url'));
const b64u = (value: Uint8Array | string): string => Buffer.from(value).toString('base64url');

function keyOf(reading: PostQuantumKeyReading): PostQuantumPublicKey {
  if (!('key' in reading)) throw new Error(`expected a key, got: ${reading.refused}`);
  return reading.key;
}

function refusal(reading: PostQuantumKeyReading): string {
  if (!('refused' in reading)) throw new Error('expected a refusal');
  return reading.refused;
}

/** A verifier that checks nothing: it supports what it is told and answers `verdict`. */
function stubVerifier(verdict: boolean, supports: readonly PostQuantumAlgorithm[] = POST_QUANTUM_ALGORITHMS): PostQuantumVerifier & { calls: number } {
  const stub = {
    calls: 0,
    supports: async (alg: PostQuantumAlgorithm) => supports.includes(alg),
    verify: async () => {
      stub.calls += 1;
      return verdict;
    },
  };
  return stub;
}

function multikey(alg: PostQuantumAlgorithm, publicKey: Uint8Array): string {
  const header = POST_QUANTUM_SUITES[alg].multikeyHeader as Uint8Array;
  return `u${b64u(Uint8Array.from([...header, ...publicKey]))}`;
}

const rfcKey = (): PostQuantumPublicKey => keyOf(readPostQuantumJwk({ kty: 'AKP', alg: 'ML-DSA-44', pub: fixtures.rfc9964A1.pub }));

describe('the post-quantum suites', () => {
  it('state the key and signature lengths of FIPS 204 and FIPS 205', () => {
    expect(POST_QUANTUM_ALGORITHMS.map((alg) => [alg, POST_QUANTUM_SUITES[alg].publicKeyLength, POST_QUANTUM_SUITES[alg].signatureLength])).toEqual([
      ['ML-DSA-44', 1312, 2420],
      ['ML-DSA-65', 1952, 3309],
      ['ML-DSA-87', 2592, 4627],
      ['SLH-DSA-SHA2-128s', 32, 7856],
    ]);
  });

  it('give a Multikey header and a cryptosuite to ML-DSA-44 and SLH-DSA-SHA2-128s alone', () => {
    expect(POST_QUANTUM_ALGORITHMS.filter((alg) => POST_QUANTUM_SUITES[alg].multikeyHeader !== undefined)).toEqual(['ML-DSA-44', 'SLH-DSA-SHA2-128s']);
    expect(POST_QUANTUM_SUITES['ML-DSA-44'].cryptosuite).toBe('mldsa44-jcs-2024');
    expect(POST_QUANTUM_SUITES['SLH-DSA-SHA2-128s'].cryptosuite).toBe('slhdsa128-jcs-2024');
  });

  it('name each suite by its JOSE alg, spelled exactly', () => {
    expect(POST_QUANTUM_ALGORITHMS.every(isPostQuantumAlgorithm)).toBe(true);
    for (const value of ['ml-dsa-44', 'ML-DSA-44 ', 'EdDSA', 'HashML-DSA-44', 'toString', '__proto__', 44, undefined]) {
      expect(isPostQuantumAlgorithm(value)).toBe(false);
    }
  });

  it.each([
    ['ML-DSA-44', '30820532300b06096086480165030403110382052100'],
    ['ML-DSA-65', '308207b2300b0609608648016503040312038207a100'],
    ['ML-DSA-87', '30820a32300b060960864801650304031303820a2100'],
    ['SLH-DSA-SHA2-128s', '3030300b0609608648016503040314032100'],
  ] as const)('wrap a %s key as the SubjectPublicKeyInfo OpenSSL writes', (alg, prefix) => {
    const key = new Uint8Array(POST_QUANTUM_SUITES[alg].publicKeyLength).fill(7);
    const der = Buffer.from(subjectPublicKeyInfo(POST_QUANTUM_SUITES[alg], key));
    expect(der.toString('hex').startsWith(prefix)).toBe(true);
    expect(der.subarray(der.length - key.length)).toEqual(Buffer.from(key));
  });
});

describe('readPostQuantumJwk', () => {
  it('reads the RFC 9964 example key, and gives the thumbprint the example uses as its kid', async () => {
    const key = rfcKey();
    expect(key.alg).toBe('ML-DSA-44');
    expect(key.publicKey).toHaveLength(1312);
    expect(postQuantumJwk(key)).toEqual({ kty: 'AKP', alg: 'ML-DSA-44', pub: fixtures.rfc9964A1.pub });
    expect(await postQuantumJwkThumbprint(key)).toBe(fixtures.rfc9964A1.kid);
  });

  it('reads a key of each suite', () => {
    for (const alg of POST_QUANTUM_ALGORITHMS) {
      const key = keyOf(readPostQuantumJwk({ kty: 'AKP', alg, pub: fixtures.suites[alg].pub, kid: 'any', use: 'sig' }));
      expect([key.alg, key.publicKey.length]).toEqual([alg, POST_QUANTUM_SUITES[alg].publicKeyLength]);
    }
  });

  it('refuses the RFC 9964 example as published, since it carries its secret seed', () => {
    const { kid, pub, priv } = fixtures.rfc9964A1;
    expect(refusal(readPostQuantumJwk({ kid, kty: 'AKP', alg: 'ML-DSA-44', pub, priv }))).toBe('A public JWK carries no priv');
  });

  const pub = fixtures.rfc9964A1.pub;
  it.each([
    ['a string', JSON.stringify({ kty: 'AKP', alg: 'ML-DSA-44', pub }), 'A JWK is a JSON object'],
    ['an array', [{ kty: 'AKP', alg: 'ML-DSA-44', pub }], 'A JWK is a JSON object'],
    ['null', null, 'A JWK is a JSON object'],
    ['an OKP key', { kty: 'OKP', crv: 'Ed25519', alg: 'ML-DSA-44', pub }, 'A post-quantum JWK has kty "AKP"'],
    ['no alg', { kty: 'AKP', pub }, 'An AKP JWK names a post-quantum suite as its alg'],
    ['a lower-case alg', { kty: 'AKP', alg: 'ml-dsa-44', pub }, 'An AKP JWK names a post-quantum suite as its alg'],
    ['a pre-hash alg', { kty: 'AKP', alg: 'HashML-DSA-44', pub }, 'An AKP JWK names a post-quantum suite as its alg'],
    ['no pub', { kty: 'AKP', alg: 'ML-DSA-44' }, 'An AKP JWK states pub as base64url with no padding, white space or spare bits'],
    ['a padded pub', { kty: 'AKP', alg: 'ML-DSA-44', pub: `${pub}==` }, 'An AKP JWK states pub as base64url with no padding, white space or spare bits'],
    ['a base64 pub', { kty: 'AKP', alg: 'ML-DSA-44', pub: Buffer.from(bytes(pub)).toString('base64') }, 'An AKP JWK states pub as base64url with no padding, white space or spare bits'],
    ['a pub with a line break', { kty: 'AKP', alg: 'ML-DSA-44', pub: `${pub.slice(0, 64)}\n${pub.slice(64)}` }, 'An AKP JWK states pub as base64url with no padding, white space or spare bits'],
    ['a pub whose spare bits are set', { kty: 'AKP', alg: 'ML-DSA-44', pub: `${pub.slice(0, -1)}R` }, 'An AKP JWK states pub as base64url with no padding, white space or spare bits'],
    ['a pub of another suite', { kty: 'AKP', alg: 'ML-DSA-65', pub }, 'A ML-DSA-65 public key is 1952 bytes, not 1312'],
    ['a pub a byte short', { kty: 'AKP', alg: 'ML-DSA-44', pub: b64u(bytes(pub).subarray(1)) }, 'A ML-DSA-44 public key is 1312 bytes, not 1311'],
  ])('refuses %s', (_, jwk, reason) => {
    expect(refusal(readPostQuantumJwk(jwk))).toBe(reason);
  });
});

describe('readPostQuantumMultikey', () => {
  it.each(['ML-DSA-44', 'SLH-DSA-SHA2-128s'] as const)('reads a %s Multikey to the key its JWK holds', (alg) => {
    const fromJwk = keyOf(readPostQuantumJwk({ kty: 'AKP', alg, pub: fixtures.suites[alg].pub }));
    const fromMultikey = keyOf(readPostQuantumMultikey(multikey(alg, fromJwk.publicKey)));
    expect(fromMultikey).toEqual(fromJwk);
  });

  const key = bytes(fixtures.suites['ML-DSA-44'].pub);
  it.each([
    ['a value that is not a string', 42, 'A post-quantum Multikey is base64url multibase, beginning with "u"'],
    ['base58btc multibase', `z${b64u(key)}`, 'A post-quantum Multikey is base64url multibase, beginning with "u"'],
    ['padding', `${multikey('ML-DSA-44', key)}==`, 'A post-quantum Multikey is base64url with no padding, white space or spare bits'],
    ['the ML-DSA-65 header, which VC-DI-QR does not define', `u${b64u(Uint8Array.from([0x91, 0x24, ...key]))}`, 'A post-quantum Multikey begins with the multicodec header of ML-DSA-44 or SLH-DSA-SHA2-128s'],
    ['an Ed25519 key', `u${b64u(Uint8Array.from([0xed, 0x01, ...new Uint8Array(32)]))}`, 'A post-quantum Multikey begins with the multicodec header of ML-DSA-44 or SLH-DSA-SHA2-128s'],
    ['nothing after the multibase header', 'u', 'A post-quantum Multikey begins with the multicodec header of ML-DSA-44 or SLH-DSA-SHA2-128s'],
    ['a key a byte long', multikey('ML-DSA-44', Uint8Array.from([...key, 0])), 'A ML-DSA-44 public key is 1312 bytes, not 1313'],
    ['an SLH-DSA key a byte short', multikey('SLH-DSA-SHA2-128s', new Uint8Array(31)), 'A SLH-DSA-SHA2-128s public key is 32 bytes, not 31'],
  ])('refuses %s', (_, value, reason) => {
    expect(refusal(readPostQuantumMultikey(value))).toBe(reason);
  });
});

describe('readPostQuantumMethodKey', () => {
  const pub = fixtures.suites['ML-DSA-87'].pub;

  it('reads a JsonWebKey method by its publicKeyJwk, and a Multikey method by its publicKeyMultibase', () => {
    const jwkMethod = { id: 'did:web:agent.example.com#pq-1', type: 'JsonWebKey', controller: 'did:web:agent.example.com', publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-87', pub } };
    expect(keyOf(readPostQuantumMethodKey(jwkMethod)).alg).toBe('ML-DSA-87');
    const slh = bytes(fixtures.suites['SLH-DSA-SHA2-128s'].pub);
    expect(keyOf(readPostQuantumMethodKey({ type: 'Multikey', publicKeyMultibase: multikey('SLH-DSA-SHA2-128s', slh) })).publicKey).toEqual(slh);
  });

  it.each([
    ['a method that is not an object', 'did:web:agent.example.com#pq-1', 'A verification method is a JSON object'],
    ['an Ed25519VerificationKey2020 method', { type: 'Ed25519VerificationKey2020', publicKeyJwk: { kty: 'AKP', alg: 'ML-DSA-87', pub } }, 'A post-quantum key is published by a JsonWebKey or a Multikey method'],
    ['a JsonWebKey method that holds its key under publicKeyMultibase', { type: 'JsonWebKey', publicKeyMultibase: 'u' }, 'A JWK is a JSON object'],
  ])('refuses %s', (_, method, reason) => {
    expect(refusal(readPostQuantumMethodKey(method))).toBe(reason);
  });
});

describe('verifyPostQuantumJws with the verifier node:crypto gives', () => {
  it.skipIf(!supported.includes('ML-DSA-44'))('verifies the RFC 9964 example JWS, its payload carried', async () => {
    const result = await verifyPostQuantumJws(fixtures.rfc9964A1.jws, rfcKey());
    expect(result.status).toBe('verified');
    if (result.status !== 'verified') return;
    expect(result.header).toEqual({ alg: 'ML-DSA-44', kid: fixtures.rfc9964A1.kid });
    expect(new TextDecoder().decode(result.payload)).toBe('It\u2019s a dangerous business, Frodo, going out your door.');
  });

  it.skipIf(!supported.includes('ML-DSA-44'))('verifies the RFC 9964 example with its payload detached, and refuses it over another payload', async () => {
    const [header, payload, signature] = fixtures.rfc9964A1.jws.split('.') as [string, string, string];
    const detached = `${header}..${signature}`;
    expect((await verifyPostQuantumJws(detached, rfcKey(), { detachedPayload: bytes(payload) })).status).toBe('verified');
    const other = new TextEncoder().encode('It\u2019s a dangerous business, Frodo, going out your door!');
    expect(await verifyPostQuantumJws(detached, rfcKey(), { detachedPayload: other })).toEqual({ status: 'refused', reason: 'The signature does not verify' });
  });

  it.for(POST_QUANTUM_ALGORITHMS)('verifies a detached %s JWS, and refuses it with one bit of its signature changed', async (alg, { skip }) => {
    skip(!supported.includes(alg), `node:crypto cannot check ${alg} here`);
    const { pub, payload, jws } = fixtures.suites[alg];
    const key = keyOf(readPostQuantumJwk({ kty: 'AKP', alg, pub }));
    const result = await verifyPostQuantumJws(jws, key, { detachedPayload: bytes(payload) });
    expect(result).toMatchObject({ status: 'verified', header: { alg, kid: 'did:web:agent.example.com#pq-1' } });

    const [header, , signature] = jws.split('.') as [string, string, string];
    const flipped = bytes(signature);
    flipped[100] = (flipped[100] as number) ^ 0x01;
    expect(await verifyPostQuantumJws(`${header}..${b64u(flipped)}`, key, { detachedPayload: bytes(payload) })).toEqual({
      status: 'refused',
      reason: 'The signature does not verify',
    });
  });

  it.skipIf(!supported.includes('ML-DSA-44'))('refuses a signature under another key of the same suite', async () => {
    const { payload, jws } = fixtures.suites['ML-DSA-44'];
    expect(await verifyPostQuantumJws(jws, rfcKey(), { detachedPayload: bytes(payload) })).toEqual({ status: 'refused', reason: 'The signature does not verify' });
  });
});

describe('verifyPostQuantumJws', () => {
  const { pub, payload, jws } = fixtures.suites['ML-DSA-44'];
  const key = keyOf(readPostQuantumJwk({ kty: 'AKP', alg: 'ML-DSA-44', pub }));
  const [header, , signature] = jws.split('.') as [string, string, string];
  const detachedPayload = bytes(payload);
  const headerOf = (value: unknown): string => b64u(JSON.stringify(value));

  it('reports a suite the verifier cannot check as unsupported, and checks nothing', async () => {
    const verifier = stubVerifier(true, []);
    expect(await verifyPostQuantumJws(jws, key, { detachedPayload, verifier })).toEqual({ status: 'unsupported' });
    expect(verifier.calls).toBe(0);
  });

  it('checks the signature over the header segment and the payload as base64url', async () => {
    const seen: Uint8Array[] = [];
    const verifier: PostQuantumVerifier = {
      supports: async () => true,
      verify: async (_key, message) => {
        seen.push(message);
        return true;
      },
    };
    await verifyPostQuantumJws(jws, key, { detachedPayload, verifier });
    expect(new TextDecoder().decode(seen[0])).toBe(`${header}.${payload}`);
  });

  it('refuses a header naming crit, once the signature has verified', async () => {
    const crit = `${headerOf({ alg: 'ML-DSA-44', crit: ['b64'], b64: false })}..${signature}`;
    const verifier = stubVerifier(true);
    expect(await verifyPostQuantumJws(crit, key, { detachedPayload, verifier })).toEqual({
      status: 'refused',
      reason: 'The header names a crit extension this check does not understand',
    });
    expect(verifier.calls).toBe(1);
  });

  it.each([
    ['a value that is not a string', 7, 'A JWS is a string'],
    ['two segments', `${header}.${signature}`, 'A compact JWS is three segments'],
    ['four segments', `${header}...${signature}`, 'A compact JWS is three segments'],
    ['a padded header', `${header}=..${signature}`, 'The header segment is base64url of UTF-8 text (RFC 7515 §2)'],
    ['a header that is not JSON', `${b64u('{"alg":')}..${signature}`, 'The header is a JSON text'],
    ['a header that is an array', `${headerOf(['ML-DSA-44'])}..${signature}`, 'The header is a JSON object'],
    ['a header nested 65 levels deep', `${b64u(`{"alg":"ML-DSA-44","x":${'['.repeat(64)}${']'.repeat(64)}}`)}..${signature}`, 'The header nests at most 64 levels deep'],
    ['a header with no alg', `${headerOf({ kid: 'k' })}..${signature}`, "The header's alg is undefined, not ML-DSA-44, the key's suite"],
    ['a header naming EdDSA', `${headerOf({ alg: 'EdDSA' })}..${signature}`, `The header's alg is "EdDSA", not ML-DSA-44, the key's suite`],
    ['a header naming another post-quantum suite', `${headerOf({ alg: 'ML-DSA-65' })}..${signature}`, `The header's alg is "ML-DSA-65", not ML-DSA-44, the key's suite`],
    ['a payload carried where it is detached', `${header}.${payload}.${signature}`, 'A JWS with a detached payload carries no payload segment'],
    ['a padded signature', `${header}..${signature}=`, 'The signature segment is base64url (RFC 7515 §2)'],
    ['a signature a byte short', `${header}..${b64u(bytes(signature).subarray(1))}`, 'A ML-DSA-44 signature is 2420 bytes, not 2419'],
  ])('refuses %s before checking the signature', async (_, value, reason) => {
    const verifier = stubVerifier(true);
    expect(await verifyPostQuantumJws(value as string, key, { detachedPayload, verifier })).toEqual({ status: 'refused', reason });
    expect(verifier.calls).toBe(0);
  });

  it('refuses a carried payload segment that is not base64url', async () => {
    const verifier = stubVerifier(true);
    expect(await verifyPostQuantumJws(`${header}.${payload}=.${signature}`, key, { verifier })).toEqual({
      status: 'refused',
      reason: 'The payload segment is base64url (RFC 7515 §2)',
    });
  });

  it('refuses what the verifier does not verify', async () => {
    expect(await verifyPostQuantumJws(jws, key, { detachedPayload, verifier: stubVerifier(false) })).toEqual({ status: 'refused', reason: 'The signature does not verify' });
  });
});

describe('nodePostQuantumVerifier', () => {
  it.skipIf(!supported.includes('ML-DSA-44'))('answers false, checking nothing, for a signature or key of the wrong length', async () => {
    const verifier = nodePostQuantumVerifier();
    const key = rfcKey();
    expect(await verifier.verify(key, new Uint8Array(1), new Uint8Array(2419))).toBe(false);
    expect(await verifier.verify({ alg: 'ML-DSA-44', publicKey: new Uint8Array(1311) }, new Uint8Array(1), new Uint8Array(2420))).toBe(false);
  });

  it('lists the suites it can check in this runtime, in order', async () => {
    const all = await supportedPostQuantumAlgorithms();
    expect(POST_QUANTUM_ALGORITHMS.filter((alg) => all.includes(alg))).toEqual(all);
    expect(await supportedPostQuantumAlgorithms(stubVerifier(true, ['SLH-DSA-SHA2-128s', 'ML-DSA-65']))).toEqual(['ML-DSA-65', 'SLH-DSA-SHA2-128s']);
  });
});
