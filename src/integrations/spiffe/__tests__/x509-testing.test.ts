/**
 * The test X.509 authority: the bundle entry SPIFFE describes, and a clock checked as every test
 * issuer of this package checks one.
 */
import { X509Certificate, createPublicKey, generateKeyPairSync, type webcrypto } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { TEST_OID, createTestX509Authority, testX509Bundles, type TestIntermediateOverrides, type TestLeafOverrides } from '../testing-x509.js';
import { parseCertificate, type ParsedCertificate } from '../x509-certificate.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');

/** Whether `certificate` marks the extension of `oid` critical; `undefined` when it has none. */
const criticalOf = (certificate: ParsedCertificate, oid: string): boolean | undefined =>
  certificate.extensions.find((extension) => extension.oid === oid)?.critical;

describe('a test X.509 authority', () => {
  it('publishes its root as SPIFFE has a bundle hold an X.509 authority', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const entry = authority.bundleEntry();
    expect(Object.keys(entry).sort()).toEqual(['crv', 'kty', 'use', 'x', 'x5c', 'y']);
    expect(entry.use).toBe('x509-svid');
    expect(entry.x5c).toEqual([Buffer.from(authority.root).toString('base64')]);
    const root = new X509Certificate(authority.root);
    const { kty, crv, x, y } = entry;
    expect(createPublicKey({ key: { kty, crv, x, y } as webcrypto.JsonWebKey, format: 'jwk' }).equals(root.publicKey)).toBe(true);
    expect(root.subject).toBe('CN=prod.example');
    expect(root.subjectAltName).toBe('URI:spiffe://prod.example');
    entry.x5c?.push('changed');
    expect(authority.bundleEntry().x5c).toHaveLength(1);
  });

  it('answers for its own trust domain alone, with the entries of every authority of it', async () => {
    const [one, two, other] = await Promise.all([
      createTestX509Authority('prod.example'),
      createTestX509Authority('prod.example'),
      createTestX509Authority('partner.example'),
    ]);
    const bundles = testX509Bundles(one, two, other);
    expect(bundles('prod.example')).toEqual([one.bundleEntry(), two.bundleEntry()]);
    expect(bundles('unknown.example')).toBeUndefined();
  });

  it('is dated by a clock that is a function and gives an instant', async () => {
    await expect(createTestX509Authority('prod.example', { now: 5 as unknown as () => number })).rejects.toThrow(new TypeError('now must be a function'));
    await expect(createTestX509Authority('prod.example', { now: () => Number.NaN })).rejects.toThrow(RangeError);
    let at = T0;
    const authority = await createTestX509Authority('prod.example', { now: () => at });
    at = Number.NaN;
    await expect(authority.issueX509Svid({ path: '/w' })).rejects.toThrow('The clock a test X.509-SVID is dated by gives no instant: got NaN');
  });

  it('issues what SPIRE issues: every key usage critical, every leaf with basic constraints, an intermediate of its trust domain', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await authority.issueX509Svid({ path: '/w', viaIntermediate: true });
    const [leaf, intermediate] = chain.map(parseCertificate);
    const root = parseCertificate(authority.root);
    for (const certificate of [leaf, intermediate, root]) expect(certificate && criticalOf(certificate, TEST_OID.keyUsage)).toBe(true);
    expect(leaf?.basicConstraints).toEqual({ ca: false });
    expect(intermediate?.uris).toEqual(['spiffe://prod.example']);
    expect(leaf?.keyAlgorithm.oid).toBe('1.2.840.10045.2.1');
  });

  it('writes a leaf as each override says', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const issued = async (leaf: TestLeafOverrides): Promise<ParsedCertificate> =>
      parseCertificate((await authority.issueX509Svid({ path: '/w', leaf })).chain[0] ?? new Uint8Array(0));
    expect(criticalOf(await issued({ keyUsageCritical: false }), TEST_OID.keyUsage)).toBe(false);
    expect(criticalOf(await issued({ ca: null }), TEST_OID.basicConstraints)).toBeUndefined();
    expect((await issued({ ca: null })).basicConstraints).toBeUndefined();
    const rsa = await issued({ keyAlgorithm: 'RSA' });
    expect(rsa.keyAlgorithm.oid).toBe('1.2.840.113549.1.1.1');
    const spki = new Uint8Array(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey.export({ type: 'spki', format: 'der' }));
    expect((await issued({ spki })).spki).toEqual(spki);
  });

  it('gives its intermediate the URI SANs and key usage it is told to', async () => {
    const intermediateOf = async (intermediate: TestIntermediateOverrides): Promise<ParsedCertificate> => {
      const authority = await createTestX509Authority('prod.example', { now: () => T0, intermediate });
      return parseCertificate((await authority.issueX509Svid({ path: '/w', viaIntermediate: true })).chain[1] ?? new Uint8Array(0));
    };
    expect((await intermediateOf({ uris: ['spiffe://staging.example'] })).uris).toEqual(['spiffe://staging.example']);
    const upstream = await intermediateOf({ uris: [] });
    expect(upstream.uris).toEqual([]);
    expect(upstream.extensions.some((extension) => extension.oid === TEST_OID.subjectAltName)).toBe(false);
    expect(criticalOf(await intermediateOf({ keyUsageCritical: false }), TEST_OID.keyUsage)).toBe(false);
  });
});
