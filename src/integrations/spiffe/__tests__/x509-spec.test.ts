/**
 * What the X509-SVID specification has a verifier refuse beyond RFC 5280's path validation: a key
 * usage that is not critical (§4.3), a leaf with no basic constraints (§4.1, §5.2), a signing
 * certificate whose SPIFFE ID has a path (§3.2), a path through an intermediate of another trust
 * domain than the leaf's (§3.2), and a leaf whose key the verifier would not take from a signer.
 * What SPIRE issues passes each.
 */
import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import type { JWK } from 'jose';
import { coded } from '../../../utils/refusal.js';
import {
  buildTestCertificate,
  createTestX509Authority,
  generateTestKey,
  testDer,
  testExtension,
  testName,
  testX509Bundles,
  type TestExtension,
  type TestKey,
  type TestX509AuthorityOptions,
  type TestX509KeyAlgorithm,
} from '../testing-x509.js';
import type { X509SvidResult } from '../x509-svid.js';
import { verifyChain } from './helpers/x509.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-17T09:00:00Z');
const now = (): number => T0;
const DAY = 86_400_000;
const SIGNING: TestExtension[] = [testExtension.basicConstraints(true), testExtension.keyUsage(['keyCertSign', 'cRLSign'])];
const RSA_ENCRYPTION = '1.2.840.113549.1.1.1';

const refused = (reason: string, code: Parameters<typeof coded>[0]): object => ({ ok: false, reason, ...coded(code) });
/** `extension` with its criticality left out, as DER writes one that is not critical. */
const notCritical = ({ oid, value }: TestExtension): TestExtension => ({ oid, value });

interface Ca {
  key: TestKey;
  name: Uint8Array;
  der: Uint8Array;
}

/** A CA named `name` with `extensions`, signed by `issuer`, or by itself when none. */
async function ca(name: string, extensions: TestExtension[], issuer?: Ca): Promise<Ca> {
  const key = await generateTestKey('P-256');
  const subject = testName(name);
  const der = await buildTestCertificate(
    { issuer: issuer?.name ?? subject, subject, notBefore: T0 - DAY, notAfter: T0 + DAY, spki: key.spki, extensions },
    issuer?.key ?? key,
  );
  return { key, name: subject, der };
}

/** A leaf for `uri` as SPIRE writes one, signed by `issuer`. */
async function leafUnder(issuer: Ca, uri = 'spiffe://prod.example/w'): Promise<Uint8Array> {
  const key = await generateTestKey('P-256');
  return buildTestCertificate(
    {
      issuer: issuer.name,
      subject: testName('leaf'),
      notBefore: T0 - DAY,
      notAfter: T0 + DAY,
      spki: key.spki,
      extensions: [testExtension.basicConstraints(false), testExtension.keyUsage(['digitalSignature']), testExtension.subjectAltName([uri])],
    },
    issuer.key,
  );
}

/** A bundle source that answers for each of `trustDomains` with `anchor` alone. */
const bundleOf =
  (anchor: Ca, ...trustDomains: string[]) =>
  (trustDomain: string): JWK[] | undefined =>
    trustDomains.includes(trustDomain) ? [{ use: 'x509-svid', x5c: [Buffer.from(anchor.der).toString('base64')] }] : undefined;

/** An X.509-SVID issued through an intermediate written as `intermediate` says, verified against its authority. */
async function throughIntermediate(intermediate: TestX509AuthorityOptions['intermediate']): Promise<X509SvidResult> {
  const authority = await createTestX509Authority('prod.example', { now, intermediate });
  return verifyChain((await authority.issueX509Svid({ path: '/w', viaIntermediate: true })).chain, { bundles: testX509Bundles(authority), now });
}

/** An RSA SubjectPublicKeyInfo of a real 2,048-bit modulus and `exponent`, written as given. */
function rsaKeyWithExponent(exponent: number[]): Uint8Array {
  const modulus = Buffer.from(generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }).n ?? '', 'base64url');
  const key = testDer.sequence(testDer.integer(new Uint8Array(modulus)), testDer.element(0x02, Uint8Array.from(exponent)));
  return testDer.sequence(testDer.sequence(testDer.oid(RSA_ENCRYPTION), testDer.null()), testDer.bitString(key));
}

describe('a leaf', () => {
  it('whose key usage is not critical is refused (§4.3)', async () => {
    const authority = await createTestX509Authority('prod.example', { now });
    const options = { bundles: testX509Bundles(authority), now };
    expect(await verifyChain((await authority.issueX509Svid({ path: '/w', leaf: { keyUsageCritical: false } })).chain, options)).toEqual(
      refused('leaf', 'workload_malformed'),
    );
    expect((await verifyChain((await authority.issueX509Svid({ path: '/w' })).chain, options)).ok).toBe(true);
  });

  it('with no basic constraints is refused, as one that does not say it is no CA (§4.1, §5.2)', async () => {
    const authority = await createTestX509Authority('prod.example', { now });
    const { chain } = await authority.issueX509Svid({ path: '/w', leaf: { ca: null } });
    expect(await verifyChain(chain, { bundles: testX509Bundles(authority), now })).toEqual(refused('leaf', 'workload_malformed'));
  });

  it('is refused with a key the verifier would not take from a signer, and taken with each key it would', async () => {
    const authority = await createTestX509Authority('prod.example', { now });
    const options = { bundles: testX509Bundles(authority), now };
    for (const keyAlgorithm of ['P-256', 'P-384', 'P-521', 'RSA', 'Ed25519'] satisfies TestX509KeyAlgorithm[]) {
      expect((await verifyChain((await authority.issueX509Svid({ path: '/w', leaf: { keyAlgorithm } })).chain, options)).ok).toBe(true);
    }
    const smallOrder = testDer.sequence(testDer.sequence(testDer.oid('1.3.101.112')), testDer.bitString(Uint8Array.from([0x01, ...new Array<number>(31).fill(0)])));
    for (const spki of [
      new Uint8Array(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey.export({ type: 'spki', format: 'der' })),
      new Uint8Array(generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'spki', format: 'der' })),
      rsaKeyWithExponent([0x01, 0x00, 0x00, 0x00, 0x01]),
      rsaKeyWithExponent([0x01, 0x00, 0x00]),
      smallOrder,
    ]) {
      expect(await verifyChain((await authority.issueX509Svid({ path: '/w', leaf: { spki } })).chain, options)).toEqual(refused('leaf', 'workload_malformed'));
    }
  });
});

describe('a signing certificate', () => {
  it('with a SPIFFE ID and a key usage that is absent or not critical is refused, the trust anchor included (§4.3)', async () => {
    expect(await throughIntermediate({ keyUsageCritical: false })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    const keyUsage = testExtension.keyUsage(['keyCertSign', 'cRLSign']);
    const named = [testExtension.basicConstraints(true), testExtension.subjectAltName(['spiffe://prod.example'])];
    for (const extensions of [[...named, notCritical(keyUsage)], named]) {
      const root = await ca('root', extensions);
      expect(await verifyChain([await leafUnder(root)], { bundles: bundleOf(root, 'prod.example'), now })).toEqual(UNVOUCHED);
      expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    }
    // An upstream CA, with no SPIFFE ID, is no SVID, and is not held to it.
    expect((await throughIntermediate({ uris: [], keyUsageCritical: false })).ok).toBe(true);
    const upstream = await ca('root', [testExtension.basicConstraints(true), notCritical(keyUsage)]);
    expect((await verifyChain([await leafUnder(upstream)], { bundles: bundleOf(upstream, 'prod.example'), now })).ok).toBe(true);
  });

  it('whose SPIFFE ID has a path is refused, the trust anchor included (§3.2)', async () => {
    expect(await throughIntermediate({ uris: ['spiffe://prod.example/ca'] })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    const root = await ca('root', [...SIGNING, testExtension.subjectAltName(['spiffe://prod.example/root'])]);
    expect(await verifyChain([await leafUnder(root)], { bundles: bundleOf(root, 'prod.example'), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
  });
});

describe('a path through an upstream root two trust domains share', () => {
  it('is refused through an intermediate that names another trust domain than the leaf (§3.2)', async () => {
    // One upstream root without a SPIFFE ID, in both bundles, as two SPIRE servers with one UpstreamAuthority publish it.
    const root = await ca('upstream root', SIGNING);
    const bundles = bundleOf(root, 'prod.example', 'staging.example');
    const staging = await ca('staging.example SPIRE CA', [...SIGNING, testExtension.subjectAltName(['spiffe://staging.example'])], root);
    expect(await verifyChain([await leafUnder(staging), staging.der], { bundles, now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    expect((await verifyChain([await leafUnder(staging, 'spiffe://staging.example/w'), staging.der], { bundles, now })).ok).toBe(true);
    // A SPIFFE ID that is not one in its only spelling names no trust domain the leaf's could be.
    const misspelled = await ca('staging.example SPIRE CA', [...SIGNING, testExtension.subjectAltName(['spiffe://Prod.Example'])], root);
    expect(await verifyChain([await leafUnder(misspelled), misspelled.der], { bundles, now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    expect(await throughIntermediate({ uris: ['spiffe://staging.example'] })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
  });

  it('passes through an intermediate of the leaf’s trust domain, or one with no SPIFFE ID, which only URI name constraints bind', async () => {
    const root = await ca('upstream root', SIGNING);
    const bundles = bundleOf(root, 'prod.example', 'staging.example');
    const prod = await ca('prod.example SPIRE CA', [...SIGNING, testExtension.subjectAltName(['spiffe://prod.example'])], root);
    expect((await verifyChain([await leafUnder(prod), prod.der], { bundles, now })).ok).toBe(true);
    const unnamed = await ca('staging.example SPIRE CA', SIGNING, root);
    expect((await verifyChain([await leafUnder(unnamed), unnamed.der], { bundles, now })).ok).toBe(true);
    const bound = await ca('staging.example SPIRE CA', [...SIGNING, testExtension.nameConstraints(['staging.example'], [])], root);
    expect(await verifyChain([await leafUnder(bound), bound.der], { bundles, now })).toEqual(refused('chain', 'workload_chain_invalid'));
    // And a staging leaf through prod's intermediate is refused, whichever way round.
    expect(await verifyChain([await leafUnder(prod, 'spiffe://staging.example/w'), prod.der], { bundles, now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
  });
});
