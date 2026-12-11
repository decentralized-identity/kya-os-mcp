/**
 * Paths no SPIRE server builds, made certificate by certificate: intermediates that may not sign,
 * constraints met and broken below the root, trust anchors a bundle should not hold, and a chain
 * made to cost the verifier as much as it can.
 */
import { generateKeyPairSync } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { JWK } from 'jose';
import { coded } from '../../../utils/refusal.js';
import type { TrustBundleSource } from '../../../utils/trust-bundle.js';
import {
  TEST_OID,
  buildTestCertificate,
  generateTestKey,
  testDer,
  testExtension,
  testName,
  type TestCertificateSpec,
  type TestExtension,
  type TestKey,
} from '../testing-x509.js';
import { MAX_DER_BYTES } from '../der.js';
import { MAX_PATH_STEPS } from '../x509-path.js';
import { verifyChain } from './helpers/x509.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-17T09:00:00Z');
const now = (): number => T0;
const DAY = 86_400_000;
const SIGNING: TestExtension[] = [testExtension.basicConstraints(true), testExtension.keyUsage(['keyCertSign', 'cRLSign'])];
/** id-kp-emailProtection (RFC 5280 §4.2.1.12): a usage that is not a TLS client's. */
const EMAIL_PROTECTION = '1.3.6.1.5.5.7.3.4';

interface Ca {
  key: TestKey;
  name: Uint8Array;
  der: Uint8Array;
}

/** A CA named `name`, signed by `issuer` (itself when none), with `extensions`. */
async function ca(name: string, issuer?: Ca, extensions: TestExtension[] = SIGNING, spec: Partial<TestCertificateSpec> = {}, key?: TestKey): Promise<Ca> {
  const own = key ?? (await generateTestKey('P-256'));
  const subject = testName(name);
  const der = await buildTestCertificate(
    { issuer: issuer?.name ?? subject, subject, notBefore: T0 - DAY, notAfter: T0 + DAY, spki: own.spki, extensions, ...spec },
    issuer?.key ?? own,
  );
  return { key: own, name: subject, der };
}

async function leafUnder(issuer: Ca, spec: Partial<TestCertificateSpec> = {}): Promise<Uint8Array> {
  const key = await generateTestKey('P-256');
  return buildTestCertificate(
    {
      issuer: issuer.name,
      subject: testName('leaf'),
      notBefore: T0 - DAY,
      notAfter: T0 + DAY,
      spki: key.spki,
      extensions: [testExtension.basicConstraints(false), testExtension.keyUsage(['digitalSignature']), testExtension.subjectAltName(['spiffe://prod.example/w'])],
      ...spec,
    },
    issuer.key,
  );
}

const bundleOf =
  (...anchors: Ca[]): TrustBundleSource =>
  (trustDomain) =>
    trustDomain === 'prod.example' ? anchors.map((anchor): JWK => ({ use: 'x509-svid', x5c: [Buffer.from(anchor.der).toString('base64')] })) : undefined;

const refused = (reason: string, code: Parameters<typeof coded>[0]): object => ({ ok: false, reason, ...coded(code) });

afterEach(() => {
  vi.restoreAllMocks();
});

describe('an intermediate', () => {
  it('signs only when it is a CA with keyCertSign', async () => {
    const root = await ca('root');
    for (const extensions of [
      [testExtension.basicConstraints(false), testExtension.keyUsage(['keyCertSign'])],
      [testExtension.keyUsage(['keyCertSign'])],
      [testExtension.basicConstraints(true), testExtension.keyUsage(['digitalSignature'])],
      [testExtension.basicConstraints(true)],
    ]) {
      const issuing = await ca('issuing', root, extensions);
      expect(await verifyChain([await leafUnder(issuing), issuing.der], { bundles: bundleOf(root), now })).toEqual(UNVOUCHED);
      expect(lastToldCause()).toBe('its chain names no authority of its bundle as an issuer');
    }
  });

  it('that may not sign does not hide one beside it that may', async () => {
    const root = await ca('root');
    const good = await ca('issuing', root);
    const bad = await ca('issuing', root, [testExtension.basicConstraints(false), testExtension.keyUsage(['keyCertSign'])], {}, good.key);
    expect((await verifyChain([await leafUnder(good), bad.der, good.der], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it('holds to its own path length, and a self-issued one is not counted against the root', async () => {
    const root = await ca('root');
    const upper = await ca('upper', root, [testExtension.basicConstraints(true, 0), testExtension.keyUsage(['keyCertSign'])]);
    const lower = await ca('lower', upper);
    expect(await verifyChain([await leafUnder(lower), lower.der, upper.der], { bundles: bundleOf(root), now })).toEqual(refused('chain', 'workload_chain_invalid'));
    expect((await verifyChain([await leafUnder(upper), upper.der], { bundles: bundleOf(root), now })).ok).toBe(true);

    const strictRoot = await ca('root', undefined, [testExtension.basicConstraints(true, 0), testExtension.keyUsage(['keyCertSign'])]);
    const rollover = await ca('root', strictRoot);
    expect((await verifyChain([await leafUnder(rollover), rollover.der], { bundles: bundleOf(strictRoot), now })).ok).toBe(true);
  });

  it('with a SPIFFE ID of the leaf\'s trust domain beside one of another is refused: each it carries must name it', async () => {
    const root = await ca('root');
    const both = await ca('issuing', root, [...SIGNING, testExtension.subjectAltName(['spiffe://prod.example', 'spiffe://partner.example'])]);
    expect(await verifyChain([await leafUnder(both), both.der], { bundles: bundleOf(root), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    const own = await ca('issuing', root, [...SIGNING, testExtension.subjectAltName(['spiffe://prod.example'])]);
    expect((await verifyChain([await leafUnder(own), own.der], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it('that may not issue for the leaf is the cause told, before a trust anchor of its name whose key did not sign the leaf', async () => {
    const issuing = await ca('issuing');
    const both = await ca('issuing', issuing, [...SIGNING, testExtension.subjectAltName(['spiffe://prod.example', 'spiffe://partner.example'])]);
    // The anchor of the leaf's issuer name is tried first, and its key did not sign the leaf; the intermediate of that name may not issue.
    expect(await verifyChain([await leafUnder(both), both.der], { bundles: bundleOf(issuing), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
  });

  it('of another name than the one the certificate below states is never checked against it', async () => {
    const root = await ca('root');
    const issuing = await ca('issuing', root);
    const stranger = await ca('stranger', root, SIGNING, {}, issuing.key);
    const leaf = await leafUnder(issuing);
    const verified = vi.spyOn(crypto.subtle, 'verify');
    expect((await verifyChain([leaf, stranger.der, issuing.der], { bundles: bundleOf(root), now })).ok).toBe(true);
    // The leaf by the issuing CA, and the issuing CA by the root: the stranger, though it holds the issuing CA's key, is asked of nothing.
    expect(verified).toHaveBeenCalledTimes(2);
    // Without the CA the leaf names, the one that holds its key under another name issued it nothing: names chain, as keys do.
    verified.mockClear();
    expect(await verifyChain([leaf, stranger.der], { bundles: bundleOf(root), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('its chain names no authority of its bundle as an issuer');
    expect(verified).not.toHaveBeenCalled();
  });

  it('holds the leaf to its URI name constraints', async () => {
    const root = await ca('root');
    const constrained = (uri: string): Promise<Ca> => ca('issuing', root, [...SIGNING, testExtension.nameConstraints([uri], [])]);
    const permits = await constrained('prod.example');
    expect((await verifyChain([await leafUnder(permits), permits.der], { bundles: bundleOf(root), now })).ok).toBe(true);
    const forbids = await constrained('partner.example');
    expect(await verifyChain([await leafUnder(forbids), forbids.der], { bundles: bundleOf(root), now })).toEqual(refused('chain', 'workload_chain_invalid'));
  });

  it.each<[string, string[], boolean]>([
    ['the second of two hosts it permits', ['partner.example', 'prod.example'], true],
    ['a domain that the host is longer than but does not end in', ['.partner'], false],
    ['a domain that is the host with a dot before it', ['.prod.example'], false],
  ])('holds the leaf within URI name constraints that permit %s: %s', async (_name, permitted, within) => {
    const root = await ca('root', undefined, [...SIGNING, testExtension.nameConstraints(permitted, [])]);
    const result = await verifyChain([await leafUnder(root)], { bundles: bundleOf(root), now });
    expect(result).toEqual(within ? expect.objectContaining({ ok: true }) : refused('chain', 'workload_chain_invalid'));
  });

  it.each<[string, string[]]>([
    ['a URI with no host, which no host constraint holds', ['urn:example:ca']],
    ['two URIs, one of them outside', ['https://prod.example/ca', 'https://partner.example/ca']],
    ['a host of the constraint\'s own spelling, its leading dot and all, which is no host with more labels', ['https://.prod.example/ca']],
  ])("holds every URI SAN of an intermediate to the root's name constraints: it is refused with %s", async (_name, uris) => {
    const root = await ca('root', undefined, [...SIGNING, testExtension.nameConstraints(['prod.example', '.prod.example'], [])]);
    const issuing = await ca('issuing', root, [...SIGNING, testExtension.subjectAltName(uris)]);
    expect(await verifyChain([await leafUnder(issuing), issuing.der], { bundles: bundleOf(root), now })).toEqual(refused('chain', 'workload_chain_invalid'));
    const within = await ca('issuing', root, [...SIGNING, testExtension.subjectAltName(['https://ca.prod.example/', 'https://prod.example/ca'])]);
    expect((await verifyChain([await leafUnder(within), within.der], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it("holds its own URI SAN to the root's name constraints, unless it is self-issued", async () => {
    const root = await ca('root', undefined, [...SIGNING, testExtension.nameConstraints(['prod.example'], [])]);
    // A URI that is no SPIFFE ID, as an upstream CA may hold: a SPIFFE ID of another trust domain is refused whatever the constraints.
    const naming = (name: string): Promise<Ca> => ca(name, root, [...SIGNING, testExtension.subjectAltName(['https://partner.example/ca'])]);
    const issuing = await naming('issuing');
    expect(await verifyChain([await leafUnder(issuing), issuing.der], { bundles: bundleOf(root), now })).toEqual(refused('chain', 'workload_chain_invalid'));
    const rollover = await naming('root');
    expect((await verifyChain([await leafUnder(rollover), rollover.der], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it.each<[string, string[], boolean]>([
    ['client authentication beside another', [TEST_OID.serverAuth, TEST_OID.clientAuth], true],
    ['any usage', [TEST_OID.anyExtendedKeyUsage], true],
    ['server authentication alone', [TEST_OID.serverAuth], false],
    ['email protection alone', [EMAIL_PROTECTION], false],
  ])('that states extended key usages issues for a TLS client only when they allow one: %s', async (_name, usages, issues) => {
    const root = await ca('root');
    const issuing = await ca('issuing', root, [...SIGNING, testExtension.extKeyUsage(usages)]);
    const result = await verifyChain([await leafUnder(issuing), issuing.der], { bundles: bundleOf(root), now });
    if (issues) {
      expect(result.ok).toBe(true);
      return;
    }
    expect(result).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
  });

  it('limited to another usage does not hide one of its name and key that is not', async () => {
    const root = await ca('root');
    const open = await ca('issuing', root);
    const limited = await ca('issuing', root, [...SIGNING, testExtension.extKeyUsage([EMAIL_PROTECTION])], {}, open.key);
    expect((await verifyChain([await leafUnder(open), limited.der, open.der], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it('is refused with a critical extension no verifier knows, or out of its validity', async () => {
    const root = await ca('root');
    const unknown = await ca('issuing', root, [...SIGNING, { oid: '1.3.6.1.4.1.55555.1.2', critical: true, value: testDer.null() }]);
    expect(await verifyChain([await leafUnder(unknown), unknown.der], { bundles: bundleOf(root), now })).toEqual(refused('chain', 'workload_chain_invalid'));
    const stale = await ca('issuing', root, SIGNING, { notBefore: T0 - 2 * DAY, notAfter: T0 - DAY });
    expect(await verifyChain([await leafUnder(stale), stale.der], { bundles: bundleOf(root), now })).toEqual(refused('expired', 'workload_expired'));
  });
});

describe('a trust anchor', () => {
  it('is a CA, with keyCertSign when it states a key usage', async () => {
    const bare = await ca('root', undefined, [testExtension.basicConstraints(true)]);
    expect((await verifyChain([await leafUnder(bare)], { bundles: bundleOf(bare), now })).ok).toBe(true);
    for (const extensions of [[testExtension.basicConstraints(true), testExtension.keyUsage(['digitalSignature'])], [testExtension.keyUsage(['keyCertSign'])]]) {
      const root = await ca('root', undefined, extensions);
      expect(await verifyChain([await leafUnder(root)], { bundles: bundleOf(root), now })).toEqual(refused('trust-domain', 'key_not_authorized'));
    }
  });

  it('that states extended key usages without client authentication issues no X.509-SVID', async () => {
    const limited = await ca('root', undefined, [...SIGNING, testExtension.extKeyUsage([TEST_OID.serverAuth])]);
    expect(await verifyChain([await leafUnder(limited)], { bundles: bundleOf(limited), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
    const open = await ca('root', undefined, [...SIGNING, testExtension.extKeyUsage([TEST_OID.serverAuth, TEST_OID.clientAuth])]);
    expect((await verifyChain([await leafUnder(open)], { bundles: bundleOf(open), now })).ok).toBe(true);
  });

  it('with name constraints of a type the verifier does not apply refuses every path through it', async () => {
    const dns = { oid: TEST_OID.nameConstraints, critical: true, value: testDer.sequence(testDer.context(0, true, testDer.sequence(testDer.context(2, false, new TextEncoder().encode('prod.example'))))) };
    const root = await ca('root', undefined, [...SIGNING, dns]);
    expect(await verifyChain([await leafUnder(root)], { bundles: bundleOf(root), now })).toEqual(refused('chain', 'workload_chain_invalid'));
  });

  it('may carry a SPIFFE ID of another trust domain, as the bundle\'s owner chose to hold it', async () => {
    const root = await ca('root', undefined, [...SIGNING, testExtension.subjectAltName(['spiffe://upstream.example'])]);
    expect((await verifyChain([await leafUnder(root)], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it(`is taken when it is ${MAX_DER_BYTES} bytes, the most a certificate may be, and its x5c as long as that writes`, async () => {
    // An Ed25519 signature is always 64 bytes, so a certificate's size is set by its padding alone.
    const key = await generateTestKey('Ed25519');
    const padded = (octets: number): Promise<Ca> => ca('root', undefined, [...SIGNING, { oid: '1.3.6.1.4.1.55555.1.3', value: new Uint8Array(octets) }], {}, key);
    const first = await padded(15_000);
    const root = await padded(15_000 + MAX_DER_BYTES - first.der.length);
    expect(root.der.length).toBe(MAX_DER_BYTES);
    expect(Buffer.from(root.der).toString('base64')).toHaveLength(Math.ceil(MAX_DER_BYTES / 3) * 4);
    expect((await verifyChain([await leafUnder(root)], { bundles: bundleOf(root), now })).ok).toBe(true);
  });

  it('presented in the chain is the anchor, never an intermediate too: it costs no check of its own', async () => {
    const root = await ca('root');
    const other = await ca('other');
    const issuing = await ca('issuing', root);
    // An expired leaf refuses the path through the anchor, so the search goes on to every intermediate it holds.
    const leaf = await leafUnder(issuing, { notBefore: T0 - 2 * DAY, notAfter: T0 - DAY });
    const checksFor = async (chain: Uint8Array[]): Promise<number> => {
      const verified = vi.spyOn(crypto.subtle, 'verify');
      expect(await verifyChain(chain, { bundles: bundleOf(other, root), now })).toEqual(refused('expired', 'workload_expired'));
      const count = verified.mock.calls.length;
      verified.mockRestore();
      return count;
    };
    expect(await checksFor([leaf, issuing.der, root.der])).toBe(await checksFor([leaf, issuing.der]));
  });

  it('presented three times is one intermediate, checked once against each key', async () => {
    const root = await ca('root');
    const issuing = await ca('issuing', root);
    const stale = await ca('root');
    const leaf = await leafUnder(issuing);
    const verified = vi.spyOn(crypto.subtle, 'verify');
    expect(await verifyChain([leaf, issuing.der, issuing.der, issuing.der], { bundles: bundleOf(stale), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no issuer its chain names verifies a signature of it');
    // The leaf by the issuing CA, and the issuing CA by the one anchor of its issuer's name, which did not sign it.
    expect(verified).toHaveBeenCalledTimes(2);
  });

  it('that has expired does not hide a current one of the same name', async () => {
    const key = await generateTestKey('P-256');
    const stale = await ca('root', undefined, SIGNING, { notBefore: T0 - 3 * DAY, notAfter: T0 - 2 * DAY }, key);
    const current = await ca('root', undefined, SIGNING, {}, key);
    const leaf = await leafUnder(current);
    expect((await verifyChain([leaf], { bundles: bundleOf(stale, current), now })).ok).toBe(true);
    expect(await verifyChain([leaf], { bundles: bundleOf(stale), now })).toEqual(refused('expired', 'workload_expired'));
  });
});

describe('a chain made to cost the verifier', () => {
  it('signed with an algorithm it does not take is refused for the algorithm', async () => {
    const root = await ca('root');
    const pss = testDer.sequence(testDer.oid(TEST_OID.rsaPss));
    const leaf = await leafUnder(root, { tbsSignatureAlgorithm: pss, signatureAlgorithm: pss });
    expect(await verifyChain([leaf], { bundles: bundleOf(root), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signature of its chain is by an algorithm or a key the verifier does not take');
  });

  it('of eight CAs that all sign one another checks each certificate against each key once at most', async () => {
    const root = await ca('loop');
    const key = await generateTestKey('P-256');
    const loop = await Promise.all(Array.from({ length: 7 }, () => ca('loop', { key, name: testName('loop'), der: new Uint8Array(0) }, SIGNING, {}, key)));
    const leaf = await leafUnder({ key, name: testName('loop'), der: new Uint8Array(0) });
    const verified = vi.spyOn(crypto.subtle, 'verify');
    const result = await verifyChain([leaf, ...loop.map((link) => link.der)], { bundles: bundleOf(root), now });
    expect(result).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no issuer its chain names verifies a signature of it');
    // Eight certificates and two keys, the root's and the loop's: counted, not timed, so the machine's load says nothing.
    expect(verified.mock.calls.length).toBeLessThanOrEqual(16);
  });

  describe(`tries ${MAX_PATH_STEPS} issuers at most`, () => {
    /** `count` trust anchors of one name, each with its own key, and a leaf the last of them signed. */
    const anchorsOfOneName = async (count: number): Promise<{ anchors: Ca[]; leaf: Uint8Array }> => {
      const anchors = await Promise.all(Array.from({ length: count }, () => ca('root')));
      return { anchors, leaf: await leafUnder(anchors[count - 1] as Ca) };
    };

    it('and finds a path through the last it may try', async () => {
      const { anchors, leaf } = await anchorsOfOneName(MAX_PATH_STEPS);
      const verified = vi.spyOn(crypto.subtle, 'verify');
      expect((await verifyChain([leaf], { bundles: bundleOf(...anchors), now })).ok).toBe(true);
      expect(verified).toHaveBeenCalledTimes(MAX_PATH_STEPS);
    });

    it('and finds none through one past them, which it never checks', async () => {
      const { anchors, leaf } = await anchorsOfOneName(MAX_PATH_STEPS + 1);
      const verified = vi.spyOn(crypto.subtle, 'verify');
      expect(await verifyChain([leaf], { bundles: bundleOf(...anchors), now })).toEqual(UNVOUCHED);
      expect(lastToldCause()).toBe('no issuer its chain names verifies a signature of it');
      expect(verified).toHaveBeenCalledTimes(MAX_PATH_STEPS);
    });
  });

  it('of seven CAs of two alternating names and one key checks each certificate against that key once', async () => {
    const root = await ca('root');
    const key = await generateTestKey('P-256');
    const [a, b] = [testName('peer CA A'), testName('peer CA B')];
    const links = await Promise.all(
      Array.from({ length: 7 }, (_, index) => ca(index % 2 === 0 ? 'peer CA A' : 'peer CA B', { key, name: index % 2 === 0 ? b : a, der: new Uint8Array(0) }, SIGNING, {}, key)),
    );
    const leaf = await leafUnder({ key, name: a, der: new Uint8Array(0) });
    const verified = vi.spyOn(crypto.subtle, 'verify');
    expect(await verifyChain([leaf, ...links.map((link) => link.der)], { bundles: bundleOf(root), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('its chain names no authority of its bundle as an issuer');
    // The leaf and each CA, checked against the one name and key above it: eight, where a check per path explored took all 64.
    expect(verified).toHaveBeenCalledTimes(8);
  });

  it('whose CAs hold an RSA key with an exponent of five octets is refused for the algorithm, with no signature checked', async () => {
    const root = await ca('root');
    const signer = await generateTestKey('P-256');
    const modulus = new Uint8Array(Buffer.from(generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }).n ?? '', 'base64url'));
    const rsaKey = testDer.sequence(testDer.integer(modulus), testDer.element(0x02, Uint8Array.of(0x01, 0x00, 0x00, 0x00, 0x01)));
    const spki = testDer.sequence(testDer.sequence(testDer.oid('1.2.840.113549.1.1.1'), testDer.null()), testDer.bitString(rsaKey));
    // Only the CAs' key is read before the verifier refuses it, so a P-256 key signs in its place, under the RSA algorithm's name.
    const crafted: TestKey = { ...signer, spki };
    const rsa = testDer.sequence(testDer.oid('1.2.840.113549.1.1.11'), testDer.null());
    const asRsa = { tbsSignatureAlgorithm: rsa, signatureAlgorithm: rsa };
    const issuer = { key: signer, name: testName('peer CA'), der: new Uint8Array(0) };
    const links = await Promise.all(Array.from({ length: 7 }, () => ca('peer CA', issuer, SIGNING, asRsa, crafted)));
    const leaf = await leafUnder(issuer, asRsa);
    const verified = vi.spyOn(crypto.subtle, 'verify');
    expect(await verifyChain([leaf, ...links.map((link) => link.der)], { bundles: bundleOf(root), now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signature of its chain is by an algorithm or a key the verifier does not take');
    expect(verified).not.toHaveBeenCalled();
  });
});
