/**
 * The certificate reader, held to what Node's own X.509 parser reads from the same bytes, and to
 * RFC 5280's refusals of certificates no CA issues.
 */
import { X509Certificate } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { DerError } from '../der.js';
import {
  TEST_OID,
  buildTestCertificate,
  createTestX509Authority,
  generateTestKey,
  signatureAlgorithmOf,
  testDer,
  testExtension,
  testName,
  type TestCertificateSpec,
  type TestExtension,
  type TestKey,
} from '../testing-x509.js';
import { isSelfIssued, parseCertificate } from '../x509-certificate.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const now = (): number => T0;

describe('a certificate SPIRE would issue', () => {
  it('reads what Node reads from a leaf', async () => {
    const authority = await createTestX509Authority('prod.example', { now });
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', leaf: { dnsNames: ['planner.internal'] } });
    const [der] = chain;
    if (der === undefined) throw new Error('no leaf');
    const leaf = parseCertificate(der);
    const node = new X509Certificate(der);
    expect(leaf.uris).toEqual(['spiffe://prod.example/ns/agents/sa/planner']);
    expect(node.subjectAltName).toBe('URI:spiffe://prod.example/ns/agents/sa/planner, DNS:planner.internal');
    expect(leaf.subjectAltNames).toBe(2);
    expect(leaf.notBefore).toBe(Date.parse(node.validFrom));
    expect(leaf.notAfter).toBe(Date.parse(node.validTo));
    expect([leaf.notBefore, leaf.notAfter]).toEqual([T0, T0 + 3_600_000]);
    expect(leaf.basicConstraints).toEqual({ ca: false });
    expect(node.ca).toBe(false);
    expect([...(leaf.keyUsage ?? [])]).toEqual(['digitalSignature', 'keyEncipherment', 'keyAgreement']);
    expect(leaf.extKeyUsage).toEqual(node.keyUsage);
    expect(Buffer.from(leaf.serial).toString('hex').toUpperCase().replace(/^0+/, '')).toBe(node.serialNumber.replace(/^0+/, ''));
    expect(sameAs(leaf.issuer, parseCertificate(authority.root).subject)).toBe(true);
    expect(leaf.keyCurve).toBe('1.2.840.10045.3.1.7');
    expect(node.checkIssued(new X509Certificate(authority.root))).toBe(true);
    expect(node.verify(new X509Certificate(authority.root).publicKey)).toBe(true);
    expect(isSelfIssued(leaf)).toBe(false);
  });

  it('reads what Node reads from a root, its path length and its URI name constraints', async () => {
    const authority = await createTestX509Authority('prod.example', { now, pathLen: 1, permittedUris: ['prod.example', '.prod.example'], excludedUris: ['bad.prod.example'] });
    const root = parseCertificate(authority.root);
    const node = new X509Certificate(authority.root);
    expect(node.ca).toBe(true);
    expect(root.basicConstraints).toEqual({ ca: true, pathLen: 1 });
    expect([...(root.keyUsage ?? [])]).toEqual(['keyCertSign', 'cRLSign']);
    expect(root.uris).toEqual(['spiffe://prod.example']);
    expect(node.subjectAltName).toBe('URI:spiffe://prod.example');
    expect(root.nameConstraints).toEqual({ permitted: ['prod.example', '.prod.example'], excluded: ['bad.prod.example'], other: false });
    expect(isSelfIssued(root)).toBe(true);
    expect(root.extensions.filter((extension) => extension.critical).map((extension) => extension.oid).sort()).toEqual(
      [TEST_OID.basicConstraints, TEST_OID.keyUsage, TEST_OID.nameConstraints].sort(),
    );
  });

  it.each(['P-384', 'P-521', 'RSA', 'Ed25519'] as const)('reads a root whose key is %s, as Node does', async (keyAlgorithm) => {
    const authority = await createTestX509Authority('prod.example', { now, keyAlgorithm });
    const root = parseCertificate(authority.root);
    const node = new X509Certificate(authority.root);
    expect(node.verify(node.publicKey)).toBe(true);
    expect(sameAs(root.spki, new Uint8Array(node.publicKey.export({ type: 'spki', format: 'der' })))).toBe(true);
  });
});

describe('a certificate no CA issues', () => {
  let key: TestKey;
  const spec = async (overrides: Partial<TestCertificateSpec> = {}): Promise<Uint8Array> => {
    key ??= await generateTestKey('P-256');
    return buildTestCertificate(
      {
        issuer: testName('ca'),
        subject: testName('leaf'),
        notBefore: T0,
        notAfter: T0 + 3_600_000,
        spki: key.spki,
        extensions: [testExtension.basicConstraints(false), testExtension.keyUsage(['digitalSignature'])],
        ...overrides,
      },
      key,
    );
  };
  const extensions = (...more: TestExtension[]): TestExtension[] => [testExtension.basicConstraints(false), ...more];
  const keyUsageValue = testDer.octetString(testExtension.keyUsage(['digitalSignature']).value);
  /** A subtrees field of tag `tag` with one URI subtree of `uri`: the field is the SEQUENCE OF GeneralSubtree, tagged in its place (RFC 5280 §4.2.1.10). */
  const uriSubtrees = (tag: number, uri: string): Uint8Array => testDer.element(tag, testDer.sequence(testDer.context(6, false, new TextEncoder().encode(uri))));

  it('is read when it is built as a CA builds one', async () => {
    expect(() => parseCertificate(new Uint8Array(0))).toThrow(DerError);
    expect(parseCertificate(await spec()).keyUsage).toEqual(new Set(['digitalSignature']));
  });

  it.each<[string, () => Promise<Partial<TestCertificateSpec>>]>([
    ['version 1', async () => ({ version: null })],
    ['version 2', async () => ({ version: 1 })],
    ['an issuer unique ID', async () => ({ issuerUniqueId: true })],
    ['a negative serial number', async () => ({ serial: Uint8Array.of(0xff, 0x01) })],
    ['a negative serial number whose first octet is its sign bit alone', async () => ({ serial: Uint8Array.of(0x80, 0x01) })],
    [
      'a signature algorithm of an OID and two parameters, signed and outside alike',
      async () => {
        const threeParts = testDer.sequence(testDer.oid('1.2.840.10045.4.3.2'), testDer.null(), testDer.null());
        return { tbsSignatureAlgorithm: threeParts, signatureAlgorithm: threeParts };
      },
    ],
    ['a signed algorithm that is not the one outside', async () => ({ tbsSignatureAlgorithm: testDer.sequence(testDer.oid('1.2.840.10045.4.3.3')) })],
    ['an extensions field with nothing in it', async () => ({ extensions: [] })],
    ['an extension twice', async () => ({ extensions: extensions(testExtension.keyUsage(['digitalSignature']), testExtension.keyUsage(['digitalSignature'])) })],
    ['a key usage with no bit set', async () => ({ extensions: extensions(testExtension.keyUsage([])) })],
    [
      'a key usage whose named bits end in a zero',
      async () => ({ extensions: extensions({ ...testExtension.keyUsage(['digitalSignature']), value: testDer.bitString(Uint8Array.of(0x80), 0) }) }),
    ],
    ['a critical flag written out as FALSE, its default', async () => ({ extensions: extensions({ ...testExtension.keyUsage(['digitalSignature']), critical: false }) })],
    ['a subject alternative name that names nothing', async () => ({ extensions: extensions(testExtension.subjectAltName([])) })],
    ['an extended key usage that lists nothing', async () => ({ extensions: extensions(testExtension.extKeyUsage([])) })],
    ['a URI that is not ASCII', async () => ({ extensions: extensions(testExtension.subjectAltName(['spiffe://prod.example/café'])) })],
    [
      'a general name of no defined type',
      async () => ({ extensions: extensions({ oid: TEST_OID.subjectAltName, value: testDer.sequence(testDer.context(9, false, Uint8Array.of(1))) }) }),
    ],
    ['name constraints that constrain nothing', async () => ({ extensions: extensions({ oid: TEST_OID.nameConstraints, critical: true, value: testDer.sequence() }) })],
    ['an extension value that is not DER', async () => ({ extensions: extensions({ oid: TEST_OID.extKeyUsage, value: Uint8Array.of(0x30, 0x81, 0x01, 0x05) }) })],
    [
      'an extension of an OID, a criticality and two values',
      async () => ({
        extensions: [
          testExtension.basicConstraints(false),
          testDer.sequence(testDer.oid(TEST_OID.keyUsage), testDer.boolean(true), keyUsageValue, keyUsageValue),
        ],
      }),
    ],
    ['an extension of an OID alone', async () => ({ extensions: [testExtension.basicConstraints(false), testDer.sequence(testDer.oid(TEST_OID.keyUsage))] })],
    ...(
      [
        ['excluded subtrees before permitted ones', [0xa1, 0xa0]],
        ['permitted subtrees twice', [0xa0, 0xa0]],
        ['excluded subtrees twice', [0xa1, 0xa1]],
        ['permitted subtrees and a field of no defined type', [0xa0, 0xa2]],
      ] as const
    ).map(([name, tags]): [string, () => Promise<Partial<TestCertificateSpec>>] => [
      `name constraints of ${name}`,
      async () => ({ extensions: extensions({ oid: TEST_OID.nameConstraints, critical: true, value: testDer.sequence(...tags.map((tag) => uriSubtrees(tag, 'prod.example'))) }) }),
    ]),
  ])('refuses %s', async (_name, overrides) => {
    const der = await spec(await overrides());
    expect(() => parseCertificate(der)).toThrow(DerError);
  });

  it('reads name constraints built as the cases it refuses are, in their one order', async () => {
    const value = testDer.sequence(uriSubtrees(0xa0, 'prod.example'), uriSubtrees(0xa1, 'bad.prod.example'));
    const der = await spec({ extensions: extensions({ oid: TEST_OID.nameConstraints, critical: true, value }) });
    expect(parseCertificate(der).nameConstraints).toEqual({ permitted: ['prod.example'], excluded: ['bad.prod.example'], other: false });
  });

  it('refuses bytes after the certificate, and a signature with unused bits', async () => {
    const der = await spec();
    expect(() => parseCertificate(Uint8Array.from([...der, 0]))).toThrow(DerError);
    const { tbs } = parseCertificate(der);
    expect(parseCertificate(testDer.sequence(tbs, signatureAlgorithmOf(key), testDer.bitString(Uint8Array.of(0x80), 0))).signature).toEqual(Uint8Array.of(0x80));
    expect(() => parseCertificate(testDer.sequence(tbs, signatureAlgorithmOf(key), testDer.bitString(Uint8Array.of(0x80), 7)))).toThrow(DerError);
  });

  it('reads a critical flag and a cA left out as FALSE, as DER leaves a default out', async () => {
    const der = await spec({ extensions: [{ oid: TEST_OID.basicConstraints, critical: true, value: testDer.sequence() }, { ...testExtension.keyUsage(['digitalSignature']), critical: undefined }] });
    const certificate = parseCertificate(der);
    expect(certificate.basicConstraints).toEqual({ ca: false });
    expect(certificate.extensions.map((extension) => extension.critical)).toEqual([true, false]);
    expect(new X509Certificate(der).ca).toBe(false);
  });

  it('reads a cA written out as FALSE as no CA, as BoringSSL reads it: an explicit FALSE can only restrict', async () => {
    const der = await spec({ extensions: [{ oid: TEST_OID.basicConstraints, critical: true, value: testDer.sequence(testDer.boolean(false)) }] });
    expect(parseCertificate(der).basicConstraints).toEqual({ ca: false });
    expect(new X509Certificate(der).ca).toBe(false);
  });

  it('marks name constraints of any type but a URI, or with a bound, as ones it does not apply', async () => {
    const dns = testDer.sequence(testDer.context(0, true, testDer.sequence(testDer.context(2, false, new TextEncoder().encode('example.org')))));
    const bounded = testDer.sequence(
      testDer.context(0, true, testDer.sequence(testDer.context(6, false, new TextEncoder().encode('example.org')), testDer.context(1, false, Uint8Array.of(1)))),
    );
    for (const value of [dns, bounded]) {
      const der = await spec({ extensions: extensions({ oid: TEST_OID.nameConstraints, critical: true, value }) });
      expect(parseCertificate(der).nameConstraints).toEqual({ permitted: [], excluded: [], other: true });
    }
  });
});

function sameAs(a: Uint8Array, b: Uint8Array): boolean {
  return Buffer.from(a).equals(Buffer.from(b));
}
