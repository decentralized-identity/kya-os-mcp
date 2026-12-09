/**
 * Certificate signatures checked with WebCrypto: the algorithms SPIRE and the CAs upstream of it
 * sign with, and nothing else.
 */
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DER_TAG, elementAtIndex, elementsOf, readElement, readInteger } from '../der.js';
import { TEST_OID, buildTestCertificate, createTestX509Authority, generateTestKey, testDer, testName } from '../testing-x509.js';
import { parseCertificate, type ParsedCertificate } from '../x509-certificate.js';
import { rawEcdsaSignature, verifyCertificateSignature, type CertificateKey } from '../x509-signature.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const now = (): number => T0;
const RSA_KEY = '1.2.840.113549.1.1.1';
const ECDSA_SHA256 = '1.2.840.10045.4.3.2';
const RSA_SHA256 = '1.2.840.113549.1.1.11';

describe('a certificate signature', () => {
  it.each(['P-256', 'P-384', 'P-521', 'RSA', 'Ed25519'] as const)('verifies under a %s issuer, and not once a signed byte changes', async (keyAlgorithm) => {
    const authority = await createTestX509Authority('prod.example', { now, keyAlgorithm });
    const root = parseCertificate(authority.root);
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    const leaf = parseCertificate(chain[0] ?? new Uint8Array(0));
    expect(await verifyCertificateSignature(root, root)).toBe('verified');
    expect(await verifyCertificateSignature(leaf, root)).toBe('verified');
    const tampered = Uint8Array.from(leaf.tbs);
    tampered[tampered.length - 1] = (tampered[tampered.length - 1] ?? 0) ^ 0x01;
    expect(await verifyCertificateSignature({ ...leaf, tbs: tampered }, root)).toBe('signature');
  });

  it('does not verify under a key that did not sign it, of the same type or another, and imports no key of another type', async () => {
    const one = await createTestX509Authority('prod.example', { now });
    const other = await createTestX509Authority('prod.example', { now });
    const rsa = await createTestX509Authority('prod.example', { now, keyAlgorithm: 'RSA' });
    const root = parseCertificate(one.root);
    expect(await verifyCertificateSignature(root, parseCertificate(other.root))).toBe('signature');
    const imported = vi.spyOn(crypto.subtle, 'importKey');
    expect(await verifyCertificateSignature(root, parseCertificate(rsa.root))).toBe('signature');
    expect(await verifyCertificateSignature(parseCertificate(rsa.root), root)).toBe('signature');
    expect(imported).not.toHaveBeenCalled();
  });

  it('imports the issuer key to verify with alone, never one that can be exported', async () => {
    const root = parseCertificate((await createTestX509Authority('prod.example', { now })).root);
    const imported = vi.spyOn(crypto.subtle, 'importKey');
    expect(await verifyCertificateSignature(root, root)).toBe('verified');
    expect(imported.mock.calls.map((call) => [call[0], call[3], call[4]])).toEqual([['spki', false, ['verify']]]);
  });

  it('refuses as algorithm an issuer key WebCrypto will not import: a P-256 point off the curve', async () => {
    const root = parseCertificate((await createTestX509Authority('prod.example', { now })).root);
    const spki = Uint8Array.from(root.spki);
    spki[spki.length - 1] = (spki[spki.length - 1] ?? 0) ^ 0x01;
    expect(await verifyCertificateSignature(root, { ...root, spki })).toBe('algorithm');
  });

  it.each<[string, string, Uint8Array | undefined]>([
    ['RSASSA-PSS', TEST_OID.rsaPss, undefined],
    ['SHA-1 with RSA', '1.2.840.113549.1.1.5', testDer.null()],
    ['ECDSA with SHA-1', '1.2.840.10045.4.1', undefined],
    ['ECDSA with SHA-256 and parameters', '1.2.840.10045.4.3.2', testDer.null()],
    ['Ed25519 with parameters', '1.3.101.112', testDer.null()],
    ['SHA-256 with RSA and parameters that are not NULL', '1.2.840.113549.1.1.11', testDer.integer(0)],
    ['SHA-256 with RSA and parameters of two octets that are not NULL', '1.2.840.113549.1.1.11', testDer.sequence()],
    ['SHA-256 with RSA and parameters of a NULL with contents', '1.2.840.113549.1.1.11', testDer.element(0x05, Uint8Array.of(0))],
  ])('refuses %s as an algorithm it does not take', async (_name, oid, parameters) => {
    const authority = await createTestX509Authority('prod.example', { now, keyAlgorithm: oid.startsWith('1.2.840.113549') ? 'RSA' : 'P-256' });
    const root = parseCertificate(authority.root);
    const signatureAlgorithm = { oid, ...(parameters === undefined ? {} : { parameters }) };
    expect(await verifyCertificateSignature({ ...root, signatureAlgorithm }, root)).toBe('algorithm');
  });

  it('reads an RSA signature algorithm written with no parameters', async () => {
    const authority = await createTestX509Authority('prod.example', { now, keyAlgorithm: 'RSA' });
    const root = parseCertificate(authority.root);
    const { parameters: _null, ...bare } = root.signatureAlgorithm;
    expect(await verifyCertificateSignature({ ...root, signatureAlgorithm: bare }, root)).toBe('verified');
  });

  it('refuses an issuer key of a type, curve or size it does not take', async () => {
    const authority = await createTestX509Authority('prod.example', { now });
    const root = parseCertificate(authority.root);
    const secp256k1 = generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey.export({ type: 'spki', format: 'der' });
    const rsa1024 = generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey.export({ type: 'spki', format: 'der' });
    const rsa = await createTestX509Authority('prod.example', { now, keyAlgorithm: 'RSA' });
    const rsaRoot = parseCertificate(rsa.root);
    for (const issuer of [await issuerWith(new Uint8Array(secp256k1)), await issuerWith(new Uint8Array(rsa1024))]) {
      expect(await verifyCertificateSignature(issuer.algorithm === 'rsa' ? rsaRoot : root, issuer.certificate)).toBe('algorithm');
    }
    expect(await verifyCertificateSignature(root, { ...root, keyAlgorithm: { oid: '1.2.840.10040.4.1' } })).toBe('algorithm');
    expect(await verifyCertificateSignature(rsaRoot, { ...rsaRoot, keyAlgorithm: { oid: rsaRoot.keyAlgorithm.oid } })).toBe('algorithm');
  });

  it('refuses an Ed25519 issuer key of small order, which would verify a forgery', async () => {
    const ed = await createTestX509Authority('prod.example', { now, keyAlgorithm: 'Ed25519' });
    const root = parseCertificate(ed.root);
    const identity = Uint8Array.from([0x01, ...new Array<number>(31).fill(0)]);
    const spki = Uint8Array.from([...root.spki.subarray(0, root.spki.length - 32), ...identity]);
    expect(await verifyCertificateSignature(root, { ...root, spki, publicKey: identity })).toBe('algorithm');
  });
});

describe('an issuer key', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  /** A modulus of `bits` bits, odd, as its INTEGER contents: a key no one holds the private half of, read and never used. */
  const modulusOf = (bits: number): Uint8Array => {
    const octets = Math.ceil(bits / 8);
    const value = Uint8Array.from(randomBytes(octets));
    value[0] = 1 << ((bits - 1) % 8) | ((value[0] ?? 0) & ((1 << ((bits - 1) % 8)) - 1));
    value[octets - 1] = (value[octets - 1] ?? 0) | 1;
    return (value[0] ?? 0) >= 0x80 ? Uint8Array.from([0, ...value]) : value;
  };
  const F4 = Uint8Array.of(0x01, 0x00, 0x01);
  /** An RSA key of `publicKey`, with `parameters` as given, `null` leaving them out. */
  const rsaKey = (publicKey: Uint8Array, parameters: Uint8Array | null = testDer.null()): CertificateKey => ({
    spki: testDer.sequence(testDer.sequence(testDer.oid(RSA_KEY), ...(parameters === null ? [] : [parameters])), testDer.bitString(publicKey)),
    keyAlgorithm: { oid: RSA_KEY, ...(parameters === null ? {} : { parameters }) },
    publicKey,
  });
  const rsaPublicKey = (...integers: Uint8Array[]): Uint8Array => testDer.sequence(...integers.map((octets) => testDer.element(0x02, octets)));

  // A signature made under ECDSA asks a key that is taken as RSA for no signature check: it is `signature`, the key's
  // type not the algorithm's. A key that is not taken is `algorithm`. So what the reader takes shows with no key held.
  const askedUnderEcdsa = async (key: CertificateKey): Promise<string> => {
    const imported = vi.spyOn(crypto.subtle, 'importKey');
    const check = await verifyCertificateSignature({ tbs: Uint8Array.of(0), signatureAlgorithm: { oid: ECDSA_SHA256 }, signature: Uint8Array.of(0) }, key);
    expect(imported).not.toHaveBeenCalled();
    return check;
  };

  it.each<[string, 'signature' | 'algorithm', () => CertificateKey]>([
    ['an RSA key of 2048 bits, the fewest', 'signature', () => rsaKey(rsaPublicKey(modulusOf(2048), F4))],
    ['an RSA key of 8192 bits, the most', 'signature', () => rsaKey(rsaPublicKey(modulusOf(8192), F4))],
    ['an RSA key of 2047 bits', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2047), F4))],
    ['an RSA key of 8193 bits', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(8193), F4))],
    ['an RSA key whose modulus is negative, its sign bit set with no zero before it', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2056).subarray(1), F4))],
    ['an RSA key whose exponent is negative', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2048), Uint8Array.of(0x81)))],
    ['an RSA key whose exponent is negative, its sign bit alone set, though read as unsigned it would be taken', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2048), Uint8Array.of(0x80, 0x01)))],
    [
      'an RSA key whose modulus is negative, its sign bit alone set in its first octet',
      'algorithm',
      () => rsaKey(rsaPublicKey(Uint8Array.from([0x80, ...modulusOf(2048).subarray(2)]), F4)),
    ],
    ['an RSA key of three integers', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2048), F4, F4))],
    ['an RSA key of one integer', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2048)))],
    ['an RSA key that is not DER', 'algorithm', () => rsaKey(Uint8Array.of(0x30, 0x80, 0x00, 0x00))],
    ['an RSA key with no parameters', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2048), F4), null)],
    ['an RSA key whose parameters are an empty SEQUENCE, of two octets as NULL is', 'algorithm', () => rsaKey(rsaPublicKey(modulusOf(2048), F4), testDer.sequence())],
  ])('%s is %s when asked of a signature made under ECDSA', async (_name, expected, key) => {
    expect(await askedUnderEcdsa(key())).toBe(expected);
  });

  it('of an EC curve it does not take is refused as algorithm, not taken as a key of another type', async () => {
    const root = parseCertificate((await createTestX509Authority('prod.example', { now, keyAlgorithm: 'RSA' })).root);
    const secp256k1 = (await issuerWith(new Uint8Array(generateKeyPairSync('ec', { namedCurve: 'secp256k1' }).publicKey.export({ type: 'spki', format: 'der' })))).certificate;
    expect(root.signatureAlgorithm.oid).toBe(RSA_SHA256);
    expect(await verifyCertificateSignature(root, secp256k1)).toBe('algorithm');
    expect(await verifyCertificateSignature(root, { ...secp256k1, keyCurve: undefined })).toBe('algorithm');
  });
});

describe('an RSA issuer key', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each<[string, number[]]>([
    ['an exponent of five octets', [0x01, 0x00, 0x00, 0x00, 0x01]],
    ['an exponent as long as its modulus', [0x7f, ...new Array<number>(254).fill(0xff), 0xfd]],
    ['an exponent of 2^32 - 1, four octets written in five for its sign', [0x00, 0xff, 0xff, 0xff, 0xff]],
    ['an exponent of 2^31 + 1', [0x00, 0x80, 0x00, 0x00, 0x01]],
    ['an exponent of 65539, the next odd one past 65537', [0x01, 0x00, 0x03]],
    ['an even exponent', [0x01, 0x00, 0x00]],
    ['an exponent of one', [0x01]],
  ])('with %s is refused as algorithm before it is imported or used (RFC 8017 §3.1)', async (_name, exponent) => {
    const rsa = parseCertificate((await createTestX509Authority('prod.example', { now, keyAlgorithm: 'RSA' })).root);
    const imported = vi.spyOn(crypto.subtle, 'importKey');
    const verified = vi.spyOn(crypto.subtle, 'verify');
    expect(await verifyCertificateSignature(rsa, withExponent(rsa, Uint8Array.from(exponent)))).toBe('algorithm');
    expect(imported).not.toHaveBeenCalled();
    expect(verified).not.toHaveBeenCalled();
  });

  it.each<[string, number[], string]>([
    ['three', [0x03], 'signature'],
    ['65535', [0x00, 0xff, 0xff], 'signature'],
    ['65537, which every CA writes, and the most taken', [0x01, 0x00, 0x01], 'verified'],
  ])('with an exponent of %s is taken, and checked against the signature', async (_name, exponent, check) => {
    const rsa = parseCertificate((await createTestX509Authority('prod.example', { now, keyAlgorithm: 'RSA' })).root);
    const verified = vi.spyOn(crypto.subtle, 'verify');
    // The modulus is the root's, whose exponent is 65537: under any other the key takes the signature and does not verify it.
    expect(await verifyCertificateSignature(rsa, withExponent(rsa, Uint8Array.from(exponent)))).toBe(check);
    expect(verified).toHaveBeenCalledTimes(1);
  });
});

describe('an ECDSA signature value', () => {
  const ecdsa = (...integers: Uint8Array[]): Uint8Array => testDer.sequence(...integers.map((octets) => testDer.element(0x02, octets)));

  it('is the two integers, each padded to the curve size', () => {
    expect([...(rawEcdsaSignature(ecdsa(Uint8Array.of(0x01), Uint8Array.of(0x00, 0x80)), 2) ?? [])]).toEqual([0x00, 0x01, 0x00, 0x80]);
  });

  it.each<[string, Uint8Array]>([
    ['not DER', Uint8Array.of(0x30, 0x80, 0x00, 0x00)],
    ['one integer', ecdsa(Uint8Array.of(1))],
    ['three integers', ecdsa(Uint8Array.of(1), Uint8Array.of(1), Uint8Array.of(1))],
    ['a zero', ecdsa(Uint8Array.of(0), Uint8Array.of(1))],
    ['a negative integer', ecdsa(Uint8Array.of(0xff), Uint8Array.of(1))],
    ['a negative integer of one octet, its sign bit alone set', ecdsa(Uint8Array.of(0x80), Uint8Array.of(1))],
    ['a second integer that is negative', ecdsa(Uint8Array.of(1), Uint8Array.of(0x80))],
    ['an integer longer than the curve', ecdsa(Uint8Array.of(1, 2, 3), Uint8Array.of(1))],
    ['an integer with a redundant zero', ecdsa(Uint8Array.of(0, 1), Uint8Array.of(1))],
  ])('is refused when it is %s', (_name, signature) => {
    expect(rawEcdsaSignature(signature, 2)).toBeUndefined();
  });
});

/** A CA certificate for `spki`, signed by a throwaway key: only its key is read. */
async function issuerWith(spki: Uint8Array): Promise<{ certificate: ParsedCertificate; algorithm: 'ec' | 'rsa' }> {
  const signer = await generateTestKey('P-256');
  const der = await buildTestCertificate({ issuer: testName('x'), subject: testName('x'), notBefore: T0, notAfter: T0 + 1000, spki }, signer);
  const certificate = parseCertificate(der);
  return { certificate, algorithm: certificate.keyAlgorithm.oid === '1.2.840.113549.1.1.1' ? 'rsa' : 'ec' };
}

/**
 * `rsa`'s key with its modulus and `exponent`, written as an INTEGER of exactly those octets: a key
 * no one need hold the private half of, since it is refused or fails before a signature is made.
 */
function withExponent(rsa: CertificateKey, exponent: Uint8Array): CertificateKey {
  const modulus = readInteger(elementAtIndex(elementsOf(readElement(rsa.publicKey), DER_TAG.sequence), 0));
  const publicKey = testDer.sequence(testDer.element(0x02, modulus), testDer.element(0x02, exponent));
  const spki = testDer.sequence(testDer.sequence(testDer.oid('1.2.840.113549.1.1.1'), testDer.null()), testDer.bitString(publicKey));
  return { ...rsa, spki, publicKey };
}
