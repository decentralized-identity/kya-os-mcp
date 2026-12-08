/**
 * A stand-in for the X.509 side of a SPIRE server: a {@link TestX509Authority} is a trust domain's
 * root CA, it issues X.509-SVIDs the way SPIRE does, directly or through an intermediate, and it
 * publishes the bundle entry that verifies them. A test, an example or a demo can then run a
 * whole mutual TLS admission in one process, against the real verifier.
 *
 * What it issues is what SPIRE issues: the root and the intermediate carry the trust domain's own
 * SPIFFE ID as their one URI SAN, every certificate marks its key usage critical (X509-SVID §4.3),
 * and every leaf states its basic constraints, `cA` FALSE (§4.1), with a P-256 key. Overrides write
 * what no SPIRE server does, for the refusals of a verifier.
 *
 * Certificates are written with a small DER writer and signed with WebCrypto, so this runs
 * wherever the verifier does. The keys are generated in memory and never leave it. Nothing here
 * is for production.
 *
 * The writer and the certificate builder are exported for this package's own tests, which build
 * certificates no CA should issue to show the verifier refuses them.
 */

import type { JWK } from 'jose';
import { bytesToBase64 } from '../../utils/base64.js';
import { functionOption } from '../../utils/function-option.js';
import { datingInstant } from '../../utils/instant.js';
import type { TrustBundleSource } from '../../utils/trust-bundle.js';
import { EXTENSION_OID, KEY_USAGE_BITS, type KeyUsageBit } from './x509-certificate.js';
export { testTlsPeer, type TestTlsPeerOptions } from './testing-tls-peer.js';

/** The key types a test authority may sign with. Its intermediate uses P-256, and so do its leaves unless told otherwise. */
export type TestX509KeyAlgorithm = 'P-256' | 'P-384' | 'P-521' | 'RSA' | 'Ed25519';

/** A trust domain's root CA, issuing X.509-SVIDs in process. */
export interface TestX509Authority {
  /** The trust domain name, e.g. `prod.example`. */
  readonly trustDomain: string;
  /** The self-signed root CA certificate, DER: subject CN the trust domain, URI SAN `spiffe://<trustDomain>`. */
  readonly root: Uint8Array;
  /**
   * The root's entry in the trust domain's bundle (SPIFFE Trust Domain and Bundle §4.2.1): its
   * public key, `use` `x509-svid`, and `x5c` holding the root certificate alone. No `kid`.
   */
  bundleEntry(): JWK;
  /**
   * Issue an X.509-SVID for the workload at `path`, signed by the root or by its intermediate.
   *
   * @throws {RangeError} when the clock throws or gives no instant: the SVID is dated by it.
   */
  issueX509Svid(input: TestX509SvidInput): Promise<TestX509Svid>;
}

/** What a workload asks its trust domain for. */
export interface TestX509SvidInput {
  /** The path of the SPIFFE ID, e.g. `/ns/agents/sa/planner`. */
  path: string;
  /** Lifetime in seconds (default 3600, SPIRE's default for X.509-SVIDs). */
  ttlSec?: number;
  /** Sign through the authority's intermediate CA, as a SPIRE server with an upstream does. */
  viaIntermediate?: boolean;
  /** What to write into the leaf in place of what SPIRE writes. */
  leaf?: TestLeafOverrides;
}

/** A leaf no SPIRE server would issue, for the refusals of a verifier. */
export interface TestLeafOverrides {
  /** URI SANs in place of the SPIFFE ID; an empty list writes none. */
  uris?: readonly string[];
  /** DNS SANs written beside the URIs. */
  dnsNames?: readonly string[];
  /** Write `cA` TRUE into the leaf's basic constraints; `null` leaves the extension out. */
  ca?: boolean | null;
  /** Key usage bits in place of SPIRE's; `null` leaves the extension out. */
  keyUsage?: readonly KeyUsageBit[] | null;
  /** Mark the key usage extension critical (default `true`, as X509-SVID §4.3 has every SVID do). */
  keyUsageCritical?: boolean;
  /** The leaf's key type (default `P-256`, SPIRE's default). */
  keyAlgorithm?: TestX509KeyAlgorithm;
  /**
   * A SubjectPublicKeyInfo, DER, written in place of the leaf key's: a key no verifier should take.
   * The SVID's private key is then not the leaf's.
   */
  spki?: Uint8Array;
  /** Extended key usage OIDs in place of server and client auth; `null` leaves the extension out. */
  extKeyUsage?: readonly string[] | null;
  /** Add a critical extension no verifier knows. */
  unknownCriticalExtension?: boolean;
  /** `notBefore`, epoch milliseconds, written to the second. */
  notBefore?: number;
  /** `notAfter`, epoch milliseconds, written to the second. */
  notAfter?: number;
}

/** An X.509-SVID: its chain, leaf first and root left out as SPIRE hands it over, and the leaf's key. */
export interface TestX509Svid {
  chain: Uint8Array[];
  privateKey: CryptoKey;
}

/** An intermediate no SPIRE server would be given, for the refusals of a verifier. */
export interface TestIntermediateOverrides {
  /** URI SANs in place of `spiffe://<trustDomain>`; an empty list writes none, as an upstream CA's intermediate may have. */
  uris?: readonly string[];
  /** Mark the key usage extension critical (default `true`, as X509-SVID §4.3 has every SVID do). */
  keyUsageCritical?: boolean;
}

/** Options for {@link createTestX509Authority}. */
export interface TestX509AuthorityOptions {
  /** Clock in epoch milliseconds (default `Date.now`). */
  now?: () => number;
  /** The root's key type (default `P-256`). */
  keyAlgorithm?: TestX509KeyAlgorithm;
  /** The root's `pathLenConstraint`, when it states one. */
  pathLen?: number;
  /** URI name constraints the root permits (RFC 5280 §4.2.1.10): a host, or `.domain`. */
  permittedUris?: readonly string[];
  /** URI name constraints the root excludes. */
  excludedUris?: readonly string[];
  /** What to write into its intermediate in place of what SPIRE's has. */
  intermediate?: TestIntermediateOverrides;
}

/** The root CA lives this long: a year. */
const ROOT_LIFETIME_MS = 365 * 86_400_000;
/** The intermediate CA lives this long: thirty days. */
const INTERMEDIATE_LIFETIME_MS = 30 * 86_400_000;
/** An extension OID no verifier knows, under a private enterprise arc. */
const UNKNOWN_EXTENSION = '1.3.6.1.4.1.55555.1.1';

/** Object identifiers the writer uses. */
export const TEST_OID = {
  ...EXTENSION_OID,
  commonName: '2.5.4.3',
  serverAuth: '1.3.6.1.5.5.7.3.1',
  clientAuth: '1.3.6.1.5.5.7.3.2',
  anyExtendedKeyUsage: '2.5.29.37.0',
  rsaPss: '1.2.840.113549.1.1.10',
} as const;

/** A DER writer: each function writes one element of what it is given. */
export const testDer = {
  element(tag: number, ...parts: Uint8Array[]): Uint8Array {
    const contents = concat(parts);
    const length = contents.length;
    const header =
      length < 0x80 ? [length] : length < 0x100 ? [0x81, length] : [0x82, length >> 8, length & 0xff];
    return concat([Uint8Array.from([tag, ...header]), contents]);
  },
  sequence: (...parts: Uint8Array[]): Uint8Array => testDer.element(0x30, ...parts),
  set: (...parts: Uint8Array[]): Uint8Array => testDer.element(0x31, ...parts),
  boolean: (value: boolean): Uint8Array => Uint8Array.from([0x01, 0x01, value ? 0xff : 0x00]),
  null: (): Uint8Array => Uint8Array.from([0x05, 0x00]),
  /** A non-negative INTEGER, from a number or from its unsigned big-endian octets. */
  integer(value: number | Uint8Array): Uint8Array {
    let octets = typeof value === 'number' ? numberOctets(value) : value;
    let start = 0;
    while (start < octets.length - 1 && octets[start] === 0) start += 1;
    octets = octets.subarray(start);
    if ((octets[0] ?? 0) >= 0x80) octets = concat([Uint8Array.of(0), octets]);
    return testDer.element(0x02, octets);
  },
  oid(dotted: string): Uint8Array {
    const [first = 0n, second = 0n, ...rest] = dotted.split('.').map(BigInt);
    const octets: number[] = [];
    for (const arc of [first * 40n + second, ...rest]) {
      const group = [Number(arc & 0x7fn)];
      for (let left = arc >> 7n; left > 0n; left >>= 7n) group.unshift(Number(left & 0x7fn) | 0x80);
      octets.push(...group);
    }
    return testDer.element(0x06, Uint8Array.from(octets));
  },
  bitString: (bits: Uint8Array, unused = 0): Uint8Array => testDer.element(0x03, Uint8Array.of(unused), bits),
  octetString: (bytes: Uint8Array): Uint8Array => testDer.element(0x04, bytes),
  utf8: (text: string): Uint8Array => testDer.element(0x0c, new TextEncoder().encode(text)),
  /** A context-specific element `[number]`, constructed or not. */
  context: (number: number, constructed: boolean, ...parts: Uint8Array[]): Uint8Array =>
    testDer.element(0x80 | (constructed ? 0x20 : 0) | number, ...parts),
  /** A UTCTime from 1950 to 2049, a GeneralizedTime otherwise (RFC 5280 §4.1.2.5), to the second. */
  time(ms: number): Uint8Array {
    const text = new Date(Math.floor(ms / 1000) * 1000).toISOString().replace(/[-:T]|\.\d+/g, '');
    const year = Number(text.slice(0, 4));
    return year >= 1950 && year < 2050
      ? testDer.element(0x17, new TextEncoder().encode(text.slice(2)))
      : testDer.element(0x18, new TextEncoder().encode(text));
  },
};

/** A key a test certificate is signed with, and the public key it is issued for. */
export interface TestKey {
  readonly algorithm: TestX509KeyAlgorithm;
  readonly privateKey: CryptoKey;
  readonly publicKey: CryptoKey;
  /** SubjectPublicKeyInfo, DER. */
  readonly spki: Uint8Array;
}

const SCHEMES: Record<TestX509KeyAlgorithm, { generate: object; sign: object; oid: string; nullParameters?: true; ecdsaSize?: number }> = {
  'P-256': { generate: { name: 'ECDSA', namedCurve: 'P-256' }, sign: { name: 'ECDSA', hash: 'SHA-256' }, oid: '1.2.840.10045.4.3.2', ecdsaSize: 32 },
  'P-384': { generate: { name: 'ECDSA', namedCurve: 'P-384' }, sign: { name: 'ECDSA', hash: 'SHA-384' }, oid: '1.2.840.10045.4.3.3', ecdsaSize: 48 },
  'P-521': { generate: { name: 'ECDSA', namedCurve: 'P-521' }, sign: { name: 'ECDSA', hash: 'SHA-512' }, oid: '1.2.840.10045.4.3.4', ecdsaSize: 66 },
  RSA: {
    generate: { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: Uint8Array.from([1, 0, 1]), hash: 'SHA-256' },
    sign: { name: 'RSASSA-PKCS1-v1_5' },
    oid: '1.2.840.113549.1.1.11',
    nullParameters: true,
  },
  Ed25519: { generate: { name: 'Ed25519' }, sign: { name: 'Ed25519' }, oid: '1.3.101.112' },
};

type Subtle = typeof crypto.subtle;

/** Generate a key of `algorithm`, extractable, with its SubjectPublicKeyInfo. */
export async function generateTestKey(algorithm: TestX509KeyAlgorithm): Promise<TestKey> {
  const pair = (await crypto.subtle.generateKey(SCHEMES[algorithm].generate as Parameters<Subtle['generateKey']>[0], true, ['sign', 'verify'])) as {
    privateKey: CryptoKey;
    publicKey: CryptoKey;
  };
  const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
  return { algorithm, ...pair, spki };
}

/** The AlgorithmIdentifier of the signatures `key` makes. */
export function signatureAlgorithmOf(key: TestKey): Uint8Array {
  const scheme = SCHEMES[key.algorithm];
  return scheme.nullParameters === true ? testDer.sequence(testDer.oid(scheme.oid), testDer.null()) : testDer.sequence(testDer.oid(scheme.oid));
}

/** A Name of one common name. */
export function testName(commonName: string): Uint8Array {
  return testDer.sequence(testDer.set(testDer.sequence(testDer.oid(TEST_OID.commonName), testDer.utf8(commonName))));
}

/** An extension of a test certificate: its OID, whether it is critical, and the DER of its value. */
export interface TestExtension {
  oid: string;
  /** Written only when given, so `false` writes the default out, as DER does not. */
  critical?: boolean;
  value: Uint8Array;
}

/** What a test certificate holds. */
export interface TestCertificateSpec {
  issuer: Uint8Array;
  subject: Uint8Array;
  /** Epoch milliseconds, written to the second. */
  notBefore: number;
  notAfter: number;
  spki: Uint8Array;
  /** Its extensions, each as a CA writes one or as DER written as given; none writes no extensions field. */
  extensions?: readonly (TestExtension | Uint8Array)[];
  /** The serial number's INTEGER contents, two's complement, written as given. */
  serial?: Uint8Array;
  /** The version field (default 2, v3); `null` leaves it out, a v1 certificate. */
  version?: number | null;
  /** The TBS signature algorithm, when it is to differ from the signer's. */
  tbsSignatureAlgorithm?: Uint8Array;
  /** The outer signature algorithm, when it is to differ from the signer's. */
  signatureAlgorithm?: Uint8Array;
  /** Write an issuerUniqueID, which RFC 5280 has a CA never write. */
  issuerUniqueId?: boolean;
}

/** Build and sign a certificate. */
export async function buildTestCertificate(spec: TestCertificateSpec, signer: TestKey): Promise<Uint8Array> {
  const algorithm = signatureAlgorithmOf(signer);
  const extensions = spec.extensions?.map((extension) =>
    extension instanceof Uint8Array
      ? extension
      : testDer.sequence(testDer.oid(extension.oid), ...(extension.critical === undefined ? [] : [testDer.boolean(extension.critical)]), testDer.octetString(extension.value)),
  );
  const tbs = testDer.sequence(
    ...(spec.version === null ? [] : [testDer.context(0, true, testDer.integer(spec.version ?? 2))]),
    testDer.element(0x02, spec.serial ?? randomSerial()),
    spec.tbsSignatureAlgorithm ?? algorithm,
    spec.issuer,
    testDer.sequence(testDer.time(spec.notBefore), testDer.time(spec.notAfter)),
    spec.subject,
    spec.spki,
    ...(spec.issuerUniqueId === true ? [testDer.context(1, false, Uint8Array.of(0, 0xab))] : []),
    ...(extensions === undefined ? [] : [testDer.context(3, true, testDer.sequence(...extensions))]),
  );
  return testDer.sequence(tbs, spec.signatureAlgorithm ?? algorithm, testDer.bitString(await signWith(signer, tbs)));
}

/** Sign `data` as a certificate signature is written: an ECDSA signature as its DER `Ecdsa-Sig-Value`. */
export async function signWith(signer: TestKey, data: Uint8Array): Promise<Uint8Array> {
  const scheme = SCHEMES[signer.algorithm];
  const signature = new Uint8Array(await crypto.subtle.sign(scheme.sign as Parameters<Subtle['sign']>[0], signer.privateKey, data.slice()));
  if (scheme.ecdsaSize === undefined) return signature;
  return testDer.sequence(testDer.integer(signature.subarray(0, scheme.ecdsaSize)), testDer.integer(signature.subarray(scheme.ecdsaSize)));
}

/** Extensions as a CA or SPIRE writes them. */
export const testExtension = {
  basicConstraints: (ca: boolean, pathLen?: number): TestExtension => ({
    oid: TEST_OID.basicConstraints,
    critical: true,
    value: testDer.sequence(...(ca ? [testDer.boolean(true)] : []), ...(pathLen === undefined ? [] : [testDer.integer(pathLen)])),
  }),
  keyUsage(bits: readonly KeyUsageBit[]): TestExtension {
    const indices = bits.map((bit) => KEY_USAGE_BITS.indexOf(bit));
    const used = indices.length === 0 ? 0 : Math.max(...indices) + 1;
    const octets = new Uint8Array(Math.ceil(used / 8));
    for (const index of indices) octets[index >> 3] = (octets[index >> 3] ?? 0) | (0x80 >> (index & 7));
    return { oid: TEST_OID.keyUsage, critical: true, value: testDer.bitString(octets, octets.length * 8 - used) };
  },
  extKeyUsage: (oids: readonly string[]): TestExtension => ({
    oid: TEST_OID.extKeyUsage,
    value: testDer.sequence(...oids.map((oid) => testDer.oid(oid))),
  }),
  subjectAltName: (uris: readonly string[], dnsNames: readonly string[] = []): TestExtension => ({
    oid: TEST_OID.subjectAltName,
    value: testDer.sequence(...uris.map((uri) => generalName(6, uri)), ...dnsNames.map((dns) => generalName(2, dns))),
  }),
  nameConstraints(permitted: readonly string[], excluded: readonly string[]): TestExtension {
    const subtrees = (uris: readonly string[]): Uint8Array[] => uris.map((uri) => testDer.sequence(generalName(6, uri)));
    return {
      oid: TEST_OID.nameConstraints,
      critical: true,
      value: testDer.sequence(
        ...(permitted.length > 0 ? [testDer.context(0, true, ...subtrees(permitted))] : []),
        ...(excluded.length > 0 ? [testDer.context(1, true, ...subtrees(excluded))] : []),
      ),
    };
  },
  async keyIdentifiers(subject: Uint8Array, issuer: Uint8Array): Promise<TestExtension[]> {
    const id = async (spki: Uint8Array): Promise<Uint8Array> => new Uint8Array(await crypto.subtle.digest('SHA-256', spki.slice())).subarray(0, 20);
    return [
      { oid: TEST_OID.subjectKeyIdentifier, value: testDer.octetString(await id(subject)) },
      { oid: TEST_OID.authorityKeyIdentifier, value: testDer.sequence(testDer.context(0, false, await id(issuer))) },
    ];
  },
};

/**
 * Create a trust domain's root CA, with an intermediate it makes the first time it is asked to
 * sign through one.
 *
 * @throws {TypeError} when `now` is given and is not a function.
 * @throws {RangeError} when the clock throws or gives no instant: the root is dated by it.
 */
export async function createTestX509Authority(trustDomain: string, options: TestX509AuthorityOptions = {}): Promise<TestX509Authority> {
  return (await createX509AuthorityForTestTrustDomain(trustDomain, options)).authority;
}

/**
 * For the test trust domain's own use, in `./testing-for-key.ts`: an authority made as
 * {@link createTestX509Authority} makes one, and the writer of its X.509-SVIDs' chains, leaf first,
 * as SPIRE writes them, over a key it did not make, which no override of a leaf reaches.
 *
 * @throws as {@link createTestX509Authority} does.
 */
export async function createX509AuthorityForTestTrustDomain(
  trustDomain: string,
  options: TestX509AuthorityOptions = {},
): Promise<{ authority: TestX509Authority; writeChain(input: Omit<TestX509SvidInput, 'leaf'>, spki: Uint8Array): Promise<Uint8Array[]> }> {
  functionOption('now', options.now, { optional: true });
  const now = options.now ?? Date.now;
  const rootKey = await generateTestKey(options.keyAlgorithm ?? 'P-256');
  const rootName = testName(trustDomain);
  const issuedAt = datingInstant(now, 'a test X.509 authority');
  const permitted = options.permittedUris ?? [];
  const excluded = options.excludedUris ?? [];
  const root = await buildTestCertificate(
    {
      issuer: rootName,
      subject: rootName,
      notBefore: issuedAt,
      notAfter: issuedAt + ROOT_LIFETIME_MS,
      spki: rootKey.spki,
      extensions: [
        testExtension.basicConstraints(true, options.pathLen),
        testExtension.keyUsage(['keyCertSign', 'cRLSign']),
        testExtension.subjectAltName([`spiffe://${trustDomain}`]),
        ...(permitted.length + excluded.length > 0 ? [testExtension.nameConstraints(permitted, excluded)] : []),
        ...(await testExtension.keyIdentifiers(rootKey.spki, rootKey.spki)),
      ],
    },
    rootKey,
  );
  const publicJwk = (await crypto.subtle.exportKey('jwk', rootKey.publicKey)) as Record<string, unknown>;
  const members = ['kty', 'crv', 'x', 'y', 'n', 'e'].filter((member) => typeof publicJwk[member] === 'string');
  const entry: JWK = { ...Object.fromEntries(members.map((member) => [member, publicJwk[member]])), use: 'x509-svid', x5c: [bytesToBase64(root)] };

  const intermediateUris = options.intermediate?.uris ?? [`spiffe://${trustDomain}`];
  let intermediate: Promise<{ key: TestKey; name: Uint8Array; certificate: Uint8Array }> | undefined;
  const intermediateCa = (): Promise<{ key: TestKey; name: Uint8Array; certificate: Uint8Array }> =>
    (intermediate ??= (async () => {
      const key = await generateTestKey('P-256');
      const name = testName(`${trustDomain} intermediate`);
      const at = datingInstant(now, 'a test X.509 intermediate');
      const certificate = await buildTestCertificate(
        {
          issuer: rootName,
          subject: name,
          notBefore: at,
          notAfter: at + INTERMEDIATE_LIFETIME_MS,
          spki: key.spki,
          extensions: [
            testExtension.basicConstraints(true),
            criticalAsTold(testExtension.keyUsage(['keyCertSign', 'cRLSign']), options.intermediate?.keyUsageCritical),
            ...(intermediateUris.length > 0 ? [testExtension.subjectAltName(intermediateUris)] : []),
            ...(await testExtension.keyIdentifiers(key.spki, rootKey.spki)),
          ],
        },
        rootKey,
      );
      return { key, name, certificate };
    })());

  /** The chain of an X.509-SVID for `path` over `spki`, leaf first: written as SPIRE writes one, but for what `leaf` overrides. */
  const writeChain = async ({ path, ttlSec = 3600, viaIntermediate = false, leaf = {} }: TestX509SvidInput, spki: Uint8Array): Promise<Uint8Array[]> => {
    const at = datingInstant(now, 'a test X.509-SVID');
    const issuer = viaIntermediate ? await intermediateCa() : { key: rootKey, name: rootName, certificate: undefined };
    const keyUsage = leaf.keyUsage ?? ['digitalSignature', 'keyEncipherment', 'keyAgreement'];
    const certificate = await buildTestCertificate(
      {
        issuer: issuer.name,
        subject: testName(`${trustDomain}${path}`),
        notBefore: leaf.notBefore ?? at,
        notAfter: leaf.notAfter ?? at + ttlSec * 1000,
        spki,
        extensions: [
          ...(leaf.ca === null ? [] : [testExtension.basicConstraints(leaf.ca === true)]),
          ...(leaf.keyUsage === null ? [] : [criticalAsTold(testExtension.keyUsage(keyUsage), leaf.keyUsageCritical)]),
          ...(leaf.extKeyUsage === null ? [] : [testExtension.extKeyUsage(leaf.extKeyUsage ?? [TEST_OID.serverAuth, TEST_OID.clientAuth])]),
          testExtension.subjectAltName(leaf.uris ?? [`spiffe://${trustDomain}${path}`], leaf.dnsNames),
          ...(leaf.unknownCriticalExtension === true ? [{ oid: UNKNOWN_EXTENSION, critical: true, value: testDer.null() }] : []),
          ...(await testExtension.keyIdentifiers(spki, issuer.key.spki)),
        ],
      },
      issuer.key,
    );
    return issuer.certificate === undefined ? [certificate] : [certificate, issuer.certificate];
  };
  const authority: TestX509Authority = {
    trustDomain,
    root,
    bundleEntry: () => ({ ...entry, x5c: [...(entry.x5c ?? [])] }),
    issueX509Svid: async (input) => {
      const key = await generateTestKey(input.leaf?.keyAlgorithm ?? 'P-256');
      return { chain: await writeChain(input, input.leaf?.spki ?? key.spki), privateKey: key.privateKey };
    },
  };
  return { authority, writeChain: ({ path, ttlSec, viaIntermediate }, spki) => writeChain({ path, ttlSec, viaIntermediate }, spki) };
}

/**
 * A {@link TrustBundleSource} over test authorities: a trust domain's entries are those of every
 * authority of it, so two of one trust domain stand for a root rotation. Any other trust domain
 * is unknown to it.
 */
export function testX509Bundles(...authorities: TestX509Authority[]): TrustBundleSource {
  return (trustDomain) => {
    const entries = authorities.filter((authority) => authority.trustDomain === trustDomain).map((authority) => authority.bundleEntry());
    return entries.length === 0 ? undefined : entries;
  };
}

/** `extension` as it is, or, when `critical` is `false`, with its criticality left out: DER's not critical. */
function criticalAsTold(extension: TestExtension, critical: boolean | undefined): TestExtension {
  return critical === false ? { oid: extension.oid, value: extension.value } : extension;
}

/** A GeneralName of IA5 text: `[2]` a DNS name, `[6]` a URI. */
function generalName(number: number, text: string): Uint8Array {
  return testDer.context(number, false, new TextEncoder().encode(text));
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function numberOctets(value: number): Uint8Array {
  const octets: number[] = [];
  for (let left = value; left > 0; left = Math.floor(left / 256)) octets.unshift(left % 256);
  return Uint8Array.from(octets.length === 0 ? [0] : octets);
}

/** Sixteen random octets, positive and with no redundant leading zero. */
function randomSerial(): Uint8Array {
  const serial = crypto.getRandomValues(new Uint8Array(16));
  serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x01;
  return serial;
}
