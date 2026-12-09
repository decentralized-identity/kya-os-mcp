/**
 * The harness that reads x509-limbo against the X.509-SVID verifier (`./helpers/x509-limbo.ts`),
 * on cases written here: what it makes of a chain, when it sets a chain aside for its name, and
 * that it lets a difference with the suite pass only for a reason, and names an explanation that
 * explains nothing. `./x509-limbo.suite.ts` runs the fetched suite through it; this needs no
 * suite file, so it runs with every other test.
 */
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TEST_OID, buildTestCertificate, generateTestKey, testDer, testExtension, testName, type TestExtension, type TestKey } from '../testing-x509.js';
import { pem } from './helpers/tls.js';
import {
  LIMBO_PIN,
  LIMBO_SCOPE,
  certificateDer,
  limboStanding,
  limboVerdict,
  loadPinnedLimboSuite,
  mayCarryPeerName,
  readLimboSuite,
  validationTime,
  type LimboCase,
  type LimboScope,
} from './helpers/x509-limbo.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const DAY = 86_400_000;
const SIGNING: TestExtension[] = [testExtension.basicConstraints(true), testExtension.keyUsage(['keyCertSign', 'cRLSign'])];
/** A subject alternative name extension of DNS names, and of IP addresses as their octets. */
const names = (dns: readonly string[], ips: readonly number[][] = []): TestExtension => ({
  oid: TEST_OID.subjectAltName,
  value: testDer.sequence(...dns.map((name) => testDer.context(2, false, new TextEncoder().encode(name))), ...ips.map((octets) => testDer.context(7, false, Uint8Array.from(octets)))),
});

interface Ca {
  key: TestKey;
  name: Uint8Array;
  pem: string;
}

async function ca(name: string, issuer?: Ca, extensions: TestExtension[] = SIGNING, window: { notBefore?: number; notAfter?: number } = {}): Promise<Ca> {
  const key = await generateTestKey('P-256');
  const subject = testName(name);
  const der = await buildTestCertificate(
    { issuer: issuer?.name ?? subject, subject, notBefore: T0 - DAY, notAfter: T0 + DAY, spki: key.spki, extensions, ...window },
    issuer?.key ?? key,
  );
  return { key, name: subject, pem: pem(der) };
}

/** A server's leaf under `issuer`, as limbo's are: no SPIFFE ID, and the DNS names given. */
async function leafUnder(issuer: Ca, extension: TestExtension = names(['example.com'])): Promise<string> {
  const key = await generateTestKey('P-256');
  return pem(
    await buildTestCertificate(
      { issuer: issuer.name, subject: testName('example.com'), notBefore: T0 - DAY, notAfter: T0 + DAY, spki: key.spki, extensions: [testExtension.keyUsage(['digitalSignature']), extension] },
      issuer.key,
    ),
  );
}

const limboCase = (over: Partial<LimboCase> & Pick<LimboCase, 'peer_certificate' | 'trusted_certs'>): LimboCase => ({
  id: 'here::case',
  features: [],
  untrusted_intermediates: [],
  validation_time: new Date(T0).toISOString(),
  expected_result: 'SUCCESS',
  expected_peer_name: { kind: 'DNS', value: 'example.com' },
  ...over,
});

/** A scope with one feature and one listed case each way, in place of the pinned suite's. */
const SCOPE: LimboScope = {
  unofferedFeatures: { 'has-crl': 'no CRL is read' },
  acceptedOutOfScope: [{ key: 'listed-accept', reason: 'a reason', cases: ['here::listed-accept'] }],
  refusedStricter: [{ key: 'listed-refuse', reason: 'a reason', cases: ['here::listed-refuse'] }],
};

let root: Ca;
let issuing: Ca;
let good: LimboCase;

beforeAll(async () => {
  root = await ca('root');
  issuing = await ca('issuing', root);
  good = limboCase({ peer_certificate: await leafUnder(issuing), untrusted_intermediates: [issuing.pem], trusted_certs: [root.pem] });
});

describe('a limbo chain, read as the verifier reads one', () => {
  it('is accepted on a path that holds, the trust anchor counted', async () => {
    expect(await limboVerdict(good, T0)).toEqual({ accepted: true, pathLength: 3 });
    expect(await limboVerdict(limboCase({ peer_certificate: await leafUnder(root), trusted_certs: [root.pem] }), T0)).toEqual({ accepted: true, pathLength: 2 });
  });

  it('is refused as the path search refuses it, at the time the case names and with no skew', async () => {
    expect(await limboVerdict(good, T0 + DAY + 1000)).toEqual({ accepted: false, why: 'expired' });
    expect(await limboVerdict(good, T0 - DAY - 1000)).toEqual({ accepted: false, why: 'not-yet-valid' });
    expect(await limboVerdict({ ...good, untrusted_intermediates: [] }, T0)).toEqual({ accepted: false, why: 'no-issuer' });
    const stranger = await ca('root');
    expect(await limboVerdict({ ...good, trusted_certs: [stranger.pem] }, T0)).toEqual({ accepted: false, why: 'signature' });
  });

  it('is malformed when a presented certificate does not parse, by the rule it broke', async () => {
    const garbage = `-----BEGIN CERTIFICATE-----\n${Buffer.from(testDer.sequence(testDer.null())).toString('base64')}\n-----END CERTIFICATE-----\n`;
    expect(await limboVerdict({ ...good, peer_certificate: garbage }, T0)).toEqual({ accepted: false, why: 'malformed', detail: 'certificate-shape' });
    expect(await limboVerdict({ ...good, untrusted_intermediates: [garbage, issuing.pem] }, T0)).toMatchObject({ accepted: false, why: 'malformed' });
  });

  it('passes over a trusted certificate that does not parse or may not sign, as a bundle entry is passed over', async () => {
    const garbage = `-----BEGIN CERTIFICATE-----\n${Buffer.from(testDer.sequence(testDer.null())).toString('base64')}\n-----END CERTIFICATE-----\n`;
    const noCa = await ca('root', undefined, [testExtension.basicConstraints(false), testExtension.keyUsage(['keyCertSign'])]);
    expect(await limboVerdict({ ...good, trusted_certs: [garbage, noCa.pem] }, T0)).toEqual({ accepted: false, why: 'no-anchor' });
    expect(await limboVerdict({ ...good, trusted_certs: [garbage, noCa.pem, root.pem] }, T0)).toEqual({ accepted: true, pathLength: 3 });
  });

  it('takes a presented trust anchor as the anchor, and a leaf key the verifier would not take as no leaf', async () => {
    expect(await limboVerdict({ ...good, untrusted_intermediates: [root.pem, issuing.pem, issuing.pem] }, T0)).toEqual({ accepted: true, pathLength: 3 });
    // An RSA key of 1,024 bits, which no signer may hold: its SubjectPublicKeyInfo alone is written into the leaf.
    const { publicKey } = (await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: Uint8Array.from([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify'])) as { publicKey: CryptoKey };
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', publicKey));
    const leaf = pem(await buildTestCertificate({ issuer: root.name, subject: testName('example.com'), notBefore: T0 - DAY, notAfter: T0 + DAY, spki, extensions: [names(['example.com'])] }, root.key));
    expect(await limboVerdict(limboCase({ peer_certificate: leaf, trusted_certs: [root.pem] }), T0)).toEqual({ accepted: false, why: 'leaf-key' });
  });

  it('reads a PEM certificate and a case time, and refuses what is neither', () => {
    expect(Buffer.from(certificateDer(root.pem)).toString('base64')).toBe(root.pem.replace(/-----[A-Z ]+-----|\s/g, ''));
    expect(() => certificateDer('MIIB')).toThrow(TypeError);
    expect(validationTime({ validation_time: null }, 7)).toBe(7);
    expect(validationTime({ validation_time: '2024-04-01T00:00:00.005+00:00' }, 7)).toBe(Date.parse('2024-04-01T00:00:00.005Z'));
    expect(() => validationTime({ validation_time: 'soon' }, 7)).toThrow(TypeError);
  });
});

describe('whether a leaf could carry the name a case expects', () => {
  const carries = async (extension: TestExtension | undefined, expected: LimboCase['expected_peer_name']): Promise<boolean> => {
    const key = await generateTestKey('P-256');
    const der = await buildTestCertificate(
      { issuer: root.name, subject: testName('example.com'), notBefore: T0 - DAY, notAfter: T0 + DAY, spki: key.spki, extensions: extension === undefined ? [testExtension.keyUsage(['digitalSignature'])] : [extension] },
      root.key,
    );
    return mayCarryPeerName({ peer_certificate: pem(der), expected_peer_name: expected });
  };

  it.each<[string, string[], string, boolean]>([
    ['the name itself', ['example.com'], 'example.com', true],
    ['the name in another case, a dot after it', ['Example.COM.'], 'example.com', true],
    ['a wildcard, wherever it stands', ['*.example.org'], 'example.com', true],
    ['another name', ['example.org'], 'example.com', false],
    ['a name it only ends', ['www.example.com'], 'example.com', false],
  ])('a DNS name, against %s', async (_name, dns, expected, could) => {
    expect(await carries(names(dns), { kind: 'DNS', value: expected })).toBe(could);
  });

  it('an IP address, by its octets, and never by a DNS name that spells it', async () => {
    expect(await carries(names([], [[192, 168, 1, 1]]), { kind: 'IP', value: '192.168.1.1' })).toBe(true);
    expect(await carries(names([], [[192, 168, 1, 2]]), { kind: 'IP', value: '192.168.1.1' })).toBe(false);
    expect(await carries(names(['192.168.1.1']), { kind: 'IP', value: '192.168.1.1' })).toBe(false);
    const v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    expect(await carries(names([], [v6]), { kind: 'IP', value: '2001:db8::1' })).toBe(true);
    expect(await carries(names([], [v6]), { kind: 'IP', value: '2001:DB8:0:0:0:0:0:1' })).toBe(true);
    expect(await carries(names([], [v6]), { kind: 'IP', value: '2001:db8::2' })).toBe(false);
  });

  it('none where the leaf has no alternative name, and any where the case expects none or a kind this does not read', async () => {
    expect(await carries(undefined, { kind: 'DNS', value: 'example.com' })).toBe(false);
    expect(await carries(undefined, null)).toBe(true);
    expect(await carries(undefined, { kind: 'RFC822', value: 'someone@example.com' })).toBe(true);
    expect(mayCarryPeerName({ peer_certificate: 'not a certificate', expected_peer_name: { kind: 'DNS', value: 'example.com' } })).toBe(true);
  });
});

describe('how a reading stands against the suite', () => {
  it('agrees when both accept or both refuse', async () => {
    expect(limboStanding(good, await limboVerdict(good, T0), SCOPE)).toEqual({ kind: 'agrees' });
    const refused: LimboCase = { ...good, expected_result: 'FAILURE', untrusted_intermediates: [] };
    expect(limboStanding(refused, await limboVerdict(refused, T0), SCOPE)).toEqual({ kind: 'agrees' });
  });

  it('lets a chain it accepts and the suite refuses pass only for its name, a feature or a listing, asked in that order', async () => {
    const accepted = await limboVerdict(good, T0);
    const refusedBySuite: LimboCase = { ...good, expected_result: 'FAILURE' };
    expect(limboStanding(refusedBySuite, accepted, SCOPE)).toEqual({ kind: 'unexplained' });
    expect(limboStanding({ ...refusedBySuite, expected_peer_name: { kind: 'DNS', value: 'example.org' } }, accepted, SCOPE)).toMatchObject({ kind: 'out-of-scope', by: 'rule', key: 'peer-name' });
    expect(limboStanding({ ...refusedBySuite, features: ['other', 'has-crl'] }, accepted, SCOPE)).toEqual({ kind: 'out-of-scope', by: 'feature', key: 'has-crl', reason: 'no CRL is read' });
    expect(limboStanding({ ...refusedBySuite, id: 'here::listed-accept' }, accepted, SCOPE)).toEqual({ kind: 'out-of-scope', by: 'listed', key: 'listed-accept', reason: 'a reason' });
    // A case listed for the other direction is not explained by it.
    expect(limboStanding({ ...refusedBySuite, id: 'here::listed-refuse' }, accepted, SCOPE)).toEqual({ kind: 'unexplained' });
    // The name explains it before the feature or the listing is asked.
    expect(limboStanding({ ...refusedBySuite, id: 'here::listed-accept', features: ['has-crl'], expected_peer_name: { kind: 'DNS', value: 'example.org' } }, accepted, SCOPE)).toMatchObject({ by: 'rule', key: 'peer-name' });
  });

  it('lets a chain it refuses and the suite accepts pass for a rule only where the refusal is that rule\'s and a CA of the chain is one it refuses', async () => {
    const dns = { oid: TEST_OID.nameConstraints, critical: true, value: testDer.sequence(testDer.context(0, true, testDer.sequence(testDer.context(2, false, new TextEncoder().encode('example.com'))))) };
    const constrained = await ca('root', undefined, [...SIGNING, dns]);
    const underConstrained = limboCase({ peer_certificate: await leafUnder(constrained), trusted_certs: [constrained.pem] });
    const chain = await limboVerdict(underConstrained, T0);
    expect(chain).toEqual({ accepted: false, why: 'chain' });
    expect(limboStanding(underConstrained, chain, SCOPE)).toMatchObject({ kind: 'stricter', by: 'rule', key: 'name-constraints' });

    const servers = await ca('root', undefined, [...SIGNING, testExtension.extKeyUsage([TEST_OID.serverAuth])]);
    const underServers = limboCase({ peer_certificate: await leafUnder(servers), trusted_certs: [servers.pem] });
    const usage = await limboVerdict(underServers, T0);
    expect(usage).toEqual({ accepted: false, why: 'may-not-issue' });
    expect(limboStanding(underServers, usage, SCOPE)).toMatchObject({ kind: 'stricter', by: 'rule', key: 'ca-usage' });

    // A refusal of another kind is not explained by a CA the rules would refuse, nor one of the rule's kind without such a CA.
    expect(limboStanding(underConstrained, { accepted: false, why: 'expired' }, SCOPE)).toEqual({ kind: 'unexplained' });
    expect(limboStanding(underServers, { accepted: false, why: 'chain' }, SCOPE)).toEqual({ kind: 'unexplained' });
    expect(limboStanding(good, { accepted: false, why: 'chain' }, SCOPE)).toEqual({ kind: 'unexplained' });
    expect(limboStanding(good, { accepted: false, why: 'may-not-issue' }, SCOPE)).toEqual({ kind: 'unexplained' });
    // A feature and a listing explain a refusal as they explain an acceptance.
    expect(limboStanding({ ...good, features: ['has-crl'] }, { accepted: false, why: 'expired' }, SCOPE)).toMatchObject({ kind: 'stricter', by: 'feature', key: 'has-crl' });
    expect(limboStanding({ ...good, id: 'here::listed-refuse' }, { accepted: false, why: 'expired' }, SCOPE)).toMatchObject({ kind: 'stricter', by: 'listed', key: 'listed-refuse' });
    expect(limboStanding({ ...good, id: 'here::listed-accept' }, { accepted: false, why: 'expired' }, SCOPE)).toEqual({ kind: 'unexplained' });
  });
});

describe('a suite read whole', () => {
  it('counts each case by how it stands, names each one nothing explains, and each explanation that explains none', async () => {
    const stale = limboCase({ ...good, id: 'here::listed-accept' });
    const report = await readLimboSuite(
      {
        version: 1,
        testcases: [
          good,
          { ...good, id: 'here::open', expected_result: 'FAILURE' },
          { ...good, id: 'here::late', validation_time: new Date(T0 + 2 * DAY).toISOString() },
          { ...good, id: 'here::crl', expected_result: 'FAILURE', features: ['has-crl'] },
          { ...good, id: 'here::listed-refuse', validation_time: new Date(T0 + 2 * DAY).toISOString() },
          // Listed as accepted out of scope, and read as the suite expects: its listing explains nothing.
          stale,
        ],
      },
      T0,
      { ...SCOPE, unofferedFeatures: { ...SCOPE.unofferedFeatures, 'max-chain-depth': 'no depth is taken' } },
    );
    expect(report.tally).toEqual({ agrees: 2, unexplained: 2, 'out-of-scope:feature:has-crl': 1, 'stricter:listed-refuse': 1 });
    expect(report.unexplained).toEqual([
      "here::open: the suite expects FAILURE, and the verifier's reading accepts a path of 3",
      "here::late: the suite expects SUCCESS, and the verifier's reading refuses it as expired",
    ]);
    expect(report.stale).toEqual(['feature max-chain-depth', 'here::listed-accept']);
  });

  it('reads a case with no time of its own at the time given', async () => {
    const timeless = { ...good, validation_time: null };
    expect((await readLimboSuite({ version: 1, testcases: [timeless] }, T0, SCOPE)).tally).toEqual({ agrees: 1 });
    expect((await readLimboSuite({ version: 1, testcases: [timeless] }, T0 + 2 * DAY, SCOPE)).tally).toEqual({ unexplained: 1 });
  });
});

describe("the pinned suite's scope", () => {
  const groups = [...LIMBO_SCOPE.acceptedOutOfScope, ...LIMBO_SCOPE.refusedStricter];

  it('lists no case twice, names each group apart from the rules, and gives each a reason', () => {
    const cases = groups.flatMap((group) => group.cases);
    expect(new Set(cases).size).toBe(cases.length);
    const keys = groups.map((group) => group.key);
    expect(new Set(keys).size).toBe(keys.length);
    for (const rule of ['peer-name', 'name-constraints', 'ca-usage']) expect(keys).not.toContain(rule);
    for (const group of groups) {
      expect(group.cases.length).toBeGreaterThan(0);
      expect(group.reason.length).toBeGreaterThan(40);
    }
    for (const reason of Object.values(LIMBO_SCOPE.unofferedFeatures)) expect(reason.length).toBeGreaterThan(20);
  });

  it('is pinned to one commit of the suite and the digest of its file', () => {
    expect(LIMBO_PIN.repository).toBe('https://github.com/C2SP/x509-limbo');
    expect(LIMBO_PIN.commit).toMatch(/^[0-9a-f]{40}$/);
    expect(LIMBO_PIN.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(LIMBO_PIN.file).toBe('limbo.json');
    expect(Number.isSafeInteger(LIMBO_PIN.bytes) && LIMBO_PIN.bytes > 0).toBe(true);
  });
});

describe('the suite file', () => {
  let directory: string;
  beforeAll(() => {
    directory = mkdtempSync(join(tmpdir(), 'x509-limbo-'));
  });
  afterAll(() => {
    rmSync(directory, { recursive: true, force: true });
  });

  it('is read only when its bytes are the pinned ones, and a missing one says how to fetch it', () => {
    const path = join(directory, 'limbo.json');
    const bytes = JSON.stringify({ version: 1, testcases: [] });
    const pin = { ...LIMBO_PIN, sha256: createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length };
    expect(() => loadPinnedLimboSuite(path, pin)).toThrow(/is not at .*fetch it with `node scripts\/fetch-x509-limbo\.mjs`/);
    writeFileSync(path, bytes);
    expect(loadPinnedLimboSuite(path, pin)).toEqual({ version: 1, testcases: [] });
    writeFileSync(path, `${bytes} `);
    expect(() => loadPinnedLimboSuite(path, pin)).toThrow(/is not x509-limbo at [0-9a-f]{40}: its SHA-256 is [0-9a-f]{64}/);
  });
});
