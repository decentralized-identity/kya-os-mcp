/**
 * Strict DER at the verifier: what a chain or an anchor that writes a default out comes to, and
 * what the operator is told of it. A `cA` FALSE written out is read, as BoringSSL reads it, since
 * an explicit FALSE can only restrict; every other rule DER sets holds.
 */
import { X509Certificate } from 'node:crypto';
import type { JWK } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { bytesToBase64 } from '../../../utils/base64.js';
import { coded } from '../../../utils/refusal.js';
import { TEST_OID, buildTestCertificate, createTestX509Authority, generateTestKey, testDer, testExtension, testName, testTlsPeer } from '../testing-x509.js';
import { verifyX509Svid } from '../x509-svid.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const DAY = 86_400_000;
const PLANNER = 'spiffe://prod.example/ns/agents/sa/planner';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** The test's timers, set to `T0`: a malformed chain is told of at most once a minute. Each verdict reads `now`, not the clock. */
function onTestTimers(): void {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  vi.setSystemTime(T0);
}

/** What a CA wrote that DER leaves out. */
interface Written {
  /** The anchor marks its subject alternative name `critical` FALSE, written out. */
  anchorCriticalFalse?: boolean;
  /** The leaf states its basic constraints as `cA` FALSE, written out. */
  leafCaFalse?: boolean;
  /** The leaf marks its subject alternative name `critical` FALSE, written out. */
  leafCriticalFalse?: boolean;
}

/**
 * A root of `trustDomain`, its bundle, and a leaf it signed itself, each written as `written` says.
 * A trust domain of its own keeps a test's bundle apart from another's in the memory of bundles
 * told of, which knows a bundle by its trust domain and what its lines say.
 */
async function estate(
  written: Written = {},
  trustDomain = 'prod.example',
): Promise<{ root: Uint8Array; leaf: Uint8Array; entry: JWK; bundles: (domain: string) => JWK[] | undefined }> {
  const rootKey = await generateTestKey('P-256');
  const rootName = testName(trustDomain);
  const window = { notBefore: T0 - DAY, notAfter: T0 + DAY };
  const anchorName = testExtension.subjectAltName([`spiffe://${trustDomain}`]);
  const workload = PLANNER.replace('prod.example', trustDomain);
  const root = await buildTestCertificate(
    {
      issuer: rootName,
      subject: rootName,
      spki: rootKey.spki,
      extensions: [
        testExtension.basicConstraints(true),
        testExtension.keyUsage(['keyCertSign', 'cRLSign']),
        written.anchorCriticalFalse === true ? { ...anchorName, critical: false } : anchorName,
      ],
      ...window,
    },
    rootKey,
  );
  const leafKey = await generateTestKey('P-256');
  const leaf = await buildTestCertificate(
    {
      issuer: rootName,
      subject: testName('planner'),
      spki: leafKey.spki,
      extensions: [
        written.leafCaFalse === true ? { oid: TEST_OID.basicConstraints, critical: true, value: testDer.sequence(testDer.boolean(false)) } : testExtension.basicConstraints(false),
        testExtension.keyUsage(['digitalSignature']),
        written.leafCriticalFalse === true ? { ...testExtension.subjectAltName([workload]), critical: false } : testExtension.subjectAltName([workload]),
      ],
      ...window,
    },
    rootKey,
  );
  const jwk = (await crypto.subtle.exportKey('jwk', rootKey.publicKey)) as JWK;
  const entry: JWK = { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, use: 'x509-svid', x5c: [bytesToBase64(root)] };
  return { root, leaf, entry, bundles: (domain) => (domain === trustDomain ? [entry] : undefined) };
}

describe('a chain and its anchor, as DER has them written', () => {
  it('verifies when both are written as DER', async () => {
    const { leaf, bundles } = await estate();
    expect((await verifyX509Svid(testTlsPeer([leaf]), { bundles, now: () => T0 })).ok).toBe(true);
  });

  it('verifies a leaf that writes cA FALSE out, as OpenSSL and BoringSSL read it', async () => {
    const { leaf, bundles } = await estate({ leafCaFalse: true });
    expect(new X509Certificate(leaf).ca).toBe(false);
    expect(await verifyX509Svid(testTlsPeer([leaf]), { bundles, now: () => T0 })).toMatchObject({ ok: true, svid: { spiffeId: { id: PLANNER } } });
  });
});

describe('what the operator is told of a certificate written as DER does not have it', () => {
  const warned = () => vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  const told = (warn: ReturnType<typeof warned>) => warn.mock.calls.map((call) => String(call[0]));
  const RULE = 'not DER as RFC 5280 has one written: critical FALSE is left out, as DER leaves a default';

  it('refuses a leaf that writes critical FALSE out as malformed, as before, and logs the rule it broke', async () => {
    onTestTimers();
    const warn = warned();
    const { leaf, bundles } = await estate({ leafCriticalFalse: true });
    expect(await verifyX509Svid(testTlsPeer([leaf]), { bundles, now: () => T0 })).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    expect(told(warn)).toEqual([`[x509-svid] refused a peer chain as malformed: its leaf is ${RULE}`]);
  });

  it('names the certificate of the chain that broke a rule, when it is not the leaf', async () => {
    onTestTimers();
    const warn = warned();
    const good = await estate();
    const bad = await estate({ leafCriticalFalse: true });
    expect(await verifyX509Svid(testTlsPeer([good.leaf, bad.leaf]), { bundles: good.bundles, now: () => T0 })).toMatchObject({ ok: false, reason: 'malformed' });
    expect(told(warn)).toEqual([`[x509-svid] refused a peer chain as malformed: its certificate 2 is ${RULE}`]);
  });

  it('tells of a malformed chain once for a connection, and once a minute for each rule and whether the leaf broke it, whatever trust domain its leaf names, the rest as a count when it ends', async () => {
    onTestTimers();
    const warn = warned();
    const malformed = { ok: false, reason: 'malformed', ...coded('delegation_malformed') };
    const { leaf: bad } = await estate({ leafCriticalFalse: true });
    const good = await estate();
    const other = await createTestX509Authority('other.example', { now: () => T0 });
    const otherLeaf = (await other.issueX509Svid({ path: '/ns/agents/sa/planner' })).chain[0] as Uint8Array;
    const socket = testTlsPeer([bad]);
    for (let request = 0; request < 3; request += 1) expect(await verifyX509Svid(socket, { bundles: good.bundles, now: () => T0 })).toEqual(malformed);
    // Other connections within the minute: a leaf that breaks the rule, and leaves of two trust domains before a certificate that does.
    for (const chain of [[bad], [good.leaf, bad], [otherLeaf, bad]]) {
      expect(await verifyX509Svid(testTlsPeer(chain), { bundles: good.bundles, now: () => T0 })).toEqual(malformed);
    }
    const told1 = [`[x509-svid] refused a peer chain as malformed: its leaf is ${RULE}`, `[x509-svid] refused a peer chain as malformed: its certificate 2 is ${RULE}`];
    expect(told(warn)).toEqual(told1);
    vi.advanceTimersByTime(60_000);
    expect(told(warn)).toEqual([
      ...told1,
      '[x509-svid] 1 more held back in the last minute: malformed chains of this kind, whose leaf broke the rule critical-false',
      '[x509-svid] 1 more held back in the last minute: malformed chains of this kind, whose certificate past the leaf broke the rule critical-false',
    ]);
  });

  it('refuses a chain whose one anchor writes critical FALSE out as trust-domain, as before, and logs the anchor passed over apart from a bundle with none', async () => {
    const warn = warned();
    const { root, leaf, bundles } = await estate({ anchorCriticalFalse: true });
    expect(new X509Certificate(root).ca).toBe(true);
    expect(await verifyX509Svid(testTlsPeer([leaf]), { bundles, now: () => T0 })).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
    expect(told(warn)).toEqual([
      `[x509-svid] passed over an entry of the bundle of prod.example: its certificate is ${RULE}`,
      '[x509-svid] refused a credential of prod.example (x509-svid): each authority of this kind its bundle holds was passed over, for the cause logged when it was first read',
    ]);
  });

  it('logs an anchor it passes over once, and verifies through the other anchor beside it', async () => {
    const warn = warned();
    const good = await estate({}, 'beside.example');
    const bad = await estate({ anchorCriticalFalse: true }, 'beside.example');
    const bundles = (domain: string) => (domain === 'beside.example' ? [bad.entry, good.entry] : undefined);
    for (let request = 0; request < 3; request += 1) {
      expect((await verifyX509Svid(testTlsPeer([good.leaf]), { bundles, now: () => T0 })).ok).toBe(true);
    }
    expect(told(warn)).toEqual([`[x509-svid] passed over an entry of the bundle of beside.example: its certificate is ${RULE}`]);
  });

  it('logs an entry passed over for what its x5c holds, before any DER is read', async () => {
    const warn = warned();
    const good = await estate();
    const unreadable: JWK[] = [
      { ...good.entry, x5c: [] },
      { ...good.entry, x5c: ['not base64!'] },
      // Standard base64 four characters longer than a certificate of 16384 bytes is written in.
      { ...good.entry, x5c: ['A'.repeat(21_852)] },
    ];
    const bundles = (domain: string) => (domain === 'prod.example' ? [...unreadable, good.entry] : undefined);
    expect((await verifyX509Svid(testTlsPeer([good.leaf]), { bundles, now: () => T0 })).ok).toBe(true);
    expect(told(warn)).toEqual([
      '[x509-svid] passed over an entry of the bundle of prod.example: it holds no certificate in its x5c',
      '[x509-svid] passed over an entry of the bundle of prod.example: its certificate is not standard base64',
      '[x509-svid] passed over an entry of the bundle of prod.example: its certificate is longer than 16384 bytes',
    ]);
  });
});
