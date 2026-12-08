/**
 * What a presenter no one authenticated can make the operator's log say on the workload path: at
 * most one line a minute of each kind, keyed by nothing the presenter chose, and the rest told as a
 * count when the minute ends. The review's proofs of round 5, P17 to P22, as they now hold. On the
 * test's timers, and each test with a pace of its own (`../../../__tests__/setup/fresh-log-pace.ts`).
 */
import type { JWK } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { verifyJwtSvid } from '../jwt-svid.js';
import { createTestTrustDomain, testTrustBundles } from '../testing.js';
import { buildTestCertificate, createTestX509Authority, generateTestKey, testExtension, testName, testTlsPeer, testX509Bundles, type TestExtension } from '../testing-x509.js';
import { tellPassedOver, type PassedOver } from '../x509-anchors.js';
import { tellResumed } from '../x509-told.js';
import { verifyX509Svid } from '../x509-svid.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const DAY = 86_400_000;
const MINUTE = 60_000;

let warn: MockInstance<(...args: unknown[]) => void>;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  vi.setSystemTime(T0);
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const told = (): string[] => warn.mock.calls.map((call) => String(call[0]));
const b64u = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
/** A JWT-SVID no one signed: its signature is 64 bytes of junk. */
const forged = (sub: string, kid: string) =>
  `${b64u({ alg: 'ES256', kid, typ: 'JWT' })}.${b64u({ sub, aud: ['svc'], exp: Math.floor(T0 / 1000) + 300 })}.${Buffer.alloc(64, 7).toString('base64url')}`;
const TRUST_DOMAIN_REFUSED = { ok: false, reason: 'trust-domain', ...coded('key_not_authorized') };

describe('a refusal for a trust domain with no authority (P17)', () => {
  it('is told once a minute, whatever trust domain each forged JWT-SVID names, and the rest as one count', async () => {
    const bundles = testTrustBundles(await createTestTrustDomain('prod.example'));
    for (let request = 0; request < 500; request += 1) {
      expect(await verifyJwtSvid(forged(`spiffe://t${request}.example/a`, 'k1'), { bundles, audience: 'svc' })).toMatchObject(TRUST_DOMAIN_REFUSED);
    }
    expect(told()).toEqual(['[jwt-svid] refused a credential of t0.example (jwt-svid): the bundle source knows no such trust domain']);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(1)).toEqual(['[jwt-svid] 499 more held back in the last minute: credentials (jwt-svid) of a trust domain the bundle source does not know']);
  });

  it('is told once a minute of a trust domain the source knows, whatever key ID each forged JWT-SVID names', async () => {
    const bundles = testTrustBundles(await createTestTrustDomain('prod.example'));
    for (let request = 0; request < 300; request += 1) await verifyJwtSvid(forged('spiffe://prod.example/a', `kid-${request}`), { bundles, audience: 'svc' });
    expect(told()).toEqual(['[jwt-svid] refused a credential of prod.example (jwt-svid): its bundle holds no authority with the key ID the credential names']);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(1)).toEqual([
      '[jwt-svid] 299 more held back in the last minute: credentials of prod.example (jwt-svid) refused as its bundle holds no authority with the key ID the credential names',
    ]);
  });

  it('is told once for a TLS connection whose leaf names a trust domain the source does not know, however many requests it makes', async () => {
    const real = await createTestX509Authority('prod.example', { now: () => T0 });
    const stranger = await createTestX509Authority('stranger.example', { now: () => T0 });
    const socket = testTlsPeer((await stranger.issueX509Svid({ path: '/ns/agents/sa/x' })).chain);
    for (let request = 0; request < 200; request += 1) {
      expect(await verifyX509Svid(socket, { bundles: testX509Bundles(real), now: () => T0 })).toMatchObject(TRUST_DOMAIN_REFUSED);
    }
    expect(told()).toEqual(['[x509-svid] refused a credential of stranger.example (x509-svid): the bundle source knows no such trust domain']);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(1)).toEqual(['[x509-svid] 199 more held back in the last minute: credentials (x509-svid) of a trust domain the bundle source does not know']);
  });
});

describe('a malformed chain (P18)', () => {
  it('is paced by the rule it broke and where, so another rule within the minute is told, and an OID it names is no key', async () => {
    const rootKey = await generateTestKey('P-256');
    const leafKey = await generateTestKey('P-256');
    const leafOf = (extensions: TestExtension[]) =>
      buildTestCertificate({ issuer: testName('root'), subject: testName('leaf'), spki: leafKey.spki, extensions, notBefore: T0 - DAY, notAfter: T0 + DAY }, rootKey);
    const san = testExtension.subjectAltName(['spiffe://prod.example/a']);
    const criticalFalse = await leafOf([testExtension.basicConstraints(false), { ...san, critical: false }]);
    const twice = (oid: string) => leafOf([testExtension.basicConstraints(false), san, { oid, value: Uint8Array.of(5, 0) }, { oid, value: Uint8Array.of(5, 0) }]);
    const bundles = () => undefined;
    const malformed = { ok: false, reason: 'malformed', ...coded('delegation_malformed') };
    // A scanner's connection, then a workload's whose rule is another, 30 seconds on.
    expect(await verifyX509Svid(testTlsPeer([criticalFalse]), { bundles, now: () => T0 })).toEqual(malformed);
    vi.advanceTimersByTime(30_000);
    expect(await verifyX509Svid(testTlsPeer([await twice('1.2.3.4')]), { bundles, now: () => T0 })).toEqual(malformed);
    // Another OID twice, which is held back as the same rule, and the scanner's rule in a certificate past the leaf, which is not.
    expect(await verifyX509Svid(testTlsPeer([await twice('1.2.3.4.999999')]), { bundles, now: () => T0 })).toEqual(malformed);
    const wellFormed = await leafOf([testExtension.basicConstraints(false), san]);
    expect(await verifyX509Svid(testTlsPeer([wellFormed, criticalFalse]), { bundles, now: () => T0 })).toEqual(malformed);
    const RULE = 'not DER as RFC 5280 has one written';
    expect(told()).toEqual([
      `[x509-svid] refused a peer chain as malformed: its leaf is ${RULE}: critical FALSE is left out, as DER leaves a default`,
      `[x509-svid] refused a peer chain as malformed: its leaf is ${RULE}: extension 1.2.3.4 twice`,
      `[x509-svid] refused a peer chain as malformed: its certificate 2 is ${RULE}: critical FALSE is left out, as DER leaves a default`,
    ]);
    vi.advanceTimersByTime(MINUTE);
    expect(told().slice(3)).toEqual(['[x509-svid] 1 more held back in the last minute: malformed chains of this kind, whose leaf broke the rule extension-twice']);
  });
});

describe('the pace of every key (P19, P21)', () => {
  it('tells 1025 resumed trust domains in turn twice in no more than 100 lines a minute, and a count', () => {
    for (let round = 0; round < 2; round += 1) for (let domain = 0; domain < 1025; domain += 1) tellResumed(`p19-${domain}.example`, 'line');
    expect(told()).toHaveLength(100);
    vi.advanceTimersByTime(MINUTE);
    expect(told()[100]).toBe('[kya-os] 1850 more held back in the last minute: lines of any kind past the 100 a minute the log tells of what presenters cause');
  });

  it('is not turned off by a clock that gives no number', () => {
    vi.spyOn(Date, 'now').mockReturnValue(Number.NaN);
    for (let line = 0; line < 50; line += 1) tellResumed('nan.example', 'line');
    expect(told()).toEqual(['line']);
  });
});

describe('the entries of a bundle passed over (P20, P22)', () => {
  const NOT_BASE64: PassedOver = { cause: 'not-base64', why: 'its certificate is not standard base64' };

  it('tells of 257 trust domains asked in turn twice in no more than 100 lines a minute', () => {
    for (let round = 0; round < 2; round += 1) for (let domain = 0; domain < 257; domain += 1) tellPassedOver('[x509-svid]', `p20-${domain}.example`, [NOT_BASE64]);
    expect(told()).toHaveLength(100);
  });

  it('tells a source whose entries passed over change on every answer once, as what the log says of them is the same', async () => {
    const authority = await createTestX509Authority('rotating.example', { now: () => T0 });
    const real = testX509Bundles(authority);
    let served = 0;
    const bundles = (trustDomain: string, kid?: string, use?: string) => {
      served += 1;
      const entries = real(trustDomain, kid, use as never) as JWK[] | undefined;
      const junk = Array.from({ length: 255 }, (_unused, index) => ({ kty: 'EC', use: 'x509-svid', x5c: [`junk ${served}.${index}`] }) as JWK);
      return entries === undefined ? undefined : [...entries, ...junk];
    };
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    for (let request = 0; request < 4; request += 1) expect((await verifyX509Svid(testTlsPeer(chain), { bundles, now: () => T0 })).ok).toBe(true);
    expect(told()).toEqual(['[x509-svid] passed over 255 entries of the bundle of rotating.example: its certificate is not standard base64']);
  });

  it('tells a bundle once of ten tellings at once, as it is told in one turn', () => {
    const set = [NOT_BASE64, NOT_BASE64];
    for (let telling = 0; telling < 10; telling += 1) tellPassedOver('[x509-svid]', 'p22.example', set);
    expect(told()).toEqual(['[x509-svid] passed over 2 entries of the bundle of p22.example: its certificate is not standard base64']);
  });
});
