/**
 * A credential no authority of the trust domain it names vouches for is refused alike, whether or
 * not the verifier federates with that trust domain: what decides the difference is the verifier's
 * bundle, which a presenter is not told of, and the operator's log is. A WIT is held to the same
 * by the authority check it shares with a JWT-SVID (`../../wimse/__tests__/wit.test.ts`).
 */
import { generateKeyPair, SignJWT } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { lastToldCause } from '../../../utils/__tests__/helpers/unvouched.js';
import { verifyJwtSvid } from '../jwt-svid.js';
import { createTestTrustDomain, testTrustBundles } from '../testing.js';
import { buildTestCertificate, createTestX509Authority, generateTestKey, testExtension, testName, testTlsPeer } from '../testing-x509.js';
import { verifyX509Svid } from '../x509-svid.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-17T09:00:00Z');
const now = (): number => T0;
const HOUR = 3_600_000;
const AUDIENCE = 'spiffe://prod.example/ns/mesh/sa/gateway';
const PLANNER = '/ns/agents/sa/planner';
const NO_AUTHORITY = { ok: false, reason: 'trust-domain', ...coded('key_not_authorized') };
const RESUMED = { ok: false, reason: 'resumed', ...coded('configuration_error') };

afterEach(() => vi.restoreAllMocks());

const warned = () => vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
const told = (warn: ReturnType<typeof warned>): string => warn.mock.calls.map((call) => String(call[0])).join('\n');

/** A token of `claims` under `header`, signed with a key of the caller's own. */
async function signedByCaller(claims: Record<string, unknown>, header: Record<string, unknown>): Promise<string> {
  const { privateKey } = await generateKeyPair('ES256');
  return new SignJWT(claims).setProtectedHeader({ alg: 'ES256', ...header }).sign(privateKey);
}

describe('a JWT-SVID no authority signed', () => {
  it('is refused alike for a trust domain the verifier federates with and one it does not, naming a key ID or none', async () => {
    const [own, partner] = [await createTestTrustDomain('prod.example', { now }), await createTestTrustDomain('partner.example', { now })];
    const options = { bundles: testTrustBundles(own, partner), audience: AUDIENCE, now };
    const forged = (trustDomain: string, kid?: string) =>
      signedByCaller({ sub: `spiffe://${trustDomain}${PLANNER}`, aud: AUDIENCE, exp: T0 / 1000 + 300 }, { typ: 'JWT', ...(kid !== undefined ? { kid } : {}) });
    const partnerKid = partner.bundle().find((jwk) => jwk.use === 'jwt-svid')?.kid;
    const warn = warned();

    expect(await verifyJwtSvid(await forged('other.example'), options)).toEqual(NO_AUTHORITY);
    expect(await verifyJwtSvid(await forged('partner.example'), options)).toEqual(NO_AUTHORITY);
    expect(await verifyJwtSvid(await forged('partner.example', partnerKid), options)).toEqual(NO_AUTHORITY);
    expect(told(warn)).toContain('[jwt-svid] refused a credential of partner.example (jwt-svid): no authority of this kind its bundle holds verifies its signature');
  });
});

describe('an X.509 chain no authority vouches for', () => {
  /** A leaf of a workload of `trustDomain` that names `issuer` as its issuer, signed with a key of the caller's own. */
  async function leafNaming(trustDomain: string, issuer: Uint8Array): Promise<Uint8Array> {
    const [signer, key] = [await generateTestKey('P-256'), await generateTestKey('P-256')];
    return buildTestCertificate(
      {
        issuer,
        subject: testName('made up leaf'),
        notBefore: T0 - HOUR,
        notAfter: T0 + HOUR,
        spki: key.spki,
        extensions: [testExtension.basicConstraints(false), testExtension.keyUsage(['digitalSignature']), testExtension.subjectAltName([`spiffe://${trustDomain}${PLANNER}`])],
      },
      signer,
    );
  }

  async function scene() {
    const partner = await createTestX509Authority('partner.example', { now });
    const bundles = (trustDomain: string) => (trustDomain === 'partner.example' ? [partner.bundleEntry()] : undefined);
    const madeUp = async (trustDomain: string) => (await (await createTestX509Authority(trustDomain, { now })).issueX509Svid({ path: PLANNER })).chain;
    return { partner, bundles, madeUp };
  }

  it("is refused alike, made up whole, or naming the partner's root or no authority as its issuer, for a trust domain the verifier federates with and one it does not", async () => {
    const { bundles, madeUp } = await scene();
    const warn = warned();
    const leaves = [await leafNaming('partner.example', testName('partner.example')), await leafNaming('partner.example', testName('made up CA'))];
    for (const chain of [await madeUp('other.example'), await madeUp('partner.example'), ...leaves.map((leaf) => [leaf])]) {
      expect(await verifyX509Svid(testTlsPeer(chain), { bundles, now })).toEqual(NO_AUTHORITY);
    }
    expect(told(warn)).toContain('[x509-svid] refused a credential of partner.example (x509-svid): no issuer its chain names verifies a signature of it');
    expect(told(warn)).toContain('[x509-svid] refused a credential of partner.example (x509-svid): its chain names no authority of its bundle as an issuer');
  });

  it('is refused as resumed on a session that carries the leaf alone, whatever the bundle holds', async () => {
    const { bundles, madeUp } = await scene();
    const named = [testName('partner.example'), testName('made up CA')];
    for (const leaf of [(await madeUp('other.example'))[0], (await madeUp('partner.example'))[0], ...(await Promise.all(named.map((name) => leafNaming('partner.example', name))))]) {
      expect(await verifyX509Svid(testTlsPeer([leaf as Uint8Array], { resumed: true }), { bundles, now })).toEqual(RESUMED);
    }
    // Where the bundle holds no authority, the resumption is not why, and the operator is told the cause.
    expect(await verifyX509Svid(testTlsPeer([(await madeUp('another.example'))[0] as Uint8Array], { resumed: true }), { bundles, now })).toEqual(RESUMED);
    expect(lastToldCause()).toBe('the bundle source knows no such trust domain');
  });

  it('is told as it is once an authority signed it: a leaf the root signed, past its window', async () => {
    const { partner, bundles } = await scene();
    const { chain } = await partner.issueX509Svid({ path: PLANNER });
    const later = () => T0 + 400 * 24 * HOUR;
    expect(await verifyX509Svid(testTlsPeer(chain), { bundles, now: later })).toEqual({ ok: false, reason: 'expired', ...coded('delegation_expired') });
  });
});
