/**
 * A workload identity token, checked as a WIT-SVID: what it must say, which authority of the bundle
 * may have signed it, when it holds, and the key it confirms.
 */
import { calculateJwkThumbprint, exportJWK, generateKeyPair, type JWK } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { base64urlEncodeFromString } from '../../../utils/base64.js';
import { textDigest } from '../../../utils/digest.js';
import { PROTO_MEMBER_REFUSAL } from '../../../utils/proto-member.js';
import { coded } from '../../../utils/refusal.js';
import type { LookupWait } from '../../../utils/key-lookup.js';
import type { TrustBundleSource } from '../../spiffe/index.js';
import { createTestTrustDomain, testTrustBundles } from '../../spiffe/testing.js';
import { checkWit, DEFAULT_MAX_WIT_LIFETIME_SEC, MAX_WIT_LIFETIME_SEC, type WitSettings } from '../wit.js';
import { respellings } from '../../../utils/__tests__/helpers/respellings.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-17T09:00:00Z');
const PATH = '/ns/agents/sa/planner';

const setup = async () => {
  const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
  const settings: WitSettings = { bundles: testTrustBundles(domain), toleranceSec: 5, maxLifetimeSec: DEFAULT_MAX_WIT_LIFETIME_SEC };
  return { domain, settings };
};

/** Check `token` on a clock that reads `nowMs`, with five seconds for its bundle unless told another wait. */
const checkAt = (token: unknown, settings: WitSettings, nowMs: number, wait: LookupWait = 5000) => checkWit(token, settings, { wait, now: () => nowMs });

const refused = (reason: string, code: Parameters<typeof coded>[0]) => ({ ok: false, reason, ...coded(code) });

describe('a WIT the trust domain issued', () => {
  it('names the workload, when it ends, the key it confirms and the digest evidence refers to it by', async () => {
    const { domain, settings } = await setup();
    const issued = await domain.issueWit({ path: PATH });
    const checked = await checkAt(issued.token, settings, T0);
    if (!checked.ok) throw new Error(`refused: ${checked.reason}`);
    expect(checked.wit.spiffeId.id).toBe('spiffe://prod.example/ns/agents/sa/planner');
    expect(checked.wit.expiresAt).toBe(T0 / 1000 + 3600);
    expect(checked.wit.alg).toBe('ES256');
    expect(checked.wit.key.type).toBe('public');
    expect(checked.wit.keyThumbprint).toBe(await calculateJwkThumbprint(issued.publicJwk, 'sha256'));
    expect(checked.wit.digest).toBe(await textDigest(issued.token));
  });

  it('is named by one digest however its signature is spelled', async () => {
    const { domain, settings } = await setup();
    const issued = await domain.issueWit({ path: PATH });
    for (const [name, spelled] of Object.entries(respellings(issued.token))) {
      const checked = await checkAt(spelled, settings, T0);
      expect([name, checked.ok && checked.wit.digest]).toEqual([name, await textDigest(issued.token)]);
    }
  });

  it('is checked against the WIT authorities of the trust domain it names alone, by its kid', async () => {
    const { domain, settings } = await setup();
    const bundles = vi.fn(settings.bundles);
    expect((await checkAt((await domain.issueWit({ path: PATH })).token, { ...settings, bundles }, T0)).ok).toBe(true);
    expect(bundles.mock.calls).toEqual([['prod.example', 'prod.example-wit-1', 'wit-svid']]);
  });

  it.each(['ES384', 'RS256', 'PS256'] as const)('confirms a key of %s as well', async (alg) => {
    const { domain, settings } = await setup();
    const checked = await checkAt((await domain.issueWit({ path: PATH, alg })).token, settings, T0);
    expect(checked.ok && checked.wit.alg).toBe(alg);
  });

  it('takes its type in any spelling of the media type', async () => {
    const { domain, settings } = await setup();
    expect((await checkAt((await domain.issueWit({ path: PATH, header: { typ: 'application/WIT+JWT' } })).token, settings, T0)).ok).toBe(true);
  });

  it('is held to its own nbf and exp, and not to its iat, which limits nothing', async () => {
    const { domain, settings } = await setup();
    expect((await checkAt((await domain.issueWit({ path: PATH, claims: { iat: T0 / 1000 + 600 } })).token, settings, T0)).ok).toBe(true);
    expect((await checkAt((await domain.issueWit({ path: PATH, claims: { nbf: undefined, iat: undefined } })).token, settings, T0)).ok).toBe(true);
  });
});

describe('a WIT that does not say what a WIT-SVID says', () => {
  it.each<[string, Record<string, unknown>]>([
    ['no type', { typ: undefined }],
    ['the type of a JWT', { typ: 'JWT' }],
    ['the type of a proof', { typ: 'wpt+jwt' }],
    ['no kid', { kid: undefined }],
  ])('is malformed with %s', async (_name, header) => {
    const { domain, settings } = await setup();
    expect(await checkAt((await domain.issueWit({ path: PATH, header })).token, settings, T0)).toEqual(refused('malformed', 'delegation_malformed'));
  });

  it('is malformed when it names an audience, which no WIT-SVID does', async () => {
    const { domain, settings } = await setup();
    expect(await checkAt((await domain.issueWit({ path: PATH, claims: { aud: 'did:web:gateway.prod.example' } })).token, settings, T0)).toEqual(
      refused('malformed', 'delegation_malformed'),
    );
  });

  it.each<[string, Record<string, unknown>]>([
    ['no expiry', { exp: undefined }],
    ['an expiry that is text', { exp: 'tomorrow' }],
  ])('is malformed with %s', async (_name, claims) => {
    const { domain, settings } = await setup();
    expect(await checkAt((await domain.issueWit({ path: PATH, claims })).token, settings, T0)).toEqual(refused('malformed', 'delegation_malformed'));
  });

  it.each(['none', 'HS256', 'EdDSA', 'ML-DSA-44', 'ES256K'])('is refused for its algorithm, %s', async (alg) => {
    const { domain, settings } = await setup();
    const bundles = vi.fn(settings.bundles);
    const { token } = await domain.issueWit({ path: PATH });
    const [, claims = ''] = token.split('.');
    const forged = `${base64urlEncodeFromString(JSON.stringify({ alg, kid: 'prod.example-wit-1', typ: 'wit+jwt' }))}.${claims}.c2ln`;
    expect(await checkAt(forged, { ...settings, bundles }, T0)).toEqual(refused('algorithm', 'invalid_proof'));
    expect(bundles).not.toHaveBeenCalled();
  });

  it.each<[string, unknown]>([
    ['a WIMSE identifier of another scheme', 'wimse://prod.example/ns/agents/sa/planner'],
    ['the trust domain itself', 'spiffe://prod.example'],
    ['a SPIFFE ID in another spelling', 'spiffe://PROD.example/ns/agents/sa/planner'],
    ['no text', 42],
    ['nothing', undefined],
  ])('is refused for its subject, %s', async (_name, sub) => {
    const { domain, settings } = await setup();
    expect(await checkAt((await domain.issueWit({ path: PATH, claims: { sub } })).token, settings, T0)).toEqual(refused('subject', 'delegation_malformed'));
  });

  it.each<[string, (jwk: JWK) => unknown]>([
    ['no confirmation', () => undefined],
    ['a confirmation by thumbprint alone', (jwk) => ({ jkt: jwk.x })],
    ['a key with no algorithm', (jwk) => ({ jwk: { ...jwk, alg: undefined } })],
    ['a key of an algorithm a WIT-SVID does not take', (jwk) => ({ jwk: { ...jwk, alg: 'EdDSA' } })],
    ['a symmetric algorithm', (jwk) => ({ jwk: { ...jwk, alg: 'HS256' } })],
    ['a key of another type than its algorithm', (jwk) => ({ jwk: { ...jwk, alg: 'RS256' } })],
    ['a key for encryption', (jwk) => ({ jwk: { ...jwk, use: 'enc' } })],
    ['a key off its curve', (jwk) => ({ jwk: { ...jwk, x: jwk.y } })],
    ['a key that is no object', () => ({ jwk: 'key' })],
  ])('is refused for what it confirms, %s', async (_name, cnf) => {
    const { domain, settings } = await setup();
    const { publicJwk } = await domain.issueWit({ path: PATH });
    const { token } = await domain.issueWit({ path: PATH, claims: { cnf: cnf(publicJwk) } });
    expect(await checkAt(token, settings, T0)).toEqual(refused('confirmation', 'delegation_malformed'));
  });

  it('is refused for what it confirms when that is an Ed25519 key, of an algorithm a WIT-SVID does not take', async () => {
    const { domain, settings } = await setup();
    const { publicKey } = await generateKeyPair('EdDSA', { crv: 'Ed25519', extractable: true });
    const { token } = await domain.issueWit({ path: PATH, claims: { cnf: { jwk: { ...(await exportJWK(publicKey)), alg: 'EdDSA' } } } });
    expect(await checkAt(token, settings, T0)).toEqual(refused('confirmation', 'delegation_malformed'));
  });

  it('is refused for what it confirms when that is a private key', async () => {
    const { domain, settings } = await setup();
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    const { token } = await domain.issueWit({ path: PATH, claims: { cnf: { jwk: { ...(await exportJWK(privateKey)), alg: 'ES256' } } } });
    expect(await checkAt(token, settings, T0)).toEqual(refused('confirmation', 'delegation_malformed'));
  });

  it.each<[string, unknown]>([
    ['no text', 42],
    ['two parts', 'a.b'],
    ['parts that are no JSON', 'a.b.c'],
    ['a token too long to read', `${'a'.repeat(16_385)}.b.c`],
  ])('is malformed when it is %s', async (_name, token) => {
    const { settings } = await setup();
    expect(await checkAt(token, settings, T0)).toEqual(refused('malformed', 'delegation_malformed'));
  });

  it('is malformed when it names a member twice, and says so when the member is __proto__', async () => {
    const { settings } = await setup();
    const header = base64urlEncodeFromString('{"alg":"ES256","typ":"wit+jwt","typ":"JWT","kid":"k"}');
    expect(await checkAt(`${header}.e30.c2ln`, settings, T0)).toEqual(refused('malformed', 'delegation_malformed'));
    const proto = base64urlEncodeFromString('{"sub":"spiffe://prod.example/a","__proto__":{"exp":1}}');
    expect(await checkAt(`${base64urlEncodeFromString('{"alg":"ES256"}')}.${proto}.c2ln`, settings, T0)).toEqual({
      ...refused('malformed', 'delegation_malformed'),
      detail: PROTO_MEMBER_REFUSAL,
    });
  });
});

describe('the authorities a WIT is checked against', () => {
  it('refuses alike a WIT of a trust domain the source does not know, one that issues no WITs and one with no WIT authority of its kid, and the log alone says which', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const { domain, settings } = await setup();
    const { token } = await domain.issueWit({ path: PATH });
    const noAuthority = refused('trust-domain', 'key_not_authorized');
    expect(await checkAt(token, { ...settings, bundles: () => undefined }, T0)).toEqual(noAuthority);
    const jwtOnly: TrustBundleSource = () => domain.bundle().filter((jwk) => jwk.use === 'jwt-svid');
    expect(await checkAt(token, { ...settings, bundles: jwtOnly }, T0)).toEqual(noAuthority);
    // A key of the WIT's kid that is a JWT-SVID authority is never tried.
    const relabelled: TrustBundleSource = () => domain.bundle().map((jwk) => (jwk.use === 'wit-svid' ? { ...jwk, use: 'jwt-svid' } : jwk));
    expect(await checkAt(token, { ...settings, bundles: relabelled }, T0)).toEqual(noAuthority);
    const rotated: TrustBundleSource = () => domain.bundle().map((jwk) => (jwk.use === 'wit-svid' ? { ...jwk, kid: 'prod.example-wit-2' } : jwk));
    expect(await checkAt(token, { ...settings, bundles: rotated }, T0)).toEqual(noAuthority);
    // The relabelled bundle's refusal, of the same trust domain and cause as the one before it within the minute, is held back to be counted.
    expect(warn.mock.calls).toEqual([
      ['[wit] refused a credential of prod.example (wit-svid): the bundle source knows no such trust domain'],
      ['[wit] refused a credential of prod.example (wit-svid): its bundle holds no authority of this kind'],
      ['[wit] refused a credential of prod.example (wit-svid): its bundle holds no authority with the key ID the credential names'],
    ]);
    warn.mockRestore();
  });

  it('refuses as one no authority vouches for, and nothing to retry, a WIT whose kid names an authority that cannot verify any token', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const { domain, settings } = await setup();
    const { token } = await domain.issueWit({ path: PATH });
    const broken: TrustBundleSource = () => domain.bundle().map((jwk) => (jwk.use === 'wit-svid' ? { ...jwk, key_ops: ['sign'] } : jwk));
    expect(await checkAt(token, { ...settings, bundles: broken }, T0)).toEqual(refused('trust-domain', 'key_not_authorized'));
    expect(warn.mock.calls).toEqual([['[wit] refused a credential of prod.example (wit-svid): the authority the credential names by its key ID cannot verify any signature']]);
    warn.mockRestore();
  });

  it('refuses for its signature a WIT another authority signed under this one’s kid', async () => {
    const { domain, settings } = await setup();
    const impostor = await createTestTrustDomain('prod.example', { now: () => T0 });
    expect(await checkAt((await impostor.issueWit({ path: PATH })).token, settings, T0)).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
    expect((await checkAt((await domain.issueWit({ path: PATH })).token, settings, T0)).ok).toBe(true);
  });

  it('refuses as unavailable, and transient, a WIT whose bundle source fails or is late', async () => {
    const { domain, settings } = await setup();
    const { token } = await domain.issueWit({ path: PATH });
    const failing: TrustBundleSource = () => {
      throw new Error('workload API unavailable');
    };
    expect(await checkAt(token, { ...settings, bundles: failing }, T0)).toEqual(refused('unavailable', 'did_unavailable'));
    expect(await checkAt(token, { ...settings, bundles: () => new Promise(() => {}) }, T0, 20)).toEqual(refused('unavailable', 'deadline_exceeded'));
  });
});

describe('when a WIT holds', () => {
  it('is from its nbf to its exp, each within the clock skew allowed', async () => {
    const { domain, settings } = await setup();
    const { token } = await domain.issueWit({ path: PATH, ttlSec: 600 });
    const at = (sec: number) => checkAt(token, settings, T0 + sec * 1000);
    expect((await at(-5)).ok).toBe(true);
    expect(await at(-6)).toEqual(refused('not-yet-valid', 'delegation_not_yet_valid'));
    expect((await at(604)).ok).toBe(true);
    expect(await at(605)).toEqual(refused('expired', 'delegation_expired'));
  });

  it('is no longer than the verifier accepts, from its nbf, or from now when it states none', async () => {
    const { domain, settings } = await setup();
    expect(MAX_WIT_LIFETIME_SEC).toBe(604_800);
    const day = await domain.issueWit({ path: PATH, ttlSec: DEFAULT_MAX_WIT_LIFETIME_SEC });
    expect((await checkAt(day.token, settings, T0)).ok).toBe(true);
    const longer = await domain.issueWit({ path: PATH, ttlSec: DEFAULT_MAX_WIT_LIFETIME_SEC + 1 });
    expect(await checkAt(longer.token, settings, T0)).toEqual(refused('lifetime', 'delegation_malformed'));
    const unbounded = await domain.issueWit({ path: PATH, ttlSec: 7200, claims: { nbf: undefined } });
    expect((await checkAt(unbounded.token, { ...settings, maxLifetimeSec: 3600 }, T0 + 3600 * 1000)).ok).toBe(true);
    expect(await checkAt(unbounded.token, { ...settings, maxLifetimeSec: 3600 }, T0 + 3599 * 1000)).toEqual(refused('lifetime', 'delegation_malformed'));
  });
});
