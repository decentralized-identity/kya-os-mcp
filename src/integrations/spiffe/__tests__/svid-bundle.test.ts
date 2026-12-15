/**
 * A JWT-SVID against what the trust bundle source answers: which of its keys are the trust
 * domain's JWT authorities, how long the source is waited for, and what it says when it fails.
 */
import type { JWK } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS, verifyJwtSvid, type JwtSvidVerifyOptions, type TrustBundleSource } from '../index.js';
import { createTestTrustDomain, testTrustBundles } from '../testing.js';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-12T09:00:00Z');
const AUDIENCE = 'did:web:gateway.prod.example';
const WORKLOAD = '/ns/agents/sa/planner';

const setup = async () => {
  const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
  const options: JwtSvidVerifyOptions = { bundles: testTrustBundles(domain), audience: AUDIENCE, now: () => T0 };
  return { domain, options };
};

/** The JWT authority of a bundle. */
const authorityOf = (bundle: JWK[]): JWK => bundle.find((jwk) => jwk.use === 'jwt-svid') as JWK;

/** A key with every member of `jwk` but `member`. */
const without = (jwk: JWK, member: string): JWK => Object.fromEntries(Object.entries(jwk).filter(([name]) => name !== member)) as JWK;

describe('the bundle source of a JWT-SVID verifier', () => {
  it('refuses, and does not throw, when the bundle source fails, and takes the same SVID once it answers', async () => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const failing: JwtSvidVerifyOptions = {
      bundles: () => Promise.reject(new Error('workload API unavailable')),
      audience: AUDIENCE,
      now: () => T0,
    };
    expect(await verifyJwtSvid(token, failing)).toEqual({ ok: false, reason: 'unavailable', ...coded('bundle_unavailable') });
    expect((await verifyJwtSvid(token, options)).ok).toBe(true);
  });

  it('asks the source for the trust domain the SVID names, its kid, and the JWT authorities alone', async () => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const bundles = vi.fn(options.bundles);
    expect((await verifyJwtSvid(token, { ...options, bundles })).ok).toBe(true);
    expect(bundles.mock.calls).toEqual([['prod.example', 'prod.example-jwt-1', 'jwt-svid']]);
  });

  describe('what the bundle source answers', () => {
    /** The SVID of the planner, checked against a bundle source that answers `answer`. */
    const checkedAgainst = async (answer: (bundle: JWK[]) => unknown) => {
      const { domain } = await setup();
      const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
      const bundles = (() => answer(domain.bundle())) as unknown as TrustBundleSource;
      return verifyJwtSvid(token, { bundles, audience: AUDIENCE, now: () => T0 });
    };

    it.each<[string, (bundle: JWK[]) => unknown]>([
      ['nothing', () => undefined],
      ['null', () => null],
      ['nothing, later', () => Promise.resolve(undefined)],
    ])('takes a source that answers %s to know nothing of the trust domain', async (_name, answer) => {
      expect(await checkedAgainst(answer)).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
    });

    it('refuses alike an SVID of a trust domain it does not know, one with no JWT authority and one with none of the kid named, and the log alone says which', async () => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      const noAuthority = { ok: false, reason: 'trust-domain', ...coded('key_not_authorized') };
      expect(await checkedAgainst(() => undefined)).toEqual(noAuthority);
      expect(await checkedAgainst((bundle) => bundle.filter((jwk) => jwk.use !== 'jwt-svid'))).toEqual(noAuthority);
      expect(await checkedAgainst((bundle) => bundle.map((jwk) => ({ ...jwk, kid: 'another' })))).toEqual(noAuthority);
      expect(warn.mock.calls).toEqual([
        ['[jwt-svid] refused a credential of prod.example (jwt-svid): the bundle source knows no such trust domain'],
        ['[jwt-svid] refused a credential of prod.example (jwt-svid): its bundle holds no authority of this kind'],
        ['[jwt-svid] refused a credential of prod.example (jwt-svid): its bundle holds no authority with the key ID the credential names'],
      ]);
      warn.mockRestore();
    });

    it.each<[string, (bundle: JWK[]) => unknown]>([
      ['throws', () => {
        throw new Error('workload API unavailable');
      }],
      ['fails later', () => Promise.reject(new Error('workload API unavailable'))],
      ['answers an object', (bundle) => ({ keys: bundle })],
      ['answers a key that is in no list', (bundle) => bundle[0]],
      ['answers text', () => 'prod.example bundle'],
      ['answers a number', () => 42],
      ['answers a set', (bundle) => new Set(bundle)],
      ['answers yes', () => true],
    ])('takes a source that %s as one that failed: the SVID is unavailable, and nothing is said against it', async (_name, answer) => {
      expect(await checkedAgainst(answer)).toEqual({ ok: false, reason: 'unavailable', ...coded('bundle_unavailable') });
    });

    it('reads no further into a bundle than its 256th entry, however long it is', async () => {
      const { domain, options } = await setup();
      const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
      const authority = authorityOf(await (options.bundles('prod.example') as Promise<JWK[]>));
      const read: number[] = [];
      /** A bundle of `length` entries, `authority` at `at` and other entries no key, that notes every entry read. */
      const noting = (length: number, at: number): JWK[] =>
        new Proxy(Array.from({ length }, (_, index) => (index === at ? authority : { use: 'x509-svid' })), {
          get: (target, name, receiver) => {
            if (typeof name === 'string' && /^\d+$/.test(name)) read.push(Number(name));
            return Reflect.get(target, name, receiver);
          },
        }) as JWK[];
      expect((await verifyJwtSvid(token, { ...options, bundles: () => noting(100_000, 0) })).ok).toBe(true);
      expect(Math.max(...read)).toBe(255);
      read.length = 0;
      expect((await verifyJwtSvid(token, { ...options, bundles: () => noting(100_000, 255) })).ok).toBe(true);
      expect(Math.max(...read)).toBe(255);
      read.length = 0;
      expect(await verifyJwtSvid(token, { ...options, bundles: () => noting(100_000, 256) })).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      expect(Math.max(...read)).toBe(255);
    });

    it('passes over an entry of the bundle that is not a key, and tries the keys beside it', async () => {
      expect(await checkedAgainst(() => [null])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      expect(await checkedAgainst(() => [null, 42, 'key', ['key']])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      expect((await checkedAgainst((bundle) => [null, 42, 'key', ['key'], ...bundle])).ok).toBe(true);
    });

    it('waits for the source no longer than it is told, and refuses the SVID as unavailable', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      try {
        const { domain } = await setup();
        const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
        const hang: TrustBundleSource = () => new Promise(() => {});
        let settled: unknown;
        void verifyJwtSvid(token, { bundles: hang, audience: AUDIENCE, now: () => T0 }).then((result) => {
          settled = result;
        });
        await vi.advanceTimersByTimeAsync(DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS - 1);
        expect(settled).toBeUndefined();
        await vi.advanceTimersByTimeAsync(1);
        expect(settled).toEqual({ ok: false, reason: 'unavailable', ...coded('deadline_exceeded') });
        settled = undefined;
        void verifyJwtSvid(token, { bundles: hang, audience: AUDIENCE, now: () => T0, dependencyTimeoutMs: 50 }).then((result) => {
          settled = result;
        });
        await vi.advanceTimersByTimeAsync(49);
        expect(settled).toBeUndefined();
        await vi.advanceTimersByTimeAsync(1);
        expect(settled).toEqual({ ok: false, reason: 'unavailable', ...coded('deadline_exceeded') });
      } finally {
        vi.useRealTimers();
      }
      expect(DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS).toBe(5000);
    });

    it('takes a source that answers in time, however close to the end', async () => {
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      try {
        const { domain } = await setup();
        const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
        const slow: TrustBundleSource = () => new Promise((resolve) => setTimeout(() => resolve(domain.bundle()), 49));
        let settled: { ok: boolean } | undefined;
        void verifyJwtSvid(token, { bundles: slow, audience: AUDIENCE, now: () => T0, dependencyTimeoutMs: 50 }).then((result) => {
          settled = result;
        });
        await vi.advanceTimersByTimeAsync(50);
        await vi.waitFor(() => expect(settled?.ok).toBe(true));
      } finally {
        vi.useRealTimers();
      }
    });

    it.each([Number.NaN, -1, 0, Number.POSITIVE_INFINITY, 2 ** 31, '50', null])('does not wait %s ms for a bundle, and reads no token', async (dependencyTimeoutMs) => {
      const { domain, options } = await setup();
      const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
      const bundles = vi.fn(options.bundles);
      await expect(verifyJwtSvid(token, { ...options, bundles, dependencyTimeoutMs: dependencyTimeoutMs as number })).rejects.toThrow(
        /^\[kya-os\] dependencyTimeoutMs must be a number of milliseconds greater than 0 and at most 2147483647/,
      );
      expect(bundles).not.toHaveBeenCalled();
    });
  });

  describe('the keys of a bundle', () => {
    /** The SVID of the planner, checked against a bundle source that answers `answer`. */
    const checkedAgainst = async (answer: (bundle: JWK[]) => unknown) => {
      const { domain } = await setup();
      const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
      const bundles = (() => answer(domain.bundle())) as unknown as TrustBundleSource;
      return verifyJwtSvid(token, { bundles, audience: AUDIENCE, now: () => T0 });
    };

    it.each<[string, (jwk: JWK) => JWK]>([
      ['no use', (jwk) => without(jwk, 'use')],
      ['the use of an X.509 authority', (jwk) => ({ ...jwk, use: 'x509-svid' })],
      ['the use a JWKS gives a signing key', (jwk) => ({ ...jwk, use: 'sig' })],
      ['a use SPIFFE does not know', (jwk) => ({ ...jwk, use: 'jwt' })],
    ])('are no JWT authority with %s: SPIFFE has a verifier ignore such a key', async (_name, unlike) => {
      expect(await checkedAgainst((bundle) => [unlike(authorityOf(bundle))])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      // The key that says what it is for, beside it, is the trust domain's authority.
      expect((await checkedAgainst((bundle) => [unlike(authorityOf(bundle)), authorityOf(bundle)])).ok).toBe(true);
    });

    it.each<[string, (jwk: JWK) => JWK]>([
      ['coordinates off its curve', (jwk) => ({ ...jwk, x: jwk.y })],
      ['no coordinates at all', (jwk) => ({ kty: 'EC', crv: 'P-256', use: 'jwt-svid', ...(jwk.kid !== undefined ? { kid: jwk.kid } : {}) })],
      ['another type, and none of its members', (jwk) => ({ ...jwk, kty: 'RSA' })],
      ['another curve, and coordinates off it', (jwk) => ({ ...jwk, crv: 'P-384' })],
      ['another algorithm named in it, that its curve is no key for', (jwk) => ({ ...jwk, alg: 'ES384' })],
      ['operations other than verifying', (jwk) => ({ ...jwk, key_ops: ['encrypt'] })],
    ])('take an authority with %s, named by the SVID, as no authority for it: the SVID chose the key, and that is no outage', async (_name, unusable) => {
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      // What an SVID that names no kid is told of such a key, the source's own choice, is in svid-keys.test.ts.
      expect(await checkedAgainst((bundle) => [unusable(authorityOf(bundle))])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      expect(warn.mock.calls).toEqual([['[jwt-svid] refused a credential of prod.example (jwt-svid): the authority the credential names by its key ID cannot verify any signature']]);
      // Beside the authority that signed it, such a key is passed over.
      expect((await checkedAgainst((bundle) => [unusable(authorityOf(bundle)), authorityOf(bundle)])).ok).toBe(true);
      warn.mockRestore();
    });

    it('refuses for its signature only an SVID that no authority it was checked against signed, each of them usable', async () => {
      const { domain } = await setup();
      const other = await createTestTrustDomain('prod.example', { now: () => T0 });
      const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
      const signer = authorityOf(domain.bundle());
      const stranger = { ...authorityOf(other.bundle()), ...(signer.kid !== undefined ? { kid: signer.kid } : {}) };
      const verify = (bundle: JWK[]) => verifyJwtSvid(token, { bundles: () => bundle, audience: AUDIENCE, now: () => T0 });
      expect(await verify([stranger])).toEqual(UNVOUCHED);
      expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
      // One key of the kid it names cannot be used: the SVID named it, and is refused with it, as no outage.
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
      expect(await verify([stranger, { ...signer, x: signer.y }])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      warn.mockRestore();
    });

    it.each(['use', 'kid'])('are not read past an entry whose %s throws when read: the source has failed, and nothing is thrown', async (member) => {
      const throwing = (jwk: JWK): JWK =>
        Object.defineProperty(without(jwk, member), member, {
          enumerable: true,
          get: () => {
            throw new Error(`${member} cannot be read`);
          },
        });
      expect(await checkedAgainst((bundle) => [throwing(authorityOf(bundle)), authorityOf(bundle)])).toEqual({ ok: false, reason: 'unavailable', ...coded('bundle_unavailable') });
    });
  });
});
