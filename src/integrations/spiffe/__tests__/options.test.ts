/**
 * The bounds the verifiers of this module are held to: found when a verifier is asked, before any
 * token, credential or directory is read, and not by a request that comes to depend on them.
 */
import { SignJWT, exportJWK, generateKeyPair, type JWK } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import {
  MAX_CLOCK_TOLERANCE_SEC,
  MAX_JWT_SVID_LIFETIME_SEC,
  resolveAgentDeployments,
  verifyAgentDeployment,
  verifyJwtSvid,
  type JwtSvidVerifyOptions,
} from '../index.js';
import { createTestTrustDomain, testTrustBundles } from '../testing.js';
import { T0, world } from './helpers/deployment.js';
import { coded } from '../../../utils/refusal.js';

const AUDIENCE = 'did:web:gateway.prod.example';
const PATH = '/ns/agents/sa/planner';

const svid = async () => {
  const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
  const options: JwtSvidVerifyOptions = { bundles: vi.fn(testTrustBundles(domain)), audience: AUDIENCE, now: () => T0 };
  return { domain, options, token: await domain.issueJwtSvid({ path: PATH, audience: AUDIENCE }) };
};

describe('the most a verifier may be told to allow', () => {
  it('is five minutes of clock skew, and a day of an SVID’s lifetime', () => {
    expect(MAX_CLOCK_TOLERANCE_SEC).toBe(300);
    expect(MAX_JWT_SVID_LIFETIME_SEC).toBe(86_400);
  });

  it.each<[string, number, string]>([
    ['clockToleranceSec', 301, 'clockToleranceSec must be a finite number, from 0 to 300: got 301'],
    ['clockToleranceSec', 1e300, 'clockToleranceSec must be a finite number, from 0 to 300: got 1e+300'],
    ['maxLifetimeSec', 86_401, 'maxLifetimeSec must be a finite number, from 1 to 86400: got 86401'],
    ['maxLifetimeSec', 0, 'maxLifetimeSec must be a finite number, from 1 to 86400: got 0'],
  ])('refuses an SVID verifier told %s of %s, and reads no bundle', async (option, value, message) => {
    const { options, token } = await svid();
    await expect(verifyJwtSvid(token, { ...options, [option]: value })).rejects.toThrow(new RangeError(message));
    expect(options.bundles).not.toHaveBeenCalled();
  });

  it('refuses an SVID verifier told to wait no time for a dependency, and reads no bundle', async () => {
    const { options, token } = await svid();
    await expect(verifyJwtSvid(token, { ...options, dependencyTimeoutMs: 0 })).rejects.toThrow(
      new TypeError('[kya-os] dependencyTimeoutMs must be a number of milliseconds greater than 0 and at most 2147483647 (got 0)'),
    );
    expect(options.bundles).not.toHaveBeenCalled();
  });

  it('takes an SVID verifier told the most of each', async () => {
    const { options, token } = await svid();
    expect((await verifyJwtSvid(token, { ...options, clockToleranceSec: 300, maxLifetimeSec: 86_400, dependencyTimeoutMs: 1 })).ok).toBe(true);
  });

  it('holds an SVID to the most clock skew it allows, and no further', async () => {
    const { options, token } = await svid();
    const after = (sec: number) => verifyJwtSvid(token, { ...options, clockToleranceSec: 300, now: () => T0 + (300 + sec) * 1000 });
    // A token is held to its expiry as `jose` holds it: the second it names is past it.
    expect((await after(299)).ok).toBe(true);
    expect(await after(300)).toEqual({ ok: false, reason: 'expired', ...coded('delegation_expired') });
  });

  it.each<[string, number, string]>([
    ['clockToleranceSec', 301, 'clockToleranceSec must be a finite number, from 0 to 300: got 301'],
    ['keyWaitMs', 0, 'keyWaitMs must be a finite number, from 1 to 2147483647: got 0'],
  ])('refuses a deployment verifier told %s of %s, and resolves no DID', async (option, value, message) => {
    const { options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    await expect(verifyAgentDeployment(await deploy(), { ...options, didResolver: { resolve }, [option]: value })).rejects.toThrow(new RangeError(message));
    expect(resolve).not.toHaveBeenCalled();
    expect((await verifyAgentDeployment(await deploy(), { ...options, [option]: option === 'keyWaitMs' ? 1 : 300 })).ok).toBe(true);
  });

  it.each<[string, number]>([
    ['clockToleranceSec', 301],
    ['keyWaitMs', 0],
    ['directoryWaitMs', 0],
  ])('refuses a directory lookup told %s of %s before the directory is asked', async (option, value) => {
    const { agent, options } = await world();
    const directory = { byAgent: vi.fn(async () => []), byWorkload: vi.fn(async () => []) };
    await expect(resolveAgentDeployments({ agent: agent.did }, directory, { ...options, [option]: value })).rejects.toThrow(RangeError);
    expect(directory.byAgent).not.toHaveBeenCalled();
  });
});

describe('the lookup of the accountable entities a deployment verifier accepts', () => {
  const ANSWERS_LATE = new TypeError(
    'accepted must answer at once, with a list or nothing: an async or generator function answers something else, and every credential would be refused as unavailable',
  );

  it.each<[string, (did: string) => unknown]>([
    ['an async function', (did) => async () => [did]],
    ['an async function bound to a receiver', (did) => (async () => [did]).bind(null)],
    ['an async generator function', (did) =>
      async function* () {
        yield did;
      }],
    ['a generator function', (did) =>
      function* () {
        yield did;
      }],
  ])('is refused when it is %s, and nobody is asked', async (_name, lookup) => {
    const { acme, agent, options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    const accepted = lookup(acme.did) as never;
    await expect(verifyAgentDeployment(await deploy(), { ...options, accepted, didResolver: { resolve } })).rejects.toThrow(ANSWERS_LATE);
    const directory = { byAgent: vi.fn(async () => []), byWorkload: vi.fn(async () => []) };
    await expect(resolveAgentDeployments({ agent: agent.did }, directory, { ...options, accepted })).rejects.toThrow(ANSWERS_LATE);
    expect(resolve).not.toHaveBeenCalled();
    expect(directory.byAgent).not.toHaveBeenCalled();
  });

  it('has a credential refused as unavailable, at every call, when it answers a promise that no async function gave', async () => {
    const { acme, options, deploy } = await world();
    const credential = await deploy();
    const accepted = (() => Promise.resolve([acme.did])) as never;
    for (const _call of [1, 2]) expect(await verifyAgentDeployment(credential, { ...options, accepted })).toEqual({ ok: false, reason: 'unavailable', ...coded('runtime_error') });
  });
});

describe('a bundle source that keeps a copy of a bundle', () => {
  /** An SVID signed by a JWT authority the trust domain published after a copy of its bundle was kept. */
  const rotated = async (kid?: string) => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
    const next: JWK = { ...(await exportJWK(publicKey)), kid: 'prod.example-jwt-2', use: 'jwt-svid' };
    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', typ: 'JWT', ...(kid !== undefined ? { kid } : {}) })
      .setSubject(`spiffe://prod.example${PATH}`)
      .setAudience(AUDIENCE)
      .setIssuedAt(T0 / 1000)
      .setExpirationTime(T0 / 1000 + 300)
      .sign(privateKey);
    return { kept: domain.bundle(), published: [...domain.bundle(), next], token };
  };

  it('is handed the kid the SVID names, and can fetch the bundle again for one it has not seen', async () => {
    const { published, token, ...copy } = await rotated('prod.example-jwt-2');
    let { kept } = copy;
    const bundles = vi.fn((_trustDomain: string, kid: string | undefined) => {
      if (kid !== undefined && !kept.some((jwk) => jwk.kid === kid)) kept = published;
      return kept;
    });
    expect(await verifyJwtSvid(token, { bundles, audience: AUDIENCE, now: () => T0 })).toMatchObject({ ok: true });
    expect(bundles).toHaveBeenCalledWith('prod.example', 'prod.example-jwt-2', 'jwt-svid');
  });

  it('is handed no kid for an SVID that names none', async () => {
    const { published, token } = await rotated();
    const bundles = vi.fn((_trustDomain: string, _kid: string | undefined) => published);
    expect(await verifyJwtSvid(token, { bundles, audience: AUDIENCE, now: () => T0 })).toMatchObject({ ok: true });
    expect(bundles).toHaveBeenCalledWith('prod.example', undefined, 'jwt-svid');
  });

  it('refuses for its trust domain, and not as an outage, an SVID whose kid the bundle does not hold however often it is fetched', async () => {
    const { kept, token } = await rotated('prod.example-jwt-2');
    expect(await verifyJwtSvid(token, { bundles: () => kept, audience: AUDIENCE, now: () => T0 })).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
  });
});
