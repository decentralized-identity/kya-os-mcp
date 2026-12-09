/**
 * The one identity rule: each form a workload presents verifies into one workload identity, the
 * same SPIFFE ID whichever form, and each form's refusals keep its own name. End to end, a
 * workload fetches its SVIDs from the Workload API and the verifier reads its bundles from it too.
 */
import { importJWK } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { MemoryNonceCacheProvider } from '../../../providers/index.js';
import { coded } from '../../../utils/refusal.js';
import { certificatesIn, workloadApiBundles, type TrustBundleSource } from '../../spiffe/index.js';
import { createTestTrustDomain, createTestWorkloadApi, testTlsPeer, testTrustBundles, type TestTrustDomain } from '../../spiffe/testing.js';
import { presentWorkloadProof, type HeldWit } from '../testing.js';
import { tokenHash } from '../token-hash.js';
import type { WorkloadProofReplayStore } from '../workload-proof.js';
import { createWorkloadIdentityVerifier, presentsOnly, type WorkloadIdentityOptions } from '../workload-identity.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const GATEWAY = 'spiffe://prod.example/ns/mesh/sa/gateway';
const GATEWAY_URL = 'https://gateway.prod.example';
const PLANNER = '/ns/agents/sa/planner';
const WORKLOAD = `spiffe://prod.example${PLANNER}`;

const options = (domain: TestTrustDomain, more: Partial<WorkloadIdentityOptions> = {}): WorkloadIdentityOptions => ({
  bundles: testTrustBundles(domain),
  audience: GATEWAY,
  workloadProofs: { targets: [GATEWAY_URL], replay: new MemoryNonceCacheProvider() },
  now: () => T0,
  ...more,
});

const refused = (reason: string, code: Parameters<typeof coded>[0]) => ({ ok: false, reason, ...coded(code) });

describe('a workload identity, in each form it is presented', () => {
  it('is the same workload, with when it ends, the key it proved and the form it came in', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const verifier = createWorkloadIdentityVerifier(options(domain));
    const svid = await verifier.verify({ svid: await domain.issueJwtSvid({ path: PLANNER, audience: GATEWAY }) });
    const x509 = await verifier.verify({ x509Svid: testTlsPeer((await domain.issueX509Svid({ path: PLANNER })).chain) });
    const wit = await verifier.verify(
      await presentWorkloadProof(await domain.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 }),
    );
    expect(svid).toMatchObject({ ok: true, identity: { spiffeId: WORKLOAD, expiresAt: T0 + 300_000, form: 'jwt-svid' } });
    expect(svid.ok && 'confirmation' in svid.identity).toBe(false);
    expect(x509).toMatchObject({ ok: true, identity: { spiffeId: WORKLOAD, expiresAt: T0 + 3_600_000, form: 'x509-svid', confirmation: { 'x5t#S256': expect.any(String) } } });
    expect(wit).toMatchObject({ ok: true, identity: { spiffeId: WORKLOAD, expiresAt: T0 + 3_600_000, form: 'wit', confirmation: { jkt: expect.any(String) } } });
  });

  it('carries through a WIT the transaction token its proof bound, and none when it bound none, and is checked against the other tokens the request carried', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const verifier = createWorkloadIdentityVerifier(options(domain));
    const wit = await domain.issueWit({ path: PLANNER });
    const input = { target: `${GATEWAY_URL}/mcp`, method: 'POST', otherTokens: { 'x-user-token': 'user-1' } };
    const bound = await verifier.verify(await presentWorkloadProof(wit, { ...input, transactionToken: 'txn-1' }, { now: () => T0 }));
    expect(bound).toMatchObject({ ok: true, identity: { form: 'wit', transactionToken: await tokenHash('txn-1') } });
    const unbound = await verifier.verify(await presentWorkloadProof(wit, input, { now: () => T0 }));
    expect(unbound.ok && Object.keys(unbound.identity)).toEqual(['spiffeId', 'expiresAt', 'form', 'digest', 'confirmation']);
  });

  it('reads the clock of the system when it is given none', async () => {
    const domain = await createTestTrustDomain('prod.example');
    const { now: _fixed, ...systemClock } = options(domain);
    const verified = await createWorkloadIdentityVerifier(systemClock).verify({ svid: await domain.issueJwtSvid({ path: PLANNER, audience: GATEWAY }) });
    expect(verified).toMatchObject({ ok: true, identity: { spiffeId: WORKLOAD } });
  });

  it('is fetched by the workload from the Workload API, and verified against the bundles the gateway reads from it', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const planner = createTestWorkloadApi({ domain, path: PLANNER });
    const gateway = createTestWorkloadApi({ domain, path: '/ns/mesh/sa/gateway' });
    const verifier = createWorkloadIdentityVerifier(options(domain, { bundles: workloadApiBundles(gateway) }));

    const [jwt] = (await planner.fetchJwtSvid({ audience: [GATEWAY] })).svids;
    const [x509] = (await planner.fetchX509Svid()).svids;
    const [fetched] = (await (planner.fetchWitSvid as NonNullable<typeof planner.fetchWitSvid>)({})).svids;
    if (jwt === undefined || x509 === undefined || fetched === undefined) throw new Error('the Workload API served no SVID');
    const key = JSON.parse(fetched.witSvidKey) as { alg: string };
    const wit: HeldWit = { token: fetched.witSvid, alg: key.alg, privateKey: (await importJWK(key)) as CryptoKey };

    for (const presented of [
      { svid: jwt.svid },
      { x509Svid: testTlsPeer(certificatesIn(x509.x509Svid)) },
      await presentWorkloadProof(wit, { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 }),
    ]) {
      const verified = await verifier.verify(presented);
      expect(verified.ok && verified.identity.spiffeId).toBe(WORKLOAD);
    }
  });
});

describe('what the one rule refuses', () => {
  it('names each form’s own refusal after its prefix', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const elsewhere = await createTestTrustDomain('elsewhere.example', { now: () => T0 });
    const verifier = createWorkloadIdentityVerifier(options(domain));
    expect(await verifier.verify({ svid: await domain.issueJwtSvid({ path: PLANNER, audience: 'spiffe://prod.example/other' }) })).toEqual(
      refused('svid-audience', 'chain_invalid'),
    );
    expect(await verifier.verify({ x509Svid: testTlsPeer((await elsewhere.issueX509Svid({ path: PLANNER })).chain) })).toEqual(refused('x509-trust-domain', 'key_not_authorized'));
    expect(await verifier.verify({ x509Svid: 'a chain' })).toEqual(refused('x509-malformed', 'delegation_malformed'));
    expect(await verifier.verify({ wit: 'a.b.c', proof: 'a.b.c', request: { method: 'POST', path: '/mcp' } })).toEqual(refused('wit-malformed', 'delegation_malformed'));
    const presented = await presentWorkloadProof(await domain.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
    for (const request of [null, 'POST /mcp']) expect(await verifier.verify({ ...presented, request })).toEqual(refused('proof-request', 'delegation_malformed'));
  });

  it.each<[string, unknown]>([
    ['nothing', undefined],
    ['text', 'spiffe://prod.example/ns/agents/sa/planner'],
    ['an object of no form', { spiffeId: WORKLOAD }],
    ['two forms at once', { svid: 'a.b.c', x509Svid: [] }],
    ['what a host attested itself, which no verifier is presented', { attestation: { spiffeId: WORKLOAD, expiresAt: T0 + 60_000 } }],
    ['what a host attested beside a form', { attestation: { spiffeId: WORKLOAD, expiresAt: T0 + 60_000 }, svid: 'a.b.c' }],
    [
      'a form that throws when it is read',
      {
        get svid() {
          throw new Error('gone');
        },
      },
    ],
  ])('refuses %s as no form', async (_name, presented) => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    expect(await createWorkloadIdentityVerifier(options(domain)).verify(presented)).toEqual(refused('form', 'delegation_malformed'));
  });

  it('refuses an X.509-SVID handed over as bytes, however valid, unless it is told the host vouches for them', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const { chain } = await domain.issueX509Svid({ path: PLANNER });
    // The chain is public: read from a header a caller can set, it names whoever the caller likes.
    const refusal = await createWorkloadIdentityVerifier(options(domain)).verify({ x509Svid: chain });
    expect(refusal).toMatchObject({ ...refused('x509-unauthenticated', 'configuration_error'), detail: expect.stringMatching(/^a certificate chain was handed over as bytes/) });
    const vouching = createWorkloadIdentityVerifier(options(domain, { trustCallerSuppliedChain: true }));
    expect(await vouching.verify({ x509Svid: chain })).toMatchObject({ ok: true, identity: { spiffeId: WORKLOAD, form: 'x509-svid' } });
    // The socket is taken either way.
    expect((await vouching.verify({ x509Svid: testTlsPeer(chain) })).ok).toBe(true);
    expect(() => createWorkloadIdentityVerifier(options(domain, { trustCallerSuppliedChain: 'yes' as never }))).toThrow(new TypeError('trustCallerSuppliedChain must be true or false'));
  });

  it.each<[string, object, boolean]>([
    ['an attestation and nothing else', { attestation: { spiffeId: WORKLOAD, expiresAt: T0 + 60_000 } }, true],
    ['an attestation that is nothing, and nothing else', { attestation: undefined }, true],
    ['an attestation beside a JWT-SVID', { attestation: {}, svid: 'a.b.c' }, false],
    ['an attestation beside an X.509-SVID', { attestation: {}, x509Svid: [] }, false],
    ['an attestation beside a WIT', { attestation: {}, wit: 'a.b.c', proof: 'a.b.c', request: {} }, false],
    ['a JWT-SVID', { svid: 'a.b.c' }, false],
    ['no form at all', {}, false],
  ])('says whether the one form presented is what a host attested: %s', (_name, presented, alone) => {
    expect(presentsOnly(presented, 'attestation')).toBe(alone);
  });

  it('refuses a WIT at a verifier configured to accept none, and one whose clock gives no instant', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const presented = await presentWorkloadProof(await domain.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
    const { workloadProofs: _none, ...without } = options(domain);
    expect(await createWorkloadIdentityVerifier(without).verify(presented)).toEqual(refused('wit-unaccepted', 'configuration_error'));
    expect(await createWorkloadIdentityVerifier(options(domain, { now: () => Number.NaN })).verify(presented)).toEqual(refused('wit-clock', 'runtime_error'));
  });

  it('refuses a WIT as one no authority vouches for, with nothing to retry, where the Workload API has no WIT-SVID profile, and takes the other forms', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const gateway = createTestWorkloadApi({ domain, path: '/ns/mesh/sa/gateway' }, { witSvids: false });
    const verifier = createWorkloadIdentityVerifier(options(domain, { bundles: workloadApiBundles(gateway) }));
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const presented = await presentWorkloadProof(await domain.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
    expect(await verifier.verify(presented)).toEqual(refused('wit-trust-domain', 'key_not_authorized'));
    expect(await verifier.verify(presented)).toMatchObject({ reason: 'wit-trust-domain', transient: false });
    expect((await verifier.verify({ svid: await domain.issueJwtSvid({ path: PLANNER, audience: GATEWAY }) })).ok).toBe(true);
    expect((await verifier.verify({ x509Svid: testTlsPeer((await domain.issueX509Svid({ path: PLANNER })).chain) })).ok).toBe(true);
    warn.mockRestore();
  });

  it('reads what is presented once: a request that changes once read is held to what it said first', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const presented = await presentWorkloadProof(await domain.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
    let reads = 0;
    const request = {
      method: 'POST',
      get path() {
        reads += 1;
        return reads === 1 ? '/mcp' : '/admin';
      },
    };
    expect((await createWorkloadIdentityVerifier(options(domain)).verify({ ...presented, request })).ok).toBe(true);
    expect(reads).toBe(1);
  });
});

describe('a WIT and its proof, checked once their bundle has answered', () => {
  /** A verifier whose bundle source answers `seconds` later by the verifier's own clock, and the presentation of a WIT of `witTtlSec` with a proof of 30 seconds. */
  const afterAWait = async (seconds: number, witTtlSec = 3600) => {
    let real = T0;
    const domain = await createTestTrustDomain('prod.example', { now: () => real });
    const inner = testTrustBundles(domain);
    const slow: TrustBundleSource = async (trustDomain, kid, use) => {
      real += seconds * 1000;
      return inner(trustDomain, kid, use);
    };
    const verifier = createWorkloadIdentityVerifier(options(domain, { bundles: slow, now: () => real }));
    const wit = await domain.issueWit({ path: PLANNER, ttlSec: witTtlSec });
    const presented = await presentWorkloadProof(wit, { target: `${GATEWAY_URL}/mcp`, method: 'POST', ttlSec: 30 }, { now: () => real });
    return { verifier, presented };
  };

  it('are held to the clock as it reads after the wait, as a JWT-SVID and an X.509-SVID are', async () => {
    const within = await afterAWait(34);
    expect((await within.verifier.verify(within.presented)).ok).toBe(true);
    const proofOver = await afterAWait(40);
    expect(await proofOver.verifier.verify(proofOver.presented)).toEqual(refused('proof-expired', 'delegation_expired'));
    const witOver = await afterAWait(40, 20);
    expect(await witOver.verifier.verify(witOver.presented)).toEqual(refused('wit-expired', 'delegation_expired'));
  });

  it('are refused for the clock only once it is read: what refuses a WIT before then keeps its own reason', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const elsewhere = await createTestTrustDomain('elsewhere.example', { now: () => T0 });
    const verifier = createWorkloadIdentityVerifier(options(domain, { now: () => Number.NaN }));
    const present = async (from: TestTrustDomain) => presentWorkloadProof(await from.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
    expect(await verifier.verify(await present(domain))).toEqual(refused('wit-clock', 'runtime_error'));
    expect(await verifier.verify({ ...(await present(domain)), wit: 'a.b.c' })).toEqual(refused('wit-malformed', 'delegation_malformed'));
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    expect(await verifier.verify(await present(elsewhere))).toMatchObject({ reason: 'wit-trust-domain' });
    warn.mockRestore();
  });

  it('wait for the bundle source and the replay store within one dependency timeout between them', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
      const inner = testTrustBundles(domain);
      const store = new MemoryNonceCacheProvider();
      const after = <T>(ms: number, answer: () => T | Promise<T>): Promise<T> => new Promise((resolve) => setTimeout(() => resolve(answer()), ms));
      /** A verification with 100 ms for its dependencies, whose bundle source and replay store each take as long as told, and when it reaches the store. */
      const start = async (bundleMs: number, replayMs: number) => {
        let reached: () => void = () => undefined;
        const storeAsked = new Promise<void>((resolve) => {
          reached = resolve;
        });
        const consume: WorkloadProofReplayStore['consume'] = (nonce, ttl, sender) => {
          reached();
          return after(replayMs, () => store.consume(nonce, ttl, sender));
        };
        const verifier = createWorkloadIdentityVerifier(
          options(domain, {
            dependencyTimeoutMs: 100,
            bundles: (trustDomain, kid, use) => after(bundleMs, () => inner(trustDomain, kid, use)),
            workloadProofs: { targets: [GATEWAY_URL], replay: { consume } },
          }),
        );
        const presented = await presentWorkloadProof(await domain.issueWit({ path: PLANNER }), { target: `${GATEWAY_URL}/mcp`, method: 'POST' }, { now: () => T0 });
        let settled: unknown;
        const result = verifier.verify(presented).then((outcome) => (settled = outcome));
        return { result, storeAsked, settled: () => settled };
      };

      // The bundle takes 60 of the 100 ms, and the store answers within the 40 it left.
      const inTime = await start(60, 30);
      await vi.advanceTimersByTimeAsync(60);
      await inTime.storeAsked;
      await vi.advanceTimersByTimeAsync(30);
      expect(await inTime.result).toMatchObject({ ok: true });

      // Each wait is within the timeout, and the two together are not: the store is given up on at 100 ms, not at 160.
      const together = await start(60, 60);
      await vi.advanceTimersByTimeAsync(60);
      await together.storeAsked;
      await vi.advanceTimersByTimeAsync(39);
      expect(together.settled()).toBeUndefined();
      await vi.advanceTimersByTimeAsync(100);
      expect(await together.result).toEqual(refused('proof-unavailable', 'deadline_exceeded'));

      const bundleAlone = await start(110, 0);
      await vi.advanceTimersByTimeAsync(100);
      expect(await bundleAlone.result).toEqual(refused('wit-unavailable', 'deadline_exceeded'));
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('the one verifier', () => {
  it.each<[string, Partial<WorkloadIdentityOptions>, RegExp]>([
    ['no bundle source', { bundles: undefined as never }, /bundles/],
    ['no audience', { audience: undefined as never }, /audience/],
    ['a clock that is no function', { now: 42 as never }, /now/],
    ['a dependency timeout no timer keeps', { dependencyTimeoutMs: 0 }, /dependencyTimeoutMs/],
    ['proof options with no replay store', { workloadProofs: { targets: [GATEWAY_URL] } as never }, /workloadProofs\.replay/],
  ])('is not made with %s', async (_name, more, message) => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    expect(() => createWorkloadIdentityVerifier(options(domain, more))).toThrow(message);
  });

  it.each<[string, Partial<WorkloadIdentityOptions>]>([
    ['more clock skew than any verifier allows', { clockToleranceSec: 301 }],
    ['a JWT-SVID lifetime of nothing', { maxJwtSvidLifetimeSec: 0 }],
  ])('is not made with %s', async (_name, more) => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    expect(() => createWorkloadIdentityVerifier(options(domain, more))).toThrow(RangeError);
  });
});
