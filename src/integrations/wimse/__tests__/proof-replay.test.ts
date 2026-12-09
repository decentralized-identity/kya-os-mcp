/**
 * A proof is accepted once: through the replay store, scoped to the sending workload, held until
 * the proof can no longer be accepted, and asked only once everything else has held. And how the
 * verifier of proofs is configured.
 */
import { decodeJwt } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { MemoryNonceCacheProvider } from '../../../providers/index.js';
import { coded } from '../../../utils/refusal.js';
import { createTestTrustDomain, testTrustBundles } from '../../spiffe/testing.js';
import { presentWorkloadProof } from '../testing.js';
import {
  checkWorkloadProof,
  workloadProofSettings,
  type PresentedWorkloadProof,
  type WorkloadProofOptions,
  type WorkloadProofReplayStore,
  type WorkloadProofSettings,
} from '../workload-proof.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const TARGET = 'https://gateway.prod.example/mcp';
const SHARED = { toleranceSec: 5, timeoutMs: 5000 };

const setup = async (replay: WorkloadProofReplayStore = new MemoryNonceCacheProvider()) => {
  const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
  const settings = workloadProofSettings({ targets: ['https://gateway.prod.example'], replay }, { ...SHARED, bundles: testTrustBundles(domain) });
  const wit = await domain.issueWit({ path: '/ns/agents/sa/planner' });
  const present = (jti?: string, ttlSec = 60) =>
    presentWorkloadProof(wit, { target: TARGET, method: 'POST', ...(jti !== undefined ? { jti } : {}), ttlSec }, { now: () => T0 });
  return { domain, settings, present };
};

/** Check what is presented on a clock that reads `nowMs`. */
const checkAt = (presented: PresentedWorkloadProof, settings: WorkloadProofSettings, nowMs: number) => checkWorkloadProof(presented, settings, () => nowMs);

const refused = (reason: string, code: Parameters<typeof coded>[0]) => ({ ok: false, reason, ...coded(code) });

describe('a proof presented again', () => {
  it('is refused, however it is presented again, and the first presentation is not', async () => {
    const { settings, present } = await setup();
    const presented = await present();
    expect((await checkAt(presented, settings, T0)).ok).toBe(true);
    expect(await checkAt(presented, settings, T0 + 1000)).toEqual(refused('proof-replayed', 'holder_binding_failed'));
    // A new proof with the same jti is the same proof to the store.
    const again = await present(decodeJwt(presented.proof).jti);
    expect(await checkAt(again, settings, T0)).toEqual(refused('proof-replayed', 'holder_binding_failed'));
  });

  it('is refused by every verifier that shares the store, and taken once by one that keeps its own', async () => {
    const shared = new MemoryNonceCacheProvider();
    const first = await setup(shared);
    const presented = await first.present();
    const second = workloadProofSettings({ targets: ['https://gateway.prod.example'], replay: shared }, { ...SHARED, bundles: testTrustBundles(first.domain) });
    const own = workloadProofSettings(
      { targets: ['https://gateway.prod.example'], replay: new MemoryNonceCacheProvider() },
      { ...SHARED, bundles: testTrustBundles(first.domain) },
    );
    expect((await checkAt(presented, first.settings, T0)).ok).toBe(true);
    expect(await checkAt(presented, second, T0)).toEqual(refused('proof-replayed', 'holder_binding_failed'));
    expect((await checkAt(presented, own, T0)).ok).toBe(true);
  });

  it('is recorded for its sender alone, until no replica within the clock skew allowed can accept it', async () => {
    const consume = vi.fn(async () => true);
    const { settings, present } = await setup({ consume });
    expect((await checkAt(await present('jti-1', 60), settings, T0 + 10_000)).ok).toBe(true);
    // 60 seconds from T0, 5 of clock skew a verifier allows a proof, and 5 more a replica's clock may run behind, 10 of which have passed.
    expect(consume.mock.calls).toEqual([['jti-1', 60, 'spiffe://prod.example/ns/agents/sa/planner']]);
  });

  it('is refused by a replica whose clock runs behind by the skew allowed, for as long as that replica would accept it', async () => {
    let real = T0;
    // One store for the fleet, with a conditional insert and an expiry it keeps by its own clock, as Redis SET NX EX does.
    const held = new Map<string, number>();
    const consume: WorkloadProofReplayStore['consume'] = async (nonce, ttlSeconds, sender) => {
      const key = JSON.stringify([sender, nonce]);
      if ((held.get(key) ?? 0) > real) return false;
      held.set(key, real + ttlSeconds * 1000);
      return true;
    };
    const { settings, present } = await setup({ consume });
    const presented = await present('jti-1', 30);
    const behind = SHARED.toleranceSec * 1000;
    expect((await checkAt(presented, settings, real)).ok).toBe(true);
    // The lagging replica accepts a proof until its own clock reads exp and the skew: 40 seconds from now by the store's clock.
    for (const later of [1_000, 34_999, 36_000, 39_999]) {
      real = T0 + later;
      expect(await checkAt(presented, settings, real - behind)).toEqual(refused('proof-replayed', 'holder_binding_failed'));
    }
    real = T0 + 40_001;
    expect(await checkAt(presented, settings, real - behind)).toEqual(refused('proof-expired', 'delegation_expired'));
  });

  it('is not recorded when anything else refuses it', async () => {
    const consume = vi.fn(async () => true);
    const { settings, present } = await setup({ consume });
    const presented = await present();
    expect((await checkAt({ ...presented, request: { ...presented.request, path: '/admin' } }, settings, T0)).ok).toBe(false);
    expect((await checkAt(presented, settings, T0 + 3_600_000)).ok).toBe(false);
    expect(consume).not.toHaveBeenCalled();
  });

  it.each<[string, unknown]>([
    ['false', false],
    ['nothing', undefined],
    ['text', 'true'],
    ['one', 1],
  ])('is taken for a replay when the store answers %s', async (_name, answer) => {
    const { settings, present } = await setup({ consume: async () => answer as boolean });
    expect(await checkAt(await present(), settings, T0)).toEqual(refused('proof-replayed', 'holder_binding_failed'));
  });
});

describe('a replay store that fails', () => {
  it('refuses the proof as unavailable, transient, and says nothing of what the store said', async () => {
    const { settings, present } = await setup({
      consume: async () => {
        throw new Error('redis at 10.0.0.7:6379 refused the connection');
      },
    });
    const result = await checkAt(await present(), settings, T0);
    expect(result).toEqual(refused('proof-unavailable', 'runtime_error'));
    expect(JSON.stringify(result)).not.toContain('10.0.0.7');
  });

  it('refuses the proof as late once the store has not answered within the dependency timeout', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const settings = workloadProofSettings(
      { targets: ['https://gateway.prod.example'], replay: { consume: () => new Promise(() => {}) } },
      { ...SHARED, timeoutMs: 20, bundles: testTrustBundles(domain) },
    );
    const wit = await domain.issueWit({ path: '/ns/agents/sa/planner' });
    const presented = await presentWorkloadProof(wit, { target: TARGET, method: 'POST' }, { now: () => T0 });
    expect(await checkAt(presented, settings, T0)).toEqual(refused('proof-unavailable', 'deadline_exceeded'));
  });
});

describe('a proof the replay store answers for late', () => {
  /** A store that answers once the clock reads `answeredAt`, as one that is slow does, and records what it is asked as the memory store does. */
  const lateStore = (clock: { ms: number }, answeredAt: number) => {
    const memory = new MemoryNonceCacheProvider();
    return {
      memory,
      consume: vi.fn(async (nonce: string, ttlSeconds: number, sender: string) => {
        clock.ms = answeredAt;
        return memory.consume(nonce, ttlSeconds, sender);
      }),
    };
  };
  /** The proof lives 60 seconds and the clock skew allowed is 5: past 65 seconds from T0, the clock reads it expired. */
  const lateCheck = async (answeredAt: number, witTtlSec?: number) => {
    const clock = { ms: T0 };
    const store = lateStore(clock, answeredAt);
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const settings = workloadProofSettings({ targets: ['https://gateway.prod.example'], replay: store }, { ...SHARED, bundles: testTrustBundles(domain) });
    const wit = await domain.issueWit({ path: '/ns/agents/sa/planner', ...(witTtlSec !== undefined ? { ttlSec: witTtlSec } : {}) });
    const presented = await presentWorkloadProof(wit, { target: TARGET, method: 'POST', ttlSec: 60 }, { now: () => T0 });
    return { store, settings, presented, result: await checkWorkloadProof(presented, settings, () => clock.ms) };
  };

  it('is accepted when the clock still reads it valid once the store has answered', async () => {
    expect((await lateCheck(T0 + 64_999)).result.ok).toBe(true);
  });

  it('is refused as expired once the clock reads past its exp and the skew, and its jti stays used', async () => {
    const { store, settings, presented, result } = await lateCheck(T0 + 65_000);
    expect(result).toEqual(refused('proof-expired', 'delegation_expired'));
    expect(store.consume).toHaveBeenCalledTimes(1);
    expect(await checkAt(presented, settings, T0)).toEqual(refused('proof-replayed', 'holder_binding_failed'));
  });

  it('is refused for its WIT when the WIT expired first while the store was awaited', async () => {
    // The WIT lives 30 seconds: past 35 from T0 it is expired, while its proof still holds.
    expect((await lateCheck(T0 + 35_000, 30)).result).toEqual(refused('wit-expired', 'delegation_expired'));
    expect((await lateCheck(T0 + 34_999, 30)).result.ok).toBe(true);
  });

  it('is refused as the clock\'s fault when the clock throws once the store has answered', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const settings = workloadProofSettings({ targets: ['https://gateway.prod.example'], replay: new MemoryNonceCacheProvider() }, { ...SHARED, bundles: testTrustBundles(domain) });
    const wit = await domain.issueWit({ path: '/ns/agents/sa/planner' });
    const presented = await presentWorkloadProof(wit, { target: TARGET, method: 'POST' }, { now: () => T0 });
    const readings = [T0];
    const now = (): unknown => {
      const next = readings.shift();
      if (next === undefined) throw new Error('clock gone');
      return next;
    };
    expect(await checkWorkloadProof(presented, settings, now)).toEqual(refused('wit-clock', 'runtime_error'));
  });
});

describe('the verifier of proofs', () => {
  const replay = new MemoryNonceCacheProvider();
  const bundles = () => undefined;

  it.each<[string, unknown]>([
    ['no targets', []],
    ['a target that is no list', 'https://gateway.prod.example'],
    ['a target with a path', ['https://gateway.prod.example/mcp']],
    ['a target with a query', ['https://gateway.prod.example?a']],
    ['a target with a fragment', ['https://gateway.prod.example#a']],
    ['a target by plain http', ['http://gateway.prod.example']],
    ['a target that is no URI', ['gateway.prod.example']],
  ])('is not made with %s', (_name, targets) => {
    expect(() => workloadProofSettings({ targets, replay } as WorkloadProofOptions, { ...SHARED, bundles })).toThrow(
      /^workloadProofs\.targets must list the https origins this verifier is addressed at/,
    );
  });

  it('is made with targets as their origins, a trailing slash or none', () => {
    const settings = workloadProofSettings({ targets: ['https://Gateway.prod.example/', 'https://gw.example:443'], replay }, { ...SHARED, bundles });
    expect(settings.proof.origins).toEqual(['https://gateway.prod.example', 'https://gw.example']);
    expect(settings.proof.aliases).toEqual([]);
  });

  it('is made with aliases as they are written, beside its targets or with none', () => {
    const aliases = ['https://API.example.com/agents/planner/mcp', 'https://api.example.com:443'];
    const beside = workloadProofSettings({ targets: ['https://gateway.prod.example'], aliases, replay }, { ...SHARED, bundles });
    expect([beside.proof.origins, beside.proof.aliases]).toEqual([['https://gateway.prod.example'], aliases]);
    for (const targets of [undefined, []]) {
      const alone = workloadProofSettings({ ...(targets !== undefined ? { targets } : {}), aliases, replay }, { ...SHARED, bundles });
      expect([alone.proof.origins, alone.proof.aliases]).toEqual([[], aliases]);
    }
  });

  it.each<[string, Partial<WorkloadProofOptions>]>([
    ['neither targets nor aliases', {}],
    ['no targets and no aliases', { targets: [], aliases: [] }],
    ['targets that are no list, whatever its aliases', { targets: 'https://gateway.prod.example' as never, aliases: ['https://api.example.com/mcp'] }],
  ])('is not made with %s', (_name, addressedBy) => {
    expect(() => workloadProofSettings({ ...addressedBy, replay } as WorkloadProofOptions, { ...SHARED, bundles })).toThrow(
      /^workloadProofs\.targets must list the https origins this verifier is addressed at/,
    );
  });

  it.each<[string, unknown]>([
    ['aliases that are no list', 'https://api.example.com/mcp'],
    ['an alias that is no text', [42]],
    ['an alias by plain http', ['http://api.example.com/mcp']],
    ['an alias that is no URI', ['api.example.com/mcp']],
    ['an alias with a query', ['https://api.example.com/mcp?a=1']],
    ['an alias with a fragment', ['https://api.example.com/mcp#a']],
    ['an alias with a user', ['https://user@api.example.com/mcp']],
    ['an alias with a space', ['https://api.example.com/m cp']],
    ['an alias with a backslash', ['https://api.example.com\\mcp']],
    ['an alias with no host', ['https:///mcp']],
  ])('is not made with %s', (_name, aliases) => {
    expect(() => workloadProofSettings({ targets: ['https://gateway.prod.example'], aliases, replay } as WorkloadProofOptions, { ...SHARED, bundles })).toThrow(
      /^workloadProofs\.aliases must list the exact https URIs callers address this verifier by/,
    );
  });

  it.each<[string, unknown]>([
    ['no store', undefined],
    ['a store with no consume', { has: async () => false }],
  ])('is not made with %s', (_name, store) => {
    expect(() => workloadProofSettings({ targets: ['https://gateway.prod.example'], replay: store } as WorkloadProofOptions, { ...SHARED, bundles })).toThrow(TypeError);
  });

  it.each<[string, number]>([
    ['maxProofLifetimeSec', 0],
    ['maxProofLifetimeSec', 3601],
    ['maxWitLifetimeSec', 0],
    ['maxWitLifetimeSec', 604_801],
  ])('is not made with %s of %s', (option, value) => {
    expect(() => workloadProofSettings({ targets: ['https://gateway.prod.example'], replay, [option]: value }, { ...SHARED, bundles })).toThrow(RangeError);
  });

  it('is not made with no options at all', () => {
    expect(() => workloadProofSettings(undefined as unknown as WorkloadProofOptions, { ...SHARED, bundles })).toThrow(
      new TypeError('workloadProofs must be an object with targets or aliases, and replay'),
    );
  });
});
