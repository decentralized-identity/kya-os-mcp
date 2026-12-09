/**
 * The bounds a WIT, its proof and the request they arrive with are read within, each taken at its
 * bound and refused one past it. A token is made as long as asked by a claim and a header
 * parameter of padding, which nothing reads, so the bound alone decides.
 */
import { describe, expect, it } from 'vitest';
import { MemoryNonceCacheProvider } from '../../../providers/index.js';
import { coded } from '../../../utils/refusal.js';
import { createTestTrustDomain, testTrustBundles } from '../../spiffe/testing.js';
import { presentWorkloadProof, type TestProofInput } from '../testing.js';
import { checkWorkloadProof, workloadProofSettings, type PresentedWorkloadProof } from '../workload-proof.js';
import { MAX_OTHER_TOKENS } from '../wpt.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const TARGET = 'https://gateway.prod.example/mcp';
const PATH = '/ns/agents/sa/planner';

const setup = async () => {
  const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
  const settings = workloadProofSettings(
    { targets: ['https://gateway.prod.example'], replay: new MemoryNonceCacheProvider() },
    { bundles: testTrustBundles(domain), toleranceSec: 5, timeoutMs: 5000 },
  );
  const check = (presented: PresentedWorkloadProof) => checkWorkloadProof(presented, settings, () => T0);
  return { domain, check };
};

const refused = (reason: string, code: Parameters<typeof coded>[0]) => ({ ok: false, reason, ...coded(code) });

/**
 * A compact token of exactly `length` characters, made by `make` with `pad` characters in a claim
 * and `headerPad` in a header parameter. Unpadded base64url never writes a part of 4n + 1
 * characters, so the header's padding reaches a length the claim's alone cannot.
 */
async function tokenOfLength(length: number, make: (pad: number, headerPad: number) => Promise<string>): Promise<string> {
  for (let headerPad = 0; headerPad < 4; headerPad += 1) {
    const bare = await make(0, headerPad);
    const near = Math.max(0, Math.floor(((length - bare.length) * 3) / 4) - 3);
    for (let pad = near; pad < near + 8; pad += 1) {
      const token = await make(pad, headerPad);
      if (token.length === length) return token;
    }
  }
  throw new Error(`no token of ${length} characters`);
}

describe('a WIT', () => {
  it.each<[string, number, boolean]>([
    // The bound is written out here, not read from MAX_WIT_LENGTH, so that a change to it fails here.
    ['at its bound', 16_384, true],
    ['one character past it', 16_385, false],
  ])('is read %s in length, %s characters', async (_name, length, read) => {
    const { domain, check } = await setup();
    let held = await domain.issueWit({ path: PATH });
    const token = await tokenOfLength(length, async (pad, headerPad) => {
      held = await domain.issueWit({ path: PATH, claims: { pad: 'p'.repeat(pad) }, header: { pad: 'h'.repeat(headerPad) } });
      return held.token;
    });
    expect(token).toHaveLength(length);
    const result = await check(await presentWorkloadProof(held, { target: TARGET, method: 'POST' }, { now: () => T0 }));
    expect(result).toEqual(read ? expect.objectContaining({ ok: true }) : refused('wit-malformed', 'delegation_malformed'));
  });
});

describe('a proof', () => {
  it.each<[string, number, boolean]>([
    // The bound is written out here, not read from MAX_PROOF_LENGTH, so that a change to it fails here.
    ['at its bound', 8192, true],
    ['one character past it', 8193, false],
  ])('is read %s in length, %s characters', async (_name, length, read) => {
    const { domain, check } = await setup();
    const wit = await domain.issueWit({ path: PATH });
    let presented: PresentedWorkloadProof | undefined;
    await tokenOfLength(length, async (pad, headerPad) => {
      presented = await presentWorkloadProof(wit, { target: TARGET, method: 'POST', claims: { pad: 'p'.repeat(pad) }, header: { pad: 'h'.repeat(headerPad) } }, { now: () => T0 });
      return presented.proof as string;
    });
    expect((presented as PresentedWorkloadProof).proof).toHaveLength(length);
    expect(await check(presented as PresentedWorkloadProof)).toEqual(read ? expect.objectContaining({ ok: true }) : refused('proof-malformed', 'delegation_malformed'));
  });
});

describe('the other tokens of a request', () => {
  /** `count` other tokens, each named by its own lowercased header field. */
  const tokens = (count: number): Record<string, string> => Object.fromEntries(Array.from({ length: count }, (_, index) => [`x-token-${index}`, `value-${index}`]));
  /** Check a proof that binds `bound` other tokens, for a request that carries `carried`. */
  const checkWith = async (bound: number, carried: number) => {
    const { domain, check } = await setup();
    const input: TestProofInput & { method: string } = { target: TARGET, method: 'POST', otherTokens: tokens(bound) };
    const presented = await presentWorkloadProof(await domain.issueWit({ path: PATH }), input, { now: () => T0 });
    return check({ ...presented, request: { ...presented.request, otherTokens: tokens(carried) } });
  };

  it(`are read when there are ${MAX_OTHER_TOKENS}, each bound by the proof`, async () => {
    expect(await checkWith(MAX_OTHER_TOKENS, MAX_OTHER_TOKENS)).toEqual(expect.objectContaining({ ok: true }));
  });

  it(`are refused when there are ${MAX_OTHER_TOKENS + 1}, as a request the host should not hand over`, async () => {
    expect(await checkWith(MAX_OTHER_TOKENS + 1, MAX_OTHER_TOKENS + 1)).toEqual(refused('proof-request', 'delegation_malformed'));
  });

  it(`are bound by no proof that names ${MAX_OTHER_TOKENS + 1}, which is no proof`, async () => {
    expect(await checkWith(MAX_OTHER_TOKENS + 1, MAX_OTHER_TOKENS)).toEqual(refused('proof-malformed', 'delegation_malformed'));
  });
});
