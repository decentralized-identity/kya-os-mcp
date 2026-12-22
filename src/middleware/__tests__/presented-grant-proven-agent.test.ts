/**
 * Whose proof a call without a grant carries, as `createPresentedGrantCheck` tells a host that
 * answers such a call with a grant request signed for that agent. It is asked of the same instance
 * as a presented grant is, over the same store of used proofs, so one proof answers one question
 * once. A proof states whether its call presents a grant, so one made for either kind of call is no
 * proof of the other, and one that names a grant is still good for the check of that grant.
 */

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { proofStating } from '../../delegation/__tests__/helpers/request-proofs.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import type { NonceCacheProvider } from '../../providers/base.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import type { DetachedProof } from '../../types/protocol.js';
import { createPresentedGrantCheck, type PresentedGrantVerdict } from '../presented-grant-check.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const SHOP = 'did:web:shop.example';
const OTHER_SHOP = 'did:web:other-shop.example';
const LIST = 'https://lists.wallet.example/1';
const CALL = { toolName: 'orders.place', args: { item: 'tea' } };

let wallet: Wallet;
let person: Person;
let agent: Agent;
let stranger: Agent;
let grant: Grant;
let note: string;
const documents = new Map<string, DIDDocument>();

beforeAll(async () => {
  [wallet, person, agent, stranger] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), anAgent()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), SHOP);
  note = await entryNoteOf(wallet, grant);
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

/** Every line logged at a level an operator sees by default, with its level. */
const logged: string[] = [];
beforeEach(() => {
  logged.length = 0;
  for (const level of ['info', 'warn', 'error'] as const) {
    vi.spyOn(logger, level).mockImplementation((line: unknown) => void logged.push(`${level}: ${String(line)}`));
  }
});
afterEach(() => vi.restoreAllMocks());

/** One instance, and the two questions a host asks it of {@link CALL} to one server. */
const host = (nonceCache: NonceCacheProvider = new MemoryNonceCacheProvider(), more: { dependencyTimeoutMs?: number } = {}) => {
  const grants = createPresentedGrantCheck({
    cryptoProvider: new NodeCryptoProvider(),
    nonceCache,
    delegation: { didResolver: { resolve: async (did) => documents.get(did) ?? null }, statusListResolver: { checkStatus: async () => false }, ...more },
  });
  return {
    provenAgent: (holderProof?: unknown, serverDid = SHOP) => grants.provenAgent({ ...CALL, holderProof }, { serverDid }),
    check: async (holderProof: unknown, trust: { trustedRootWallets: string[] } | { trustedRootIssuers: string[] } = { trustedRootWallets: [WALLET] }) =>
      inShort(await grants.check({ ...CALL, grant: grant.jwt, entryNote: note, holderProof }, { serverDid: SHOP, ...trust })),
  };
};
const inShort = (verdict: PresentedGrantVerdict): string => (verdict.valid ? `valid, ${verdict.holder}` : `${verdict.stage}, ${verdict.code}`);

/** A proof the agent makes of {@link CALL} without a grant, with what a case makes it for instead. */
const bareProof = (instead: Partial<Parameters<typeof proofBy>[1]> = {}, by: Agent = agent) =>
  proofBy(by, { ...CALL, audience: SHOP, ...instead });
/** The proof the agent makes of {@link CALL} under its grant. */
const grantProof = () => bareProof({ grant: grant.jwt });

describe('whose proof a call without a grant carries', () => {
  it('is the agent that made one for this call and this server, as an object or its JSON text', async () => {
    const { provenAgent } = host();
    expect(await provenAgent(await bareProof())).toBe(agent.did);
    expect(await provenAgent(JSON.stringify(await bareProof({}, stranger)))).toBe(stranger.did);
    expect(logged).toEqual([]);
  });

  it("is nobody's where the call carries none, which is an agent's first call and nothing to log", async () => {
    expect(await host().provenAgent()).toBeUndefined();
    expect(logged).toEqual([]);
  });

  it.each<[string, () => Promise<boolean>, RegExp]>([
    ['fails', async () => Promise.reject(new Error('connect ECONNREFUSED 10.1.2.3:443')), /connect ECONNREFUSED/],
    ['does not answer in time', () => new Promise<boolean>(() => undefined), /did not answer within 50 ms/],
  ])("is nobody's where the store of used proofs %s, which is logged as a proof that could not be checked", async (_what, consume, why) => {
    const { provenAgent } = host(Object.assign(new MemoryNonceCacheProvider(), { consume }), { dependencyTimeoutMs: 50 });
    expect(await provenAgent(await bareProof())).toBeUndefined();
    expect(logged).toEqual([expect.stringMatching(why)]);
    expect(logged[0]).toMatch(/^error: .* carries a holder proof that could not be checked: /);
  });

  it.each<[string, () => Promise<unknown>, RegExp]>([
    ['made for another tool', () => bareProof({ toolName: 'orders.cancel' }), /not bound/],
    ['made for other arguments', () => bareProof({ args: { item: 'coffee' } }), /not bound/],
    ['made for another server', () => bareProof({ audience: OTHER_SHOP }), /audience/],
    ["in another agent's name", async () => {
      const made = await bareProof();
      return { ...made, meta: { ...made.meta, did: stranger.did } };
    }, /not bound/],
    ['by an agent that is no did:key', async () => {
      const made = await bareProof();
      return { ...made, meta: { ...made.meta, did: 'did:web:agent.example' } };
    }, /did:key/],
    ['with no agent', async () => ({ ...(await bareProof()), meta: {} }), /names no agent/],
    ['whose agent is a number', async () => ({ ...(await bareProof()), meta: { did: 7 } }), /names no agent/],
    ['with no meta', async () => ({ jws: (await bareProof()).jws }), /names no agent/],
    ['with no signature', async () => ({ meta: (await bareProof()).meta }), /no proof/],
    ['that says nothing of a grant', () => proofStating(agent.key, undefined, {}, SHOP, CALL), /does not state/],
    ['that says neither', () => proofStating(agent.key, 'some', {}, SHOP, CALL), /neither/],
    ['whose header is no JSON', async () => ({ ...(await bareProof()), jws: 'e.e.e' }), /no proof/],
    ['that is no JSON', async () => '{', /no proof/],
    ['that is null', async () => null, /no proof/],
    ['that is a number', async () => 7, /no proof/],
  ])("is nobody's for one %s, and the log says why", async (_what, made, why) => {
    expect(await host().provenAgent(await made())).toBeUndefined();
    expect(logged).toEqual([expect.stringMatching(why)]);
    expect(logged[0]).toMatch(/^warn: .*orders\.place/);
  });

  it('writes what a caller sent in one line of the log', async () => {
    const made = await bareProof();
    await host().provenAgent({ ...made, meta: { ...made.meta, did: 'did:we\nwarn forged:agent' } });
    expect(logged).toHaveLength(1);
    expect(logged[0]).not.toContain('\n');
  });

  it.each([undefined, null, {}, { serverDid: ' ' }])('is nobody where the server is %j, which is logged and thrown for nothing', async (server) => {
    const grants = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider() });
    expect(await grants.provenAgent({ ...CALL, holderProof: await bareProof() }, server as unknown as { serverDid: string })).toBeUndefined();
    expect(logged).toEqual([expect.stringMatching(/^error: .*orders\.place/)]);
  });

  it('is nobody where the store of used proofs fails, which is logged', async () => {
    class Down extends MemoryNonceCacheProvider {
      override consume(): Promise<boolean> {
        return Promise.reject(new Error('the store is down'));
      }
    }
    expect(await host(new Down()).provenAgent(await bareProof())).toBeUndefined();
    expect(logged.filter((line) => line.includes('without a grant'))).toHaveLength(1);
  });
});

describe('one proof, whichever of the two questions is asked', () => {
  it('answers once, when it comes twice in turn or two copies come together', async () => {
    const { provenAgent } = host();
    const [twice, together] = [await bareProof(), await bareProof()];
    expect([await provenAgent(twice), await provenAgent(twice)]).toEqual([agent.did, undefined]);
    const answers = await Promise.all([provenAgent(together), provenAgent(together)]);
    expect(answers.filter((did) => did === agent.did)).toHaveLength(1);
  });

  it('is spent for the check of a grant once it has named its agent, under a list that would take it beside one', async () => {
    const pinned = { trustedRootIssuers: [PERSON] };
    const enforcing = createPresentedGrantCheck({
      cryptoProvider: new NodeCryptoProvider(),
      nonceCache: new MemoryNonceCacheProvider(),
      delegation: {
        holderBinding: 'enforce', requestBinding: 'prefer',
        didResolver: { resolve: async (did) => documents.get(did) ?? null },
        statusListResolver: { checkStatus: async () => false },
      },
    });
    const ask = async (holderProof: DetachedProof) =>
      inShort(await enforcing.check({ ...CALL, grant: grant.jwt, holderProof }, { serverDid: SHOP, ...pinned }));
    const [fresh, spent] = [await bareProof(), await bareProof()];
    // 'prefer' takes a proof that states no grant beside a pinned root's grant, so only its use refuses the second.
    expect(await ask(fresh)).toBe('valid, bound');
    expect(await enforcing.provenAgent({ ...CALL, holderProof: spent }, { serverDid: SHOP })).toBe(agent.did);
    expect(await ask(spent)).toBe('holder-proof, holder_binding_failed');
    expect(await enforcing.provenAgent({ ...CALL, holderProof: fresh }, { serverDid: SHOP })).toBeUndefined();
  });

  it('is left unspent where it names a grant, so a host that asks both refuses no honest call, and it is good once', async () => {
    const { provenAgent, check } = host();
    const made = await grantProof();
    expect(await provenAgent(made)).toBeUndefined();
    expect(logged).toEqual([]);
    expect([await check(made), await check(made)]).toEqual(['valid, bound', 'holder-proof, holder_binding_failed']);
    expect(await provenAgent(made)).toBeUndefined();
  });

  it.each<[string, Parameters<typeof proofStating>[2]]>([
    ['delegationRef', { delegationRef: 'urn:uuid:7' }],
    ['delegationChainDigest', { delegationChainDigest: `sha256:${'0'.repeat(64)}` }],
  ])('names no agent where its %s names a grant, whatever its header states', async (_member, payload) => {
    expect(await host().provenAgent(await proofStating(agent.key, 'none', payload, SHOP, CALL))).toBeUndefined();
  });

  it('is no proof beside a grant a wallet admitted where it states none, and is spent by that check', async () => {
    const { provenAgent, check } = host();
    const made = await bareProof();
    expect(await check(made)).toBe('holder-proof, holder_binding_failed');
    expect(await provenAgent(made)).toBeUndefined();
  });

  it("is kept under its own server, so one server's never uses up another's", async () => {
    const repeating = new (class extends NodeCryptoProvider {
      override async randomBytes(length: number): Promise<Uint8Array> {
        return new Uint8Array(length).fill(7);
      }
    })();
    const made = (audience: string) => generateRequestProof({ identity: agent.key, crypto: repeating, ...CALL, audience });
    const [here, there] = [await made(SHOP), await made(OTHER_SHOP)];
    expect(here.meta.nonce).toBe(there.meta.nonce);
    const { provenAgent } = host();
    expect([await provenAgent(here), await provenAgent(there, OTHER_SHOP), await provenAgent(there, OTHER_SHOP)]).toEqual([agent.did, agent.did, undefined]);
  });
});
