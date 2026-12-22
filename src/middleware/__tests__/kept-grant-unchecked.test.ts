/**
 * A grant the server kept, whose credential it cannot verify again just now: its status list is down,
 * or a DID document cannot be read. That says nothing of the grant, and the list may be gone for good,
 * so the call is still answered `needs_authorization`, with the request the server signed for its agent,
 * and the answer says so: `unchecked`, and the very reason the same grant is refused with when a call
 * brings it. A client can then try again before it has the person asked for another. A kept grant that
 * is refused for good leaves both out, and one good grant among several runs the tool, whatever became
 * of the others.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { hangFor, stopTheClock } from '../../__tests__/utils/deadlines.js';
import { logger } from '../../logging/index.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider, NonceCacheProvider } from '../../providers/base.js';
import { MemoryGrantStore } from '../../providers/grant-store.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import type { CredentialStatus } from '../../types/protocol.js';
import { WITHHELD_SUFFIX } from '../../utils/thrown-words.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const SESSION = 'a-session';
const LIST_WORDS = 'connect ECONNREFUSED 10.1.2.3:443';
const ASKED = { error: 'needs_authorization' };
/** The deadline of every case, which passes only where a list hangs. */
const DEADLINE_MS = 50;
stopTheClock();
const never = hangFor(DEADLINE_MS);
/** An answer without the two members a kept grant that could not be checked adds: the person is asked, and nothing speaks against it. */
const plainly = (answer: 'ran' | Record<string, unknown>) => {
  expect(answer).toMatchObject(ASKED);
  return Object.keys(answer).filter((member) => member === 'unchecked' || member === 'reason');
};
/** The answer to a call whose kept grant could not be checked, by the refusal of a call that `brought` that grant. */
const askedUnchecked = (brought: 'ran' | Record<string, unknown>) => {
  expect(brought).toMatchObject({ error: 'delegation_invalid', reason: expect.any(String), unchecked: true });
  return { ...ASKED, unchecked: true, reason: (brought as Record<string, unknown>).reason, scopes: ['orders:place'] };
};
/** What a DID with no document in a case is looked for at: no case reads a network. */
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;

/** What a status list answers: its grants stand, they are revoked, or it fails or hangs. */
type List = 'good' | 'revoked' | 'fails' | 'hangs';
const listOf = (name: string): string => `https://lists.wallet.example/${name}`;

let server: GateServer;
let elsewhere: GateServer;
let wallet: Wallet;
let person: Person;
let agent: Agent;
let another: Agent;
/** Two grants of the person's to the agent, one to another agent, one to the agent for another scope, and one for another server. */
let first: Grant;
let second: Grant;
let others: Grant;
let narrow: Grant;
let foreign: Grant;
let note: string;
beforeAll(async () => {
  [server, elsewhere, wallet, person, agent, another] = await Promise.all([
    gateServer(), gateServer(), walletAt(WALLET), personAt(PERSON), anAgent(), anAgent(),
  ]);
  [first, second, others, narrow, foreign] = await Promise.all([
    grantBy(person, agent.did, entryOn(listOf('first')), server.did),
    grantBy(person, agent.did, entryOn(listOf('second')), server.did),
    grantBy(person, another.did, entryOn(listOf('others')), server.did),
    grantBy(person, agent.did, entryOn(listOf('narrow')), server.did, ({ vc: { credentialSubject: { delegation } } }) => {
      // A credential says its scopes twice.
      Object.assign(delegation, { scopes: ['orders:read'] });
      delegation.constraints.scopes = ['orders:read'];
    }),
    grantBy(person, agent.did, entryOn(listOf('first')), elsewhere.did),
  ]);
  note = await entryNoteOf(wallet, first);
});
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
});
afterEach(() => { vi.restoreAllMocks(); });

const warned = (): string[] => vi.mocked(logger.warn).mock.calls.map((said) => JSON.stringify(said));

/** A gate that keeps its grants, with the lists and the DID documents it reads, which a case changes as it goes. */
async function shop(config: KyaOsDelegationConfig = {}, nonceCache?: NonceCacheProvider) {
  const lists: Record<string, List> = {};
  const documents = new Map<string, DIDDocument>();
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
  const store = new MemoryGrantStore();
  const gate = await delegationGate({
    server,
    grantStore: store,
    ...(nonceCache === undefined ? {} : { nonceCache }),
    config: {
      holderBinding: 'enforce',
      trustedRootIssuers: [PERSON],
      dependencyTimeoutMs: DEADLINE_MS,
      // Each call reads the DID documents anew.
      verificationCache: { ttlMs: 0 },
      didResolver: { resolve: async (did) => documents.get(did) ?? null },
      fetchProvider: nothingServed,
      statusListResolver: {
        checkStatus: async ({ statusListCredential }: CredentialStatus) => {
          const now = lists[String(statusListCredential)] ?? 'good';
          if (now === 'fails') throw new Error(LIST_WORDS);
          return now === 'hangs' ? never<boolean>() : now === 'revoked';
        },
      },
      ...config,
    },
  });
  const proof = async (names: string) => ({ [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { audience: server.did, grant: names }) });
  return {
    runs: gate.runs,
    documents,
    set: (name: string, now: List) => { lists[listOf(name)] = now; },
    /** Has the server keep `grant` as a call that brought it would, for `sessionId` or for its agent alone. */
    keep: (grant: Grant, { of = agent.did, sessionId }: { of?: string; sessionId?: string } = {}) => store.bind({
      id: grant.payload.jti, agentDid: of, responsibleParty: PERSON, scopes: ['orders:place'], credentialJwt: grant.jwt,
      issuedAt: Date.now(), status: 'active', ...(sessionId === undefined ? {} : { sessionId }),
    }),
    /** The answer to a call that brings `grant`, with its agent's proof. */
    withGrant: async (grant: Grant, beside: Record<string, unknown> = {}) =>
      gate.refusal(grant.jwt, { requestMeta: { ...(await proof(grant.jwt)), ...beside } }, SESSION),
    /** The answer to a call without a grant, whose proof names `names` (default: none). */
    withProof: async (names = 'none') => gate.refusal(undefined, { requestMeta: await proof(names) }, SESSION),
    /** The answer to a call that brings neither a grant nor a proof, in the session. */
    bare: () => gate.refusal(undefined, {}, SESSION),
    signedInSession: async () => gate.challengedInSession({ requestMeta: await proof('none') }),
  };
}

/** How a call without its grant finds the kept one: by its agent's proof, or by its session alone. */
const WAYS = {
  'by its agent': { config: {}, call: (at: Awaited<ReturnType<typeof shop>>) => at.withProof() },
  'by its session': { config: { holderBinding: 'off' }, call: (at: Awaited<ReturnType<typeof shop>>) => at.bare() },
} as const;
const EACH_WAY = Object.keys(WAYS) as (keyof typeof WAYS)[];
/** What the operator reads of each fault, which the caller is not told, and the code beside it. */
const FAULTS = [['fails', 'status_unavailable'], ['hangs', 'deadline_exceeded']] as const;

describe.each(EACH_WAY)('a kept grant found %s', (way) => {
  const { config, call } = WAYS[way];

  it.each(FAULTS)('whose list %s is said to be unchecked, with the reason the same grant is refused with when a call brings it', async (how, code) => {
    const at = await shop(config);
    expect(await at.withGrant(first)).toBe('ran');
    expect(await call(at)).toBe('ran');
    at.set('first', how);
    const brought = await at.withGrant(first);
    vi.mocked(logger.warn).mockClear();
    const answer = await call(at);
    expect(answer).toMatchObject(askedUnchecked(brought));
    expect(JSON.stringify(answer)).not.toContain(LIST_WORDS);
    expect(warned().filter((line) => line.includes('could not be checked') && line.includes('orders.place') && line.includes(`"code":"${code}"`))).toHaveLength(1);
    expect(at.runs()).toBe(2);

    at.set('first', 'good');
    expect(await call(at)).toBe('ran');
  });

  it("whose person's DID has no document just now is said so too", async () => {
    const at = await shop(config);
    expect(await at.withGrant(first)).toBe('ran');
    at.documents.delete(PERSON);
    expect(await call(at)).toMatchObject(askedUnchecked(await at.withGrant(first)));
  });

  it('that is revoked has the person asked, as before', async () => {
    const at = await shop(config);
    expect(await at.withGrant(first)).toBe('ran');
    at.set('first', 'revoked');
    expect(plainly(await call(at))).toEqual([]);
  });

  it('for another server has the person asked, as before', async () => {
    const at = await shop(config);
    await at.keep(foreign, { sessionId: SESSION });
    expect(plainly(await call(at))).toEqual([]);
  });

  it.each([['an agent', 'others', () => others], ['a scope', 'narrow', () => narrow]])('kept for %s its credential does not name has the person asked, though its list is down', async (_what, list, kept) => {
    const at = await shop(config);
    await at.keep(kept(), { sessionId: SESSION });
    at.set(list, 'fails');
    expect(plainly(await call(at))).toEqual([]);
  });

  it.each([['first', 'second'], ['second', 'first']])('beside another runs the tool where one is good and the %s list is down', async (down) => {
    const at = await shop(config);
    await at.keep(first, { sessionId: SESSION });
    await at.keep(second, { sessionId: SESSION });
    at.set(down, 'fails');
    expect(await call(at)).toBe('ran');
  });

  it.each([['first', 'second'], ['second', 'first']])('beside another is unchecked where the %s list is down and the %s grant is revoked', async (down, revoked) => {
    const at = await shop(config);
    await at.keep(first, { sessionId: SESSION });
    await at.keep(second, { sessionId: SESSION });
    at.set(down, 'fails');
    at.set(revoked, 'revoked');
    expect(await call(at)).toMatchObject({ ...ASKED, unchecked: true });
    expect(at.runs()).toBe(0);
  });
});

describe('a kept grant that cannot be checked, by what the call proves', () => {
  it('is not what a proof that names another grant asks for, so the answer does not say it', async () => {
    const at = await shop();
    await at.keep(first);
    at.set('first', 'fails');
    expect(plainly(await at.withProof(second.jwt))).toEqual([]);
    expect(await at.withProof(first.jwt)).toMatchObject({ ...ASKED, unchecked: true });
  });

  it("admitted by a wallet's note is unchecked while the wallet's DID has no document", async () => {
    const at = await shop({ trustedRootIssuers: undefined, trustedRootWallets: [WALLET] });
    const noted = { [KYA_OS_ENTRY_NOTE_META_KEY]: note };
    expect(await at.withGrant(first, noted)).toBe('ran');
    expect(await at.withProof()).toBe('ran');
    at.documents.delete(WALLET);
    expect(await at.withProof()).toMatchObject(askedUnchecked(await at.withGrant(first, noted)));
  });

  it('is not looked at where the use of the proof could not be looked up: the call is refused, and asks nobody', async () => {
    const down = new MemoryNonceCacheProvider();
    const at = await shop({ holderBinding: 'warn' }, down);
    await at.keep(first, { sessionId: SESSION });
    vi.spyOn(down, 'consume').mockRejectedValue(new Error('the store of used proofs is down'));
    at.set('first', 'fails');
    const answer = await at.withProof();
    expect(answer).toEqual({ error: 'holder_binding_failed', reason: expect.any(String), unchecked: true });
  });

  it("is said under the server's signature, in the client's session", async () => {
    const at = await shop();
    await at.keep(first);
    at.set('first', 'fails');
    const { answer, verified } = await at.signedInSession();
    expect(answer).toMatchObject({ ...ASKED, unchecked: true, reason: expect.stringMatching(new RegExp(`${WITHHELD_SUFFIX}$`)) });
    expect(verified).toBe(true);
  });
});
