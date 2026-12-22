/** The same signed grant through the middleware gate and a gateway's standalone verifier. */
import { beforeAll, expect, it } from 'vitest';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import { methodOf } from '../../__tests__/utils/did-documents.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { LIST, PERSON, WALLET, statusListOf } from '../../agent/__tests__/helpers/world.js';
import type { DIDResolver } from '../../delegation/vc-verifier.types.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import type { StatusListIssuers } from '../../utils/statuslist-keeper.js';
import { createPresentedGrantCheck } from '../presented-grant-check.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Person, type Wallet,
} from './helpers/entry-notes.js';

const ORIGIN = new URL(LIST).origin;
const EXACT = { [WALLET]: [LIST] };
const CALL = { toolName: 'orders.place', args: { item: 'tea' } };

let person: Person;
let wallet: Wallet;
let agent: Agent;
let server: GateServer;
let didResolver: DIDResolver;
let lists: Record<'clear' | 'revoked' | 'person', unknown>;

beforeAll(async () => {
  [person, wallet, agent, server] = await Promise.all([personAt(PERSON), walletAt(WALLET), anAgent(), gateServer()]);
  // The wallet signs notes and lists with distinct keys. The list is hosted on another origin.
  const key = await keyOf(WALLET, 'list-signer');
  const document = {
    id: WALLET,
    verificationMethod: [methodOf(wallet.key), methodOf(key)],
    assertionMethod: [wallet.key.kid, key.kid],
  };
  const personDoc = person.document([listSignerService(WALLET)]);
  didResolver = { resolve: async did => did === WALLET ? document : did === PERSON ? personDoc : null };
  const signer = { did: WALLET, key, document };
  lists = {
    clear: await statusListOf(signer, []),
    revoked: await statusListOf(signer, [7]),
    person: await statusListOf({ did: PERSON, key: person.key, document: personDoc }, []),
  };
});

async function present(to: GateServer, list: string = LIST) {
  const grant = await grantBy(person, agent.did, entryOn(list), to.did);
  const entryNote = await entryNoteOf(wallet, grant);
  const holderProof = await proofBy(agent, { ...CALL, audience: to.did, grant: grant.jwt });
  return { ...CALL, grant: grant.jwt, entryNote, holderProof };
}

function readers(list: keyof typeof lists, statusListCacheTtlMs = 0) {
  const fetchProvider = new AnsweringFetchProvider(url => url === LIST ? Response.json(lists[list]) : new Response(null, { status: 404 }));
  const delegation = { didResolver, fetchProvider };
  const checker = createPresentedGrantCheck({
    cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider(), delegation, statusListCacheTtlMs,
  });
  return { checker, delegation, reads: fetchProvider.requested };
}

const cases: [string, StatusListIssuers | undefined, keyof typeof lists, string][] = [
  ['omitted policy preserves wallet admission', undefined, 'clear', 'ran'],
  ['exact assignment', EXACT, 'clear', 'ran'],
  ['origin assignment', { [WALLET]: [ORIGIN] }, 'clear', 'ran'],
  ['exact assignment before another origin signer', { ...EXACT, [PERSON]: [ORIGIN] }, 'clear', 'ran'],
  ['revoked grant', EXACT, 'revoked', 'delegation_revoked'],
  ['person signs instead of the assigned wallet', EXACT, 'person', 'status_signer_untrusted'],
  ['empty policy', {}, 'clear', 'configuration_error'],
  ['wallet assigned only another URL', { [WALLET]: [LIST + '0'] }, 'clear', 'configuration_error'],
  ['unexpected signer for the origin', { [PERSON]: [ORIGIN] }, 'clear', 'configuration_error'],
  ['exact conflict despite matching origin', { [PERSON]: [LIST], [WALLET]: [ORIGIN] }, 'clear', 'configuration_error'],
];

it.each(cases)('%s', async (_, statusListIssuers, list, expected) => {
  const { checker, delegation, reads } = readers(list);
  const trust = { trustedRootWallets: [WALLET], statusListIssuers };
  const presented = await present(server);
  const result = await checker.check(presented, { serverDid: server.did, ...trust });
  const gate = await delegationGate({ server, config: { ...delegation, ...trust } });
  const outcome = await gate.logged(presented.grant, {
    args: CALL.args,
    requestMeta: {
      [KYA_OS_ENTRY_NOTE_META_KEY]: presented.entryNote,
      [KYA_OS_HOLDER_PROOF_META_KEY]: presented.holderProof,
    },
  });
  expect([result.valid ? 'ran' : result.code, outcome]).toEqual([expected, expected]);
  expect(reads).toEqual(expected === 'configuration_error' ? [] : [LIST, LIST]);
});

it('rechecks each tenant’s assignment against a cached list, even for concurrent calls', async () => {
  const other = await gateServer();
  const { checker, reads } = readers('clear', 60_000);
  const check = async (to: GateServer, statusListIssuers: StatusListIssuers) => {
    const result = await checker.check(await present(to), { serverDid: to.did, trustedRootWallets: [WALLET], statusListIssuers });
    return result.valid ? 'ran' : result.code;
  };
  expect(await check(server, EXACT)).toBe('ran');
  expect(await Promise.all([check(other, {}), check(server, EXACT), check(server, {})]))
    .toEqual(['configuration_error', 'ran', 'configuration_error']);
  expect(reads).toEqual([LIST]);
});

it('checks pinned grants under their own issuer unless the operator assigns a signer', async () => {
  const { checker } = readers('clear');
  const presented = await present(server);
  const direct = { serverDid: server.did, trustedRootIssuers: [PERSON] };
  expect(await checker.check(presented, { ...direct, statusListIssuers: EXACT })).toMatchObject({ valid: true });
  const { checker: own } = readers('person');
  expect(await own.check(await present(server), { ...direct, statusListIssuers: {} })).toMatchObject({ valid: true });
});

it('takes a copy at setup for middleware and at the start of each standalone check', async () => {
  const { checker, delegation } = readers('clear');
  const bindings = [LIST];
  const trust = { trustedRootWallets: [WALLET], statusListIssuers: { [WALLET]: bindings } };
  const gate = await delegationGate({ server, config: { ...delegation, ...trust } });
  const presented = await present(server);
  const first = checker.check(presented, { ...trust, serverDid: server.did });
  bindings.pop();
  expect(await first).toMatchObject({ valid: true });
  expect(await checker.check(await present(server), { ...trust, serverDid: server.did })).toMatchObject({ code: 'configuration_error' });
  expect(await gate.logged(presented.grant, {
    args: CALL.args, requestMeta: {
      [KYA_OS_ENTRY_NOTE_META_KEY]: presented.entryNote,
      [KYA_OS_HOLDER_PROOF_META_KEY]: presented.holderProof,
    },
  })).toBe('ran');
});

it.each([
  { [WALLET]: [ORIGIN + '/'] },
  { [PERSON]: [LIST], [WALLET]: [LIST] },
  { [LIST]: [WALLET] },
  { [WALLET + '#entry-note']: [LIST] },
])('refuses malformed or ambiguous assignments before a list read', async statusListIssuers => {
  const { checker, delegation, reads } = readers('clear');
  const trust = { trustedRootWallets: [WALLET], statusListIssuers };
  await expect(delegationGate({ server, config: { ...delegation, ...trust } })).rejects.toThrow(/statusListIssuers/);
  expect(await checker.check(await present(server), { serverDid: server.did, ...trust })).toMatchObject({ code: 'configuration_error' });
  expect(reads).toEqual([]);
});

it('does not silently ignore a map beside a custom resolver or on the wrong server', async () => {
  let calls = 0;
  const delegation = { didResolver, statusListResolver: { checkStatus: async () => { calls++; return false; } } };
  const trust = { trustedRootWallets: [WALLET], statusListIssuers: EXACT };
  await expect(delegationGate({ server, config: { ...delegation, ...trust } })).rejects.toThrow(/statusListResolver/);
  const options = { cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider(), delegation };
  const checker = createPresentedGrantCheck(options);
  expect(await checker.check(await present(server), { serverDid: server.did, ...trust })).toMatchObject({ code: 'configuration_error' });
  expect(calls).toBe(0);
  const misplaced = { ...delegation, statusListIssuers: EXACT };
  expect(() => createPresentedGrantCheck({ ...options, delegation: misplaced })).toThrow(/delegation.statusListIssuers/);
});

it('a signer assignment cannot authorize a fetch to a private host', async () => {
  const { checker, reads } = readers('clear');
  const list = 'https://127.0.0.1/status/1';
  const result = await checker.check(await present(server, list), {
    serverDid: server.did, trustedRootWallets: [WALLET], statusListIssuers: { [WALLET]: [list] },
  });
  expect(result).toMatchObject({ valid: false, code: 'host_refused' });
  expect(reads).toEqual([]);
});
