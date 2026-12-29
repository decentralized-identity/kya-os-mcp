/**
 * The gate's call records (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"): with
 * `delegation.callRecords` set, a call a listed wallet's grant allowed is told to the sink once the
 * tool has answered, and a call it refused only where the agent's proof of that call verified. The
 * arguments are taken before the tool runs. A grant of no listed wallet, a sink that throws and one
 * that never answers change nothing for the call. The sender deduplicates stops after delivery.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { createCallRecordSender } from '../../delegation/call-record-sender.js';
import { testWallets } from '../../delegation/__tests__/helpers/call-record-wallets.js';
import { canonicalArgumentsOf } from '../../delegation/call-record-arguments.js';
import { callRecordSink } from '../../delegation/call-record-tap.js';
import type { CallRecordSink } from '../../delegation/call-record-sink.js';
import type { CallRecordCall, CallRecordSigner, CallRecordStop } from '../../delegation/call-record-signing.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import type { FetchProvider } from '../../providers/base.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import { personGrantRefusals } from '../testing/index.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import type { OperatorList } from '../../delegation/operator-list.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';
const ARGS = { item: 'tea', quantity: 2 };

let wallet: Wallet;
let person: Person;
let agent: Agent;
let server: GateServer;
let grant: Grant;
let note: string;
const documents = new Map<string, DIDDocument>();
const resolver: DIDResolver = { resolve: async (did) => documents.get(did) ?? null };
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
const clear: StatusListResolver = { checkStatus: async () => false };

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  server = { ...server, did: "did:web:shop.example" };
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did, (payload) => {
    payload.vc.credentialSubject.delegation.metadata = { callRecords: WALLET };
  });
  note = await entryNoteOf(wallet, grant);
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** A sink that keeps what it is told, in order, with the tool's own runs among them. */
function spySink(over: Partial<CallRecordSink> = {}) {
  const told: Array<['record', CallRecordCall, CallRecordSigner] | ['stopped', CallRecordStop, CallRecordSigner]> = [];
  const sink: CallRecordSink = {
    record: (call, signer) => void told.push(['record', call, signer]),
    stopped: (stop, signer) => void told.push(['stopped', stop, signer]),
    ...over,
  };
  return { sink, told };
}

/** A call under the grant and its note, with the agent's proof of it unless `proved` is false. */
/** What a case gives the gate: a sink, which `callRecordSink` makes what the gate calls, and the rest of `delegation`. */
type Given = Omit<KyaOsDelegationConfig, 'callRecords'> & { callRecords?: CallRecordSink };
const gateConfig = ({ callRecords, ...rest }: Given): KyaOsDelegationConfig => ({ ...rest, ...(callRecords === undefined ? {} : { callRecords: callRecordSink(callRecords) }) });

async function callUnder(config: Given, options: { scopeId?: string; tool?: Parameters<typeof delegationGate>[0]['tool']; proved?: boolean; presented?: string } = {}) {
  const { scopeId, tool, proved = true, presented = grant.jwt } = options;
  const gate = await delegationGate({
    server,
    scopeId,
    ...(tool === undefined ? {} : { tool }),
    config: { statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, trustedRootWallets: [WALLET], ...gateConfig(config) },
  });
  const requestMeta = {
    [KYA_OS_ENTRY_NOTE_META_KEY]: note,
    ...(proved ? { [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { toolName: 'orders.place', args: ARGS, audience: server.did, grant: grant.jwt }) } : {}),
  };
  const outcome = await gate.logged(presented, { args: ARGS, requestMeta });
  return { gate, outcome };
}

describe('a call a listed wallet\'s grant allowed', () => {
  it('is told to the sink once, after the tool answered, with the grant, the agent, the wallet, the scope and the arguments', async () => {
    const { sink, told } = spySink();
    const ran: string[] = [];
    const tool = async () => void ran.push(`ran after ${told.length} told`);
    const { outcome } = await callUnder({ callRecords: sink }, { tool });
    expect(outcome).toBe('ran');
    expect(ran).toEqual(['ran after 0 told']);
    expect(told).toHaveLength(1);
    const [kind, call, signer] = told[0]!;
    expect(kind).toBe('record');
    expect(call).toMatchObject({ wallet: WALLET, grant: grant.payload.jti, agent: agent.did, scopes: ['orders:place'], outcome: 'allowed', at: expect.any(Number) });
    expect(Buffer.from((call as CallRecordCall).arguments).toString()).toBe(Buffer.from(canonicalArgumentsOf(ARGS)!).toString());
    expect(signer).toMatchObject({ did: server.did, kid: expect.stringContaining(server.did) });
  });

  it('is told too when the tool fails with its own error: the call was allowed', async () => {
    const { sink, told } = spySink();
    const tool = async () => {
      throw new Error('out of stock');
    };
    await expect(callUnder({ callRecords: sink }, { tool })).rejects.toThrow('out of stock');
    expect(told.map(([kind]) => kind)).toEqual(['record']);
  });

  it('carries the arguments as they were before the tool ran, though the tool changes its own', async () => {
    const { sink, told } = spySink();
    const tool = async (args: Record<string, unknown>) => {
      args.item = 'coffee';
      delete args.quantity;
    };
    await callUnder({ callRecords: sink }, { tool });
    expect(Buffer.from((told[0]![1] as CallRecordCall).arguments).toString()).toBe('{"item":"tea","quantity":2}');
  });

  it('is told to no sink where none is set', async () => {
    const { outcome } = await callUnder({});
    expect(outcome).toBe('ran');
  });

  it('is answered as before when the sink throws, rejects or never answers', async () => {
    for (const over of [
      { record: () => { throw new Error('sink down'); } },
      { record: () => Promise.reject(new Error('sink down')) },
      { record: () => new Promise<void>(() => undefined) },
    ]) {
      const unhandled = vi.fn();
      process.on('unhandledRejection', unhandled);
      const { sink } = spySink(over);
      const { outcome } = await callUnder({ callRecords: sink });
      await new Promise<void>((resolve) => setImmediate(resolve));
      process.off('unhandledRejection', unhandled);
      expect(outcome).toBe('ran');
      expect(unhandled).not.toHaveBeenCalled();
    }
  });
});

describe('a call that is not told', () => {
  it('is no call of a grant a listed wallet admitted', async () => {
    const { sink, told } = spySink();
    const gate = await delegationGate({ server, trustedRootIssuers: [PERSON], config: { statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, ...gateConfig({ callRecords: sink }) } });
    await gate.logged(grant.jwt, { args: ARGS });
    expect(told).toEqual([]);
  });

  it('is refused for a missing proof of the agent', async () => {
    const { sink, told } = spySink();
    const { outcome } = await callUnder({ callRecords: sink }, { proved: false });
    expect(outcome).not.toBe('ran');
    expect(told).toEqual([]);
  });
});

describe('a call refused for its scope', () => {
  it('is told as refused, with insufficient_scope, where the agent\'s proof of the call verified', async () => {
    const { sink, told } = spySink();
    const { outcome } = await callUnder({ callRecords: sink }, { scopeId: 'orders:cancel' });
    expect(outcome).not.toBe('ran');
    expect(told).toHaveLength(1);
    expect(told[0]![1]).toMatchObject({ outcome: 'refused', reason: 'insufficient_scope', scopes: ['orders:cancel'], wallet: WALLET, agent: agent.did });
  });

  it('is not told where the proof did not verify', async () => {
    const { sink, told } = spySink();
    await callUnder({ callRecords: sink }, { scopeId: 'orders:cancel', proved: false });
    expect(told).toEqual([]);
  });
});

describe('a grant the operator\'s list denies', () => {
  const listing = (answer: unknown): OperatorList => ({ isDenied: async () => answer as boolean });

  it('is told as a stop with the grant, the agent and the wallet, and as no call', async () => {
    const { sink, told } = spySink();
    const { outcome } = await callUnder({ callRecords: sink, operatorList: listing(true) });
    expect(outcome).not.toBe('ran');
    expect(told.map(([kind]) => kind)).toEqual(['stopped']);
    expect(told[0]![1]).toMatchObject({ wallet: WALLET, grant: grant.payload.jti, agent: agent.did, at: expect.any(Number) });
  });

  it('is not told where the list cannot answer, which says nothing of the grant', async () => {
    const { sink, told } = spySink();
    await callUnder({ callRecords: sink, operatorList: { isDenied: async () => { throw new Error('down'); } } });
    expect(told).toEqual([]);
  });
});

describe('a grant the gate kept, which the agent calls under with no grant to present', () => {
  const metaFor = async (named: string) => ({ requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { toolName: 'orders.place', args: ARGS, audience: server.did, grant: named }) } });

  /** A gate whose list denies nothing until `deny.now` is set, and a session in which the agent presented the grant once. */
  async function remembered(sink: CallRecordSink) {
    const deny = { now: false };
    const gate = await delegationGate({
      server,
      config: { statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, trustedRootWallets: [WALLET], operatorList: { isDenied: async () => deny.now }, ...gateConfig({ callRecords: sink }) },
    });
    const session = await gate.session();
    const first = await gate.callWith(grant.jwt, { args: ARGS, requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: note, ...(await metaFor(grant.jwt)).requestMeta } }, session);
    const again = async () => gate.callWith(undefined, { args: ARGS, ...(await metaFor(grant.jwt)) }, session);
    return { first, again, deny };
  }

  it('is told as an allowed call, by the credential\'s own id', async () => {
    const { sink, told } = spySink();
    const { first, again } = await remembered(sink);
    expect(await again()).toBe('ran');
    expect([first]).toEqual(['ran']);
    expect(told.map(([kind, call]) => [kind, (call as CallRecordCall).grant, (call as CallRecordCall).outcome])).toEqual([
      ['record', grant.payload.jti, 'allowed'],
      ['record', grant.payload.jti, 'allowed'],
    ]);
  });

  it('remains available to retry when the operator\'s list denies it, though the agent presents nothing', async () => {
    const { sink, told } = spySink();
    const { again, deny } = await remembered(sink);
    told.length = 0;
    deny.now = true;
    expect(await again()).toBe('needs_authorization');
    expect(await again()).toBe('needs_authorization');
    expect(told.map(([kind]) => kind)).toEqual(['stopped', 'stopped']);
    expect(told[0]![1]).toMatchObject({ wallet: WALLET, grant: grant.payload.jti, agent: agent.did });
  });
});

describe('two grants the gate kept for one agent', () => {
  const metaFor = async (named: string) => ({ requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { toolName: 'orders.place', args: ARGS, audience: server.did, grant: named }) } });

  /** A gate where the agent presented two grants, and a list that denies what `deny` holds, or all. */
  async function twoKept(sink: CallRecordSink) {
    // Other scopes, since the gate keeps one grant for an agent, a session and a set of scopes.
    const second = await grantBy(person, agent.did, entryOn(LIST), server.did, (payload) => {
      payload.vc.credentialSubject.delegation.metadata = { callRecords: WALLET };
      payload.vc.credentialSubject.delegation.constraints.scopes = ['orders:place', 'orders:cancel'];
    });
    const deny = { all: false, ids: new Set<string>() };
    const gate = await delegationGate({
      server,
      config: { statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, trustedRootWallets: [WALLET], operatorList: { isDenied: async (entry) => deny.all || deny.ids.has(entry.grantId) }, ...gateConfig({ callRecords: sink }) },
    });
    const session = await gate.session();
    for (const one of [grant, second]) {
      await gate.callWith(one.jwt, { args: ARGS, requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: await entryNoteOf(wallet, one), ...(await metaFor(one.jwt)).requestMeta } }, session);
    }
    return { second, deny, again: async (named: Grant) => gate.callWith(undefined, { args: ARGS, ...(await metaFor(named.jwt)) }, session) };
  }

  it('offer both stops on retry until delivery is acknowledged', async () => {
    const { sink, told } = spySink();
    const { second, deny, again } = await twoKept(sink);
    told.length = 0;
    deny.all = true;
    expect(await again(second)).toBe('needs_authorization');
    expect(await again(second)).toBe('needs_authorization');
    expect(told.map(([kind, stop]) => [kind, (stop as CallRecordStop).grant]).sort()).toEqual([
      ['stopped', grant.payload.jti], ['stopped', grant.payload.jti],
      ['stopped', second.payload.jti], ['stopped', second.payload.jti],
    ].sort());
  });

  it('are told as one stop, where one is denied and the other is live, and the call goes through', async () => {
    const { sink, told } = spySink();
    const { second, deny, again } = await twoKept(sink);
    told.length = 0;
    deny.ids.add(grant.payload.jti);
    expect(await again(second)).toBe('ran');
    expect(told.map(([kind, record]) => [kind, (record as CallRecordStop).grant])).toEqual([
      ['stopped', grant.payload.jti],
      ['record', second.payload.jti],
    ]);
  });
});

describe('the refusal suite a server runs as it starts', () => {
  it.each([['denies them', true], ['lets them through', false]])('tells the sink of none of its own grants, where the operator\'s list %s', async (_what, denied) => {
    const { sink, told } = spySink();
    const isDenied = vi.fn(async () => denied);
    // A list that denies the suite's good grant leaves the run unexercised, which it logs.
    vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    await delegationGate({
      server,
      config: { refusalSuite: personGrantRefusals('warn'), fetchProvider: nothingServed, didResolver: resolver, trustedRootWallets: [WALLET], operatorList: { isDenied }, ...gateConfig({ callRecords: sink }) },
    });
    expect(isDenied).toHaveBeenCalled();
    expect(told).toEqual([]);
  });
});

describe('a sink the gate is given', () => {
  it('is refused as the middleware is made unless made by the SDK', async () => {
    const fake = { forServer: vi.fn() };
    await expect(delegationGate({ server, config: { callRecords: fake as never } })).rejects.toThrow(/createCallRecordSender/);
    expect(fake.forServer).not.toHaveBeenCalled();
  });
});

describe('signed reporting consent for one wallet and one grant', () => {
  async function reporting(enabled = true, denied = false) {
    const wallets = testWallets();
    wallets.add(WALLET);
    const sender = createCallRecordSender({ fetchProvider: wallets.provider, autoFlush: false });
    const gate = await delegationGate({
      server,
      config: {
        statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver,
        trustedRootWallets: [WALLET], operatorList: { isDenied: async () => denied },
        ...(enabled ? { callRecords: sender } : {}),
      },
    });
    const present = async (named: Grant) => gate.logged(named.jwt, {
      args: ARGS,
      requestMeta: {
        [KYA_OS_ENTRY_NOTE_META_KEY]: await entryNoteOf(wallet, named),
        [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { toolName: 'orders.place', args: ARGS, audience: server.did, grant: named.jwt }),
      },
    });
    return { wallets, sender, present };
  }

  it('never contacts the recipient on old, wrong-wallet or omitted consent, including stops', async () => {
    const old = await grantBy(person, agent.did, entryOn(LIST), server.did);
    const wrong = await grantBy(person, agent.did, entryOn(LIST), server.did, (payload) => {
      payload.vc.credentialSubject.delegation.metadata = { callRecords: 'did:web:other.example' };
    });
    for (const denied of [false, true]) {
      const { present, sender, wallets } = await reporting(true, denied);
      for (const named of [old, wrong]) {
        expect((await present(named)) === 'ran').toBe(!denied);
      }
      await sender.flush();
      expect(wallets.resolved).toEqual([]);
      expect(wallets.sent).toEqual([]);
    }
  });

  it('requires the server opt-in and batches only after responses, excluding tool inputs and keys', async () => {
    const off = await reporting(false);
    expect(await off.present(grant)).toBe('ran');
    await off.sender.flush();
    expect(off.wallets.resolved).toEqual([]);
    const { present, sender, wallets } = await reporting();
    expect(await present(grant)).toBe('ran');
    expect(await present(grant)).toBe('ran');
    expect(wallets.resolved).toEqual([]);
    await sender.flush();
    expect(wallets.sent).toHaveLength(1);
    expect(wallets.sent[0]!.records).toHaveLength(2);
    for (const token of wallets.sent[0]!.records) {
      const text = Buffer.from(token.split('.')[1]!, 'base64url').toString();
      expect(JSON.parse(text)).toMatchObject({ aud: WALLET, iss: server.did, grant: grant.payload.jti, outcome: 'allowed' });
      for (const secret of ['orders.place', 'quantity', 'tea', grant.jwt, note]) expect(text).not.toContain(secret);
    }
  });

  it('delivers one stop even when the grant is presented again after acknowledgement', async () => {
    const { present, sender, wallets } = await reporting(true, true);
    for (let i = 0; i < 2; i++) {
      expect(await present(grant)).not.toBe('ran');
      await sender.flush();
    }
    expect(wallets.sent.flatMap(({ records }) => records)).toHaveLength(1);
  });
});
