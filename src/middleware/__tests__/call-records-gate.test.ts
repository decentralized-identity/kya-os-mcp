/**
 * The gate's call records (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"): with
 * `delegation.callRecords` set, a call a listed wallet's grant allowed is told to the sink once the
 * tool has answered, and a call it refused only where the agent's proof of that call verified. The
 * arguments are taken before the tool runs. A grant of no listed wallet, a sink that throws and one
 * that never answers change nothing for the call. An operator's denial is a stop, once, with the grant.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { canonicalArgumentsOf } from '../../delegation/call-record-arguments.js';
import type { CallRecordSink } from '../../delegation/call-record-sink.js';
import type { CallRecordCall, CallRecordSigner, CallRecordStop } from '../../delegation/call-record-signing.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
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
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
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
async function callUnder(config: KyaOsDelegationConfig, options: { scopeId?: string; tool?: Parameters<typeof delegationGate>[0]['tool']; proved?: boolean; presented?: string } = {}) {
  const { scopeId, tool, proved = true, presented = grant.jwt } = options;
  const gate = await delegationGate({
    server,
    scopeId,
    ...(tool === undefined ? {} : { tool }),
    config: { statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, trustedRootWallets: [WALLET], ...config },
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
      await new Promise((resolve) => setTimeout(resolve, 20));
      process.off('unhandledRejection', unhandled);
      expect(outcome).toBe('ran');
      expect(unhandled).not.toHaveBeenCalled();
    }
  });
});

describe('a call that is not told', () => {
  it('is no call of a grant a listed wallet admitted', async () => {
    const { sink, told } = spySink();
    const gate = await delegationGate({ server, trustedRootIssuers: [PERSON], config: { statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, callRecords: sink } });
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
