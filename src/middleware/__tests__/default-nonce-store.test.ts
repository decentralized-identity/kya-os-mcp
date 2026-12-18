/**
 * The nonce store a host does not give. A host may build one server for each session, as the MCP
 * SDK's HTTP examples do, so every default store of a process is one store: a proof or a handshake
 * taken once is taken for every server of that DID in the process. Each server's nonces are kept
 * under its own DID, and a store the host gives is used as given.
 *
 * Two middlewares of one DID here are two sessions of one server.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { SessionManager } from '../../session/manager.js';
import type { DetachedProof } from '../../types/protocol.js';
import { didKeyFragment } from '../../utils/did-helpers.js';
import { toMcpToolCallback } from '../mcp-tool-callback.js';
import { KYA_OS_DELEGATION_META_KEY, KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import { createKyaOsMiddleware, type KyaOsConfig } from '../with-kya-os.js';
import { withKyaOs, type WithKyaOsOptions } from '../with-kya-os-server.js';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { crypto } from './helpers/received-proof.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';

let wallet: Wallet;
let person: Person;
let agent: Agent;
let shop: GateServer;
let otherShop: GateServer;

beforeAll(async () => {
  [wallet, person, agent, shop, otherShop] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer(), gateServer()]);
});

afterEach(() => {
  vi.useRealTimers();
});

/** How a server of these cases reads the wallet's and the person's documents, and finds no grant revoked. */
const reading = () => ({
  didResolver: {
    resolve: async (did: string): Promise<DIDDocument | null> =>
      did === WALLET ? wallet.document : did === PERSON ? person.document([listSignerService(WALLET)]) : null,
  },
  statusListResolver: { checkStatus: async () => false },
});

/** The person's grant to the agent at `server`, the wallet's note on it, and the agent's proof of one call. */
async function grantedCall(server: GateServer) {
  const grant: Grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
  const proof: DetachedProof = await proofBy(agent, { audience: server.did, grant: grant.jwt });
  const note = await entryNoteOf(wallet, grant);
  return { [KYA_OS_DELEGATION_META_KEY]: grant.jwt, [KYA_OS_ENTRY_NOTE_META_KEY]: note, [KYA_OS_HOLDER_PROOF_META_KEY]: proof };
}

const identityOf = ({ did, keys }: GateServer) => ({ did, kid: `${did}#${didKeyFragment(did)}`, ...keys });

/** A shop that builds a server with `withKyaOs` for each session, and counts its tool's runs over all of them. */
function shopOfSessions(options: Partial<WithKyaOsOptions> = {}) {
  let runs = 0;
  const closing: Array<() => Promise<void>> = [];
  return {
    runs: () => runs,
    /** A client in a session of its own, as a function that calls the tool with `_meta`. */
    async session(): Promise<(meta: Record<string, unknown>) => Promise<string>> {
      const server = new McpServer({ name: 'shop', version: '1.0.0' });
      const kyaos = await withKyaOs(server, {
        crypto, identity: identityOf(shop), delegation: { trustedRootWallets: [WALLET], refusalSuite: 'off', ...reading() }, ...options,
      });
      server.registerTool('orders.place', { inputSchema: {} }, toMcpToolCallback(kyaos.wrapWithDelegation(
        'orders.place',
        { scopeId: 'orders:place', consentUrl: 'https://shop.example/consent' },
        async () => {
          runs += 1;
          return { content: [{ type: 'text', text: 'placed' }] };
        },
      )));
      const [clientEnd, serverEnd] = InMemoryTransport.createLinkedPair();
      await server.connect(serverEnd);
      const client = new Client({ name: 'caller', version: '1.0.0' });
      await client.connect(clientEnd);
      closing.push(async () => { await client.close(); await server.close(); });
      return async (meta) => {
        const result = await client.callTool({ name: 'orders.place', arguments: {}, _meta: meta });
        const { text } = (result.content as Array<{ text: string }>)[0]!;
        return text === 'placed' ? 'ran' : (JSON.parse(text) as { error: string }).error;
      };
    },
    async close() {
      for (const close of closing) await close();
    },
  };
}

/** A handshake with `did`, with the same nonce each time it is sent. */
const handshakeWith = (did: string, nonce: string) => ({ nonce, audience: did, timestamp: Math.floor(Date.now() / 1000), agentDid: agent.did });

/** What a middleware of `server` answers to `request`: `taken`, or the refusal's code. */
async function shake(server: GateServer, request: ReturnType<typeof handshakeWith>, config: Partial<KyaOsConfig> = {}): Promise<string> {
  const kyaos = createKyaOsMiddleware({ identity: identityOf(server), session: { sessionTtlMinutes: 60 }, ...config }, crypto);
  const answer = JSON.parse((await kyaos.handleHandshake(request)).content[0]!.text) as { success?: boolean; error?: { code: string } };
  return answer.error?.code ?? 'taken';
}

/** The process's default store, where every copy of the package finds it, and how many nonces it keeps. */
const defaultStore = () => (globalThis as { [key: symbol]: MemoryNonceCacheProvider | undefined })[Symbol.for('@kya-os/mcp/default-nonce-store')];
const kept = (): number | undefined => (defaultStore() as unknown as { nonces: Map<string, number> } | undefined)?.nonces.size;

describe('withKyaOs called for each session, with no nonceCache', () => {
  it('runs the tool once for one proof sent in two sessions at once', async () => {
    const open = shopOfSessions();
    try {
      const [one, other, meta] = [await open.session(), await open.session(), await grantedCall(shop)];
      const outcomes = await Promise.all([one(meta), other(meta)]);
      expect({ outcomes: outcomes.sort(), runs: open.runs() }).toEqual({ outcomes: ['holder_binding_failed', 'ran'], runs: 1 });
    } finally {
      await open.close();
    }
  });

  it('refuses the proof in a session opened after the call it was good for', async () => {
    const open = shopOfSessions();
    try {
      const meta = await grantedCall(shop);
      const first = await (await open.session())(meta);
      const copy = await (await open.session())(meta);
      expect({ first, copy, runs: open.runs() }).toEqual({ first: 'ran', copy: 'holder_binding_failed', runs: 1 });
    } finally {
      await open.close();
    }
  });

  it('runs the tool for each proof the agent makes, in whichever session', async () => {
    const open = shopOfSessions();
    try {
      const [one, other] = [await open.session(), await open.session()];
      const outcomes = [await one(await grantedCall(shop)), await other(await grantedCall(shop)), await one(await grantedCall(shop))];
      expect(outcomes).toEqual(['ran', 'ran', 'ran']);
    } finally {
      await open.close();
    }
  });
});

describe('the default store of every middleware and session manager', () => {
  it('holds a proof spent at one middleware of a server for the next one', async () => {
    const gateOf = (server: GateServer) => delegationGate({ server, config: { trustedRootWallets: [WALLET], refusalSuite: 'off', statusListResolver: reading().statusListResolver }, resolution: { didResolver: reading().didResolver } });
    const requestMeta = await grantedCall(shop);
    const [first, next] = [await gateOf(shop), await gateOf(shop)];
    expect([await first.callWith(undefined, { requestMeta }), await next.callWith(undefined, { requestMeta })]).toEqual(['ran', 'holder_binding_failed']);
  });

  it('takes a handshake once over two middlewares of a server', async () => {
    const request = handshakeWith(shop.did, 'a nonce for two middlewares');
    expect([await shake(shop, request), await shake(shop, request)]).toEqual(['taken', 'nonce_replay']);
  });

  it('takes a handshake once over a middleware and a session manager of one server', async () => {
    const request = handshakeWith(shop.did, 'a nonce for a middleware and a manager');
    const manager = new SessionManager(crypto, { serverDid: shop.did });
    expect([await shake(shop, request), (await manager.validateHandshake(request)).error?.code]).toEqual(['taken', 'nonce_replay']);
  });

  it('keeps a session manager to the DID it is given after it was made', async () => {
    const managers = [shop, otherShop, shop].map((server) => {
      const manager = new SessionManager(crypto);
      manager.setServerDid(server.did);
      return (nonce: string) => manager.validateHandshake(handshakeWith(server.did, nonce));
    });
    const outcomes = [];
    for (const send of managers) outcomes.push((await send('a nonce for a DID given later')).error?.code ?? 'taken');
    expect(outcomes).toEqual(['taken', 'taken', 'nonce_replay']);
  });

  it('takes a handshake once over two session managers given no DID', async () => {
    const request = handshakeWith(shop.did, 'a nonce for managers with no DID');
    const send = async () => (await new SessionManager(crypto).validateHandshake(request)).error?.code ?? 'taken';
    expect([await send(), await send()]).toEqual(['taken', 'nonce_replay']);
  });

  it('is one for every copy of the package the process loads', async () => {
    const request = handshakeWith(shop.did, 'a nonce for two copies of the package');
    const first = await shake(shop, request);
    vi.resetModules();
    const copy = await import('../../session/manager.js');
    expect(copy.SessionManager).not.toBe(SessionManager);
    const manager = new copy.SessionManager(crypto, { serverDid: shop.did });
    expect([first, (await manager.validateHandshake(request)).error?.code]).toEqual(['taken', 'nonce_replay']);
  });
});

describe('what the one default store leaves as it was', () => {
  it("takes one agent's nonce at each of two servers of the process", async () => {
    const nonce = 'a nonce for two servers';
    expect([await shake(shop, handshakeWith(shop.did, nonce)), await shake(otherShop, handshakeWith(otherShop.did, nonce))]).toEqual(['taken', 'taken']);
  });

  it('reads a nonceCache of null, as a host without types may give, as none given', async () => {
    const none = { nonceCache: null as unknown as undefined };
    const outcomes = [];
    for (const server of [shop, otherShop, shop]) outcomes.push(await shake(server, handshakeWith(server.did, 'a nonce beside null'), none));
    expect(outcomes).toEqual(['taken', 'taken', 'nonce_replay']);
  });

  it('uses a store the host gives as it is given, and keeps nothing in its own', async () => {
    const asked: unknown[][] = [];
    class HostStore extends MemoryNonceCacheProvider {
      override consume(...args: [string, number, string?]): Promise<boolean> {
        asked.push(args);
        return super.consume(...args);
      }
    }
    const before = kept();
    const request = handshakeWith(shop.did, "a nonce for the host's store");
    const outcomes = [await shake(shop, request, { nonceCache: new HostStore() }), await shake(shop, request, { nonceCache: new HostStore() })];
    expect({ outcomes, asked: asked.map(([nonce, , did]) => [nonce, did]), kept: kept() }).toEqual({
      outcomes: ['taken', 'taken'],
      asked: [["a nonce for the host's store", agent.did], ["a nonce for the host's store", agent.did]],
      kept: before,
    });
  });

  it('names the same class in the stats of a session manager', () => {
    expect(new SessionManager(crypto, { serverDid: shop.did }).getStats().config.cacheType).toBe('MemoryNonceCacheProvider');
  });
});

describe('the memory of the default store', () => {
  it('lets go of nonces past their time as new ones come, and of no other, with no timer', async () => {
    await shake(shop, handshakeWith(shop.did, 'a nonce that makes the store'));
    expect(defaultStore()).toBeInstanceOf(MemoryNonceCacheProvider);
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'setInterval', 'setImmediate'] });
    const manager = new SessionManager(crypto, { serverDid: shop.did });
    const send = (nonce: string) => manager.validateHandshake(handshakeWith(shop.did, nonce));
    // An hour on, every nonce before it has passed its time.
    vi.setSystemTime(Date.now() + 3_600_000);
    for (let i = 0; i < 2_500; i += 1) await send(`first ${i}`);
    await manager.cleanup();
    expect({ kept: kept(), timers: vi.getTimerCount() }).toEqual({ kept: 2_500, timers: 0 });
    vi.setSystemTime(Date.now() + 3_600_000);
    await send('second');
    expect({ kept: kept(), timers: vi.getTimerCount() }).toEqual({ kept: 1, timers: 0 });
  });
});
