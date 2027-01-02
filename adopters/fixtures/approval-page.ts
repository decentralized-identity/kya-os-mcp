/**
 * A shop has people approve at a page of its own: `delegation.approvalPage`. It runs two instances
 * over one store, whose client reads JSON for itself, as some Redis clients do. An agent calls one
 * instance over MCP and shows the short link it gets; the shop's page asks the other what that link
 * says, and gets the wallet's page to open. A shop whose store is down still has the person asked, at
 * the wallet's page. Only the network is played here: the DID documents, and the wallet's answer to
 * the agent.
 */
import assert from 'node:assert/strict';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { createDidWebResolver, toMcpToolCallback, withKyaOs, type ApprovalRequest, type ApprovalRequestStore, type FetchProvider, type KyaOsMiddleware } from '@kya-os/mcp';
import { createGrantAgent, type GrantApproval } from '@kya-os/mcp/agent';
import { readGrantRequest } from '@kya-os/mcp/delegation';
import { runCases } from './shared/cases.js';
import { crypto, didDocumentOf, didKeyParty, didWebParty } from './shared/keys.js';
import { MemoryWeb } from './shared/web.js';

const PAGE = 'https://shop.example/approve';
const WALLET = 'did:web:wallet.example';
const REQUESTS = 'https://wallet.example/agent-requests';
const SHEET = 'https://wallet.example/approve/';
/** The id the wallet gives the agent's request, which is not the shop's own. */
const AT_WALLET = 'W'.repeat(24);

const [shop, wallet, agent] = await Promise.all([didWebParty('did:web:shop.example'), didWebParty(WALLET), didKeyParty()]);
const web = new MemoryWeb();
web.serveDidDocument(didDocumentOf(shop));
web.serve('https://wallet.example/.well-known/did.json', {
  ...didDocumentOf(wallet),
  service: [{ id: `${WALLET}#grant-requests`, type: 'KyaOsGrantRequests', serviceEndpoint: { requests: REQUESTS, sheet: SHEET } }],
});

/** A key-value store as a client that parses JSON hands it back: text that is JSON comes back as its value. */
class ParsingStore implements ApprovalRequestStore {
  readonly #kept = new Map<string, string>();
  down = false;

  async get(key: string): Promise<string | null> {
    if (this.down) throw new Error('the store is down');
    const text = this.#kept.get(key);
    if (text === undefined) return null;
    try {
      return JSON.parse(text) as string;
    } catch {
      return text;
    }
  }

  async set(key: string, value: string, ttlSeconds: number): Promise<'OK'> {
    if (this.down) throw new Error('the store is down');
    assert.equal(ttlSeconds, 900);
    this.#kept.set(key, value);
    return 'OK';
  }
}

/** One instance of the shop's server, and its middleware. */
async function instance(approvalPage: string | { url: string; store: ApprovalRequestStore }): Promise<{ server: McpServer; kyaos: KyaOsMiddleware }> {
  const server = new McpServer({ name: 'shop', version: '1.0.0' });
  const kyaos = await withKyaOs(server, {
    crypto,
    identity: shop,
    delegation: { trustedRootWallets: [WALLET], fetchProvider: web.fetchProvider(), approvalPage },
  });
  const order = kyaos.wrapWithDelegation('place_order', { scopeId: 'orders:place' }, async () => ({ content: [{ type: 'text', text: 'placed' }] }));
  server.registerTool('place_order', { inputSchema: {} }, toMcpToolCallback(order));
  return { server, kyaos };
}

/** The agent's network: the DID documents, and a wallet that takes each request it is handed. */
function agentNetwork(): FetchProvider {
  const network = web.fetchProvider();
  const read = network.fetch.bind(network);
  const dids = createDidWebResolver(network);
  network.resolveDID = (did) => dids.resolve(did);
  network.fetch = async (url, options) => {
    const { method, body } = (options ?? {}) as RequestInit;
    if (method !== 'POST') return read(url, options);
    assert.equal(url, REQUESTS);
    const { iat, exp } = readGrantRequest((JSON.parse(String(body)) as { request: string }).request)!;
    return Response.json({ id: AT_WALLET, created: iat, expires: exp, url: `${SHEET}#${AT_WALLET}` }, { status: 201 });
  };
  return network;
}

/** What an agent of the library has a person asked, at the shop's instance `server`. */
async function approvalAt({ server }: { server: McpServer }): Promise<GrantApproval> {
  const client = new Client({ name: 'agent', version: '1.0.0' });
  const [near, far] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(far), client.connect(near)]);
  try {
    const outcome = await createGrantAgent({
      identity: agent,
      crypto,
      serverUrl: 'https://shop.example/mcp',
      send: (request) => client.request(request, ResultSchema),
      fetchProvider: agentNetwork(),
    }).request({ method: 'tools/call', params: { name: 'place_order', arguments: {} } });
    if (outcome.state !== 'approval-needed') assert.fail(`the agent asks for no approval: ${JSON.stringify(outcome)}`);
    return outcome.approval;
  } finally {
    await client.close();
  }
}

/** `work`, with what it writes to the console kept. */
async function withLog<T>(work: () => Promise<T>): Promise<{ value: T; log: string }> {
  const { warn } = console;
  const lines: string[] = [];
  console.warn = (...line: unknown[]) => void lines.push(line.map(String).join(' '));
  try {
    return { value: await work(), log: lines.join('\n') };
  } finally {
    console.warn = warn;
  }
}

await runCases('approval-page', "an agent shows the shop's short link, any instance says what it asks, and a store that is down leaves the wallet's page", [
  {
    name: "the agent shows the shop's page, and another instance tells that page what is asked",
    run: async () => {
      const store = new ParsingStore();
      const approval = await approvalAt(await instance({ url: PAGE, store }));
      const [page, id] = approval.url.split('#');
      assert.equal(page, PAGE);
      assert.equal(approval.walletUrl, `${SHEET}#${AT_WALLET}`);

      const other = (await instance({ url: PAGE, store })).kyaos;
      const asked: ApprovalRequest | undefined = await other.approvalRequest!(id!);
      assert.ok(asked !== undefined, 'the other instance does not know the request');
      const { sheetUrl, expires, ...rest } = asked;
      assert.deepEqual(rest, { id, agent: agent.did, scopes: ['orders:place'], maxGrantSeconds: 2_592_000, assurance: [], wallet: WALLET, state: 'open' });
      assert.ok(expires > Date.now() / 1000);
      const [sheet, carried] = sheetUrl.split('#request=');
      assert.equal(sheet, SHEET);
      assert.equal(readGrantRequest(carried)?.jti, id);
      assert.equal(await other.approvalRequest!('B'.repeat(24)), undefined);
    },
  },
  {
    name: "a store that is down leaves the wallet's page, and says so in the log",
    run: async () => {
      const store = new ParsingStore();
      const server = await instance({ url: PAGE, store });
      store.down = true;
      const { value: approval, log } = await withLog(() => approvalAt(server));
      assert.equal(approval.url, approval.walletUrl);
      assert.match(log, /delegation\.approvalPage: .*the store is down/);
      await assert.rejects(server.kyaos.approvalRequest!('B'.repeat(24)), /the store is down/);
    },
  },
  {
    name: 'an address no agent would show is refused as the server starts, with what to do',
    run: async () => {
      await assert.rejects(instance('https://pages.example/approve'), /pages\.example.*shop\.example.*redirect/s);
      await assert.rejects(instance('http://shop.example/approve'), /https/);
    },
  },
]);
