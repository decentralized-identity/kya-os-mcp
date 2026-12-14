/**
 * The same path over MCP itself: the MCP SDK's client and server, a server made with `withKyaOs` as
 * the README shows it, and an agent whose `send` is the client's own `request`. The server is told
 * which wallet it takes grants of and nothing more: it reads the wallet's and the person's documents
 * and the wallet's status list from a network that stands in for theirs.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { toMcpToolCallback } from '../../middleware/mcp-tool-callback.js';
import { withKyaOs } from '../../middleware/with-kya-os-server.js';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { createGrantAgent } from '../grant-agent.js';
import { openLoopback } from '../loopback.js';
import { aWorld, callOf, LIST, SHEET, SHOP_URL, statusListOf, WALLET, type World } from './helpers/world.js';

/** The network the server reads: each party's DID document at its own host, and the wallet's list as `list` gives it each time. */
const networkOf = (world: World, list: () => Promise<Response>) =>
  new AnsweringFetchProvider(async (url) => {
    if (url === LIST) return list();
    const host = /^https:\/\/([a-z.]+)\/\.well-known\/did\.json$/.exec(url)?.[1];
    const document = world.documents.get(`did:web:${host}`);
    return document === undefined ? new Response('not found', { status: 404 }) : Response.json(document);
  });

it('has the person asked, takes the code at the loopback address, and runs the call until the person stops the grant', async () => {
  const world = await aWorld();
  let list = async (): Promise<Response> => Response.json(await statusListOf(world.wallet.wallet, []));
  const server = new McpServer({ name: 'notes', version: '1.0.0' });
  const kyaos = await withKyaOs(server, {
    crypto: world.crypto,
    identity: world.shopKey,
    delegation: { trustedRootWallets: [WALLET], fetchProvider: networkOf(world, () => list()) },
  });
  const notes: string[] = [];
  server.registerTool(
    'save_note',
    { inputSchema: { text: z.string() } },
    toMcpToolCallback(kyaos.wrapWithDelegation('save_note', { scopeId: 'notes:write' }, async ({ text }) => {
      notes.push(String(text));
      return { content: [{ type: 'text', text: 'Saved.' }] };
    })),
  );
  const client = new Client({ name: 'agent', version: '1.0.0' });
  const [near, far] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(far), client.connect(near)]);

  const loopback = await openLoopback();
  try {
    const agent = createGrantAgent({
      identity: world.agent,
      crypto: world.crypto,
      serverUrl: SHOP_URL,
      name: 'Notes helper',
      loopback: loopback.address,
      fetchProvider: world.network,
      send: (request) => client.request(request, ResultSchema),
    });
    const asked = await agent.request(callOf('save_note'));
    if (asked.state !== 'approval-needed') throw new Error(`no approval is asked for: ${JSON.stringify(asked)}`);
    const { approval } = asked;
    expect(approval.url).toMatch(`${SHEET}#`);

    const back = loopback.codeFor(approval.id);
    const code = world.wallet.approve(approval.id);
    await fetch(`${world.wallet.only.loopback}?request=${approval.id}&code=${code}`);
    expect(await approval.collect(await back)).toEqual({ state: 'held' });

    expect(await agent.request(callOf('save_note'))).toMatchObject({ state: 'answered', result: { content: [{ type: 'text', text: 'Saved.' }] } });
    const unread = async () => new Response('down', { status: 503 });
    const forged = async () => {
      const { credentialSubject, ...signed } = await statusListOf(world.wallet.wallet, [7]);
      return Response.json({ ...signed, credentialSubject: { ...credentialSubject, encodedList: (await statusListOf(world.wallet.wallet, [])).credentialSubject.encodedList } });
    };
    const clear = list;
    const said: unknown[] = [];
    for (const now of [unread, clear, forged, clear, async () => Response.json(await statusListOf(world.wallet.wallet, [7]))]) {
      list = now;
      const outcome = await agent.request(callOf('save_note'));
      said.push(outcome.state === 'refused' ? outcome.error : outcome.state);
    }
    expect(said).toEqual(['delegation_invalid', 'answered', 'delegation_invalid', 'answered', 'delegation_invalid']);
    expect(notes).toEqual(['hello', 'hello', 'hello']);
  } finally {
    await loopback.close();
    await client.close();
  }
});
