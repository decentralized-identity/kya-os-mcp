/**
 * The same path over MCP itself: the MCP SDK's client and server, a server made with `withKyaOs` as
 * the README shows it, and an agent whose `send` is the client's own `request`.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ResultSchema } from '@modelcontextprotocol/sdk/types.js';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { toMcpToolCallback } from '../../middleware/mcp-tool-callback.js';
import { withKyaOs } from '../../middleware/with-kya-os-server.js';
import { NoopFetchProvider } from '../../providers/runtime-fetch.js';
import { createGrantAgent } from '../grant-agent.js';
import { openLoopback } from '../loopback.js';
import { aWorld, callOf, SHEET, SHOP_URL, WALLET } from './helpers/world.js';

it('has the person asked, takes the code at the loopback address, and runs the call', async () => {
  const world = await aWorld();
  const server = new McpServer({ name: 'notes', version: '1.0.0' });
  const kyaos = await withKyaOs(server, {
    crypto: world.crypto,
    identity: world.shopKey,
    requireAtomicNonce: true,
    delegation: {
      trustedRootWallets: [WALLET],
      holderBinding: 'enforce',
      didResolver: { resolve: async (did) => world.documents.get(did) ?? null },
      statusListResolver: { checkStatus: async () => false },
      fetchProvider: new NoopFetchProvider(),
    },
  });
  const notes: string[] = [];
  server.registerTool(
    'save_note',
    { inputSchema: { text: z.string() } },
    toMcpToolCallback(kyaos.wrapWithDelegation('save_note', { scopeId: 'notes:write' }, async ({ text }) => {
      notes.push(String(text));
      return { content: [{ type: 'text', text: 'Saved.' }] };
    })) as never,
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

    const back = loopback.returnFor(approval.id);
    const code = world.wallet.approve(approval.id);
    await fetch(`${world.wallet.only.loopback}?request=${approval.id}&code=${code}`);
    expect(await back).toEqual({ state: 'approved', code });
    expect(await approval.collect(code)).toEqual({ state: 'held' });

    expect(await agent.request(callOf('save_note'))).toMatchObject({ state: 'answered', result: { content: [{ type: 'text', text: 'Saved.' }] } });
    expect(notes).toEqual(['hello']);
  } finally {
    await loopback.close();
    await client.close();
  }
});
