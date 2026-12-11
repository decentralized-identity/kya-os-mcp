/**
 * A server that refuses a call in its HTTP status, as an MCP client library meets it: the library
 * reads a 401 as its own sign-in and drops the body, where the server says what the agent needs. The
 * clients are the ones adopters use, the MCP SDK's two, over a `fetch` that answers as that server.
 */
import { Client as ClientTwo, StreamableHTTPClientTransport as TransportTwo } from '@modelcontextprotocol/client';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { describe, expect, it } from 'vitest';
import { refusalReadingFetch } from '../refusal-fetch.js';

const NEEDS = { error: 'needs_authorization', audience: 'did:web:shop.example', wallets: ['did:web:wallet.example'] };
const refused = (id: unknown, data: unknown = { needs_authorization: NEEDS }) => ({ jsonrpc: '2.0', id, error: { code: -32001, message: 'Unauthorized', data } });

/** A server that answers `initialize`, and refuses every other request with 401. */
const server: typeof fetch = async (_url, init) => {
  const { id, method, params } = JSON.parse(String(init?.body ?? '{}')) as { id?: number; method?: string; params?: { protocolVersion?: string } };
  if (init?.method !== 'POST') return new Response(null, { status: 405 });
  if (id === undefined) return new Response(null, { status: 202 });
  if (method !== 'initialize') return Response.json(refused(id), { status: 401, headers: { 'www-authenticate': 'Bearer' } });
  return Response.json({ jsonrpc: '2.0', id, result: { protocolVersion: params!.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 's', version: '1' } } });
};
const URL_OF = new URL('https://shop.example/mcp');
const listed = async (fetcher: typeof fetch, two = false): Promise<unknown> => {
  const info = { name: 'agent', version: '1' };
  const client = two ? new ClientTwo(info) : new Client(info);
  await client.connect((two ? new TransportTwo(URL_OF, { fetch: fetcher }) : new StreamableHTTPClientTransport(URL_OF, { fetch: fetcher })) as never);
  return client.listTools().then(() => 'listed', (error: { data?: unknown }) => error.data ?? {});
};

describe('refusalReadingFetch', () => {
  it.each([['1', false], ['2', true]])('has the MCP SDK %s hand on what the server said, which it drops without it', async (_version, two) => {
    expect(await listed(server, two)).not.toHaveProperty('needs_authorization');
    expect(await listed(refusalReadingFetch(server), two)).toEqual({ needs_authorization: NEEDS });
  });

  const through = (response: Response) => refusalReadingFetch(async () => response)('https://shop.example/mcp', { method: 'POST' });

  it('answers the refusal as the JSON-RPC answer it is', async () => {
    const response = await through(Response.json(refused(1), { status: 401 }));
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/^application\/json/);
    expect(await response.json()).toEqual(refused(1));
  });

  it.each<[string, () => Response]>([
    ['a 401 that says nothing of a grant', () => Response.json(refused(1, { reason: 'missing_bearer_token' }), { status: 401 })],
    ['a 401 with no JSON', () => new Response('Unauthorized', { status: 401 })],
    ['a 401 with no body', () => new Response(null, { status: 401 })],
    ['a 401 longer than an answer is', () => new Response(`${JSON.stringify(refused(1))}${' '.repeat(70_000)}`, { status: 401 })],
    ['a 403', () => Response.json(refused(1), { status: 403 })],
    ['an answer', () => Response.json({ jsonrpc: '2.0', id: 1, result: {} })],
  ])('leaves %s as it is, its body unread', async (_what, made) => {
    const response = await through(made());
    expect(response.status).toBe(made().status);
    expect(await response.text()).toBe(await made().text());
  });
});
