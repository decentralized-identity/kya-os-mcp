/**
 * A small MCP server for the agent to call. `count_notes` runs for anyone. `add_note` runs for an
 * agent that holds a grant a person gave it from their wallet, for the scope `notes:write`.
 *
 * Run it: `npm run example:wallet-agent:server`, from the root of the repository.
 */
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { pathToFileURL } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { MemoryNonceCacheProvider, NodeCryptoProvider, buildDidWebDocument, createKyaOsMiddleware, createKyaOsTransport, toMcpToolCallback, type FetchProvider } from '@kya-os/mcp';
import { z } from 'zod';
import { WALLET } from './wallet.js';

export const PORT = 3005;

export interface NotesServerOptions {
  /** The wallets whose people may give an agent a grant here, as DIDs. */
  readonly wallets: readonly string[];
  /** The port on this machine. 0 takes any free one. */
  readonly port: number;
  /** The address the server is called at, where that is not `http://localhost:<port>`. */
  readonly origin?: string;
  /** How the server reads the wallet's and the person's documents. Default the network. */
  readonly fetchProvider?: FetchProvider;
}

export async function startNotesServer({ wallets, port, origin: given, fetchProvider }: NotesServerOptions) {
  const http = createServer();
  await new Promise<void>((resolve, reject) => {
    http.once('error', reject);
    http.listen(port, '127.0.0.1', resolve);
  });
  const { port: opened } = http.address() as AddressInfo;
  const { origin } = new URL(given ?? `http://localhost:${opened}`);

  // <identity>
  // The server's DID is the address it is called at, and its key is listed in the document served there.
  const crypto = new NodeCryptoProvider();
  const did = `did:web:${encodeURIComponent(new URL(origin).host)}`;
  const identity = { did, kid: `${did}#key-1`, ...(await crypto.generateKeyPair()) };
  const document = buildDidWebDocument({ ...identity, createdAt: new Date().toISOString() });
  // </identity>

  // <server>
  // One for the process: an agent's proof is good for one call, whichever connection it comes by.
  const nonceCache = new MemoryNonceCacheProvider();
  const kyaos = createKyaOsMiddleware({ identity, nonceCache, delegation: { trustedRootWallets: wallets, fetchProvider } }, crypto);

  const notes: string[] = [];
  const addNote = kyaos.wrapWithDelegation('add_note', { scopeId: 'notes:write' }, async ({ text }) => {
    notes.push(String(text));
    return said(`Saved. Notes: ${notes.length}`);
  });

  function notesServer(): McpServer {
    const server = new McpServer({ name: 'notes', version: '1.0.0' });
    server.registerTool('count_notes', { description: 'How many notes there are.', inputSchema: {} }, async () => said(`Notes: ${notes.length}`));
    server.registerTool('add_note', { description: 'Keeps a note.', inputSchema: { text: z.string() } }, toMcpToolCallback(addNote));
    return server;
  }
  // </server>

  http.on('request', async (request, response) => {
    const { pathname } = new URL(request.url ?? '/', origin);
    if (request.method === 'GET' && pathname === '/.well-known/did.json') {
      response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(document));
      return;
    }
    if (pathname !== '/mcp') {
      response.writeHead(404).end(`Call this server at ${origin}/mcp`);
      return;
    }
    // A browser says which page a request comes from, and an agent does not. No page is let in (MCP, "Streamable HTTP").
    if (request.headers.origin !== undefined) {
      response.writeHead(403).end();
      return;
    }
    // No session is kept, so there is nothing to stream outside a call.
    if (request.method !== 'POST') {
      response.writeHead(405, { allow: 'POST' }).end();
      return;
    }
    try {
      const server = notesServer();
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      response.on('close', () => void server.close());
      await server.connect(createKyaOsTransport(transport, kyaos));
      await transport.handleRequest(request, response);
    } catch (error) {
      console.error('A call failed:', error);
      if (!response.headersSent) response.writeHead(500);
      response.end();
    }
  });

  return {
    did,
    /** The address the server is called at. */
    url: `${origin}/mcp`,
    /** The port it has on this machine. */
    port: opened,
    async close(): Promise<void> {
      await new Promise<void>((resolve) => {
        http.close(() => resolve());
        http.closeAllConnections();
      });
    },
  };
}

const said = (text: string) => ({ content: [{ type: 'text' as const, text }] });

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [origin] = process.argv.slice(2);
  const server = await startNotesServer({ wallets: [WALLET], port: PORT, origin }).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'EADDRINUSE') throw error;
    console.error(`Something else on this machine uses port ${PORT}. Stop it, or change PORT in src/server.ts.`);
    process.exit(1);
  });
  console.log(`The notes server is at ${server.url}. Leave it running, and start the agent in another terminal.`);
}
