/**
 * An address on the person's own machine, at which an agent that runs there takes the one-time code:
 * the wallet's page sends the person's browser to it once they answered, so nothing is typed, as a
 * native app takes an OAuth code (RFC 8252 section 7.3). It is a convenience and no defence: where
 * nobody is at the address, as when the person opens the link on a phone, the wallet shows the code and
 * the person types it. It needs `node:http`, which is loaded when the address is opened.
 */

import type { IncomingMessage, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { readGrantCode } from './grant-code.js';

/** What the person's browser brought: the code of a request they approved, or that they declined it. */
export type LoopbackReturn = { readonly state: 'approved'; readonly code: string } | { readonly state: 'declined' };

/** An open address. */
export interface Loopback {
  /** The address to give {@link createGrantAgent} as `loopback`. One serves every request of the agent. */
  readonly address: string;
  /**
   * What the browser brings for the request `id`, an approval's id. It waits until the browser comes,
   * which may be never. Collect with the code at once: a wallet that sees no collect within a few
   * seconds shows the person the code, to type.
   */
  returnFor(id: string): Promise<LoopbackReturn>;
  /** Close the address. What is still waited for never comes. */
  close(): Promise<void>;
}

/** The most returns kept for nobody who waits, the oldest forgotten first. */
const MOST_KEPT = 16;

/** The headers of every answer: the address the browser shows holds the code, so it is kept nowhere and told to nobody. */
const HEADERS = {
  'content-type': 'text/plain; charset=utf-8',
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
} as const;

/** The request `asked` names and what it brings, or `undefined` where it is not the wallet's return to `path` at `host`. */
function returnOf(asked: IncomingMessage, host: string, path: string): { id: string; brought: LoopbackReturn } | undefined {
  // A page elsewhere can have the browser ask this machine under a name of its own; the wallet's page names the address.
  if (asked.method !== 'GET' || asked.headers.host !== host) return undefined;
  const [pathname, query = ''] = (asked.url ?? '').split('?', 2);
  const params = new URLSearchParams(query);
  const id = params.get('request');
  if (pathname !== path || id === null) return undefined;
  if (params.get('state') === 'declined') return { id, brought: { state: 'declined' } };
  const code = readGrantCode(params.get('code'));
  return code === undefined ? undefined : { id, brought: { state: 'approved', code } };
}

/** Open an address at 127.0.0.1, on a free port, at a path nobody can guess. It does not keep the process running. */
export async function openLoopback(): Promise<Loopback> {
  const { createServer } = await import('node:http');
  const path = `/${base64urlEncodeFromBytes(globalThis.crypto.getRandomValues(new Uint8Array(16)))}`;
  const kept = new Map<string, LoopbackReturn>();
  const waiting = new Map<string, ((brought: LoopbackReturn) => void)[]>();
  let host = '';

  const server: Server = createServer((asked, answer) => {
    const came = returnOf(asked, host, path);
    if (came === undefined) {
      answer.writeHead(404, HEADERS).end('Not found');
      return;
    }
    const waiters = waiting.get(came.id);
    waiting.delete(came.id);
    for (const resolve of waiters ?? []) resolve(came.brought);
    if (waiters === undefined) {
      kept.set(came.id, came.brought);
      if (kept.size > MOST_KEPT) kept.delete(kept.keys().next().value!);
    }
    answer.writeHead(200, HEADERS).end(
      came.brought.state === 'approved' ? 'Your agent has the code. You can close this page.' : 'Your agent knows you declined. You can close this page.',
    );
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  server.unref();
  host = `127.0.0.1:${(server.address() as AddressInfo).port}`;

  return {
    address: `http://${host}${path}`,
    returnFor: (id) =>
      new Promise((resolve) => {
        const came = kept.get(id);
        if (came !== undefined) resolve(came);
        else waiting.set(id, [...(waiting.get(id) ?? []), resolve]);
      }),
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
