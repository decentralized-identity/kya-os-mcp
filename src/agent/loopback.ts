/**
 * An address on the person's own machine, at which an agent that runs there takes the one-time code:
 * the wallet's page sends the person's browser to it once they approved, so nothing is typed, as a
 * native app takes an OAuth code (RFC 8252 section 7.3). It is a convenience and no defence: where
 * nobody is at the address, as when the person opens the link on a phone, the wallet shows the code and
 * the person types it. It needs `node:http`, which is loaded when the address is opened.
 */

import type { IncomingMessage, Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { readGrantCode } from './grant-code.js';

/** An open address. */
export interface Loopback {
  /** The address to give {@link createGrantAgent} as `loopback`. One serves every request of the agent. */
  readonly address: string;
  /**
   * The one-time code the browser brings for the request `id`, an approval's id. Collect with it at
   * once: a wallet that sees no collect within a few seconds shows the person the code, to type.
   *
   * It may wait for good: nothing comes when the person declines, or types the code instead. So call
   * the approval's `collect()` with no code now and then while you wait, which says what the request
   * has come to.
   *
   * After `code-wrong`, drop the code and call this again: the page may have made a new one, and the
   * wallet closes the request after a few wrong codes.
   */
  codeFor(id: string): Promise<string>;
  /** Close the address. What is still waited for never comes. */
  close(): Promise<void>;
}

/** The most codes kept for nobody who waits, the oldest forgotten first. */
const MOST_KEPT = 16;

/** The headers of every answer: the address the browser shows holds the code, so it is kept nowhere and told to nobody. */
const HEADERS = {
  'content-type': 'text/plain; charset=utf-8',
  'cache-control': 'no-store',
  'referrer-policy': 'no-referrer',
  'x-content-type-options': 'nosniff',
} as const;

/** The request `asked` names and the code it brings, or `undefined` where it is not the wallet's return to `path` at `host`. */
function returnOf(asked: IncomingMessage, host: string, path: string): { id: string; code: string } | undefined {
  // A page elsewhere can have the browser ask this machine under a name of its own; the wallet's page names the address.
  if (asked.method !== 'GET' || asked.headers.host !== host) return undefined;
  const [pathname, query = ''] = (asked.url ?? '').split('?', 2);
  const params = new URLSearchParams(query);
  const id = params.get('request');
  const code = readGrantCode(params.get('code'));
  return pathname !== path || id === null || code === undefined ? undefined : { id, code };
}

/** Open an address at 127.0.0.1, on a free port, at a path nobody can guess. It does not keep the process running. */
export async function openLoopback(): Promise<Loopback> {
  const { createServer } = await import('node:http');
  const path = `/${base64urlEncodeFromBytes(globalThis.crypto.getRandomValues(new Uint8Array(16)))}`;
  const kept = new Map<string, string>();
  const waiting = new Map<string, ((code: string) => void)[]>();
  let host = '';

  const server: Server = createServer((asked, answer) => {
    const came = returnOf(asked, host, path);
    if (came === undefined) {
      answer.writeHead(404, HEADERS).end('Not found');
      return;
    }
    const waiters = waiting.get(came.id);
    waiting.delete(came.id);
    for (const resolve of waiters ?? []) resolve(came.code);
    if (waiters === undefined) {
      kept.set(came.id, came.code);
      if (kept.size > MOST_KEPT) kept.delete(kept.keys().next().value!);
    }
    answer.writeHead(200, HEADERS).end('Your agent has the code. You can close this page.');
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  server.unref();
  host = `127.0.0.1:${(server.address() as AddressInfo).port}`;

  return {
    address: `http://${host}${path}`,
    codeFor: (id) =>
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
