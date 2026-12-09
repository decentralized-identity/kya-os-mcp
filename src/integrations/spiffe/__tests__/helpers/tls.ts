/**
 * A real mutual TLS listener and its client, wired the way a host wires one: an HTTPS server that
 * asks for a client certificate and hands the verifier the request's socket. What the server
 * answers is whether the connection resumed an earlier session, and what the verifier said.
 */
import { X509Certificate, createPrivateKey } from 'node:crypto';
import { once } from 'node:events';
import { createServer, request, type Agent, type ServerOptions } from 'node:https';
import type { AddressInfo } from 'node:net';
import type { TLSSocket } from 'node:tls';
import type { TestX509Authority, TestX509Svid } from '../../testing-x509.js';

/** A certificate, DER, as PEM. */
export const pem = (der: Uint8Array): string => new X509Certificate(der).toString();

/** A WebCrypto private key as PEM PKCS #8. */
export async function pemKey(privateKey: CryptoKey): Promise<string> {
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', privateKey));
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }).export({ format: 'pem', type: 'pkcs8' }).toString();
}

/** What the operator's log says of an X.509-SVID of `trustDomain` refused as resumed. */
export const resumedTold = (trustDomain: string): string =>
  `[x509-svid] refused an X.509-SVID of ${trustDomain}: its TLS session was resumed, and a resumed session carries the leaf alone, ` +
  'with no intermediate to reach a trust anchor by. Set secureOptions: crypto.constants.SSL_OP_NO_TICKET on the TLS server, and keep no ' +
  'session store on it, no newSession or resumeSession handler, so that it resumes no session: sessionTimeout: 0 does not stop a TLS 1.3 ' +
  'ticket, and SSL_OP_NO_TICKET does not stop a TLS 1.2 session resumed from a store';

/** What the server answers each request: whether its connection resumed a session, and the verifier's answer. */
export interface Answered<T> {
  reused: boolean;
  answer: T;
}

/** A listener that answers each request with what `verify` says of its socket. */
export interface MutualTlsListener {
  readonly port: number;
  close(): Promise<void>;
}

/** How a listener's server is set up: its TLS options, and whether it keeps a session store. */
export type MutualTlsOptions = ServerOptions & {
  /** Keep the TLS sessions it makes, and resume one a client names by its ID, as a server shared by several processes does. */
  sessionStore?: boolean;
};

/**
 * Listen on a free port of the loopback with a server certificate `authority` issues, asking each
 * client for its certificate and checking none itself, as a host that verifies X.509-SVIDs does.
 */
export async function listenMutualTls<T>(
  authority: TestX509Authority,
  verify: (socket: TLSSocket) => Promise<T>,
  { sessionStore = false, ...options }: MutualTlsOptions = {},
): Promise<MutualTlsListener> {
  const svid = await authority.issueX509Svid({ path: '/ns/mesh/sa/gateway' });
  const server = createServer(
    { key: await pemKey(svid.privateKey), cert: svid.chain.map(pem).join(''), requestCert: true, rejectUnauthorized: false, ...options },
    (req, res) => {
      const socket = req.socket as TLSSocket;
      const reused = socket.isSessionReused();
      void verify(socket).then((answer) => res.end(JSON.stringify({ reused, answer } satisfies Answered<T>)));
    },
  );
  if (sessionStore) {
    const sessions = new Map<string, Buffer>();
    server.on('newSession', (id: Buffer, data: Buffer, done: () => void) => {
      sessions.set(id.toString('hex'), data);
      done();
    });
    server.on('resumeSession', (id: Buffer, done: (error: Error | null, data: Buffer | null) => void) => done(null, sessions.get(id.toString('hex')) ?? null));
  }
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    port: (server.address() as AddressInfo).port,
    close: async () => {
      server.closeAllConnections();
      server.close();
      await once(server, 'close');
    },
  };
}

/** Make one request of `listener` as the workload `client`, through `agent`, which keeps its TLS sessions to resume them. */
export async function callMutualTls<T>(listener: MutualTlsListener, client: TestX509Svid, agent: Agent): Promise<Answered<T>> {
  const key = await pemKey(client.privateKey);
  return new Promise((resolve, reject) => {
    const req = request(
      { host: '127.0.0.1', port: listener.port, path: '/mcp', method: 'POST', agent, key, cert: client.chain.map(pem).join(''), rejectUnauthorized: false },
      (res) => {
        let body = '';
        res.on('data', (chunk: Buffer) => (body += chunk.toString()));
        res.on('end', () => resolve(JSON.parse(body) as Answered<T>));
      },
    );
    req.on('error', reject);
    req.end();
  });
}
