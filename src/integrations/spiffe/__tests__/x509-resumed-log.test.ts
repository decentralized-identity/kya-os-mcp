/**
 * A connection whose resumed session carries the leaf alone is refused on every request, and the
 * operator is told of it once for the connection, not once a request: of HTTP/1.1, by the socket,
 * and of HTTP/2, whose streams each hand over a socket object of their own, by its handshake. And
 * of a trust domain at most once a minute, those held back told as a count when the minute ends, so
 * a peer that cycles connections cannot fill the log. Each test has a trust domain of its own, and
 * those that read the minute run on the test's timers.
 */
import { once } from 'node:events';
import { connect, createSecureServer, type Http2ServerRequest, type Http2ServerResponse } from 'node:http2';
import type { AddressInfo } from 'node:net';
import { connect as connectTls, type TLSSocket } from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { createTestX509Authority, testTlsPeer, testX509Bundles } from '../testing-x509.js';
import type { TlsPeer } from '../x509-peer.js';
import { verifyX509Svid, type X509SvidResult } from '../x509-svid.js';
import { pem, pemKey, resumedTold, type Answered } from './helpers/tls.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const MINUTE = 60_000;
const RESUMED = { ok: false, reason: 'resumed', ...coded('configuration_error') };
const closers: (() => void)[] = [];

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  closers.splice(0).forEach((close) => close());
});

const warned = () => vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
const told = (warn: ReturnType<typeof warned>) => warn.mock.calls.map((call) => String(call[0]));

/** What the operator is told when the minute ends of the X.509-SVIDs of `trustDomain` held back. */
const heldBack = (count: number, trustDomain: string): string =>
  `[x509-svid] ${count} more held back in the last minute: X.509-SVIDs of ${trustDomain} refused on a resumed session`;

/** A trust domain's bundle, and the leaf alone of an X.509-SVID that comes through an intermediate, on the test's timers set to `T0`. */
async function leafAloneOf(trustDomain: string) {
  vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
  vi.setSystemTime(T0);
  const authority = await createTestX509Authority(trustDomain, { now: () => T0 });
  const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
  return { bundles: testX509Bundles(authority), leafAlone: [chain[0] as Uint8Array] };
}

/** The socket of a resumed connection numbered `handshake`, told apart by its Finished message. */
function resumedSocket(leafAlone: Uint8Array[], handshake: number): TlsPeer {
  const finished = Buffer.alloc(12);
  finished.writeUInt32BE(handshake);
  finished.writeUInt32BE(0xc0ffee, 8);
  return { ...testTlsPeer(leafAlone, { resumed: true }), getFinished: () => finished };
}

describe('what the operator is told of a resumed connection', () => {
  it('is told once for a socket, however many of its requests are refused, and of another within the minute as a count when it ends', async () => {
    const { bundles, leafAlone } = await leafAloneOf('socket.example');
    const warn = warned();
    const socket = testTlsPeer(leafAlone, { resumed: true });
    for (let request = 0; request < 3; request += 1) expect(await verifyX509Svid(socket, { bundles })).toEqual(RESUMED);
    expect(await verifyX509Svid(testTlsPeer(leafAlone, { resumed: true }), { bundles })).toEqual(RESUMED);
    expect(told(warn)).toEqual([resumedTold('socket.example')]);
    vi.advanceTimersByTime(MINUTE);
    expect(told(warn)).toEqual([resumedTold('socket.example'), heldBack(1, 'socket.example')]);
  });

  it('is told once a minute, a count of the rest when it ends, when 1025 resumed connections ask in turn and the handshakes remembered cycle', async () => {
    const { bundles, leafAlone } = await leafAloneOf('cycled.example');
    const warn = warned();
    const sockets = Array.from({ length: 1025 }, (_unused, index) => resumedSocket(leafAlone, index + 1));
    // The 1025th pushes the first out of the handshakes remembered, and so on round: each asks as if for the first time.
    for (let round = 0; round < 2; round += 1) {
      for (const socket of sockets) expect(await verifyX509Svid(socket, { bundles })).toEqual(RESUMED);
    }
    expect(told(warn)).toEqual([resumedTold('cycled.example')]);
    vi.advanceTimersByTime(MINUTE);
    // Held back: the 1024 others of the first round, and all 1025 of the second.
    expect(told(warn)).toEqual([resumedTold('cycled.example'), heldBack(2049, 'cycled.example')]);
  }, 60_000);

  it('is not thrown out of by a clock that throws, as the pace reads none', async () => {
    const { bundles, leafAlone } = await leafAloneOf('clock.example');
    const warn = warned();
    vi.spyOn(Date, 'now').mockImplementation(() => {
      throw new Error('no clock');
    });
    expect(await verifyX509Svid(testTlsPeer(leafAlone, { resumed: true }), { bundles, now: () => T0 })).toEqual(RESUMED);
    expect(told(warn)).toEqual([resumedTold('clock.example')]);
  });

  it('is told once for an HTTP/2 connection that resumed, whatever socket object each of its streams hands over', async () => {
    const authority = await createTestX509Authority('prod.example');
    const bundles = testX509Bundles(authority);
    const gateway = await authority.issueX509Svid({ path: '/ns/mesh/sa/gateway' });
    const server = createSecureServer(
      { key: await pemKey(gateway.privateKey), cert: gateway.chain.map(pem).join(''), requestCert: true, rejectUnauthorized: false },
      (req: Http2ServerRequest, res: Http2ServerResponse) => {
        const reused = (req.socket as unknown as TLSSocket).isSessionReused();
        void verifyX509Svid(req.socket as unknown as TlsPeer, { bundles }).then((answer) => res.end(JSON.stringify({ reused, answer })));
      },
    );
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    closers.push(() => server.close());
    const { port } = server.address() as AddressInfo;
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const tls = { host: '127.0.0.1', port, ALPNProtocols: ['h2'], key: await pemKey(client.privateKey), cert: client.chain.map(pem).join(''), rejectUnauthorized: false };
    const session = (socket: TLSSocket) => {
      const opened = connect(`https://127.0.0.1:${port}`, { createConnection: () => socket });
      closers.push(() => opened.close());
      return (): Promise<Answered<X509SvidResult>> =>
        new Promise((resolve, reject) => {
          const stream = opened.request({ ':path': '/mcp', ':method': 'POST' });
          let body = '';
          stream.on('data', (chunk: Buffer) => (body += chunk.toString()));
          stream.on('end', () => resolve(JSON.parse(body) as Answered<X509SvidResult>));
          stream.on('error', reject);
          stream.end();
        });
    };
    const firstSocket = connectTls(tls);
    const ticket = new Promise<Buffer>((resolve) => firstSocket.once('session', resolve));
    expect(await session(firstSocket)()).toMatchObject({ reused: false, answer: { ok: true } });
    const resumedCall = session(connectTls({ ...tls, session: await ticket }));
    const warn = warned();
    for (let request = 0; request < 3; request += 1) expect(await resumedCall()).toEqual({ reused: true, answer: RESUMED });
    expect(told(warn)).toEqual([resumedTold('prod.example')]);
  });
});
