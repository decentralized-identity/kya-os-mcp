/**
 * A peer chain is verified once for as long as everything its verdict rests on holds: a peer on a
 * kept-alive connection, of HTTP/1.1 or HTTP/2, or on a pool of them, cannot have the path search
 * run again on every request. Signature checks are counted, never timed, so nothing here rests on
 * the machine's load.
 */
import { once } from 'node:events';
import { connect, createSecureServer, type Http2ServerRequest, type Http2ServerResponse } from 'node:http2';
import { Agent } from 'node:https';
import type { AddressInfo } from 'node:net';
import type { JWK } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { TrustBundleSource } from '../../../utils/trust-bundle.js';
import {
  buildTestCertificate,
  createTestX509Authority,
  generateTestKey,
  testExtension,
  testName,
  testTlsPeer,
  testX509Bundles,
  type TestX509Authority,
  type TestX509Svid,
} from '../testing-x509.js';
import { parseCertificate, type ParsedCertificate } from '../x509-certificate.js';
import type { TlsPeer } from '../x509-peer.js';
import { verifyX509Svid, type X509SvidResult } from '../x509-svid.js';
import { verdictKey } from '../x509-verdicts.js';
import { callMutualTls, listenMutualTls, pem, pemKey, type MutualTlsListener } from './helpers/tls.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const DAY = 86_400_000;
const PLANNER = 'spiffe://prod.example/ns/agents/sa/planner';

const listeners: MutualTlsListener[] = [];
const closers: (() => void)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  closers.splice(0).forEach((close) => close());
  await Promise.all(listeners.splice(0).map((listener) => listener.close()));
});

/** A leaf and seven self-issued intermediates of one name, each signed by the next one's key, none reaching an anchor. */
async function ring(): Promise<TestX509Svid> {
  const name = testName('ring');
  const keys = await Promise.all(Array.from({ length: 7 }, () => generateTestKey('P-256')));
  const leafKey = await generateTestKey('P-256');
  const window = { notBefore: T0 - DAY, notAfter: T0 + DAY };
  const leaf = await buildTestCertificate(
    {
      issuer: name,
      subject: testName('leaf'),
      spki: leafKey.spki,
      extensions: [testExtension.basicConstraints(false), testExtension.keyUsage(['digitalSignature']), testExtension.subjectAltName([PLANNER])],
      ...window,
    },
    keys[0] as (typeof keys)[number],
  );
  const intermediates = await Promise.all(
    keys.map((key, index) =>
      buildTestCertificate(
        { issuer: name, subject: name, spki: key.spki, extensions: [testExtension.basicConstraints(true), testExtension.keyUsage(['keyCertSign'])], ...window },
        keys[(index + 1) % keys.length] as (typeof keys)[number],
      ),
    ),
  );
  return { chain: [leaf, ...intermediates], privateKey: leafKey.privateKey };
}

/** A bundle source whose authorities can be changed between calls, as a rotation changes them. */
function changingBundles(...authorities: TestX509Authority[]): { bundles: TrustBundleSource; hold(...now: TestX509Authority[]): void } {
  let held = authorities;
  return {
    bundles: (trustDomain, kid, use) => testX509Bundles(...held)(trustDomain, kid, use) as JWK[] | undefined,
    hold: (...now) => {
      held = now;
    },
  };
}

describe('the verdict on a TLS connection', () => {
  it('is reached once for a chain made to cost the search, and given again with no signature checked', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await ring();
    const options = { bundles: testX509Bundles(authority), now: () => T0 };
    const checks = vi.spyOn(crypto.subtle, 'verify');
    const peer = testTlsPeer(chain);
    const first = await verifyX509Svid(peer, options);
    const searched = checks.mock.calls.length;
    expect(first).toMatchObject({ ok: false, reason: 'trust-domain' });
    expect(searched).toBeGreaterThanOrEqual(28);
    expect(await verifyX509Svid(peer, options)).toEqual(first);
    expect(await verifyX509Svid(peer, options)).toEqual(first);
    expect(checks).toHaveBeenCalledTimes(searched);
  });

  it('is given again to another connection that presents the same chain, as a pool of connections does', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await ring();
    const options = { bundles: testX509Bundles(authority), now: () => T0 };
    const checks = vi.spyOn(crypto.subtle, 'verify');
    const first = await verifyX509Svid(testTlsPeer(chain), options);
    const searched = checks.mock.calls.length;
    expect(searched).toBeGreaterThanOrEqual(28);
    expect(await verifyX509Svid(testTlsPeer(chain), options)).toEqual(first);
    expect(await verifyX509Svid([...chain], { ...options, trustCallerSuppliedChain: true })).toEqual(first);
    expect(checks).toHaveBeenCalledTimes(searched);
  });

  it('is given again for a chain that verified, as a copy the caller may change', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const options = { bundles: testX509Bundles(authority), now: () => T0 };
    const peer = testTlsPeer(chain);
    const first = await verifyX509Svid(peer, options);
    expect(first).toMatchObject({ ok: true, svid: { spiffeId: { id: PLANNER } } });
    const checks = vi.spyOn(crypto.subtle, 'verify');
    const again = await verifyX509Svid(peer, options);
    expect(again).toEqual(first);
    expect(checks).not.toHaveBeenCalled();
    if (again.ok) Object.assign(again.svid, { expiresAt: 0 });
    expect(await verifyX509Svid(peer, options)).toEqual(first);
  });

  it('is reached again once the bundle rotates, and refuses once the anchor it rested on is taken out', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const next = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const source = changingBundles(authority);
    const options = { bundles: source.bundles, now: () => T0 };
    const peer = testTlsPeer(chain);
    expect((await verifyX509Svid(peer, options)).ok).toBe(true);
    const checks = vi.spyOn(crypto.subtle, 'verify');
    source.hold(authority, next);
    expect((await verifyX509Svid(peer, options)).ok).toBe(true);
    expect(checks.mock.calls.length).toBeGreaterThan(0);
    source.hold(next);
    expect(await verifyX509Svid(peer, options)).toMatchObject({ ok: false });
    source.hold(authority);
    expect((await verifyX509Svid(peer, options)).ok).toBe(true);
  });

  it('is reached again when one anchor of two is swapped for another, the bundle as long as before, and refuses once the one it rested on is gone', async () => {
    const [authority, next, third] = (await Promise.all([1, 2, 3].map(() => createTestX509Authority('prod.example', { now: () => T0 })))) as [
      TestX509Authority,
      TestX509Authority,
      TestX509Authority,
    ];
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const source = changingBundles(next, authority);
    const options = { bundles: source.bundles, now: () => T0 };
    const peer = testTlsPeer(chain);
    expect((await verifyX509Svid(peer, options)).ok).toBe(true);
    source.hold(next, third);
    expect(await verifyX509Svid(peer, options)).toMatchObject({ ok: false, reason: 'trust-domain' });
  });

  it('is reached again when the clock steps back over a certificate\'s start, by the clock skew allowed', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const start = T0 + 60_000;
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', leaf: { notBefore: start } });
    const peer = testTlsPeer(chain);
    const at = (ms: number, clockToleranceSec = 0) => verifyX509Svid(peer, { bundles: testX509Bundles(authority), now: () => ms, clockToleranceSec });
    expect((await at(start)).ok).toBe(true);
    expect(await at(start - 1)).toMatchObject({ ok: false, reason: 'not-yet-valid' });
    expect((await at(start - 1, 60)).ok).toBe(true);
    expect(await at(start - 60_001, 60)).toMatchObject({ ok: false, reason: 'not-yet-valid' });
    expect((await at(start)).ok).toBe(true);
  });

  it('is reached again once a certificate it rested on expires, by the clock skew allowed', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', ttlSec: 3600 });
    const peer = testTlsPeer(chain);
    const at = (ms: number, clockToleranceSec = 0) => verifyX509Svid(peer, { bundles: testX509Bundles(authority), now: () => ms, clockToleranceSec });
    expect((await at(T0)).ok).toBe(true);
    expect((await at(T0 + 3_600_000)).ok).toBe(true);
    expect(await at(T0 + 3_600_001)).toMatchObject({ ok: false, reason: 'expired' });
    expect((await at(T0 + 3_600_001, 60)).ok).toBe(true);
    expect(await at(T0 + 3_660_001, 60)).toMatchObject({ ok: false, reason: 'expired' });
    expect((await at(T0)).ok).toBe(true);
  });

  it('is reached again when the socket answers another chain of one certificate, as after a renegotiation', async () => {
    const [authority, stranger] = (await Promise.all([1, 2].map(() => createTestX509Authority('prod.example', { now: () => T0 })))) as [
      TestX509Authority,
      TestX509Authority,
    ];
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const { chain: forged } = await stranger.issueX509Svid({ path: '/ns/agents/sa/planner' });
    expect([chain.length, forged.length]).toEqual([1, 1]);
    const options = { bundles: testX509Bundles(authority), now: () => T0 };
    let current = testTlsPeer(chain);
    const peer: TlsPeer = { getPeerCertificate: (detailed) => current.getPeerCertificate(detailed) };
    expect((await verifyX509Svid(peer, options)).ok).toBe(true);
    current = testTlsPeer(forged);
    expect(await verifyX509Svid(peer, options)).toMatchObject({ ok: false, reason: 'trust-domain' });
  });

  it('is reached again when the socket answers another chain, as after a renegotiation', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const { chain: forged } = await ring();
    const options = { bundles: testX509Bundles(authority), now: () => T0 };
    let current = testTlsPeer(chain);
    const peer: TlsPeer = { getPeerCertificate: (detailed) => current.getPeerCertificate(detailed) };
    expect((await verifyX509Svid(peer, options)).ok).toBe(true);
    current = testTlsPeer(forged);
    expect(await verifyX509Svid(peer, options)).toMatchObject({ ok: false, reason: 'trust-domain' });
  });
});

describe('a kept-alive HTTP/2 connection', () => {
  it('has its peer chain searched on its first request alone, though each stream hands over a socket object of its own', async () => {
    const authority = await createTestX509Authority('prod.example');
    const bundles = testX509Bundles(authority);
    const server = await authority.issueX509Svid({ path: '/ns/mesh/sa/gateway' });
    const sockets = new Set<unknown>();
    const listener = createSecureServer(
      { key: await pemKey(server.privateKey), cert: server.chain.map(pem).join(''), requestCert: true, rejectUnauthorized: false },
      (req: Http2ServerRequest, res: Http2ServerResponse) => {
        sockets.add(req.socket);
        void verifyX509Svid(req.socket as unknown as TlsPeer, { bundles }).then((answer) => res.end(JSON.stringify(answer)));
      },
    );
    listener.listen(0, '127.0.0.1');
    await once(listener, 'listening');
    closers.push(() => listener.close());
    const client = await ring();
    const session = connect(`https://127.0.0.1:${(listener.address() as AddressInfo).port}`, {
      key: await pemKey(client.privateKey),
      cert: client.chain.map(pem).join(''),
      rejectUnauthorized: false,
    });
    closers.push(() => session.close());
    const call = (): Promise<X509SvidResult> =>
      new Promise((resolve, reject) => {
        const stream = session.request({ ':path': '/mcp', ':method': 'POST' });
        let body = '';
        stream.on('data', (chunk: Buffer) => (body += chunk.toString()));
        stream.on('end', () => resolve(JSON.parse(body) as X509SvidResult));
        stream.on('error', reject);
        stream.end();
      });
    const checks = vi.spyOn(crypto.subtle, 'verify');
    const first = await call();
    const searched = checks.mock.calls.length;
    expect(first).toMatchObject({ ok: false, reason: 'trust-domain' });
    expect(searched).toBeGreaterThanOrEqual(28);
    for (let request = 0; request < 3; request += 1) expect(await call()).toEqual(first);
    expect(sockets.size).toBe(4);
    expect(checks).toHaveBeenCalledTimes(searched);
  });
});

describe('a kept-alive TLS connection', () => {
  it('has its peer chain searched on its first request alone', async () => {
    const authority = await createTestX509Authority('prod.example');
    const bundles = testX509Bundles(authority);
    const listener = await listenMutualTls(authority, (socket) => verifyX509Svid(socket, { bundles }));
    listeners.push(listener);
    const agent = new Agent({ keepAlive: true, maxSockets: 1 });
    const client = await ring();
    const checks = vi.spyOn(crypto.subtle, 'verify');
    try {
      const first = await callMutualTls<X509SvidResult>(listener, client, agent);
      const searched = checks.mock.calls.length;
      expect(first.answer).toMatchObject({ ok: false, reason: 'trust-domain' });
      expect(searched).toBeGreaterThanOrEqual(28);
      for (let request = 0; request < 3; request += 1) {
        expect((await callMutualTls<X509SvidResult>(listener, client, agent)).answer).toEqual(first.answer);
      }
      expect(checks).toHaveBeenCalledTimes(searched);
    } finally {
      agent.destroy();
    }
  });
});

describe('the key a verdict is kept by', () => {
  it('tells a chain apart from its anchors, though the certificates of both come in the same order', async () => {
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const [a, b, c] = (await Promise.all(['a', 'b', 'c'].map((name) => authority.issueX509Svid({ path: `/ns/agents/sa/${name}` })))).map(
      ({ chain }) => parseCertificate(chain[0] as Uint8Array),
    ) as [ParsedCertificate, ParsedCertificate, ParsedCertificate];
    const key = (chain: ParsedCertificate[], anchors: ParsedCertificate[]) => verdictKey({ chain, anchors, nowMs: T0, toleranceMs: 0 });
    expect(await key([a, b], [c])).toBe(await key([a, b], [c]));
    expect(await key([a, b], [c])).not.toBe(await key([a], [b, c]));
    expect(await key([a], [b, c])).not.toBe(await key([a, b, c], []));
  });
});
