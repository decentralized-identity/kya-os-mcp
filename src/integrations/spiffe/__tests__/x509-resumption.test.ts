/**
 * A resumed TLS session carries the peer's leaf alone: the client sends no chain again, and Node
 * keeps none. An X.509-SVID that comes through an intermediate, as one under a SPIRE upstream
 * authority does, then has no path to its trust anchor. That is the server's setup, not a forged
 * chain, so it is refused for what it is, and the operator's log names the setting that ends it.
 */
import { constants } from 'node:crypto';
import { Agent } from 'node:https';
import type { JWK } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { bytesToBase64 } from '../../../utils/base64.js';
import { coded } from '../../../utils/refusal.js';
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
import { verifyX509Svid, type X509SvidResult } from '../x509-svid.js';
import { callMutualTls, listenMutualTls, resumedTold, type Answered, type MutualTlsListener, type MutualTlsOptions } from './helpers/tls.js';

const listeners: MutualTlsListener[] = [];
const agents: Agent[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  agents.splice(0).forEach((agent) => agent.destroy());
  await Promise.all(listeners.splice(0).map((listener) => listener.close()));
});

/** Two connections from one client, each a new one, the second free to resume the first's session. */
async function twoConnections(authority: TestX509Authority, client: TestX509Svid, options: MutualTlsOptions = {}): Promise<Answered<X509SvidResult>[]> {
  const bundles = testX509Bundles(authority);
  const listener = await listenMutualTls(authority, (socket) => verifyX509Svid(socket, { bundles }), options);
  listeners.push(listener);
  // An agent at its defaults keeps its TLS sessions, and opens a new connection for each request.
  const agent = new Agent({ keepAlive: false });
  agents.push(agent);
  const first = await callMutualTls<X509SvidResult>(listener, client, agent);
  const second = await callMutualTls<X509SvidResult>(listener, client, agent);
  return [first, second];
}

const RESUMED = { ok: false, reason: 'resumed', ...coded('configuration_error') };

describe('a workload whose X.509-SVID comes through an intermediate', () => {
  it('is refused as resumed on a session the server resumed, and the operator is told the setting that ends it', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const authority = await createTestX509Authority('prod.example');
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const [first, second] = await twoConnections(authority, client);
    expect(first).toMatchObject({ reused: false, answer: { ok: true } });
    expect(second).toEqual({ reused: true, answer: RESUMED });
    expect(warn.mock.calls).toEqual([[resumedTold('prod.example')]]);
  });

  it('is refused as resumed by a TLS 1.2 server set with SSL_OP_NO_TICKET that keeps a session store, and the operator is told to keep none', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    // A trust domain of its own: the log tells of a trust domain once a minute.
    const authority = await createTestX509Authority('store.example');
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const options = { secureOptions: constants.SSL_OP_NO_TICKET, maxVersion: 'TLSv1.2' as const, sessionStore: true };
    const [first, second] = await twoConnections(authority, client, options);
    expect(first).toMatchObject({ reused: false, answer: { ok: true } });
    expect(second).toEqual({ reused: true, answer: RESUMED });
    expect(warn.mock.calls).toEqual([[resumedTold('store.example')]]);
  });

  it.each([
    ['SSL_OP_NO_TICKET', { secureOptions: constants.SSL_OP_NO_TICKET }],
    ['SSL_OP_NO_TICKET and TLS 1.2', { secureOptions: constants.SSL_OP_NO_TICKET, maxVersion: 'TLSv1.2' as const }],
    ['SSL_OP_NO_TICKET and a session store, on TLS 1.3, which resumes by tickets alone', { secureOptions: constants.SSL_OP_NO_TICKET, sessionStore: true }],
  ])('is verified on every connection to a server set with %s, which resumes none', async (_name, options) => {
    const authority = await createTestX509Authority('prod.example');
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    for (const connection of await twoConnections(authority, client, options)) {
      expect(connection).toMatchObject({ reused: false, answer: { ok: true, svid: { spiffeId: { id: 'spiffe://prod.example/ns/agents/sa/planner' } } } });
    }
  });
});

describe('a resumed session', () => {
  it('still verifies a leaf a trust anchor signed itself', async () => {
    const authority = await createTestX509Authority('prod.example');
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const [first, second] = await twoConnections(authority, client);
    expect(first).toMatchObject({ reused: false, answer: { ok: true } });
    expect(second).toMatchObject({ reused: true, answer: { ok: true, svid: { spiffeId: { id: 'spiffe://prod.example/ns/agents/sa/planner' } } } });
  });

  it('is told apart only by what the socket says of itself, and a chain of more than the leaf is verified as it is', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    // A trust domain of its own: the log tells of a trust domain once a minute.
    const authority = await createTestX509Authority('apart.example');
    const bundles = testX509Bundles(authority);
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const [leaf] = chain;
    expect(await verifyX509Svid(testTlsPeer([leaf as Uint8Array], { resumed: true }), { bundles })).toEqual(RESUMED);
    expect(await verifyX509Svid(testTlsPeer([leaf as Uint8Array]), { bundles })).toMatchObject({ ok: false, reason: 'trust-domain' });
    expect((await verifyX509Svid(testTlsPeer(chain, { resumed: true }), { bundles })).ok).toBe(true);
    const throwing = { ...testTlsPeer([leaf as Uint8Array]), isSessionReused: (): boolean => { throw new Error('closed'); } };
    expect(await verifyX509Svid(throwing, { bundles })).toMatchObject({ ok: false, reason: 'trust-domain' });
    // The resumed session, once; and the cause of the leaf alone on a full one, once a minute for its trust domain.
    expect(warn.mock.calls.map((call) => String(call[0]))).toEqual([
      expect.stringContaining('[x509-svid] refused an X.509-SVID of apart.example: its TLS session was resumed'),
      '[x509-svid] refused a credential of apart.example (x509-svid): its chain names no authority of its bundle as an issuer',
    ]);
  });

  it('still verifies a leaf one of two anchors signed itself, when the other is a root of another name', async () => {
    const authority = await createTestX509Authority('prod.example');
    const other = await rootOfAnotherName();
    const bundles = (trustDomain: string) => (trustDomain === 'prod.example' ? [authority.bundleEntry(), other.entry] : undefined);
    const resumed = await verifyX509Svid(testTlsPeer([other.leaf], { resumed: true }), { bundles });
    expect(resumed).toMatchObject({ ok: true, svid: { spiffeId: { id: PLANNER } } });
  });
});

const PLANNER = 'spiffe://prod.example/ns/agents/sa/planner';

/** A second root of `prod.example`, named apart from the one `createTestX509Authority` makes, and a leaf it signed itself. */
async function rootOfAnotherName(): Promise<{ entry: JWK; leaf: Uint8Array }> {
  const key = await generateTestKey('P-256');
  const name = testName('prod.example upstream');
  const now = Date.now();
  const window = { notBefore: now - 60_000, notAfter: now + 3_600_000 };
  const root = await buildTestCertificate(
    {
      issuer: name,
      subject: name,
      spki: key.spki,
      extensions: [testExtension.basicConstraints(true), testExtension.keyUsage(['keyCertSign', 'cRLSign']), testExtension.subjectAltName(['spiffe://prod.example'])],
      ...window,
    },
    key,
  );
  const leafKey = await generateTestKey('P-256');
  const leaf = await buildTestCertificate(
    {
      issuer: name,
      subject: testName('planner'),
      spki: leafKey.spki,
      extensions: [testExtension.basicConstraints(false), testExtension.keyUsage(['digitalSignature']), testExtension.subjectAltName([PLANNER])],
      ...window,
    },
    key,
  );
  const jwk = (await crypto.subtle.exportKey('jwk', key.publicKey)) as JWK;
  return { entry: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, use: 'x509-svid', x5c: [bytesToBase64(root)] }, leaf };
}
