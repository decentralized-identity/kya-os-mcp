/**
 * A server's report of a grant, as it is sent to the wallet the grant came through
 * (REFERENCE-IMPLEMENTATION.md, "A server reports a grant"): where it goes and what it carries, what
 * each answer of the wallet comes to, and that a server is told nothing of what the network said.
 */
import { createServer, type IncomingHttpHeaders } from 'node:http';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt } from '../../middleware/__tests__/helpers/entry-notes.js';
import { createPresentedGrantCheck } from '../../middleware/presented-grant-check.js';
import { logger } from '../../logging/index.js';
import { FetchProvider, type AgentIdentity } from '../../providers/base.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { RuntimeFetchProvider } from '../../providers/runtime-fetch.js';
import { closeLoopback, listenOnLoopback } from '../../__tests__/utils/loopback-server.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { GRANT_REPORT_REASONS, readGrantReport, verifyGrantReportSignature, type GrantReportReason } from '../grant-report.js';
import { reportGrant, type ReportedGrant, type ReportGrantOptions } from '../grant-report-delivery.js';
import type { DIDDocument } from '../vc-verifier.types.js';
import { GRANT, PERSON } from './helpers/grant-reports.js';
import { NOW, serverAt, SHOP, WALLET } from './helpers/grant-requests.js';

const REPORTS = 'https://wallet.example/grant-reports';
const ADDRESSES = { requests: 'https://wallet.example/agent-requests', sheet: 'https://wallet.example/approve/', reports: REPORTS };
const GIVEN: ReportedGrant = { grantId: GRANT, rootIssuer: PERSON, wallet: WALLET };

let key: AgentIdentity;
let document: DIDDocument;
let logged: string[];

beforeAll(async () => {
  ({ key, document } = await serverAt());
});
beforeEach(() => {
  logged = [];
  vi.spyOn(logger, 'warn').mockImplementation((...words: unknown[]) => void logged.push(words.map(String).join(' ')));
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

/** The DID document of the wallet `did`, whose service has the addresses `serviceEndpoint`. */
const documentWith = (serviceEndpoint: unknown, did = WALLET): DIDDocument =>
  ({ id: did, service: [{ id: '#grant-requests', type: 'KyaOsGrantRequests', serviceEndpoint }] }) as unknown as DIDDocument;

type Answer = (url: string, init: RequestInit) => Response | Promise<Response>;

/** The network of a wallet with this document, which gives each POST this answer, and a report sent over it. */
function aWallet({ read = async () => documentWith(ADDRESSES), answer = () => new Response(null, { status: 202 }) }: {
  read?: (did: string) => Promise<DIDDocument | null>; answer?: Answer;
} = {}) {
  const resolved: string[] = [];
  const sent: { url: string; init: RequestInit }[] = [];
  class Network extends FetchProvider {
    async resolveDID(did: string): Promise<DIDDocument | null> {
      resolved.push(did);
      return read(did);
    }
    async fetchStatusList(): Promise<null> { return null; }
    async fetchDelegationChain(): Promise<never[]> { return []; }
    async fetch(url: string, init: RequestInit = {}): Promise<Response> {
      sent.push({ url, init });
      return answer(url, init);
    }
  }
  const fetchProvider = new Network();
  return {
    resolved, sent,
    report: (options: Partial<ReportGrantOptions> = {}, grant: ReportedGrant = GIVEN, reason: GrantReportReason = 'too_many_calls') =>
      reportGrant(grant, reason, { identity: key, fetchProvider, ...options }),
  };
}

/** A body that gives `text` and never ends, and whether it was cancelled. */
function endless(text: string) {
  const state = { read: 0, cancelled: false };
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      state.read += 1;
      if (state.read === 1) controller.enqueue(new TextEncoder().encode(text));
      else return new Promise(() => undefined);
    },
    cancel() { state.cancelled = true; },
  }, { highWaterMark: 0 });
  return { state, body };
}

describe('reportGrant', () => {
  it("posts a report, signed by the server, to the address the wallet's document names", async () => {
    const wallet = aWallet();
    expect(await wallet.report({ now: NOW })).toEqual({ state: 'taken' });
    expect(wallet.resolved).toEqual([WALLET]);
    expect(wallet.sent).toHaveLength(1);
    const [{ url, init }] = wallet.sent as [(typeof wallet.sent)[0]];
    expect([url, init.method]).toEqual([REPORTS, 'POST']);
    expect(Object.fromEntries(new Headers(init.headers))).toEqual({ 'content-type': 'application/secevent+jwt', accept: 'application/json' });
    expect(readGrantReport(init.body)).toEqual({
      iss: SHOP, aud: [WALLET], jti: expect.any(String), iat: NOW, person: PERSON, grantId: GRANT, reason: 'too_many_calls', kid: key.kid,
    });
    expect(await verifyGrantReportSignature(init.body, { didResolver: { resolve: async () => document } })).toEqual({ valid: true });
    expect(logged).toEqual([]);
  });

  it("signs a report of its own each time, at the clock's time, for each of the reasons", async () => {
    const wallet = aWallet();
    const before = Math.floor(Date.now() / 1000);
    for (const reason of GRANT_REPORT_REASONS) expect(await wallet.report({}, GIVEN, reason)).toEqual({ state: 'taken' });
    const reports = wallet.sent.map(({ init }) => readGrantReport(init.body)!);
    expect(reports.map(({ reason }) => reason)).toEqual(GRANT_REPORT_REASONS);
    expect(new Set(reports.map(({ jti }) => jti)).size).toBe(4);
    for (const { iat } of reports) expect(iat).toBeGreaterThanOrEqual(before);
  });

  it('takes a grant as the check of a presented one gives it, and names the grant by the id its wallet gave it', async () => {
    const [issuer, person, agent] = await Promise.all([walletAt('did:web:wallet.example'), personAt('did:web:person.example'), anAgent()]);
    const documents = new Map([issuer.document, person.document([listSignerService(issuer.did)])].map((one) => [one.id, one]));
    const grant = await grantBy(person, agent.did, entryOn('https://lists.wallet.example/1'), SHOP);
    const check = createPresentedGrantCheck({
      cryptoProvider: new NodeCryptoProvider(),
      nonceCache: new MemoryNonceCacheProvider(),
      delegation: { didResolver: { resolve: async (did) => documents.get(did) ?? null }, statusListResolver: { checkStatus: async () => false } },
    });
    const verdict = await check.check(
      { toolName: 'orders.place', args: {}, grant: grant.jwt, entryNote: await entryNoteOf(issuer, grant), holderProof: await proofBy(agent, { audience: SHOP, grant: grant.jwt }) },
      { serverDid: SHOP, trustedRootWallets: [issuer.did] },
    );
    if (!verdict.valid) throw new Error(verdict.reason);
    const wallet = aWallet({ read: async (did) => documentWith(ADDRESSES, did) });
    expect(await wallet.report({}, verdict.grant)).toEqual({ state: 'taken' });
    expect(readGrantReport(wallet.sent[0]!.init.body)).toMatchObject({ aud: [issuer.did], person: person.did, grantId: grant.payload.jti });
  });

  it('does not read what a wallet that took the report says beside', async () => {
    const { state, body } = endless('{');
    expect(await aWallet({ answer: () => new Response(body, { status: 202 }) }).report()).toEqual({ state: 'taken' });
    expect(state).toEqual({ read: 0, cancelled: true });
  });

  it.each<[string, unknown]>([
    ['no address for reports', { requests: ADDRESSES.requests, sheet: ADDRESSES.sheet }],
    ['one at another origin', { ...ADDRESSES, reports: 'https://reports.example/grant-reports' }],
    ['no service', undefined],
    ['a service on a local host', { requests: 'http://127.0.0.1:4433/r', sheet: 'http://127.0.0.1:4433/s', reports: 'http://127.0.0.1:4433/reports' }],
  ])('says that a wallet whose document names %s has none, and sends nothing', async (_what, endpoint) => {
    const wallet = aWallet({ read: async () => documentWith(endpoint) });
    expect(await wallet.report()).toEqual({ state: 'no-address' });
    expect(wallet.sent).toEqual([]);
  });

  it('says that a grant no wallet admitted has none, and reads nothing', async () => {
    const wallet = aWallet();
    expect(await wallet.report({}, { grantId: GRANT, rootIssuer: PERSON })).toEqual({ state: 'no-address' });
    expect([wallet.resolved, wallet.sent]).toEqual([[], []]);
  });

  it('has a report sent again later where the document of the wallet is not there', async () => {
    const wallet = aWallet({ read: async () => null });
    expect(await wallet.report()).toEqual({ state: 'unavailable' });
    expect(wallet.sent).toEqual([]);
    expect(logged.at(-1)).toMatch(/^\[kya-os\] A grant report is not sent: the DID document of the wallet "did:webvh:.+ could not be read$/);
  });

  it.each<[string, Parameters<typeof aWallet>[0]]>([
    ['whose document cannot be read', { read: async () => { throw new Error('connect ECONNREFUSED 10.0.0.7:443'); } }],
    ['whose document does not come', { read: () => new Promise(() => undefined) }],
    ['that cannot be reached', { answer: () => { throw new Error('connect ECONNREFUSED 10.0.0.7:443'); } }],
    ['that does not answer', { answer: () => new Promise(() => undefined) }],
    ['that leads elsewhere', { answer: () => new Response(null, { status: 308, headers: { location: 'https://bank.example/' } }) }],
    ['whose refusal does not come to an end', { answer: () => new Response(endless('{"err":"invalid_key"').body, { status: 400 }) }],
    ['whose refusal is longer than one is', { answer: () => Response.json({ err: 'invalid_key', description: 'a'.repeat(262_144) }, { status: 400 }) }],
  ])('has a report to a wallet %s sent again later, and tells why to the log alone', async (_what, network) => {
    const wallet = aWallet(network);
    expect(await wallet.report({ dependencyTimeoutMs: 40 })).toEqual({ state: 'unavailable' });
    expect(wallet.sent).toHaveLength(network?.read === undefined ? 1 : 0);
    expect(logged).toContainEqual(expect.stringMatching(/^\[kya-os\] (?:The DID document of a wallet could not be read|A wallet could not be asked at \S+): \S/));
  });

  it('gives up on a wallet that does not answer once its time is over', async () => {
    const wallet = aWallet({ answer: () => new Promise(() => undefined) });
    expect(await wallet.report({ dependencyTimeoutMs: 30 })).toEqual({ state: 'unavailable' });
    await vi.waitFor(() => expect(wallet.sent[0]!.init.signal!.aborted).toBe(true));
  });

  it.each([200, 201, 204, 304, 408, 429, 500, 502, 503, 504])('has a report a wallet answers with %i sent again later', async (status) => {
    const wallet = aWallet({ answer: () => new Response(null, { status }) });
    expect(await wallet.report()).toEqual({ state: 'unavailable' });
    expect(logged).toEqual([expect.stringContaining(`HTTP ${status}`)]);
  });

  it('gives the wait a wallet names in seconds, and no other', async () => {
    const waiting = (status: number, wait: string) =>
      aWallet({ answer: () => new Response(null, { status, headers: { 'retry-after': wait } }) }).report();
    for (const status of [408, 429, 503]) expect(await waiting(status, '120')).toEqual({ state: 'unavailable', retryAfterSeconds: 120 });
    expect(await waiting(503, '0')).toEqual({ state: 'unavailable', retryAfterSeconds: 0 });
    for (const wait of ['Wed, 23 Dec 2026 07:00:00 GMT', '-5', '1.5', '1e3', '0x10', 'soon', '', '9'.repeat(10)]) {
      expect(await waiting(503, wait), wait).toEqual({ state: 'unavailable' });
    }
  });

  it.each(['invalid_request', 'invalid_key', 'invalid_issuer', 'invalid_audience', 'authentication_failed', 'access_denied', 'Its_Own2'])(
    'says that the wallet refused, with its code %s', async (err) => {
      const wallet = aWallet({ answer: () => Response.json({ err, description: 'Call 555 0100' }, { status: 400 }) });
      expect(await wallet.report()).toEqual({ state: 'refused', code: err });
      expect(logged).toEqual([expect.stringContaining(`HTTP 400, ${err}`)]);
      expect(logged.join()).not.toContain('555');
    },
  );

  it.each<[string, () => Response]>([
    ['words for a code', () => Response.json({ err: 'Call 555 0100' }, { status: 400 })],
    ['a code longer than one is', () => Response.json({ err: 'a'.repeat(65) }, { status: 400 })],
    ['a code that is no text', () => Response.json({ err: { toString: 'x' } }, { status: 400 })],
    ['a code with a line of its own', () => Response.json({ err: 'invalid_key\n' }, { status: 400 })],
    ['a list', () => Response.json(['invalid_key'], { status: 400 })],
    ['what is no JSON', () => new Response('<html>Call 555 0100</html>', { status: 400 })],
    ['nothing', () => new Response(null, { status: 400 })],
    ['a page that is not there', () => new Response('Not found', { status: 404 })],
    ['a wish to know who asks', () => new Response(null, { status: 401 })],
  ])('says that the wallet refused, and no more, where it answers with %s', async (_what, answer) => {
    expect(await aWallet({ answer }).report()).toEqual({ state: 'refused' });
    expect(logged).toEqual([expect.stringContaining(`HTTP ${answer().status}`)]);
    expect(logged.join()).not.toContain('555');
  });

  it('is carried on within the origin of the wallet by a redirect that keeps the POST, and by no other', async () => {
    const led = async (status: number) => {
      const wallet = aWallet({
        answer: (url) => (url === REPORTS ? new Response(null, { status, headers: { location: '/v2/reports' } }) : new Response(null, { status: 202 })),
      });
      return { outcome: await wallet.report(), sent: wallet.sent.map(({ url, init }) => [url, init.method, init.body === wallet.sent[0]!.init.body]) };
    };
    for (const status of [307, 308]) {
      expect(await led(status)).toEqual({ outcome: { state: 'taken' }, sent: [[REPORTS, 'POST', true], ['https://wallet.example/v2/reports', 'POST', true]] });
    }
    for (const status of [301, 302, 303]) expect(await led(status)).toEqual({ outcome: { state: 'unavailable' }, sent: [[REPORTS, 'POST', true]] });
  });

  it('reaches no wallet on a private network', async () => {
    const transport = vi.fn(async () => new Response(null, { status: 202 }));
    const fetchProvider = new RuntimeFetchProvider({ lookup: async () => [{ address: '10.0.0.7', family: 4 }], transport });
    fetchProvider.resolveDID = async () => documentWith(ADDRESSES);
    const outcome = await reportGrant(GIVEN, 'other', { identity: key, fetchProvider });
    expect(outcome).toEqual({ state: 'unavailable' });
    expect(transport).not.toHaveBeenCalled();
  });

  it.each<[string, () => { options?: Partial<ReportGrantOptions>; grant?: ReportedGrant; reason?: GrantReportReason }, RegExp]>([
    ['a reason of its own', () => ({ reason: 'The agent was rude' as 'other' }), /reason/],
    ['a server whose DID names no host', () => ({ options: { identity: { ...key, did: 'did:key:z6Mk', kid: 'did:key:z6Mk#z6Mk' } } }), /iss/],
    ['a wallet that is no DID', () => ({ grant: { ...GIVEN, wallet: 'https://wallet.example' } }), /aud/],
    ['a time that is none', () => ({ options: { now: 1.5 } }), /iat/],
    ['a deadline that is none', () => ({ options: { dependencyTimeoutMs: 0 } }), /ReportGrantOptions\.dependencyTimeoutMs/],
    ['a switch that is none', () => ({ options: { development: 'yes' as unknown as boolean } }), /ReportGrantOptions\.development/],
  ])('throws, naming what is wrong, for %s, and reads nothing', async (_what, given, named) => {
    const wallet = aWallet();
    const { options, grant, reason } = given();
    await expect(wallet.report(options, grant, reason)).rejects.toThrow(TypeError);
    await expect(wallet.report(options, grant, reason)).rejects.toThrow(named);
    expect([wallet.resolved, wallet.sent]).toEqual([[], []]);
  });

  it('is refused a wallet on a local host in production', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    await expect(aWallet().report({ development: true })).rejects.toThrow(/ReportGrantOptions\.development is true while NODE_ENV is "production"/);
  });

  it("reaches a wallet on this machine in development, over the runtime's own network", async () => {
    const taken: { method: string | undefined; url: string | undefined; headers: IncomingHttpHeaders; report: string }[] = [];
    const server = createServer((asked, answer) => {
      const chunks: Buffer[] = [];
      asked.on('data', (chunk: Buffer) => chunks.push(chunk)).on('end', () => {
        const report = Buffer.concat(chunks).toString('utf8');
        taken.push({ method: asked.method, url: asked.url, headers: asked.headers, report });
        const first = taken.length === 1;
        answer.writeHead(first ? 202 : 400, first ? {} : { 'content-type': 'application/json' }).end(first ? undefined : '{"err":"invalid_audience"}');
      });
    });
    const origin = `http://127.0.0.1:${await listenOnLoopback(server)}`;
    try {
      const fetchProvider = new RuntimeFetchProvider({ development: true });
      fetchProvider.resolveDID = async () => documentWith({ requests: `${origin}/requests`, sheet: `${origin}/sheet`, reports: `${origin}/grant-reports` });
      const send = () => reportGrant(GIVEN, 'key_at_risk', { identity: key, fetchProvider, development: true });
      expect(await send()).toEqual({ state: 'taken' });
      expect(await send()).toEqual({ state: 'refused', code: 'invalid_audience' });
    } finally {
      await closeLoopback(server);
    }
    expect(taken).toHaveLength(2);
    expect(taken[0]).toMatchObject({ method: 'POST', url: '/grant-reports', headers: { 'content-type': 'application/secevent+jwt', accept: 'application/json' } });
    expect(readGrantReport(taken[0]!.report)).toMatchObject({ iss: SHOP, person: PERSON, grantId: GRANT, reason: 'key_at_risk' });
    expect(await verifyGrantReportSignature(taken[0]!.report, { didResolver: { resolve: async () => document } })).toEqual({ valid: true });
  });
});
