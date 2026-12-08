/**
 * The Workload API client's calls, against a fake agent over a Unix socket and over TCP: what it
 * asks, as the Workload API asks it, what it answers with, as the library's seam states it, and
 * what of gRPC it leaves out, each with what happens when an agent uses it. Then the addresses it
 * takes, as `SPIFFE_ENDPOINT_SOCKET` writes them.
 *
 * The clock is faked and the sockets are real: "at once" is with the clock unmoved, and a deadline
 * is the one the case moves the clock to.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectWorkloadApi, type WorkloadApiConnection } from '../workload-api-client.js';
import { failure, fakeClock, realClock, track, watchLines, type FakedClock } from './helpers/faked-clock.js';
import {
  frame,
  jwtBundlesResponse,
  jwtSvidResponse,
  requestFields,
  startFakeAgent,
  STATUS,
  TRANSPORTS,
  UNIX_SOCKETS,
  until,
  witBundlesResponse,
  witSvidResponse,
  x509BundlesResponse,
  x509SvidResponse,
  type FakeAgent,
} from './helpers/fake-workload-agent.js';

/** Time for a case's waits on what the client does, each up to 3 s of the wall clock, on a busy machine. */
vi.setConfig({ testTimeout: 30_000 });

const AGENT_ID = 'spiffe://prod.example/ns/agents/sa/planner';
const OTHER_ID = 'spiffe://prod.example/ns/agents/sa/runbook';
const DOMAIN = 'spiffe://prod.example';
/** The deadline a case moves the clock to. */
const WITHIN_MS = 1_000;

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const X509_SVID = { spiffeId: AGENT_ID, x509Svid: bytes(0x30, 1, 2), x509SvidKey: bytes(0x30, 3, 4), bundle: bytes(0x30, 5, 6), hint: 'internal' };
const WIT_SVID = { spiffeId: AGENT_ID, witSvid: 'wit.of.planner', witSvidKey: '{"kty":"EC"}', hint: 'internal' };
const JWT_SVID = { spiffeId: AGENT_ID, svid: 'jwt.of.planner', hint: 'internal' };

let agent: FakeAgent;
let connection: WorkloadApiConnection | undefined;
let clock: FakedClock;
let lines: () => string[];

/** The client, connected to the fake agent, its every call given `withinMs`. */
const connected = (withinMs = WITHIN_MS): WorkloadApiConnection => (connection = connectWorkloadApi({ address: agent.address, answerWithinMs: withinMs }));

/** The sockets this process holds open or is opening: a connect shows among them as it starts. */
const sockets = (): number => process.getActiveResourcesInfo().filter((name) => name === 'TCPSocketWrap' || name === 'PipeWrap').length;

beforeEach(() => {
  clock = fakeClock();
  lines = watchLines();
});

afterEach(async () => {
  connection?.close();
  connection = undefined;
  await agent?.close();
  realClock();
  vi.restoreAllMocks();
});

describe.each(TRANSPORTS)('the Workload API client, over %s', (over) => {
  beforeEach(async () => {
    agent = await startFakeAgent(over);
  });

  it("answers each held call with its stream's message, read as the library's seam states it", async () => {
    agent.answer('FetchX509SVID', () => ({ messages: [x509SvidResponse([X509_SVID], { 'spiffe://other.example': bytes(0x30, 7) })] }));
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30, 8) })] }));
    agent.answer('FetchJWTBundles', () => ({ messages: [jwtBundlesResponse({ [DOMAIN]: new TextEncoder().encode('{"keys":[]}') })] }));
    agent.answer('FetchWITBundles', () => ({ messages: [witBundlesResponse({ [DOMAIN]: '{"keys":[]}' })] }));
    agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([WIT_SVID])] }));
    const client = connected();
    await expect(client.fetchX509Svid()).resolves.toEqual({ svids: [X509_SVID], crl: [], federatedBundles: { 'spiffe://other.example': bytes(0x30, 7) } });
    await expect(client.fetchX509Bundles()).resolves.toEqual({ crl: [], bundles: { [DOMAIN]: bytes(0x30, 8) } });
    await expect(client.fetchJwtBundles()).resolves.toEqual({ bundles: { [DOMAIN]: new TextEncoder().encode('{"keys":[]}') } });
    await expect(client.fetchWitBundles()).resolves.toEqual({ bundles: { [DOMAIN]: '{"keys":[]}' } });
    await expect(client.fetchWitSvid({})).resolves.toEqual({ svids: [WIT_SVID] });
  });

  it('answers FetchJWTSVID, the one unary call, with the answer to the request as the caller wrote it', async () => {
    agent.answer('FetchJWTSVID', () => ({ messages: [jwtSvidResponse([JWT_SVID])] }));
    const client = connected();
    await expect(client.fetchJwtSvid({ audience: ['https://a.example', 'https://b.example'], spiffeId: AGENT_ID })).resolves.toEqual({ svids: [JWT_SVID] });
    await expect(client.fetchJwtSvid({ audience: ['https://a.example'] })).resolves.toEqual({ svids: [JWT_SVID] });
    const asked = agent.calls.filter((call) => call.rpc === 'FetchJWTSVID').map((call) => requestFields(call.request));
    expect(asked).toEqual([
      [
        [1, 'https://a.example'],
        [1, 'https://b.example'],
        [2, AGENT_ID],
      ],
      [[1, 'https://a.example']],
    ]);
  });

  it("asks as the Workload API is asked: POST to the method's path, gRPC with trailers, and the security header", async () => {
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] }));
    await connected().fetchX509Bundles().catch(() => undefined);
    expect(agent.calls[0]?.headers).toMatchObject({
      ':method': 'POST',
      ':path': '/SpiffeWorkloadAPI/FetchX509Bundles',
      'content-type': 'application/grpc',
      te: 'trailers',
      'workload.spiffe.io': 'true',
    });
  });

  it('opens nothing until its first call, and then one connection for every call', async () => {
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] }));
    agent.answer('FetchJWTSVID', () => ({ messages: [jwtSvidResponse([JWT_SVID])] }));
    const before = sockets();
    const client = connected();
    const atConnect = sockets() - before;
    const first = track(client.fetchX509Bundles());
    const atFirstCall = sockets() - before;
    expect({ atConnect, atFirstCall }).toEqual({ atConnect: 0, atFirstCall: 1 });
    await until(() => first.settled);
    expect(first.error).toBeUndefined();
    await expect(client.fetchJwtSvid({ audience: ['https://a.example'] })).resolves.toBeDefined();
    await expect(client.fetchJwtSvid({ audience: ['https://b.example'] })).resolves.toBeDefined();
    expect(agent.connections).toBe(1);
  });

  it('asks for a WIT-SVID with no SPIFFE ID, whatever the call names, and answers with the one it named', async () => {
    agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([WIT_SVID, { ...WIT_SVID, spiffeId: OTHER_ID }])] }));
    await expect(connected().fetchWitSvid({ spiffeId: OTHER_ID })).resolves.toEqual({ svids: [{ ...WIT_SVID, spiffeId: OTHER_ID }] });
    expect(agent.calls.map((call) => [call.rpc, requestFields(call.request)])).toEqual([['FetchWITSVID', []]]);
  });
});

describe('what of gRPC the client leaves out', () => {
  beforeEach(async () => {
    agent = await startFakeAgent();
  });

  it('refuses a compressed message at once, as INTERNAL', async () => {
    agent.answer('FetchX509Bundles', () => ({ raw: frame(x509BundlesResponse({ [DOMAIN]: bytes(0x30) }), true) }));
    const outcome = track(connected().fetchX509Bundles());
    await until(() => outcome.settled);
    expect({ ...failure(outcome), message: /compressed/.test(outcome.error?.message ?? '') }).toEqual({ settled: true, ms: 0, code: STATUS.INTERNAL, message: true });
  });

  it('refuses a message over 4 MiB at once, as INTERNAL, by its length alone', async () => {
    const header = Buffer.alloc(5);
    header.writeUInt32BE(4 * 1024 * 1024 + 1, 1);
    agent.answer('FetchX509Bundles', () => ({ raw: header }));
    const outcome = track(connected().fetchX509Bundles());
    await until(() => outcome.settled);
    expect({ ...failure(outcome), message: /4194305-byte/.test(outcome.error?.message ?? '') }).toEqual({ settled: true, ms: 0, code: STATUS.INTERNAL, message: true });
  });

  it('reads a message of 4 MiB, the most gRPC reads by default', async () => {
    // The map entry and its field take 33 bytes of the message: its key, two tags and three lengths.
    const big = new Uint8Array(4 * 1024 * 1024 - 33);
    const answer = jwtBundlesResponse({ [DOMAIN]: big });
    expect(answer.length).toBe(4 * 1024 * 1024);
    agent.answer('FetchJWTBundles', () => ({ messages: [answer] }));
    await expect(connected().fetchJwtBundles().then((answer) => answer.bundles[DOMAIN]?.length)).resolves.toBe(big.length);
  });

  it('takes an HTTP status other than 200 as UNAVAILABLE: it waits, and fails at its deadline saying so', async () => {
    agent.answer('FetchX509Bundles', () => ({ httpStatus: 503 }));
    const outcome = track(connected().fetchX509Bundles());
    await until(() => lines().length > 0);
    await clock.advance(WITHIN_MS);
    await until(() => outcome.settled);
    expect(failure(outcome)).toEqual({
      settled: true,
      ms: WITHIN_MS,
      code: STATUS.UNAVAILABLE,
      message: `the Workload API at ${agent.address}: the agent answered HTTP status 503; waited ${WITHIN_MS} ms for fetchX509Bundles`,
    });
  });

  it('keeps a grpc-message that does not decode as it came, and ends no process', async () => {
    agent.answer('FetchX509Bundles', () => ({ refuse: STATUS.PERMISSION_DENIED, message: 'no%20identity%20issued%2' }));
    const outcome = track(connected().fetchX509Bundles());
    await until(() => lines().length > 0);
    await clock.advance(WITHIN_MS);
    await until(() => outcome.settled);
    expect({ code: outcome.error?.code, kept: outcome.error?.message.includes('(PERMISSION_DENIED, "no%20identity%20issued%2")') }).toEqual({
      code: STATUS.PERMISSION_DENIED,
      kept: true,
    });
  });
});

describe('an address the client takes', () => {
  beforeEach(async () => {
    agent = await startFakeAgent();
  });

  const reached = async (address: string): Promise<boolean> => {
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] }));
    connection = connectWorkloadApi({ address, answerWithinMs: WITHIN_MS });
    return connection.fetchX509Bundles().then(
      (answer) => answer.bundles[DOMAIN] !== undefined,
      () => false,
    );
  };

  it.skipIf(!UNIX_SOCKETS)('is unix:///path and unix:/path, as SPIFFE_ENDPOINT_SOCKET writes a socket', async () => {
    const path = agent.address.slice('unix://'.length);
    expect(await reached(`unix://${path}`)).toBe(true);
    connection?.close();
    expect(await reached(`unix:${path}`)).toBe(true);
  });

  it('is tcp://ip:port', async () => {
    await agent.close();
    agent = await startFakeAgent('tcp');
    expect(agent.address).toMatch(/^tcp:\/\/127\.0\.0\.1:\d+$/);
    expect(await reached(agent.address)).toBe(true);
  });

  it('is SPIFFE_ENDPOINT_SOCKET where the caller names none', async () => {
    const before = process.env.SPIFFE_ENDPOINT_SOCKET;
    process.env.SPIFFE_ENDPOINT_SOCKET = agent.address;
    try {
      agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] }));
      connection = connectWorkloadApi({ answerWithinMs: WITHIN_MS });
      await expect(connection.fetchX509Bundles()).resolves.toEqual({ crl: [], bundles: { [DOMAIN]: bytes(0x30) } });
    } finally {
      if (before === undefined) delete process.env.SPIFFE_ENDPOINT_SOCKET;
      else process.env.SPIFFE_ENDPOINT_SOCKET = before;
    }
  });

  it.each([
    ['a host name', 'tcp://agent.example:8081'],
    ['no port', 'tcp://127.0.0.1'],
    ['a relative path', 'unix://agent.sock'],
    ['another scheme', 'http://127.0.0.1:8081'],
    ['nothing', ''],
  ])('is not %s: the client says what it takes', (_name, address) => {
    expect(() => connectWorkloadApi({ address })).toThrow(new TypeError(`connectWorkloadApi: an address is unix:///path or tcp://ip:port, as SPIFFE_ENDPOINT_SOCKET writes it: got ${JSON.stringify(address)}`));
  });

  it('is required where SPIFFE_ENDPOINT_SOCKET is not set', () => {
    const before = process.env.SPIFFE_ENDPOINT_SOCKET;
    delete process.env.SPIFFE_ENDPOINT_SOCKET;
    try {
      expect(() => connectWorkloadApi()).toThrow(new TypeError('connectWorkloadApi: no address, and SPIFFE_ENDPOINT_SOCKET is not set'));
    } finally {
      if (before !== undefined) process.env.SPIFFE_ENDPOINT_SOCKET = before;
    }
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31])(
    "comes with a deadline above 0 ms and no longer than Node's timers wait, 2147483647 ms, not %s",
    (answerWithinMs) => {
      expect(() => connectWorkloadApi({ address: agent.address, answerWithinMs })).toThrow(
        new TypeError(`connectWorkloadApi: answerWithinMs is a number of milliseconds above 0 and at most 2147483647: got ${answerWithinMs}`),
      );
    },
  );
});
