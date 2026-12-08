/**
 * Every word the Workload API client shows, held, so that an operator is shown nothing no case
 * holds: what a call that waits saw, in its line and in its failure at the deadline; each failure at
 * once, with the call it failed; what a closed connection and a request the client refuses say; and
 * each value from outside the process, cleaned and cut. The words the other files hold already, an
 * agent that cannot be reached or has not answered, PERMISSION_DENIED, an HTTP status, and the
 * identities of one other, are not held again here.
 *
 * The clock is faked and the sockets are real, as in the client's other cases.
 */
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectWorkloadApi, type WorkloadApiConnection } from '../workload-api-client.js';
import { failure, fakeClock, realClock, track, watchLines, type FakedClock } from './helpers/faked-clock.js';
import {
  frame,
  jwtSvidResponse,
  startFakeAgent,
  STATUS,
  TRANSPORTS,
  UNIX_SOCKETS,
  until,
  witSvidResponse,
  x509BundlesResponse,
  x509SvidResponse,
  type Answer,
  type FakeAgent,
  type Rpc,
  type Transport,
} from './helpers/fake-workload-agent.js';

/** Time for a case's waits on what the client does, each up to 3 s of the wall clock, on a busy machine. */
vi.setConfig({ testTimeout: 30_000 });

const AGENT_ID = 'spiffe://prod.example/ns/agents/sa/planner';
const OTHER_ID = 'spiffe://prod.example/ns/agents/sa/runbook';
const THIRD_ID = 'spiffe://prod.example/ns/agents/sa/scribe';
const DOMAIN = 'spiffe://prod.example';
const AUDIENCE = 'https://vault.example';
/** A deadline a case moves the clock to. */
const SHORT_MS = 600;
/** A deadline a case never moves the clock to. */
const LONG_MS = 60_000;

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const x509Of = (spiffeId: string) => ({ spiffeId, x509Svid: bytes(0x30, 1), x509SvidKey: bytes(0x30, 2), bundle: bytes(0x30, 3) });
const witOf = (spiffeId: string) => ({ spiffeId, witSvid: 'wit.of.one', witSvidKey: '{"kty":"EC"}' });
const DENIED: Answer = { refuse: STATUS.PERMISSION_DENIED, message: 'no identity issued' };

/** A held stream's call and the unary call: what each asks, and the name a line gives it. */
const KINDS = [
  { kind: "a held stream's call", rpc: 'FetchX509Bundles', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchX509Bundles(), named: 'fetchX509Bundles' },
  { kind: 'the unary call', rpc: 'FetchJWTSVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchJwtSvid({ audience: [AUDIENCE] }), named: `fetchJwtSvid for ${AUDIENCE}` },
] as const satisfies ReadonlyArray<{ kind: string; rpc: Rpc; call: (c: WorkloadApiConnection) => Promise<unknown>; named: string }>;

let agent: FakeAgent | undefined;
let connection: WorkloadApiConnection | undefined;
let clock: FakedClock;
let lines: () => string[];

const started = async (over?: Transport): Promise<FakeAgent> => (agent = await startFakeAgent(over));
const connected = (answerWithinMs: number, address = agent!.address): WorkloadApiConnection => (connection = connectWorkloadApi({ address, answerWithinMs }));
const holdsUp = (calls: string, address = agent!.address): string => `[workload-api] the Workload API at ${address} holds up ${calls}`;
const waited = (seen: string, named: string): string => `the Workload API at ${agent!.address}: ${seen}; waited ${SHORT_MS} ms for ${named}`;
const atOnce = (words: string): string => `the Workload API at ${agent!.address}: ${words}`;

/**
 * Make `call` on `client`, by default a connection given SHORT_MS, wait for its line, move the clock
 * to its deadline, and give back the lines and how it failed.
 */
async function toldThenFailed(
  call: (c: WorkloadApiConnection) => Promise<unknown>,
  client: WorkloadApiConnection = connected(SHORT_MS),
): Promise<{ lines: string[]; failed: ReturnType<typeof failure> }> {
  const outcome = track(call(client));
  await until(() => lines().length > 0);
  await clock.advance(SHORT_MS - 1);
  const early = outcome.settled;
  await clock.advance(1);
  await until(() => outcome.settled);
  return { lines: lines(), failed: early ? { ...failure(outcome), ms: -1 } : failure(outcome) };
}

/** Make `call` on a connection given LONG_MS, and give back how it failed, with the clock unmoved. */
async function failedAtOnce(call: (c: WorkloadApiConnection) => Promise<unknown>): Promise<ReturnType<typeof failure>> {
  const outcome = track(call(connected(LONG_MS)));
  await until(() => outcome.settled);
  return failure(outcome);
}

beforeEach(() => {
  clock = fakeClock();
  lines = watchLines();
});

afterEach(async () => {
  connection?.close();
  connection = undefined;
  await agent?.close();
  agent = undefined;
  realClock();
  vi.restoreAllMocks();
});

describe.each(TRANSPORTS)('over %s', (over) => {
  describe.each(KINDS)('$kind', ({ rpc, call, named }) => {
    // Node 24.22.3 gives the client nothing for a reset but a stream closed with no status, where
    // Node 20, 22 and 24.12 give an error naming the reset's code: the words are what every one gives.
    it.each([
      ['resets its stream', { reset: 2 }],
      ['ends it with no gRPC status', { noStatus: true }],
    ] as const)('cut off as the agent %s, says the call was cut off and no more, on every Node, and fails with it at its deadline', async (_how, answer) => {
      await started(over);
      agent!.answer(rpc, () => answer);
      const seen = 'the call was cut off';
      expect(await toldThenFailed(call)).toEqual({ lines: [`${holdsUp(named)}: ${seen}`], failed: { settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited(seen, named) } });
    });

    it('cut off as the agent sends the connection away, says so with what Node said', async () => {
      await started(over);
      agent!.answer(rpc, () => ({ goAway: 2 }));
      const seen = 'the call was cut off (Session closed with error code 2)';
      const outcome = track(call(connected(LONG_MS)));
      await until(() => lines().length > 0);
      expect({ lines: lines(), settled: outcome.settled }).toEqual({ lines: [`${holdsUp(named)}: ${seen}`], settled: false });
    });

    it('refused with UNAVAILABLE, waits through it as through an agent that cannot be reached, saying so, and fails with it at its deadline', async () => {
      await started(over);
      agent!.answer(rpc, () => ({ refuse: STATUS.UNAVAILABLE, message: 'agent busy' }));
      const seen = 'the agent is unavailable (UNAVAILABLE, "agent busy")';
      expect(await toldThenFailed(call)).toEqual({ lines: [`${holdsUp(named)}: ${seen}`], failed: { settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited(seen, named) } });
    });

    it('refused with any other status, fails at once, saying the agent refused it', async () => {
      await started(over);
      agent!.answer(rpc, () => ({ refuse: STATUS.INVALID_ARGUMENT, message: 'refused' }));
      expect(await failedAtOnce(call)).toEqual({ settled: true, ms: 0, code: STATUS.INVALID_ARGUMENT, message: atOnce(`the agent refused ${named} (INVALID_ARGUMENT, "refused")`) });
    });

    it('answered with a message that is not what workloadapi.proto says, fails at once, saying so', async () => {
      await started(over);
      // Field 3 written with wire type 3, a group, which no message of workloadapi.proto uses.
      agent!.answer(rpc, () => ({ raw: frame(bytes(0x1b)) }));
      expect(await failedAtOnce(call)).toEqual({
        settled: true,
        ms: 0,
        code: STATUS.INTERNAL,
        message: atOnce(`the agent answered ${named} with a message that is not what workloadapi.proto says (wire type 3, which workloadapi.proto does not use)`),
      });
    });
  });

  it('a stream the agent ended is said to be, to a call made while it is down, which fails with it at its deadline', async () => {
    await started(over);
    agent!.answer('FetchX509Bundles', (_call, index) => (index === 0 ? { messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })], end: { afterMs: 0 } } : { silent: true }));
    const client = connected(SHORT_MS);
    await expect(client.fetchX509Bundles()).resolves.toBeDefined();
    // The stream's end sets the round: the one wait the client then has.
    await until(() => clock.pending() === 1);
    const seen = 'the agent ended the stream';
    expect(await toldThenFailed((c) => c.fetchX509Bundles(), client)).toEqual({
      lines: [`${holdsUp('fetchX509Bundles')}: ${seen}`],
      failed: { settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited(seen, 'fetchX509Bundles') },
    });
  });

  it('a held stream the agent goes away under is said to be cut off, to a call made while it is down', async () => {
    await started(over);
    agent!.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] }));
    const client = connected(LONG_MS);
    await expect(client.fetchX509Bundles()).resolves.toBeDefined();
    await agent!.stop();
    await until(() => clock.pending() === 1);
    void track(client.fetchX509Bundles());
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp('fetchX509Bundles')}: the call was cut off`]);
  });
});

describe('an answer without the identity asked for', () => {
  it('that holds no identity says so, for a WIT-SVID asked for by name and a JWT-SVID asked for with none', async () => {
    await started();
    agent!.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([])] }));
    agent!.answer('FetchJWTSVID', () => ({ messages: [jwtSvidResponse([])] }));
    const client = connected(SHORT_MS);
    const calls = [track(client.fetchWitSvid({ spiffeId: AGENT_ID })), track(client.fetchJwtSvid({ audience: [AUDIENCE] }))];
    const seen = 'the agent answered with no identity';
    const told = `${holdsUp(`fetchWitSvid of ${AGENT_ID} and fetchJwtSvid for ${AUDIENCE}`)}: ${seen}`;
    await until(() => lines().includes(told));
    await clock.advance(SHORT_MS);
    await until(() => calls.every(({ settled }) => settled));
    expect({ last: lines().at(-1), failed: calls.map(failure) }).toEqual({
      last: told,
      failed: [
        { settled: true, ms: SHORT_MS, code: STATUS.NOT_FOUND, message: waited(seen, `fetchWitSvid of ${AGENT_ID}`) },
        { settled: true, ms: SHORT_MS, code: STATUS.NOT_FOUND, message: waited(seen, `fetchJwtSvid for ${AUDIENCE}`) },
      ],
    });
  });

  it('that holds the identities of two others names both', async () => {
    await started();
    agent!.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([witOf(OTHER_ID), witOf(THIRD_ID)])] }));
    const seen = `only the identities of ${OTHER_ID} and ${THIRD_ID} are issued`;
    expect(await toldThenFailed((c) => c.fetchWitSvid({ spiffeId: AGENT_ID }))).toEqual({
      lines: [`${holdsUp(`fetchWitSvid of ${AGENT_ID}`)}: ${seen}`],
      failed: { settled: true, ms: SHORT_MS, code: STATUS.NOT_FOUND, message: waited(seen, `fetchWitSvid of ${AGENT_ID}`) },
    });
  });

  it('that holds the identities of more than eight others names eight, and counts the rest', async () => {
    await started();
    const others = Array.from({ length: 10 }, (_, index) => `${DOMAIN}/ns/agents/sa/s${index}`);
    agent!.answer('FetchWITSVID', () => ({ messages: [witSvidResponse(others.map(witOf))] }));
    void track(connected(LONG_MS).fetchWitSvid({ spiffeId: AGENT_ID }));
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp(`fetchWitSvid of ${AGENT_ID}`)}: only the identities of ${others.slice(0, 8).join(', ')} and 2 more are issued`]);
  });
});

describe('a refusal', () => {
  it('of a JWT-SVID by name names both identities a held stream shows the process holds', async () => {
    await started();
    agent!.answer('FetchX509SVID', () => ({ messages: [x509SvidResponse([x509Of(OTHER_ID), x509Of(THIRD_ID)])] }));
    agent!.answer('FetchJWTSVID', () => DENIED);
    const client = connected(LONG_MS);
    await expect(client.fetchX509Svid()).resolves.toBeDefined();
    void track(client.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: AGENT_ID }));
    await until(() => lines().length > 0);
    expect(lines()).toEqual([
      `${holdsUp(`fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}`)}: no JWT-SVID of ${AGENT_ID} is issued to this process (PERMISSION_DENIED, "no identity issued"), which holds the identities of ${OTHER_ID} and ${THIRD_ID}`,
    ]);
  });

  it('with no words of the agent says its status alone', async () => {
    await started();
    agent!.answer('FetchX509Bundles', () => ({ refuse: STATUS.PERMISSION_DENIED }));
    void track(connected(LONG_MS).fetchX509Bundles());
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp('fetchX509Bundles')}: no identity is issued yet (PERMISSION_DENIED)`]);
  });
});

describe('a call failed at once', () => {
  it('by UNIMPLEMENTED says the agent does not serve it', async () => {
    await started();
    expect(await failedAtOnce((c) => c.fetchWitBundles())).toEqual({
      settled: true,
      ms: 0,
      code: STATUS.UNIMPLEMENTED,
      message: atOnce('the agent does not serve fetchWitBundles (UNIMPLEMENTED, "unknown method FetchWITBundles")'),
    });
  });

  it('by a status gRPC gives no name says its number', async () => {
    await started();
    agent!.answer('FetchX509Bundles', () => ({ refuse: 17, message: 'refused' }));
    expect(await failedAtOnce((c) => c.fetchX509Bundles())).toEqual({ settled: true, ms: 0, code: 17, message: atOnce('the agent refused fetchX509Bundles (status 17, "refused")') });
  });

  it.each([
    ['compressed', { raw: frame(x509BundlesResponse({ [DOMAIN]: bytes(0x30) }), true) }, 'a compressed message, which this client does not read'],
    ['over 4 MiB', { raw: Buffer.from([0, 0x00, 0x40, 0x00, 0x01]) }, 'a 4194305-byte message, over the 4194304 bytes this client reads'],
  ] as const)('by a message %s says what the agent sent', async (_what, answer, sent) => {
    await started();
    agent!.answer('FetchX509Bundles', () => answer);
    expect(await failedAtOnce((c) => c.fetchX509Bundles())).toEqual({ settled: true, ms: 0, code: STATUS.INTERNAL, message: atOnce(`the agent answered fetchX509Bundles with ${sent}`) });
  });

  it('by a unary call ended with no message says so', async () => {
    await started();
    agent!.answer('FetchJWTSVID', () => ({ messages: [] }));
    expect(await failedAtOnce((c) => c.fetchJwtSvid({ audience: [AUDIENCE] }))).toEqual({
      settled: true,
      ms: 0,
      code: STATUS.INTERNAL,
      message: atOnce(`the agent answered fetchJwtSvid for ${AUDIENCE} with no message, where the Workload API answers with one`),
    });
  });
});

describe('a closed connection', () => {
  it('fails a call waiting under it, and a call made after it, saying which', async () => {
    await started();
    agent!.answer('FetchX509Bundles', () => ({ silent: true }));
    const client = connected(LONG_MS);
    const under = track(client.fetchX509Bundles());
    await until(() => agent!.calls.length === 1);
    client.close();
    const after = track(client.fetchJwtSvid({ audience: [AUDIENCE] }));
    await until(() => under.settled && after.settled);
    expect([under, after].map(failure)).toEqual([
      { settled: true, ms: 0, code: STATUS.CANCELLED, message: atOnce('the connection was closed while fetchX509Bundles waited') },
      { settled: true, ms: 0, code: STATUS.CANCELLED, message: atOnce(`the connection is closed, and fetchJwtSvid for ${AUDIENCE} was not asked`) },
    ]);
  });
});

describe('a request the client refuses', () => {
  it.each([
    ['a JWT-SVID', 'an audience that is not a list', { audience: AUDIENCE }, 'fetchJwtSvid: audience is a list of strings'],
    ['a JWT-SVID', 'an audience of other than strings', { audience: [AUDIENCE, 7] }, 'fetchJwtSvid: audience is a list of strings'],
    ['a JWT-SVID', 'a SPIFFE ID that is not a string', { audience: [AUDIENCE], spiffeId: 7 }, 'fetchJwtSvid: spiffeId is a string'],
    ['a WIT-SVID', 'a SPIFFE ID that is not a string', { spiffeId: 7 }, 'fetchWitSvid: spiffeId is a string'],
  ])('for %s, with %s, is refused before anything is asked', async (kind, _what, request, words) => {
    await started();
    const client = connected(LONG_MS);
    const asked: Promise<unknown> = kind === 'a JWT-SVID' ? client.fetchJwtSvid(request as never) : client.fetchWitSvid(request as never);
    const outcome = track(asked);
    await until(() => outcome.settled);
    expect({ error: outcome.error, asked: agent!.calls.length }).toEqual({ error: new TypeError(words), asked: 0 });
  });
});

describe('a value from outside the process', () => {
  it('is cleaned in the name of a call: a line break and a bidirectional control are U+FFFD', async () => {
    await started();
    agent!.answer('FetchJWTSVID', () => DENIED);
    const id = `${DOMAIN}/ns/a\nb\u202Ec`;
    const shown = `${DOMAIN}/ns/a\uFFFDb\uFFFDc`;
    void track(connected(LONG_MS).fetchJwtSvid({ audience: [AUDIENCE], spiffeId: id }));
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp(`fetchJwtSvid of ${shown} for ${AUDIENCE}`)}: no JWT-SVID of ${shown} is issued to this process (PERMISSION_DENIED, "no identity issued")`]);
  });

  it('is cut at 255 characters, the cut marked', async () => {
    await started();
    agent!.answer('FetchJWTSVID', () => DENIED);
    const id = `${DOMAIN}/${'x'.repeat(300)}`;
    const shown = `${id.slice(0, 255)}…`;
    void track(connected(LONG_MS).fetchJwtSvid({ audience: [AUDIENCE], spiffeId: id }));
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp(`fetchJwtSvid of ${shown} for ${AUDIENCE}`)}: no JWT-SVID of ${shown} is issued to this process (PERMISSION_DENIED, "no identity issued")`]);
  });

  it.skipIf(!UNIX_SOCKETS)('is cleaned in the address, and in what Node says of it', async () => {
    const path = join(tmpdir(), `kya-wl-none-${process.pid}`, 'a\u202Eb.sock');
    const shownPath = path.replace('\u202E', '\uFFFD');
    void track(connected(LONG_MS, `unix://${path}`).fetchX509Bundles());
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp('fetchX509Bundles', `unix://${shownPath}`)}: the agent cannot be reached (connect ENOENT ${shownPath})`]);
  });
});
