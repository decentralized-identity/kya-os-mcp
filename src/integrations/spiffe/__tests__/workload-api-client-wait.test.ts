/**
 * The Workload API client's one deadline and its one rule, against a fake agent: every call, a held
 * stream's and the unary FetchJWTSVID's alike, waits through an agent that cannot be reached, through
 * PERMISSION_DENIED, and through an answer without what it asked for, and fails at its deadline
 * saying what it last saw. Any other status fails it at once. SPIRE refuses an entry not yet synced
 * as it refuses a missing one, so a call that failed at the first refusal would leave each caller
 * to write a retry of its own at its start.
 *
 * The clock is faked and the sockets are real: a deadline is held to the millisecond, a call still
 * waiting one before it and failed at it, and "at once" is with the clock unmoved.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectWorkloadApi, DEFAULT_ANSWER_WITHIN_MS, type WorkloadApiConnection } from '../workload-api-client.js';
import { BACKOFF_STEPS_MS } from '../workload-api-timing.js';
import { failure, fakeClock, realClock, track, watchLines, type FakedClock } from './helpers/faked-clock.js';
import {
  jwtSvidResponse,
  pause,
  startFakeAgent,
  STATUS,
  until,
  witSvidResponse,
  x509BundlesResponse,
  x509SvidResponse,
  type Answer,
  type FakeAgent,
  type Rpc,
} from './helpers/fake-workload-agent.js';

/** Time for a case's waits on what the client does, each up to 3 s of the wall clock, on a busy machine. */
vi.setConfig({ testTimeout: 30_000 });

const AGENT_ID = 'spiffe://prod.example/ns/agents/sa/planner';
const OTHER_ID = 'spiffe://prod.example/ns/agents/sa/runbook';
const DOMAIN = 'spiffe://prod.example';
const AUDIENCE = 'https://vault.example';
/** A deadline a case moves the clock to. */
const SHORT_MS = 600;
/** A deadline a case never moves the clock to. */
const LONG_MS = 60_000;
const FIRST_MS = BACKOFF_STEPS_MS[0]!;

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const X509_SVID = { spiffeId: AGENT_ID, x509Svid: bytes(0x30, 1), x509SvidKey: bytes(0x30, 2), bundle: bytes(0x30, 3) };
const WIT_SVID = { spiffeId: AGENT_ID, witSvid: 'wit.of.planner', witSvidKey: '{"kty":"EC"}' };
const JWT_SVID = { spiffeId: AGENT_ID, svid: 'jwt.of.planner' };
const DENIED: Answer = { refuse: STATUS.PERMISSION_DENIED, message: 'no identity issued' };
const REFUSED = 'no identity is issued yet (PERMISSION_DENIED, "no identity issued")';

/** A held stream's call and the unary call: what each asks, what answers it, and the name a line gives it. */
const KINDS = [
  { kind: "a held stream's call", rpc: 'FetchX509SVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchX509Svid(), named: 'fetchX509Svid', answer: x509SvidResponse([X509_SVID]) },
  { kind: 'the unary call', rpc: 'FetchJWTSVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchJwtSvid({ audience: [AUDIENCE] }), named: `fetchJwtSvid for ${AUDIENCE}`, answer: jwtSvidResponse([JWT_SVID]) },
] as const satisfies ReadonlyArray<{ kind: string; rpc: Rpc; call: (c: WorkloadApiConnection) => Promise<unknown>; named: string; answer: Uint8Array }>;

let agent: FakeAgent;
let connection: WorkloadApiConnection | undefined;
let clock: FakedClock;
let lines: () => string[];

const connected = (answerWithinMs?: number): WorkloadApiConnection =>
  (connection = connectWorkloadApi(answerWithinMs === undefined ? { address: agent.address } : { address: agent.address, answerWithinMs }));
const asked = (rpc: Rpc): number => agent.calls.filter((call) => call.rpc === rpc).length;
const told = (text: string): boolean => lines().some((line) => line.includes(text));
/** What a call fails with at its deadline, `seen` being what it last saw. */
const waited = (seen: string, ms: number, named: string): string => `the Workload API at ${agent.address}: ${seen}; waited ${ms} ms for ${named}`;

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

describe("a call's deadline", () => {
  it('is DEFAULT_ANSWER_WITHIN_MS, 10 seconds, where its connection names none, for a held stream and the unary call alike', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509Bundles', () => ({ silent: true }));
    agent.answer('FetchJWTSVID', () => ({ silent: true }));
    const client = connected();
    const calls = [track(client.fetchX509Bundles()), track(client.fetchJwtSvid({ audience: [AUDIENCE] }))];
    await until(() => asked('FetchX509Bundles') + asked('FetchJWTSVID') === 2);
    await clock.advance(DEFAULT_ANSWER_WITHIN_MS - 1);
    expect(calls.map(({ settled }) => settled)).toEqual([false, false]);
    await clock.advance(1);
    await until(() => calls.every(({ settled }) => settled));
    expect(calls.map(failure)).toEqual([
      { settled: true, ms: DEFAULT_ANSWER_WITHIN_MS, code: STATUS.UNAVAILABLE, message: waited('the agent has not answered', DEFAULT_ANSWER_WITHIN_MS, 'fetchX509Bundles') },
      { settled: true, ms: DEFAULT_ANSWER_WITHIN_MS, code: STATUS.UNAVAILABLE, message: waited('the agent has not answered', DEFAULT_ANSWER_WITHIN_MS, `fetchJwtSvid for ${AUDIENCE}`) },
    ]);
  });
});

describe.each(['unix', 'tcp'] as const)('over %s', (over) => {
  describe.each(KINDS)('$kind', ({ rpc, call, named, answer }) => {
    it('fails at answerWithinMs where the agent takes it and never answers, saying it has not answered', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ silent: true }));
      const outcome = track(call(connected(SHORT_MS)));
      await until(() => asked(rpc) === 1);
      await clock.advance(SHORT_MS - 1);
      expect(outcome.settled).toBe(false);
      await clock.advance(1);
      await until(() => outcome.settled);
      expect(failure(outcome)).toEqual({ settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited('the agent has not answered', SHORT_MS, named) });
    });

    it('waits through an agent that cannot be reached, and is answered at the round after it can be', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ messages: [answer] }));
      await agent.stop();
      const outcome = track(call(connected(LONG_MS)));
      await until(() => told('the agent cannot be reached'));
      await agent.start();
      await clock.next();
      await until(() => outcome.settled);
      expect({ ms: outcome.ms, error: outcome.error, answered: outcome.value !== undefined }).toEqual({ ms: FIRST_MS, error: undefined, answered: true });
    });

    it('fails at its deadline where the agent cannot be reached, saying so', async () => {
      agent = await startFakeAgent(over);
      await agent.stop();
      const outcome = track(call(connected(SHORT_MS)));
      await until(() => told('the agent cannot be reached'));
      await clock.advance(SHORT_MS - 1);
      expect(outcome.settled).toBe(false);
      await clock.advance(1);
      await until(() => outcome.settled);
      expect({ ...failure(outcome), message: outcome.error?.message.replace(/\(connect [^)]*\)/, '(connect ...)') }).toEqual({
        settled: true,
        ms: SHORT_MS,
        code: STATUS.UNAVAILABLE,
        message: waited('the agent cannot be reached (connect ...)', SHORT_MS, named),
      });
    });

    it('waits through PERMISSION_DENIED, as SPIRE refuses an entry not yet synced, and is answered at the round after one is issued', async () => {
      agent = await startFakeAgent(over);
      let issued = false;
      agent.answer(rpc, () => (issued ? { messages: [answer] } : DENIED));
      const outcome = track(call(connected(LONG_MS)));
      await until(() => told(REFUSED));
      issued = true;
      await clock.next();
      await until(() => outcome.settled);
      expect({ ms: outcome.ms, error: outcome.error, asked: asked(rpc) }).toEqual({ ms: FIRST_MS, error: undefined, asked: 2 });
    });

    it('fails at its deadline where the agent refuses each time, saying no identity is issued yet, and what the agent said', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => DENIED);
      const outcome = track(call(connected(SHORT_MS)));
      await until(() => told(REFUSED));
      await clock.advance(SHORT_MS - 1);
      expect(outcome.settled).toBe(false);
      await clock.advance(1);
      await until(() => outcome.settled);
      expect(failure(outcome)).toEqual({ settled: true, ms: SHORT_MS, code: STATUS.PERMISSION_DENIED, message: waited(REFUSED, SHORT_MS, named) });
    });

    it.each([STATUS.INVALID_ARGUMENT, STATUS.INTERNAL])('fails at once on any other status, %s, with its code', async (code) => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ refuse: code, message: 'refused' }));
      const outcome = track(call(connected(LONG_MS)));
      await until(() => outcome.settled);
      expect({ settled: outcome.settled, ms: outcome.ms, code: outcome.error?.code }).toEqual({ settled: true, ms: 0, code });
    });
  });

  describe('an answer without what was asked for', () => {
    it("is waited through by a WIT-SVID's call by name, which the stream's next message answers when it holds that name", async () => {
      agent = await startFakeAgent(over);
      agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([{ ...WIT_SVID, spiffeId: OTHER_ID }])] }));
      const outcome = track(connected(LONG_MS).fetchWitSvid({ spiffeId: AGENT_ID }));
      await until(() => told(`only the identity of ${OTHER_ID} is issued`));
      agent.send('FetchWITSVID', witSvidResponse([{ ...WIT_SVID, spiffeId: OTHER_ID }, WIT_SVID]));
      await until(() => outcome.settled);
      expect({ ms: outcome.ms, value: outcome.value, error: outcome.error }).toEqual({ ms: 0, value: { svids: [WIT_SVID] }, error: undefined });
    });

    it("is waited through by a JWT-SVID's call by name, which is answered at the round after the agent gives that name", async () => {
      agent = await startFakeAgent(over);
      agent.answer('FetchJWTSVID', (_call, index) => ({ messages: [jwtSvidResponse([index === 0 ? { ...JWT_SVID, spiffeId: OTHER_ID } : JWT_SVID])] }));
      const outcome = track(connected(LONG_MS).fetchJwtSvid({ audience: [AUDIENCE], spiffeId: AGENT_ID }));
      await until(() => told(`only the identity of ${OTHER_ID} is issued`));
      await clock.next();
      await until(() => outcome.settled);
      expect({ ms: outcome.ms, value: outcome.value, error: outcome.error }).toEqual({ ms: FIRST_MS, value: { svids: [JWT_SVID] }, error: undefined });
    });

    it('fails the call at its deadline with NOT_FOUND, naming whose identities it was given', async () => {
      agent = await startFakeAgent(over);
      agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([{ ...WIT_SVID, spiffeId: OTHER_ID }])] }));
      agent.answer('FetchJWTSVID', () => ({ messages: [jwtSvidResponse([{ ...JWT_SVID, spiffeId: OTHER_ID }])] }));
      const client = connected(SHORT_MS);
      const calls = [track(client.fetchWitSvid({ spiffeId: AGENT_ID })), track(client.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: AGENT_ID }))];
      const seen = `only the identity of ${OTHER_ID} is issued`;
      await until(() => told(`fetchWitSvid of ${AGENT_ID} and fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}: ${seen}`));
      await clock.advance(SHORT_MS);
      await until(() => calls.every(({ settled }) => settled));
      expect(calls.map(failure)).toEqual([
        { settled: true, ms: SHORT_MS, code: STATUS.NOT_FOUND, message: waited(seen, SHORT_MS, `fetchWitSvid of ${AGENT_ID}`) },
        { settled: true, ms: SHORT_MS, code: STATUS.NOT_FOUND, message: waited(seen, SHORT_MS, `fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}`) },
      ]);
    });
  });
});

describe('a call that is not waited for', () => {
  it('is one the agent does not serve: UNIMPLEMENTED, code 12, at once, as SPIRE answers a WIT where it serves none', async () => {
    agent = await startFakeAgent();
    const client = connected(LONG_MS);
    const calls = [track(client.fetchWitSvid({})), track(client.fetchWitBundles())];
    await until(() => calls.every(({ settled }) => settled));
    const later = track(client.fetchWitSvid({}));
    await until(() => later.settled);
    expect([...calls, later].map(({ settled, ms, error }) => ({ settled, ms, code: error?.code }))).toEqual(
      Array(3).fill({ settled: true, ms: 0, code: STATUS.UNIMPLEMENTED }),
    );
    expect(agent.calls.map((one) => one.rpc)).toEqual(expect.arrayContaining(['FetchWITSVID', 'FetchWITBundles']));
  });

  it('is one its connection was closed under, or after: CANCELLED, at once, and nothing asked again', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509Bundles', () => ({ silent: true }));
    const client = connected(LONG_MS);
    const under = track(client.fetchX509Bundles());
    await until(() => asked('FetchX509Bundles') === 1);
    client.close();
    const after = track(client.fetchJwtSvid({ audience: [AUDIENCE] }));
    await until(() => under.settled && after.settled);
    expect([under, after].map(({ settled, ms, error }) => ({ settled, ms, code: error?.code }))).toEqual(Array(2).fill({ settled: true, ms: 0, code: STATUS.CANCELLED }));
    expect(agent.calls.map((one) => one.rpc)).toEqual(['FetchX509Bundles']);
  });
});

describe('a held stream', () => {
  it('answers each call with its latest message: one the agent sends later answers the calls after it', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30, 1) })] }));
    const client = connected(LONG_MS);
    const read = async (): Promise<number | undefined> => (await client.fetchX509Bundles()).bundles[DOMAIN]?.[1];
    await expect(read()).resolves.toBe(1);
    agent.send('FetchX509Bundles', x509BundlesResponse({ [DOMAIN]: bytes(0x30, 2) }));
    // Each call is answered at once, so the client is asked until it has read the agent's new message.
    let latest = await read();
    for (let tries = 0; latest !== 2 && tries < 400; tries += 1) {
      await pause(5);
      latest = await read();
    }
    expect(latest).toBe(2);
  });

  it("that ends drops its message: a call made while it is down is answered at the round, with the next stream's", async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509Bundles', (_call, index) => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30, index) })], end: { afterMs: 0 } }));
    const client = connected(LONG_MS);
    await expect(client.fetchX509Bundles()).resolves.toEqual({ crl: [], bundles: { [DOMAIN]: bytes(0x30, 0) } });
    // The stream's end sets the round: the one wait the client then has.
    await until(() => clock.pending() === 1);
    const outcome = track(client.fetchX509Bundles());
    await clock.next();
    await until(() => outcome.settled);
    expect({ ms: outcome.ms, value: outcome.value }).toEqual({ ms: FIRST_MS, value: { crl: [], bundles: { [DOMAIN]: bytes(0x30, 1) } } });
  });
});

describe('a try the deadline cuts off', () => {
  it('keeps what was seen before it: a unary call refused, then not answered, fails at its deadline with the refusal', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchJWTSVID', (_call, index) => (index === 0 ? DENIED : { silent: true }));
    const outcome = track(connected(SHORT_MS).fetchJwtSvid({ audience: [AUDIENCE] }));
    await until(() => told(REFUSED));
    await clock.advance(FIRST_MS);
    await until(() => asked('FetchJWTSVID') === 2);
    await clock.advance(SHORT_MS - FIRST_MS);
    await until(() => outcome.settled);
    expect(failure(outcome)).toEqual({ settled: true, ms: SHORT_MS, code: STATUS.PERMISSION_DENIED, message: waited(REFUSED, SHORT_MS, `fetchJwtSvid for ${AUDIENCE}`) });
  });
});
