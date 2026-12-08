/**
 * The Workload API client's one backoff, against a fake agent, read from when the agent is asked:
 * whatever of a connection does not get through, a stream or a unary call, is tried again at the
 * backoff's next round, from 250 ms, each step twice the one before, to 8 seconds. Anything that
 * gets through sets it back to its first step and wakes every call waiting at once; a refusal wakes
 * nothing. A unary call is sent at once, while the connection is down too, and nothing watches the
 * agent's socket: with nothing asked, a stream down is opened again at the next round.
 *
 * The clock is faked and the sockets are real, so each step is held exactly: a case moves the clock
 * to the client's next wait once the client has set it, and reads when the agent was asked. One
 * case runs on the wall clock, to show that a first step really waits.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { connectWorkloadApi, type WorkloadApiConnection } from '../workload-api-client.js';
import { BACKOFF_STEPS_MS, LAST_TRY_BEFORE_MS } from '../workload-api-timing.js';
import { fakeClock, realClock, track, watchLines, type FakedClock } from './helpers/faked-clock.js';
import {
  jwtBundlesResponse,
  jwtSvidResponse,
  requestFields,
  startFakeAgent,
  STATUS,
  until,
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
/** A deadline no case moves the clock to. */
const NEVER_MS = 60_000;
const [FIRST_MS, SECOND_MS, THIRD_MS] = BACKOFF_STEPS_MS as [number, number, number];

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const X509_SVID = { spiffeId: AGENT_ID, x509Svid: bytes(0x30, 1), x509SvidKey: bytes(0x30, 2), bundle: bytes(0x30, 3) };
const JWT_SVID = { spiffeId: AGENT_ID, svid: 'jwt.of.planner' };
const DENIED: Answer = { refuse: STATUS.PERMISSION_DENIED, message: 'no identity issued' };
/** The X.509-SVID, and its stream ended at once, as an agent ends a stream. */
const ANSWERED_AND_ENDED: Answer = { messages: [x509SvidResponse([X509_SVID])], end: { afterMs: 0 } };

let agent: FakeAgent;
let connection: WorkloadApiConnection | undefined;
let clock: FakedClock | undefined;

const connected = (): WorkloadApiConnection => (connection = connectWorkloadApi({ address: agent.address, answerWithinMs: NEVER_MS }));
/** When on the clock the agent was asked each call of `rpc`. */
const asks = (rpc: Rpc): number[] => agent.calls.filter((call) => call.rpc === rpc).map((call) => clock!.since(call.at));
/** The time between each ask and the next. */
const gaps = (times: readonly number[]): number[] => times.slice(1).map((at, index) => at - times[index]!);

/**
 * Step a stream that waits alone, with no call waiting on it, through `rounds` rounds: each time the
 * agent has been asked once more and the client has set its one wait, the round, move the clock to it.
 */
async function stepRounds(rpc: Rpc, rounds: number): Promise<void> {
  for (let round = 1; round <= rounds; round += 1) {
    await until(() => asks(rpc).length === round && clock!.pending() === 1);
    await clock!.next();
  }
  await until(() => asks(rpc).length === rounds + 1);
}

afterEach(async () => {
  connection?.close();
  connection = undefined;
  await agent?.close();
  realClock();
  clock = undefined;
  vi.restoreAllMocks();
});

describe("the connection's backoff", () => {
  it('opens a stream that ended, and is refused, again after each of BACKOFF_STEPS_MS in turn, and then keeps to the last', async () => {
    clock = fakeClock();
    agent = await startFakeAgent();
    agent.answer('FetchX509SVID', (_call, index) => (index === 0 ? ANSWERED_AND_ENDED : DENIED));
    await expect(connected().fetchX509Svid()).resolves.toEqual({ svids: [X509_SVID], crl: [], federatedBundles: {} });
    const steps = [...BACKOFF_STEPS_MS, BACKOFF_STEPS_MS.at(-1)!];
    await stepRounds('FetchX509SVID', steps.length);
    expect(gaps(asks('FetchX509SVID'))).toEqual(steps);
  });

  it('sets the backoff back to its first step once anything gets through', async () => {
    clock = fakeClock();
    agent = await startFakeAgent();
    // Answered and ended, refused twice, answered and ended, and refused again.
    agent.answer('FetchX509SVID', (_call, index) => (index === 0 || index === 3 ? ANSWERED_AND_ENDED : DENIED));
    await expect(connected().fetchX509Svid()).resolves.toBeDefined();
    await stepRounds('FetchX509SVID', 5);
    expect(gaps(asks('FetchX509SVID'))).toEqual([FIRST_MS, SECOND_MS, THIRD_MS, FIRST_MS, SECOND_MS]);
  });

  it('is one for the connection: a stream and a unary call refused later are tried again at the round the first waits for', async () => {
    clock = fakeClock();
    const lines = watchLines();
    agent = await startFakeAgent();
    agent.answer('FetchX509SVID', (_call, index) => (index === 0 ? ANSWERED_AND_ENDED : DENIED));
    agent.answer('FetchJWTBundles', () => DENIED);
    agent.answer('FetchJWTSVID', () => DENIED);
    const client = connected();
    await expect(client.fetchX509Svid()).resolves.toBeDefined();
    // The X.509-SVID's stream is asked again at 250 ms, refused, and set to wait for the round at 750 ms.
    await stepRounds('FetchX509SVID', 1);
    await until(() => clock!.pending() === 1);
    void track(client.fetchJwtBundles());
    void track(client.fetchJwtSvid({ audience: [AUDIENCE] }));
    await until(() => lines().some((line) => line.includes(`fetchJwtBundles and fetchJwtSvid for ${AUDIENCE}`)));
    await clock.next();
    await until(() => asks('FetchX509SVID').length === 3 && asks('FetchJWTBundles').length === 2 && asks('FetchJWTSVID').length === 2);
    const round = FIRST_MS + SECOND_MS;
    expect({ first: asks('FetchX509SVID'), later: asks('FetchJWTBundles'), unary: asks('FetchJWTSVID') }).toEqual({
      first: [0, FIRST_MS, round],
      later: [FIRST_MS, round],
      unary: [FIRST_MS, round],
    });
  });
});

describe.each(['unix', 'tcp'] as const)('over %s', (over) => {
  it('sends a unary call at once while the connection is down, and its answer wakes every call waiting, with the clock unmoved', async () => {
    clock = fakeClock();
    const lines = watchLines();
    agent = await startFakeAgent(over);
    agent.answer('FetchX509SVID', () => ({ messages: [x509SvidResponse([X509_SVID])] }));
    agent.answer('FetchJWTBundles', () => ({ messages: [jwtBundlesResponse({ [DOMAIN]: bytes(0x7b, 0x7d) })] }));
    agent.answer('FetchJWTSVID', () => ({ messages: [jwtSvidResponse([JWT_SVID])] }));
    await agent.stop();
    const client = connected();
    const streams = [track(client.fetchX509Svid()), track(client.fetchJwtBundles())];
    await until(() => lines().some((line) => line.includes('fetchX509Svid and fetchJwtBundles: the agent cannot be reached')));
    await agent.start();
    const unary = track(client.fetchJwtSvid({ audience: [AUDIENCE] }));
    await until(() => [unary, ...streams].every(({ settled }) => settled));
    expect([unary, ...streams].map(({ settled, ms, error }) => ({ settled, ms, error }))).toEqual(Array(3).fill({ settled: true, ms: 0, error: undefined }));
    expect({ unary: asks('FetchJWTSVID'), x509: asks('FetchX509SVID'), bundles: asks('FetchJWTBundles') }).toEqual({ unary: [0], x509: [0], bundles: [0] });
  });

  it('watches no socket: with nothing asked, a stream down is opened again at the round after the agent is back', async () => {
    clock = fakeClock();
    agent = await startFakeAgent(over);
    agent.answer('FetchX509SVID', () => ({ messages: [x509SvidResponse([X509_SVID])] }));
    await expect(connected().fetchX509Svid()).resolves.toBeDefined();
    await agent.stop();
    // Down: tried again at 250 ms, and set to wait for the round at 750 ms; back before it.
    await until(() => clock!.pending() === 1);
    await clock.next();
    await until(() => clock!.pending() === 1);
    await agent.start();
    await clock.next();
    await until(() => asks('FetchX509SVID').length === 2);
    expect(asks('FetchX509SVID')).toEqual([0, FIRST_MS + SECOND_MS]);
  });
});

describe('a call that waits', () => {
  const KINDS = [
    { kind: "a held stream's call", rpc: 'FetchX509SVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchX509Svid(), answer: x509SvidResponse([X509_SVID]) },
    { kind: 'the unary call', rpc: 'FetchJWTSVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchJwtSvid({ audience: [AUDIENCE] }), answer: jwtSvidResponse([JWT_SVID]) },
  ] as const;

  it.each(KINDS)('makes a last try LAST_TRY_BEFORE_MS before its deadline, where the round falls after it: $kind', async ({ rpc, call, answer }) => {
    clock = fakeClock();
    const lines = watchLines();
    agent = await startFakeAgent();
    let issued = false;
    // Each refusal in words of its own, so the client's line says when it has read each one.
    agent.answer(rpc, (_call, index) => (issued ? { messages: [answer] } : { refuse: STATUS.PERMISSION_DENIED, message: `refusal ${index}` }));
    // Refused at once and at the round at 250 ms, the next round at 750 ms, and the deadline at 900 ms.
    const withinMs = FIRST_MS + SECOND_MS + 150;
    const outcome = track(call((connection = connectWorkloadApi({ address: agent.address, answerWithinMs: withinMs }))));
    // Each time, once the refusal is read: the call's deadline, its last try, and the round.
    await until(() => lines().length === 1 && clock!.pending() === 3);
    await clock.next();
    await until(() => lines().length === 2 && clock!.pending() === 3);
    issued = true;
    await clock.next();
    await until(() => outcome.settled);
    const lastTry = withinMs - LAST_TRY_BEFORE_MS;
    expect({ ms: outcome.ms, error: outcome.error, asks: asks(rpc) }).toEqual({ ms: lastTry, error: undefined, asks: [0, FIRST_MS, lastTry] });
  });
});

describe('a JWT-SVID refused by name', () => {
  it('holds up no call for another name, which is sent and answered at once', async () => {
    clock = fakeClock();
    const lines = watchLines();
    agent = await startFakeAgent();
    agent.answer('FetchJWTSVID', (call) => (requestFields(call.request).some(([field, value]) => field === 2 && value === OTHER_ID) ? DENIED : { messages: [jwtSvidResponse([JWT_SVID])] }));
    const client = connected();
    void track(client.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: OTHER_ID }));
    await until(() => lines().some((line) => line.includes(`fetchJwtSvid of ${OTHER_ID}`)));
    const other = track(client.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: AGENT_ID }));
    await until(() => other.settled);
    expect({ settled: other.settled, ms: other.ms, value: other.value }).toEqual({ settled: true, ms: 0, value: { svids: [JWT_SVID] } });
  });
});

describe('on the wall clock', () => {
  it('a first step really waits: a stream that ended is opened again no sooner than 250 ms after', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509SVID', (_call, index) => (index === 0 ? ANSWERED_AND_ENDED : { messages: [x509SvidResponse([X509_SVID])] }));
    await expect(connected().fetchX509Svid()).resolves.toBeDefined();
    await until(() => agent.calls.length === 2);
    const [first, second] = agent.calls.map((call) => call.at);
    expect({ asked: agent.calls.length, waitedTheStep: second !== undefined && second - first! >= FIRST_MS }).toEqual({ asked: 2, waitedTheStep: true });
  });
});
