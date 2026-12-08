/**
 * What the Workload API client tells its operator, through the library's logger at warn, tagged
 * `[workload-api]`, as `workloadApiBundles` tells things: one line for the connection at once, and
 * again each time what it sees changes, naming the calls it holds up by the connection's own
 * methods, as an adopter wrote them, and one line when it answers again. The words say what is known
 * and no more: the agent cannot be reached; no identity is issued yet; only the identities of
 * others, naming them; or, for a JWT-SVID asked for by name, that none of that name is issued, with
 * the identities a held stream already shows. A call that waits out its deadline fails with the same
 * words, so a start with a wrong entry says the truth before the clock moves, and fails with it.
 * A call that sees nothing at all, no answer and no refusal, is named after SILENT_AFTER_MS as one
 * the agent has not answered, so a start that hangs says why long before its deadline; and so is a
 * call whose try reached the agent and then saw nothing for as long, whatever it saw before.
 *
 * The clock is faked and the sockets are real, as in the client's other cases.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectWorkloadApi, type WorkloadApiConnection } from '../workload-api-client.js';
import { BACKOFF_STEPS_MS, SILENT_AFTER_MS } from '../workload-api-timing.js';
import { failure, fakeClock, realClock, track, turn, watchLines, type FakedClock } from './helpers/faked-clock.js';
import {
  jwtSvidResponse,
  startFakeAgent,
  startMuteListener,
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
const SHORT_MS = 800;
const LONG_MS = 60_000;
const [FIRST_MS, SECOND_MS] = BACKOFF_STEPS_MS as [number, number];

const bytes = (...values: number[]): Uint8Array => Uint8Array.from(values);
const X509_SVID = { spiffeId: AGENT_ID, x509Svid: bytes(0x30, 1), x509SvidKey: bytes(0x30, 2), bundle: bytes(0x30, 3) };
const WIT_SVID = { spiffeId: AGENT_ID, witSvid: 'wit.of.planner', witSvidKey: '{"kty":"EC"}' };
const JWT_SVID = { spiffeId: AGENT_ID, svid: 'jwt.of.planner' };
const DENIED: Answer = { refuse: STATUS.PERMISSION_DENIED, message: 'no identity issued' };
const REFUSED = '(PERMISSION_DENIED, "no identity issued")';

/** A held stream's call and the unary call: what each asks, what answers it, and the name a line gives it. */
const KINDS = [
  { kind: "a held stream's call", rpc: 'FetchX509SVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchX509Svid(), named: 'fetchX509Svid', answer: x509SvidResponse([X509_SVID]) },
  { kind: 'the unary call', rpc: 'FetchJWTSVID', call: (c: WorkloadApiConnection): Promise<unknown> => c.fetchJwtSvid({ audience: [AUDIENCE] }), named: `fetchJwtSvid for ${AUDIENCE}`, answer: jwtSvidResponse([JWT_SVID]) },
] as const satisfies ReadonlyArray<{ kind: string; rpc: Rpc; call: (c: WorkloadApiConnection) => Promise<unknown>; named: string; answer: Uint8Array }>;

let agent: FakeAgent;
let connection: WorkloadApiConnection | undefined;
let clock: FakedClock;
let lines: () => string[];

const connected = (answerWithinMs: number): WorkloadApiConnection => (connection = connectWorkloadApi({ address: agent.address, answerWithinMs }));
/** What Node says of a connection refused at the agent's address. */
const unreachable = (address: string): string =>
  address.startsWith('unix://') ? `connect ENOENT ${address.slice('unix://'.length)}` : `connect ECONNREFUSED ${address.slice('tcp://'.length)}`;
const holdsUp = (calls: string): string => `[workload-api] the Workload API at ${agent.address} holds up ${calls}`;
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

describe.each(['unix', 'tcp'] as const)('over %s', (over) => {
  it('says at once, in one line for the connection, that the agent cannot be reached, naming each call it holds up', async () => {
    agent = await startFakeAgent(over);
    await agent.stop();
    const client = connected(SHORT_MS);
    const calls = [track(client.fetchX509Svid()), track(client.fetchJwtBundles()), track(client.fetchJwtSvid({ audience: [AUDIENCE] }))];
    const seen = `the agent cannot be reached (${unreachable(agent.address)})`;
    await until(() => lines().length > 0);
    const toldAt = clock.since();
    await clock.advance(SHORT_MS);
    await until(() => calls.every(({ settled }) => settled));
    expect({ toldAt, lines: lines() }).toEqual({ toldAt: 0, lines: [`${holdsUp(`fetchX509Svid, fetchJwtBundles and fetchJwtSvid for ${AUDIENCE}`)}: ${seen}`] });
    expect(calls.map(failure)).toEqual([
      { settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited(seen, SHORT_MS, 'fetchX509Svid') },
      { settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited(seen, SHORT_MS, 'fetchJwtBundles') },
      { settled: true, ms: SHORT_MS, code: STATUS.UNAVAILABLE, message: waited(seen, SHORT_MS, `fetchJwtSvid for ${AUDIENCE}`) },
    ]);
  });
});

describe('the lines of a connection', () => {
  it('are said again each time what it sees changes, never while it stays the same, and once when it answers again', async () => {
    agent = await startFakeAgent();
    let issued = false;
    agent.answer('FetchX509SVID', () => (issued ? { messages: [x509SvidResponse([X509_SVID])] } : DENIED));
    await agent.stop();
    const asked = track(connected(LONG_MS).fetchX509Svid());
    await until(() => lines().length === 1);
    // Back, and refusing, at the round at 250 ms; issuing at the round at 750 ms.
    await agent.start();
    await clock.next();
    await until(() => lines().length === 2);
    issued = true;
    await clock.next();
    await until(() => asked.settled && lines().length === 3);
    expect({ ms: asked.ms, error: asked.error, lines: lines() }).toEqual({
      ms: FIRST_MS + SECOND_MS,
      error: undefined,
      lines: [
        `${holdsUp('fetchX509Svid')}: the agent cannot be reached (${unreachable(agent.address)})`,
        `${holdsUp('fetchX509Svid')}: no identity is issued yet ${REFUSED}`,
        `[workload-api] the Workload API at ${agent.address} answers again`,
      ],
    });
  });

  it('are none while every call is answered', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] }));
    agent.answer('FetchJWTSVID', () => ({ messages: [jwtSvidResponse([JWT_SVID])] }));
    const client = connected(LONG_MS);
    const calls = [track(client.fetchX509Bundles()), track(client.fetchJwtSvid({ audience: [AUDIENCE] }))];
    await until(() => calls.every(({ settled }) => settled));
    expect({ answered: calls.map(({ value }) => value !== undefined), lines: lines() }).toEqual({ answered: [true, true], lines: [] });
  });

  it('clean what the agent says before it is in one: a line break and a bidirectional control are U+FFFD', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchX509Bundles', () => ({ refuse: STATUS.PERMISSION_DENIED, message: 'no%20identity%0Aissued%E2%80%AE' }));
    const outcome = track(connected(SHORT_MS).fetchX509Bundles());
    await until(() => lines().length > 0);
    await clock.advance(SHORT_MS);
    await until(() => outcome.settled);
    const seen = 'no identity is issued yet (PERMISSION_DENIED, "no identity�issued�")';
    expect({ lines: lines(), error: outcome.error?.message }).toEqual({
      lines: [`${holdsUp('fetchX509Bundles')}: ${seen}`],
      error: waited(seen, SHORT_MS, 'fetchX509Bundles'),
    });
  });
});

describe('a wrong entry', () => {
  it('is told before the clock moves, naming the identities the process does hold, and the calls fail at their deadline with the same words', async () => {
    agent = await startFakeAgent();
    // The process was given the runbook's entry, and asks for the planner's identity.
    agent.answer('FetchX509SVID', () => ({ messages: [x509SvidResponse([{ ...X509_SVID, spiffeId: OTHER_ID }])] }));
    agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([{ ...WIT_SVID, spiffeId: OTHER_ID }])] }));
    agent.answer('FetchJWTSVID', () => DENIED);
    const client = connected(SHORT_MS);
    await expect(client.fetchX509Svid()).resolves.toBeDefined();
    const calls = [track(client.fetchWitSvid({ spiffeId: AGENT_ID })), track(client.fetchJwtSvid({ audience: [AUDIENCE], spiffeId: AGENT_ID }))];
    const witSeen = `only the identity of ${OTHER_ID} is issued`;
    const jwtSeen = `no JWT-SVID of ${AGENT_ID} is issued to this process ${REFUSED}, which holds the identity of ${OTHER_ID}`;
    const told = `${holdsUp(`fetchWitSvid of ${AGENT_ID}`)}: ${witSeen}; fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}: ${jwtSeen}`;
    await until(() => lines().includes(told));
    expect({ last: lines().at(-1), toldAt: clock.since() }).toEqual({ last: told, toldAt: 0 });
    await clock.advance(SHORT_MS);
    await until(() => calls.every(({ settled }) => settled));
    expect(calls.map(({ error }) => error?.message)).toEqual([
      waited(witSeen, SHORT_MS, `fetchWitSvid of ${AGENT_ID}`),
      waited(jwtSeen, SHORT_MS, `fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}`),
    ]);
  });
});

describe('a JWT-SVID refused', () => {
  it('by name, with no stream held, says only that none of that name is issued, never that no identity is', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchJWTSVID', () => DENIED);
    const outcome = track(connected(SHORT_MS).fetchJwtSvid({ audience: [AUDIENCE], spiffeId: AGENT_ID }));
    await until(() => lines().length > 0);
    await clock.advance(SHORT_MS);
    await until(() => outcome.settled);
    const seen = `no JWT-SVID of ${AGENT_ID} is issued to this process ${REFUSED}`;
    expect({ lines: lines(), error: outcome.error?.message }).toEqual({
      lines: [`${holdsUp(`fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}`)}: ${seen}`],
      error: waited(seen, SHORT_MS, `fetchJwtSvid of ${AGENT_ID} for ${AUDIENCE}`),
    });
  });

  it('with no name says no identity is issued yet', async () => {
    agent = await startFakeAgent();
    agent.answer('FetchJWTSVID', () => DENIED);
    void track(connected(LONG_MS).fetchJwtSvid({ audience: [AUDIENCE] }));
    await until(() => lines().length > 0);
    expect(lines()).toEqual([`${holdsUp(`fetchJwtSvid for ${AUDIENCE}`)}: no identity is issued yet ${REFUSED}`]);
  });
});

describe.each(['unix', 'tcp'] as const)('a call that has seen nothing, over %s,', (over) => {
  /** The lines told a millisecond before SILENT_AFTER_MS of the call, and at it. */
  const toldAround = async (): Promise<{ before: string[]; at: string[] }> => {
    await clock.advance(SILENT_AFTER_MS - 1);
    await turn();
    const before = lines();
    await clock.advance(1);
    await turn();
    return { before, at: lines() };
  };

  describe.each(KINDS)('$kind', ({ rpc, call, named, answer }) => {
    it('is named as one the agent has not answered at SILENT_AFTER_MS, and not before, where the agent takes it and says nothing', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ silent: true }));
      void track(call(connected(LONG_MS)));
      await until(() => agent.calls.length === 1);
      expect(await toldAround()).toEqual({ before: [], at: [`${holdsUp(named)}: the agent has not answered`] });
    });

    it('is named so at SILENT_AFTER_MS, and not before, where its connection is taken and HTTP/2 never opens on it', async () => {
      // The stand-in for a connect that hangs: a connect never answered cannot be made on loopback
      // without a firewall rule, and a Unix socket's does not hang. The line waits on nothing but that
      // the call has seen nothing, so a connect that never completes is named at the same time.
      const mute = await startMuteListener(over);
      try {
        void track(call((connection = connectWorkloadApi({ address: mute.address, answerWithinMs: LONG_MS }))));
        await until(() => mute.heard > 0);
        expect(await toldAround()).toEqual({
          before: [],
          at: [`[workload-api] the Workload API at ${mute.address} holds up ${named}: the agent has not answered`],
        });
      } finally {
        connection?.close();
        connection = undefined;
        await mute.close();
      }
    });

    it('is named, and then said to be answered, where the agent answers it after SILENT_AFTER_MS', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ silent: true }));
      const asked = track(call(connected(LONG_MS)));
      await until(() => agent.calls.length === 1);
      await clock.advance(SILENT_AFTER_MS);
      await turn();
      agent.send(rpc, answer);
      agent.end(rpc);
      await until(() => asked.settled && lines().length === 2);
      expect({ answered: asked.value !== undefined, lines: lines() }).toEqual({
        answered: true,
        lines: [`${holdsUp(named)}: the agent has not answered`, `[workload-api] the Workload API at ${agent.address} answers again`],
      });
    });

    it('is never named where the agent answers it inside SILENT_AFTER_MS', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ silent: true }));
      const asked = track(call(connected(LONG_MS)));
      await until(() => agent.calls.length === 1);
      await clock.advance(SILENT_AFTER_MS - 1);
      agent.send(rpc, answer);
      agent.end(rpc);
      await until(() => asked.settled);
      await clock.advance(SILENT_AFTER_MS);
      await turn();
      expect({ answered: asked.value !== undefined, error: asked.error, lines: lines() }).toEqual({ answered: true, error: undefined, lines: [] });
    });
  });
});

describe.each(['unix', 'tcp'] as const)('a call that has seen something, over %s,', (over) => {
  /** A deadline the case moves the clock to, after a try at the first round and its second of silence. */
  const DEADLINE_MS = 3_000;

  describe.each(KINDS)('$kind', ({ rpc, call, named }) => {
    it('is named as one the agent has not answered SILENT_AFTER_MS after a try reached the agent and saw nothing, and fails with those words', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, () => ({ silent: true }));
      await agent.stop();
      const outcome = track(call(connected(DEADLINE_MS)));
      const unreached = `${holdsUp(named)}: the agent cannot be reached (${unreachable(agent.address)})`;
      await until(() => lines().length === 1);
      // Up again, the agent takes the try of the round at 250 ms and holds it, as one that attests a workload slowly.
      await agent.start();
      await clock.next();
      await until(() => agent.calls.length === 1);
      const reachedAt = clock.since();
      await clock.advance(SILENT_AFTER_MS - 1);
      await turn();
      const before = lines();
      await clock.advance(1);
      await turn();
      const at = lines();
      await clock.advance(DEADLINE_MS - clock.since());
      await until(() => outcome.settled);
      const seen = 'the agent has not answered';
      expect({ reachedAt, before, at, failed: failure(outcome) }).toEqual({
        reachedAt: FIRST_MS,
        before: [unreached],
        at: [unreached, `${holdsUp(named)}: ${seen}`],
        failed: { settled: true, ms: DEADLINE_MS, code: STATUS.UNAVAILABLE, message: waited(seen, DEADLINE_MS, named) },
      });
    });

    it('refused at each round, keeps the words of each refusal past SILENT_AFTER_MS, since each try was answered', async () => {
      agent = await startFakeAgent(over);
      agent.answer(rpc, (_call, index) => ({ refuse: STATUS.PERMISSION_DENIED, message: `refusal ${index}` }));
      void track(call(connected(LONG_MS)));
      // Refused at once, and at the rounds at 250, 750 and 1,750 ms: each refusal read is a line.
      for (let round = 1; round <= 3; round += 1) {
        await until(() => lines().length === round);
        await clock.next();
      }
      await until(() => lines().length === 4);
      await turn();
      expect({ at: clock.since(), lines: lines() }).toEqual({
        at: FIRST_MS + SECOND_MS + 2 * SECOND_MS,
        lines: [0, 1, 2, 3].map((index) => `${holdsUp(named)}: no identity is issued yet (PERMISSION_DENIED, "refusal ${index}")`),
      });
    });
  });

  it('made after a try reached the agent, is not told what the try before saw, and is named once it has seen nothing for SILENT_AFTER_MS', async () => {
    agent = await startFakeAgent(over);
    agent.answer('FetchX509Bundles', (_call, index) => (index === 0 ? { messages: [x509BundlesResponse({ [DOMAIN]: bytes(0x30) })] } : { silent: true }));
    const client = connected(LONG_MS);
    await expect(client.fetchX509Bundles()).resolves.toBeDefined();
    // The agent goes away under the stream, which is cut off, and is back before the round at 250 ms, which it holds.
    await agent.stop();
    await until(() => clock.pending() === 1);
    await agent.start();
    await clock.next();
    await until(() => agent.calls.length === 2);
    void track(client.fetchX509Bundles());
    await turn();
    const before = lines();
    await clock.advance(SILENT_AFTER_MS);
    await turn();
    expect({ before, at: lines() }).toEqual({ before: [], at: [`${holdsUp('fetchX509Bundles')}: the agent has not answered`] });
  });

  // The try saw the agent answer: what it answered is what the call last saw, and the agent did not keep silent.
  it('keeps the words of an answer its try saw at SILENT_AFTER_MS, "only the identity of ... is issued", since the agent answered it', async () => {
    agent = await startFakeAgent(over);
    agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([{ ...WIT_SVID, spiffeId: OTHER_ID }])] }));
    void track(connected(LONG_MS).fetchWitSvid({ spiffeId: AGENT_ID }));
    await until(() => lines().length === 1);
    await clock.advance(SILENT_AFTER_MS);
    await turn();
    expect(lines()).toEqual([`${holdsUp(`fetchWitSvid of ${AGENT_ID}`)}: only the identity of ${OTHER_ID} is issued`]);
  });
});
