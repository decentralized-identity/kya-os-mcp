/**
 * The WIT-SVID, as the Workload API client asks for it: on one stream, asked with no name, so that a
 * uid with two entries is right when the asked one is synced late, and a wrong entry is still named.
 * A call is answered with what it named alone, and of a WIT-SVID no call named, the client reads
 * the SPIFFE ID and nothing else: its token and its key are zeroed in the buffers they came in.
 *
 * The zeroing is read where it happens, in the buffers the client's reader is handed, as Node's
 * HTTP/2 hands it views of where the socket's bytes were read. The stream is a stand-in that hands
 * the reader buffers the case keeps. That the client reads the WIT-SVID's stream so, zeroing, is read
 * from what it asks its reader, which this file watches.
 *
 * The clock is faked and the sockets are real, as in the client's other cases, and no case moves it:
 * nothing here is about time.
 */
import { EventEmitter } from 'node:events';
import type { ClientHttp2Stream } from 'node:http2';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { connectWorkloadApi, type WorkloadApiConnection } from '../workload-api-client.js';
import { pickWitSvids, type WitPick } from '../workload-api-proto.js';
import { readCall } from '../workload-api-wire.js';
import { fakeClock, realClock } from './helpers/faked-clock.js';
import { frame, startFakeAgent, witSvidResponse, x509BundlesResponse, type FakeAgent } from './helpers/fake-workload-agent.js';

/** Each stream the client's reader is handed: the path it asks, and whether its bytes are zeroed once read. */
const reads = vi.hoisted(() => [] as Array<[path: string, wipe: boolean]>);
vi.mock('../workload-api-wire.js', async (importOriginal) => {
  const wire = await importOriginal<typeof import('../workload-api-wire.js')>();
  return {
    ...wire,
    readCall: (...[stream, onMessage, onEnd, wipe = false]: Parameters<typeof wire.readCall>) => {
      reads.push([String(stream.sentHeaders?.[':path'] ?? ''), wipe]);
      wire.readCall(stream, onMessage, onEnd, wipe);
    },
  };
});

const ASKED = 'spiffe://prod.example/ns/agents/sa/planner';
const UNASKED = 'spiffe://prod.example/ns/agents/sa/runbook';
/** A deadline no case moves the clock to. */
const WITHIN_MS = 60_000;

const svidOf = (spiffeId: string, tag: string) => ({ spiffeId, witSvid: `${tag}-token-${tag.repeat(900)}`, witSvidKey: `{"d":"${tag}-key"}` });
const PLANNER = svidOf(ASKED, 'a');
const RUNBOOK = svidOf(UNASKED, 'b');

let agent: FakeAgent | undefined;
let connection: WorkloadApiConnection | undefined;

beforeEach(() => {
  fakeClock();
});

afterEach(async () => {
  connection?.close();
  connection = undefined;
  await agent?.close();
  agent = undefined;
  realClock();
});

describe('a WIT-SVID asked for', () => {
  const connectedTo = async (): Promise<{ agent: FakeAgent; client: WorkloadApiConnection }> => {
    agent = await startFakeAgent();
    agent.answer('FetchWITSVID', () => ({ messages: [witSvidResponse([PLANNER, RUNBOOK])] }));
    connection = connectWorkloadApi({ address: agent.address, answerWithinMs: WITHIN_MS });
    return { agent, client: connection };
  };

  it('with no name is answered with every WIT-SVID the agent gives', async () => {
    const { client } = await connectedTo();
    await expect(client.fetchWitSvid({})).resolves.toEqual({ svids: [PLANNER, RUNBOOK] });
  });

  it('by a name, and then by another, is answered with each alone, the second read afresh, as nothing of it was kept', async () => {
    const { agent, client } = await connectedTo();
    const first = await client.fetchWitSvid({ spiffeId: ASKED });
    const second = await client.fetchWitSvid({ spiffeId: UNASKED });
    const again = await client.fetchWitSvid({ spiffeId: ASKED });
    expect([first, second, again]).toEqual([{ svids: [PLANNER] }, { svids: [RUNBOOK] }, { svids: [PLANNER] }]);
    expect(agent.calls.filter((call) => call.rpc === 'FetchWITSVID').map((call) => call.request.length)).toEqual([0, 0]);
  });

  it("is read from a stream whose bytes the client's reader zeroes, as it zeroes no other stream's", async () => {
    const { agent, client } = await connectedTo();
    agent.answer('FetchX509Bundles', () => ({ messages: [x509BundlesResponse({ 'spiffe://prod.example': Uint8Array.of(0x30) })] }));
    reads.length = 0;
    await client.fetchWitSvid({ spiffeId: ASKED });
    await client.fetchX509Bundles();
    expect(reads).toEqual([
      ['/SpiffeWorkloadAPI/FetchWITSVID', true],
      ['/SpiffeWorkloadAPI/FetchX509Bundles', false],
    ]);
  });
});

describe("an unasked WIT-SVID's bytes", () => {
  const message = witSvidResponse([PLANNER, RUNBOOK]);
  const framed = Buffer.from(frame(message));

  /** Hand `chunks` to the client's reader, as a stream would, wiping, and pick the answer for the planner. */
  function read(chunks: readonly Buffer[]): WitPick['svids'] {
    const stream = Object.assign(new EventEmitter(), { close: () => undefined }) as unknown as ClientHttp2Stream;
    let picked: WitPick['svids'] = [];
    readCall(stream, (bytes) => void (picked = pickWitSvids(bytes, new Set([ASKED])).svids), () => undefined, true);
    for (const chunk of chunks) stream.emit('data', chunk);
    return picked;
  }

  it.each([
    ['in one buffer', [framed.length]],
    ['in three buffers, which the reader joins', [3, 700, framed.length]],
  ])('are zero once the answer is picked, handed %s', (_how, cuts) => {
    const handed: Buffer[] = [];
    let from = 0;
    for (const to of cuts) {
      handed.push(Buffer.from(framed.subarray(from, to)));
      from = to;
    }
    const picked = read(handed);
    expect(picked.map((svid) => [svid.spiffeId, svid.witSvid.slice(0, 8), svid.witSvidKey])).toEqual([[ASKED, 'a-token-', '{"d":"a-key"}']]);
    const left = Buffer.concat(handed);
    expect(['b-token-', '"b-key"', 'a-token-', UNASKED].filter((text) => left.includes(text)), 'what is left in the buffers handed').toEqual([]);
    // The frame's five bytes of header, the message's length, are no secret.
    expect(left.subarray(5).every((byte) => byte === 0), 'every byte of the message handed is zero').toBe(true);
  });
});
