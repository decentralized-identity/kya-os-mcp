/**
 * Whose turn it is when a sender of call records sends (REFERENCE-IMPLEMENTATION.md, "Sending
 * records"): a gateway serves many servers from one store, and most of their records may be for the
 * same wallet. In a pass each wallet goes round its servers, one full batch each, and who had no turn
 * for longest goes first. So nobody waits long for a server with a backlog, for one whose records a
 * wallet cannot take, or for a wallet that is slow or gives no answer.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { createCallRecordSender, createMemoryCallRecordStore, type CallRecordRow, type CallRecordSender, type CallRecordSenderOptions, type CallRecordSigner, type CallRecordStore } from '../index.js';
import { didOf, letPass, rowOf, rowsOf, saidIn, secondsUntil, serverOf } from './helpers/call-record-queue.js';
import { after, keepsAll, testWallets, type Answering, type SentRequest, type TestWallets, type WalletAnswer } from './helpers/call-record-wallets.js';
import { anAgent, NOW, serverAt } from './helpers/grant-requests.js';

let agent: string;
let privateKey: CallRecordSigner['privateKey'];
let wallets: TestWallets;
let store: CallRecordStore;
let sender: CallRecordSender;

beforeAll(async () => {
  agent = await anAgent();
  ({ privateKey } = (await serverAt()).key);
});

const senderWith = (options: CallRecordSenderOptions = {}): CallRecordSender =>
  createCallRecordSender({ store, secret: new Uint8Array(32).fill(7), fetchProvider: wallets.provider, autoFlush: false, ...options });

beforeEach(() => {
  vi.useFakeTimers({ now: NOW * 1000 });
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  wallets = testWallets();
  wallets.add(didOf('wallet'));
  wallets.add(didOf('other'));
  store = createMemoryCallRecordStore();
  sender = senderWith();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const servers = (count: number): string[] => Array.from({ length: count }, (_, n) => `shop-${n}`);
const put = (...rows: CallRecordRow[]) => store.put(rows, 1e9);
const answers = (answer: Answering, wallet = 'wallet'): void => wallets.add(didOf(wallet), { answer });
let stops = 0;
/** Tells `by` that `server` stopped an agent now, each time another. */
const stop = (server: string, by = sender, wallet = 'wallet') =>
  by.stopped({ wallet: didOf(wallet), grant: `urn:example:stop-${(stops += 1)}`, agent, at: Math.floor(Date.now() / 1000) }, { did: didOf(server), kid: `${didOf(server)}#key-1`, privateKey });
const sentOf = (server: string): SentRequest[] => wallets.sent.filter((request) => serverOf(request) === server);
const to = (wallet: string) => (request: SentRequest): boolean => request.url.startsWith(`https://${wallet}.example/`);
/** The longest that a record in `requests` had waited when it was sent, in seconds. */
const longestWait = (requests: readonly SentRequest[]): number =>
  Math.max(...requests.flatMap(({ at, records }) => records.map((jws) => at / 1000 - saidIn(jws).iat)));
/** Runs one pass to its end, and says what it resolved to. */
async function pass(): Promise<number | undefined> {
  const flushed = sender.flush();
  let ended = false;
  void flushed.then(() => (ended = true));
  await secondsUntil(() => ended, 600);
  return flushed;
}

describe('a pass over many servers', () => {
  it('lets the long queues of other servers hold up no server\'s stop', async () => {
    for (const server of servers(6)) await put(...rowsOf(300, server));
    await stop('quiet');
    await sender.flush();
    expect(wallets.sent).toHaveLength(19);
    expect(wallets.sent.findIndex((request) => serverOf(request) === 'quiet')).toBe(6);
  });

  it('puts what waits for one server in one request, whatever the others made meanwhile', async () => {
    for (let turn = 0; turn < 20; turn += 1) for (const server of servers(30)) await put(rowOf(server));
    await sender.flush();
    expect(wallets.sent.map(({ records }) => records.length)).toEqual(Array(30).fill(20));
    expect(wallets.resolved).toEqual([didOf('wallet')]);
  });

  it('sends all that one server has, a full batch at a time and one after another', async () => {
    let running = 0;
    answers(async (request) => {
      expect(++running).toBe(1);
      await Promise.resolve();
      running -= 1;
      return keepsAll(request);
    });
    await put(...rowsOf(1_050, 'busy'));
    expect(await sender.flush()).toBeUndefined();
    expect(wallets.sent.map(({ records }) => records.length)).toEqual([...Array(10).fill(100), 50]);
  });

  it('starts no request after ten seconds, says that more is due now, and goes on with who had no turn yet', async () => {
    answers(after(3_000));
    // All have as much left after their turn, and as old, as those that had none.
    for (const server of servers(20)) await put(...rowsOf(250, server));
    expect(await pass()).toBe(NOW);
    expect(wallets.sent.map(serverOf)).toEqual(servers(13));
    await pass();
    expect(wallets.sent.slice(13).map(serverOf).slice(0, 8)).toEqual([...servers(20).slice(13), 'shop-0']);
  });

  it('starts none after ten seconds for the halves of a batch either', async () => {
    answers(after(9_900, (request) => (request.records.length > 1 ? { status: 413 } : keepsAll(request))));
    await put(...rowsOf(100, 'shop'));
    expect(await pass()).toBe(NOW);
    expect(wallets.sent.map(({ at, records }) => [at - NOW * 1000, records.length])).toEqual([[0, 100], [9_900, 50]]);
  });
});

describe('a server beside others', () => {
  it('has its stop sent within two rounds, though each of the others has a thousand old records', async () => {
    answers(after(1_000));
    for (const server of servers(40)) await put(...rowsOf(1_000, server, 'wallet', NOW - 3_600));
    await stop('quiet', senderWith({ autoFlush: true }));
    expect(await secondsUntil(() => sentOf('quiet').length > 0, 600)).toBeLessThan(20);
  });

  it.each([
    ['a 500', () => ({ status: 500 }) as WalletAnswer, 3],
    ['a 400', () => ({ status: 400 }) as WalletAnswer, 3],
    ['no answer', () => 'hang' as WalletAnswer, 13],
  ])('waits half a minute once, and then no more, for one whose records get %s', async (_what, bad, most) => {
    answers((request) => (serverOf(request) === 'bad' ? bad() : after(200)(request)));
    await put(rowOf('bad', 'wallet', NOW - 10));
    for (const server of servers(60)) await put(rowOf(server, 'wallet', NOW - 9));
    const own = senderWith({ autoFlush: true });
    await stop('quiet', own);
    expect(await secondsUntil(() => sentOf('quiet').length > 0, 600)).toBeLessThan(45);
    const before = wallets.sent.length;
    await letPass(300, async (second) => {
      await stop('bad', own);
      await stop(`shop-${second % 60}`, own);
    });
    const others = wallets.sent.slice(before).filter((request) => serverOf(request) !== 'bad');
    expect(others.flatMap(({ records }) => records).length).toBeGreaterThan(280);
    expect(longestWait(others)).toBeLessThan(most);
  });
});

describe('a sender that sends by itself', () => {
  it('keeps up with two hundred servers that call a little, at a wallet that takes a fifth of a second to answer', async () => {
    answers(after(200));
    const own = senderWith({ autoFlush: true });
    await letPass(120, async (second) => {
      await put(...Array.from({ length: 19 }, (_, n) => rowOf(`shop-${(second * 20 + n) % 200}`, 'wallet', NOW + second)));
      await stop(`shop-${(second * 20 + 19) % 200}`, own);
    });
    await letPass(20);
    expect(await store.next()).toBeUndefined();
    expect(longestWait(wallets.sent)).toBeLessThan(15);
  });
});

describe('a wallet that answers at once', () => {
  /** A record for it each second, and the longest that one waited. */
  async function waitsBeside(seconds: number, others: (second: number) => CallRecordRow[] = () => []): Promise<number> {
    const own = senderWith({ autoFlush: true });
    await letPass(seconds, async (second) => {
      await put(...others(second));
      await stop('shop', own, 'other');
    });
    await letPass(30);
    const sent = wallets.sent.filter(to('other'));
    expect(sent.flatMap(({ records }) => records)).toHaveLength(seconds);
    return longestWait(sent);
  }

  it('has its records within half a minute while another takes nine seconds for each of forty servers', async () => {
    answers(after(9_000));
    expect(await waitsBeside(180, (second) => (second % 60 === 0 ? servers(40).map((server) => rowOf(server, 'wallet', NOW + second)) : []))).toBeLessThan(25);
  });

  it.each([
    ['that do not answer', false],
    ['whose document does not come', true],
  ])('has them within a quarter of a minute beside ten %s, of four servers each', async (_what, noDocument) => {
    const { resolveDID } = wallets.provider;
    const isSilent = (did: string): boolean => did.startsWith('did:web:silent-');
    if (noDocument) vi.spyOn(wallets.provider, 'resolveDID').mockImplementation((did) => (isSilent(did) ? new Promise(() => undefined) : resolveDID(did)));
    for (let n = 0; n < 10; n += 1) {
      answers(() => 'hang', `silent-${n}`);
      for (const server of servers(4)) await put(rowOf(server, `silent-${n}`, NOW - 5));
    }
    expect(await waitsBeside(400)).toBeLessThan(15);
  });

  it('has its turn in every pass or two, beside twenty that are slow and have many servers', async () => {
    for (let n = 0; n < 20; n += 1) {
      answers(after(6_000), `slow-${n}`);
      for (const server of servers(12)) await put(rowOf(server, `slow-${n}`, NOW - 5));
    }
    expect(await waitsBeside(90)).toBeLessThan(28);
  });
});

describe('how many requests run at once', () => {
  /** The most in one pass, with records of twelve servers for each of `count` wallets, which all answer as `answer` does. */
  async function mostAtOnce(count: number, answer: Answering): Promise<number> {
    let running = 0;
    let most = 0;
    for (let n = 0; n < count; n += 1) {
      answers(async (request) => {
        most = Math.max(most, ++running);
        await after(5)(request);
        running -= 1;
        return answer(request);
      }, `wallet-${n}`);
      for (const server of servers(12)) await put(rowOf(server, `wallet-${n}`, Math.floor(Date.now() / 1000)));
    }
    await pass();
    return most;
  }

  it.each([[1, 4], [3, 8]])('to %i wallets is %i', async (count, expected) => {
    expect(await mostAtOnce(count, keepsAll)).toBe(expected);
    expect(wallets.sent).toHaveLength(12 * count);
  });

  it('is the same again once the time is over that wallets asked for, and little where they ask twice in a row', async () => {
    const asksForTime: Answering = () => ({ status: 503, headers: { 'retry-after': '5' } });
    await mostAtOnce(3, keepsAll);
    expect(await mostAtOnce(3, asksForTime)).toBe(8);
    await letPass(6);
    expect(await mostAtOnce(3, asksForTime)).toBe(8);
    await letPass(31);
    expect(await mostAtOnce(3, asksForTime)).toBe(2);
    await letPass(31);
    expect(await mostAtOnce(3, keepsAll)).toBe(8);
  });

  it('is little for wallets that gave no usable answer, until they give one', async () => {
    const isBroken: Answering = () => ({ status: 500 });
    await mostAtOnce(3, keepsAll);
    expect(await mostAtOnce(3, isBroken)).toBe(8);
    await letPass(31);
    expect(await mostAtOnce(3, isBroken)).toBe(2);
    await letPass(61);
    expect(await mostAtOnce(3, keepsAll)).toBe(8);
  });

  it('is one for a wallet until it has answered, however many servers have records for it', async () => {
    answers(() => 'hang');
    for (const server of servers(12)) await put(rowOf(server));
    await put(rowOf('shop-0', 'other'));
    const flushed = sender.flush();
    await vi.advanceTimersByTimeAsync(9_000);
    expect(wallets.sent.map(({ url }) => new URL(url).hostname)).toEqual(['wallet.example', 'other.example']);
    await vi.advanceTimersByTimeAsync(2_000);
    expect(await flushed).toBe(NOW + 40);
    expect(wallets.sent).toHaveLength(2);
  });
});
