/**
 * What keeps a sender of call records going (REFERENCE-IMPLEMENTATION.md, "Sending records"): its own
 * timer, and what it does where the store fails, does not answer or mixes something up, or where the
 * clock jumps. A store is the host's code, so nothing it does may end all sending or send one
 * person's record to another's wallet.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { createCallRecordSender, createMemoryCallRecordStore, type CallRecordRow, type CallRecordSender, type CallRecordSenderOptions, type CallRecordSigner, type CallRecordStore } from '../index.js';
import { didOf, letPass, rowOf, rowsOf, saidIn, secondsUntil, serverOf } from './helpers/call-record-queue.js';
import { after, answersEach, testWallets, type Answering, type TestWallets } from './helpers/call-record-wallets.js';
import { anAgent, NOW, serverAt } from './helpers/grant-requests.js';

let agent: string;
let privateKey: CallRecordSigner['privateKey'];
let wallets: TestWallets;
let store: CallRecordStore;
let warn: ReturnType<typeof vi.spyOn>;

beforeAll(async () => {
  agent = await anAgent();
  ({ privateKey } = (await serverAt()).key);
});

beforeEach(() => {
  vi.useFakeTimers({ now: NOW * 1000 });
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  wallets = testWallets();
  wallets.add(didOf('wallet'));
  store = createMemoryCallRecordStore();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const senderWith = (options: CallRecordSenderOptions = {}): CallRecordSender =>
  createCallRecordSender({ store, secret: new Uint8Array(32).fill(7), fetchProvider: wallets.provider, autoFlush: true, ...options });
const put = (...rows: CallRecordRow[]) => store.put(rows, 1e9);
const answers = (answer: Answering, wallet = 'wallet'): void => wallets.add(didOf(wallet), { answer });
const stop = (server: string, by: CallRecordSender, wallet = 'wallet', grant = `urn:example:stop-${server}`) =>
  by.stopped({ wallet: didOf(wallet), grant, agent, at: Math.floor(Date.now() / 1000) }, { did: didOf(server), kid: `${didOf(server)}#key-1`, privateKey });
const sentOf = (server: string) => wallets.sent.filter((request) => serverOf(request) === server);
/** The store, but for what `changed` does. */
const storeWith = (changed: Partial<CallRecordStore>): CallRecordStore => ({ ...store, ...changed });
const linesWith = (words: string): number => warn.mock.calls.filter(([line]: unknown[]) => String(line).includes(words)).length;

describe('the timer of a sender', () => {
  it('sends while something comes every half second, and rests once a wallet asked for an hour', async () => {
    const own = senderWith();
    for (let n = 0; n < 20; n += 1) {
      await stop(`shop-${n}`, own);
      await vi.advanceTimersByTimeAsync(500);
    }
    expect(wallets.sent.length).toBeGreaterThan(5);
    answers(() => ({ status: 429, headers: { 'retry-after': '3600' } }));
    await stop('last', own);
    await letPass(3);
    const passes = vi.spyOn(store, 'queues');
    await letPass(600);
    expect(passes).not.toHaveBeenCalled();
  });

  it('lets a new record go out soon, though the next one due is an hour away', async () => {
    answers(() => ({ status: 429, headers: { 'retry-after': '3600' } }));
    wallets.add(didOf('other'));
    const own = senderWith();
    await stop('shop', own);
    await letPass(5);
    await stop('shop', own, 'other');
    await letPass(2);
    expect(wallets.sent.map(({ url }) => new URL(url).hostname)).toEqual(['wallet.example', 'other.example']);
  });

  it('starts with what a given store holds from before a restart', async () => {
    await put(rowOf('shop'));
    senderWith();
    await letPass(2);
    expect(wallets.sent).toHaveLength(1);
  });

  it('is none where the host flushes', async () => {
    await put(rowOf('shop'));
    await stop('shop', senderWith({ autoFlush: false }));
    await letPass(60);
    expect(wallets.sent).toEqual([]);
  });

  it.each([
    ['forty days ahead', 40 * 86_400],
    ['six hours ahead, as after the clock was set back', 6 * 3_600],
  ])('looks again after an hour where the store says that the next record is due %s', async (_what, ahead) => {
    const passes = vi.spyOn(store, 'queues');
    const own = senderWith({ store: storeWith({ queues: store.queues, next: async () => Math.floor(Date.now() / 1000) + ahead }) });
    await stop('shop', own);
    await letPass(3_500);
    expect(passes).toHaveBeenCalledTimes(1);
    await letPass(3_600);
    expect(passes).toHaveBeenCalledTimes(2);
  });

  it('starts a pass a second at most, though the store always says that something is due', async () => {
    const passes = vi.spyOn(store, 'queues');
    await stop('shop', senderWith({ store: storeWith({ queues: store.queues, next: async () => NOW - 5 }) }));
    await letPass(60);
    expect(passes.mock.calls.length).toBeGreaterThan(50);
    expect(passes.mock.calls.length).toBeLessThanOrEqual(60);
  });

  it('takes a store\'s null for none, as SQL gives it', async () => {
    const own = senderWith({ autoFlush: false, store: storeWith({ next: async () => null as unknown as undefined }) });
    expect(await own.flush()).toBeUndefined();
  });
});

describe('a clock that jumps', () => {
  it('two hours forward, while the next pass is an hour away, does not keep a new record waiting', async () => {
    answers(() => ({ status: 429, headers: { 'retry-after': '3600' } }));
    wallets.add(didOf('other'));
    const own = senderWith();
    await stop('shop', own);
    await letPass(5);
    // The machine slept: its timers stood still, and its clock did not.
    vi.setSystemTime(Date.now() + 2 * 3_600_000);
    await stop('shop', own, 'other');
    await letPass(3);
    expect(wallets.sent.filter(({ url }) => url.startsWith('https://other.example/'))).toHaveLength(1);
  });

  it('ten minutes back during a pass does not make that pass longer', async () => {
    answers(after(1_000));
    for (let n = 0; n < 8; n += 1) await put(...rowsOf(5_000, `busy-${n}`, 'wallet', NOW - 7_200));
    wallets.add(didOf('other'));
    const own = senderWith();
    await letPass(4);
    vi.setSystemTime(Date.now() - 600_000);
    await stop('shop', own, 'other');
    expect(await secondsUntil(() => sentOf('shop').length > 0, 600)).toBeLessThan(15);
  });
});

describe('a store that fails', () => {
  it('for one server keeps the records of the others back for a minute at most', async () => {
    const bad = didOf('bad');
    await put(rowOf('bad', 'wallet', NOW - 10), ...Array.from({ length: 40 }, (_, n) => rowOf(`shop-${n}`)));
    const { due } = store;
    const own = senderWith({ store: storeWith({ due: (queue, now, limit) => (queue.iss === bad ? Promise.reject(new Error('shard down')) : due(queue, now, limit)) }) });
    await letPass(300, (second) => stop(`shop-${second % 40}`, own, 'wallet', `urn:example:${second}`));
    expect(wallets.sent.flatMap(({ records }) => records).length).toBeGreaterThan(270);
    expect(Math.max(...wallets.sent.flatMap(({ at, records }) => records.map((jws) => at / 1000 - saidIn(jws).iat)))).toBeLessThan(65);
  });

  it.each([
    ['at once', () => Promise.reject(new Error('disk gone')), 4],
    ['by no answer', () => new Promise<never>(() => undefined), 3],
  ])('to say what is due, always and %s, has half a minute between two tries whatever arrives, and the log says it once', async (_how, queues, times) => {
    const asked = vi.fn(queues);
    const own = senderWith({ store: storeWith({ queues: asked }) });
    await letPass(120, (second) => stop(`shop-${second}`, own));
    expect(asked).toHaveBeenCalledTimes(times);
    expect(linesWith('Could not read')).toBe(1);
  });

  it('to take even that a wallet waits is left alone for half a minute too', async () => {
    const fails = () => Promise.reject(new Error('disk full'));
    const own = senderWith({ store: storeWith({ done: fails, defer: fails }) });
    await letPass(120, (second) => stop(`shop-${second}`, own));
    expect(new Set(wallets.sent.map(({ at }) => at)).size).toBe(4);
  });

  it('to take what became of the records is left alone for half a minute, though new ones arrive, and so is the wallet', async () => {
    const own = senderWith({ store: storeWith({ done: () => Promise.reject(new Error('disk full')) }) });
    await letPass(120, (second) => stop(`shop-${second}`, own));
    expect(new Set(wallets.sent.map(({ at }) => at)).size).toBe(4);
    expect(linesWith('Could not update')).toBe(4);
    expect(JSON.stringify(warn.mock.calls)).not.toContain('disk full');
  });

  it.each([
    ['what became of the first', ['done']],
    ['that, nor that the wallet waits', ['done', 'defer']],
  ])('for a wallet once gives none of that wallet\'s records again in the pass, as it may not have taken %s', async (_what, methods) => {
    await put(...Array.from({ length: 30 }, (_, n) => rowOf(`shop-${n}`)));
    const fails = () => Promise.reject(new Error('disk full'));
    const own = senderWith({ autoFlush: false, store: storeWith(Object.fromEntries(methods.map((method) => [method, fails]))) });
    expect(await own.flush()).toBe(NOW + 30);
    expect(wallets.sent).toHaveLength(1);
  });

  it('to say what is due makes no pass say "none due", and the log says it again after the queue was read', async () => {
    await put(rowOf('shop'));
    let fails = true;
    const { queues } = store;
    const own = senderWith({ autoFlush: false, store: storeWith({ queues: (now) => (fails ? Promise.reject(new Error('disk gone')) : queues(now)) }) });
    expect([await own.flush(), await own.flush()]).toEqual([NOW + 30, NOW + 30]);
    expect(linesWith('Could not read')).toBe(1);
    expect(JSON.stringify(warn.mock.calls)).not.toContain('disk gone');
    fails = false;
    expect(await own.flush()).toBeUndefined();
    expect(wallets.sent).toHaveLength(1);
    fails = true;
    await own.flush();
    expect(linesWith('Could not read')).toBe(2);
  });

  it('to end a record does not keep the host from hearing that it was given up', async () => {
    const dropped: string[] = [];
    answers((request) => answersEach(request, { status: 'refused', fault: 'unknown_grant' }));
    await put(rowOf('shop'), rowOf('old', 'wallet', NOW - 90_000));
    const own = senderWith({ autoFlush: false, store: storeWith({ done: () => Promise.reject(new Error('disk full')) }), onDrop: ({ why }) => dropped.push(why) });
    await own.flush();
    await letPass(31);
    await own.flush();
    expect(dropped).toEqual(['too_old', 'refused']);
  });

  it('to keep a record says so once, and again after one was kept', async () => {
    let full = true;
    const own = senderWith({ autoFlush: false, store: storeWith({ put: (rows, limit) => (full ? Promise.reject(new Error('disk full')) : store.put(rows, limit)) }) });
    const lines = async (): Promise<number> => {
      for (let n = 0; n < 3; n += 1) expect(await stop(`shop-${n}`, own)).toBe(!full);
      return linesWith('Could not sign or store');
    };
    expect(await lines()).toBe(1);
    full = false;
    expect(await lines()).toBe(1);
    full = true;
    expect(await lines()).toBe(2);
  });

  it('to keep a stop hears of it again from the next call, until it was kept', async () => {
    let failures = 1;
    const own = senderWith({ autoFlush: false, store: storeWith({ put: (rows, limit) => (failures-- > 0 ? Promise.reject(new Error('disk full')) : store.put(rows, limit)) }) });
    expect([await stop('shop', own), await stop('shop', own), await stop('shop', own)]).toEqual([false, true, true]);
    await own.flush();
    expect(wallets.sent.flatMap(({ records }) => records)).toHaveLength(1);
  });
});

describe('a store that does not answer', () => {
  it.each(['put', 'queues', 'due', 'done', 'later', 'defer', 'next'] as const)('%s for once ends no sending', async (method) => {
    let asked = 0;
    answers((request) => (asked++ === 0 ? { status: 500 } : answersEach(request, { status: 'kept' })));
    let hangs = 1;
    const answering = store[method] as (...given: unknown[]) => Promise<unknown>;
    const own = senderWith({ store: storeWith({ [method]: (...given: unknown[]) => (hangs-- > 0 ? new Promise(() => undefined) : answering(...given)) }) });
    void stop('first', own);
    await letPass(1);
    let settled = false;
    void own.flush().then(() => (settled = true));
    await letPass(100, (second) => stop(`shop-${second}`, own));
    await letPass(60);
    expect(settled).toBe(true);
    expect(new Set(wallets.sent.map(serverOf)).size).toBeGreaterThanOrEqual(100);
    expect(await store.next()).toBeUndefined();
  });
});

describe('a store that mixes something up', () => {
  it.each([
    ['wallet', { wallet: didOf('other') }],
    ['server', { iss: didOf('other') }],
  ])('and gives the records of another %s too: none goes out with those it was asked for, and the log says so once', async (_what, changed) => {
    wallets.add(didOf('other'));
    await put(rowOf('shop'), rowOf('shop', 'other'), rowOf('other'));
    const { due } = store;
    const both: CallRecordStore['due'] = async (queue, now, limit) => [...(await due(queue, now, limit)), ...(await due({ ...queue, ...changed }, now, limit))];
    await senderWith({ autoFlush: false, store: storeWith({ due: both }) }).flush();
    for (const { url, records } of wallets.sent) {
      expect(new Set(records.map((jws) => `https://${saidIn(jws).aud.slice('did:web:'.length)}/api/call-records`))).toEqual(new Set([url]));
      expect(new Set(records.map((jws) => saidIn(jws).iss)).size).toBe(1);
    }
    expect(linesWith('of another server or wallet')).toBe(1);
  });

  it('and gives more than it was asked for: all is sent in the pass, and no request has more than a hundred', async () => {
    await put(...rowsOf(400, 'shop', 'wallet', NOW - 90_000), ...rowsOf(500, 'shop'));
    const { due } = store;
    expect(await senderWith({ autoFlush: false, store: storeWith({ due: (queue, now) => due(queue, now, 150) }) }).flush()).toBeUndefined();
    const sizes = wallets.sent.map(({ records }) => records.length);
    expect([sizes.reduce((sum, size) => sum + size, 0), Math.max(...sizes)]).toEqual([500, 100]);
    expect(linesWith('more than it was asked for')).toBe(1);
  });
});
