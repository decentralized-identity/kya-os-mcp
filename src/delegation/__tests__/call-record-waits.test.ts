/**
 * How long a sender of call records leaves something alone (REFERENCE-IMPLEMENTATION.md, "Sending
 * records"): one record that a wallet put off, a batch that got no usable answer, or a whole wallet.
 * The wallet's own word goes first. Where it gave none each wait is longer than the last, by a count
 * of its own, so one server's trouble is not everybody's.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { createCallRecordSender, createMemoryCallRecordStore, type CallRecordRow, type CallRecordSender, type CallRecordStore } from '../index.js';
import { didOf, rowOf, rowsOf, serverOf } from './helpers/call-record-queue.js';
import { after, answersEach, keepsAll, testWallets, type Answering, type TestWallets, type WalletAnswer } from './helpers/call-record-wallets.js';
import { NOW } from './helpers/grant-requests.js';

let wallets: TestWallets;
let store: CallRecordStore;
let clock: number;
let sender: CallRecordSender;

beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  wallets = testWallets();
  wallets.add(didOf('wallet'));
  store = createMemoryCallRecordStore();
  clock = NOW * 1000;
  sender = newSender();
});

afterEach(() => {
  vi.restoreAllMocks();
});

const newSender = (): CallRecordSender => createCallRecordSender({ store, fetchProvider: wallets.provider, now: () => clock, timeoutMs: 200 });
const put = (...rows: CallRecordRow[]) => store.put(rows, 1e9);
/** A record of each server, from now. */
const callAt = (...servers: string[]) => put(...servers.map((server) => rowOf(server, 'wallet', Math.floor(clock / 1000))));
const answers = (answer: Answering): void => wallets.add(didOf('wallet'), { answer });
const down = (): WalletAnswer => ({ status: 500 });
const busy = (retryAfter: string): WalletAnswer => ({ status: 503, headers: { 'retry-after': retryAfter } });
const servers = (count: number): string[] => Array.from({ length: count }, (_, n) => `shop-${n}`);
const later = (retryAfter: number): Answering => (request) => answersEach(request, { status: 'later', retryAfter });

/** Runs passes whenever the sender says that something is due, and says how many seconds lay between those with a request that `counts`. */
async function waits(count: number, counts: (server: string) => boolean = () => true, before: () => unknown = () => undefined): Promise<number[]> {
  const at: number[] = [];
  for (let next: number | undefined = clock / 1000; next !== undefined && at.length <= count;) {
    clock = Math.max(clock, next * 1000);
    await before();
    const sent = wallets.sent.length;
    next = await sender.flush();
    if (wallets.sent.slice(sent).some((request) => counts(serverOf(request)))) at.push(clock / 1000);
  }
  return at.slice(1).map((time, n) => time - at[n]!);
}

describe('a record that the wallet put off', () => {
  it('waits as long as the wallet asks, and half a minute at least from the second time on', async () => {
    answers(later(1));
    await callAt('shop');
    expect(await waits(4)).toEqual([1, 30, 30, 30]);
    answers(later(50));
    expect(await waits(4)).toEqual([50, 50, 50, 50]);
  });

  it('waits from half a minute to an hour, twice as long each time, where the wallet names no time', async () => {
    answers((request) => answersEach(request, { status: 'maybe' }));
    await callAt('shop');
    expect(await waits(9)).toEqual([30, 60, 120, 240, 480, 960, 1_920, 3_600, 3_600]);
  });

  it('is told to the store once for each answer, whatever the waits in it', async () => {
    const told = vi.spyOn(store, 'later');
    answers(({ records }) => ({ status: 200, body: { results: records.map((_, n) => ({ status: 'later', retryAfter: n + 1 })) } }));
    await put(...rowsOf(50, 'shop'));
    expect(await sender.flush()).toBe(NOW + 1);
    expect(told).toHaveBeenCalledTimes(1);
    expect(await store.queues(NOW)).toEqual([]);
  });

  it('leaves the rest of a long queue to go out at the pace of a wallet that takes so many a minute', async () => {
    let minute = 0;
    let taken = 0;
    answers(({ records }) => {
      const now = clock / 1000;
      if (Math.floor(now / 60) !== minute) [minute, taken] = [Math.floor(now / 60), 0];
      return { status: 200, body: { results: records.map(() => (taken++ < 120 ? { status: 'kept' } : { status: 'later', retryAfter: 60 - (now % 60) })) } };
    });
    await put(...rowsOf(1_000, 'busy'));
    const started = clock;
    for (let next = await sender.flush(); next !== undefined; next = await sender.flush()) clock = Math.max(clock + 1_000, next * 1000);
    expect((clock - started) / 60_000).toBeLessThan(10);
  });
});

describe('a wallet that gives no usable answer', () => {
  it('is left alone from half a minute to five minutes, twice as long each time, and half a minute again once it gave one', async () => {
    answers(down);
    await callAt('shop');
    expect(await waits(6)).toEqual([30, 60, 120, 240, 300, 300]);
    answers(keepsAll);
    clock += 300_000;
    await sender.flush();
    answers(down);
    await callAt(...servers(8));
    expect(await sender.flush()).toBe(clock / 1000 + 30);
    expect(await store.queues(clock / 1000)).toEqual([]);
  });

  it('is asked by another server each time, and the count is the wallet\'s', async () => {
    answers(down);
    await callAt(...servers(4));
    expect(await waits(3)).toEqual([30, 60, 120]);
    expect(wallets.sent.map(serverOf)).toEqual(servers(4));
  });

  it('is left alone after four in a row, where it gave others one before, and they count as one time', async () => {
    let asked = 0;
    answers((request) => (asked++ === 0 ? keepsAll(request) : down()));
    await callAt(...servers(12));
    expect(await waits(2)).toEqual([30, 60]);
    expect(wallets.sent).toHaveLength(1 + 4 + 1 + 1);
  });
});

describe('a wallet whose document cannot be read any more', () => {
  it('is left alone at once, though it answered until then, and once for all that waited for the document', async () => {
    await callAt('shop');
    await sender.flush();
    clock += 300_000;
    vi.spyOn(wallets.provider, 'resolveDID').mockRejectedValue(new Error('gone'));
    const defer = vi.spyOn(store, 'defer');
    await callAt(...servers(8));
    expect(await sender.flush()).toBe(clock / 1000 + 30);
    expect(defer).toHaveBeenCalledTimes(1);
    expect(wallets.sent).toHaveLength(1);
  });
});

describe('a batch that got no usable answer', () => {
  it('waits by its own count while the wallet answers the others, and is no reason to leave the wallet alone', async () => {
    answers((request) => (serverOf(request) === 'bad' ? down() : keepsAll(request)));
    await callAt('bad', 'shop');
    await sender.flush();
    const defer = vi.spyOn(store, 'defer');
    expect(await waits(6, (server) => server === 'bad', () => callAt('shop'))).toEqual([60, 120, 240, 300, 300, 300]);
    expect(defer).not.toHaveBeenCalled();
  });

  it('is its server\'s last in that pass, whatever else waits of it', async () => {
    answers((request) => (serverOf(request) === 'bad' ? down() : keepsAll(request)));
    await callAt('shop');
    await put(...rowsOf(1_000, 'bad'));
    await sender.flush();
    expect(wallets.sent.map(serverOf)).toEqual(['shop', 'bad']);
  });
});

describe('a wallet that asks for time', () => {
  it('is left alone at once, whichever servers wait in line, and even if it answered before', async () => {
    let asked = 0;
    answers((request) => (asked++ === 0 ? keepsAll(request) : busy('60')));
    await callAt(...servers(12));
    // A store may leave it to the sender to know which wallet it deferred.
    const { due } = store;
    const read = vi.spyOn(store, 'due').mockImplementation((queue, now, limit) => due(queue, Math.max(now, NOW + 60), limit));
    expect(await sender.flush()).toBe(NOW + 60);
    expect(wallets.sent).toHaveLength(5);
    expect(read).toHaveBeenCalledTimes(5);
  });

  it('is asked again after what it said, and half a minute at least from the second time on', async () => {
    answers(() => busy('1'));
    await callAt('shop');
    expect(await waits(3)).toEqual([1, 30, 30]);
  });

  it('is asked no more often by a host that makes a sender for each pass, as a short-lived worker does', async () => {
    answers(() => busy('1'));
    await callAt('shop');
    expect(await waits(3, undefined, () => (sender = newSender()))).toEqual([1, 30, 30]);
  });

  it.each([
    ['the whole wallet', () => busy('999999')],
    ['one record', later(999_999)],
  ])('has an hour at most, for %s', async (_what, answer) => {
    answers(answer);
    await callAt('shop');
    expect(await sender.flush()).toBe(NOW + 3_600);
  });

  it('is not asked for longer because one record was put off all day', async () => {
    answers(later(3_600));
    await callAt('shop');
    for (let hour = 0; hour < 12; hour += 1) {
      await sender.flush();
      clock += 3_600_000;
    }
    answers(() => busy('5'));
    await callAt('other');
    expect(await sender.flush()).toBe(clock / 1000 + 5);
  });

  it('gets no second half of a batch that was too large', async () => {
    answers(({ records }) => (records.length > 2 ? { status: 413 } : busy('60')));
    await put(...rowsOf(4, 'shop'));
    await sender.flush();
    expect(wallets.sent.map(({ records }) => records.length)).toEqual([4, 2]);
  });

  it('is sent nothing that was still being read from the store as it said so', async () => {
    answers((request) => (serverOf(request) === 'busy' ? busy('60') : keepsAll(request)));
    await callAt('first', 'busy', 'slow');
    const { due } = store;
    vi.spyOn(store, 'due').mockImplementation(async (queue, now, limit) => {
      const rows = await due(queue, now, limit);
      if (queue.iss === didOf('slow')) await new Promise((resolve) => setTimeout(resolve, 20));
      return rows;
    });
    expect(await sender.flush()).toBe(NOW + 60);
    expect(wallets.sent.map(serverOf)).toEqual(['first', 'busy']);
  });

  it('is not taken to answer again for what it says to a request that was under way', async () => {
    answers((request) => (serverOf(request) === 'quick' ? busy('soon') : after(serverOf(request) === 'slow' ? 20 : 0)(request)));
    await callAt('first', 'quick', 'slow');
    expect(await waits(1)).toEqual([30]);
    expect(wallets.sent.map(serverOf)).toEqual(['first', 'quick', 'slow', 'quick']);
    await callAt('other');
    expect(await store.next()).toBe(clock / 1000 + 60);
  });
});

describe('a record older than a wallet takes', () => {
  it('is not sent, however long the author wants records kept', async () => {
    await put(rowOf('shop', 'wallet', NOW - 86_000));
    sender = createCallRecordSender({ store, fetchProvider: wallets.provider, now: () => clock, retryForSeconds: 1e9 });
    expect(await sender.flush()).toBeUndefined();
    expect(wallets.sent).toEqual([]);
  });

  it('holds up no newer one behind it, though such records fill a whole read', async () => {
    await put(...rowsOf(150, 'shop', 'wallet', NOW - 86_000), rowOf('shop'));
    expect(await sender.flush()).toBeUndefined();
    expect(wallets.sent).toHaveLength(1);
  });
});
