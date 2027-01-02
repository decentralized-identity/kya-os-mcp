/**
 * One request of a sender of call records (REFERENCE-IMPLEMENTATION.md, "Sending records"): how much goes
 * into it, also at a wallet that takes less than the format lets a sender send, where it goes, and what
 * of the answer reaches the host.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { CALL_RECORD_MAX_BODY_BYTES, createCallRecordSender, createMemoryCallRecordStore, type CallRecordDrop, type CallRecordRow, type CallRecordSender, type CallRecordSenderOptions, type CallRecordSigner, type CallRecordStore } from '../index.js';
import { didOf, letPass, rowOf, rowsOf, saidIn, secondsUntil, serverOf } from './helpers/call-record-queue.js';
import { after, answersEach, keepsAll, testWallets, type Answering, type TestWallets } from './helpers/call-record-wallets.js';
import { anAgent, NOW, serverAt } from './helpers/grant-requests.js';

let agent: string;
let privateKey: CallRecordSigner['privateKey'];
let wallets: TestWallets;
let store: CallRecordStore;
let dropped: CallRecordDrop[];
let sender: CallRecordSender;
let warn: ReturnType<typeof vi.spyOn>;

beforeAll(async () => {
  agent = await anAgent();
  ({ privateKey } = (await serverAt()).key);
});

const senderWith = (options: CallRecordSenderOptions = {}): CallRecordSender =>
  createCallRecordSender({ store, secret: new Uint8Array(32).fill(7), fetchProvider: wallets.provider, autoFlush: false, onDrop: (drop) => dropped.push(drop), ...options });

beforeEach(() => {
  vi.useFakeTimers({ now: NOW * 1000 });
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  wallets = testWallets();
  wallets.add(didOf('wallet'));
  store = createMemoryCallRecordStore();
  dropped = [];
  sender = senderWith();
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const put = (...rows: CallRecordRow[]) => store.put(rows, 1e9);
const answers = (answer: Answering): void => wallets.add(didOf('wallet'), { answer });
const sizes = (of = wallets.sent): number[] => of.map(({ records }) => records.length);
const kept = (most: number): number => sizes().filter((size) => size <= most).reduce((sum, size) => sum + size, 0);
/** Answers 413 to more than `most` records, and keeps the others. */
const takes = (most: number): Answering => (request) => (request.records.length > most ? { status: 413 } : keepsAll(request));
const signer = (server: string): CallRecordSigner => ({ did: didOf(server), kid: `${didOf(server)}#key-1`, privateKey });
const stop = (grant: string) => sender.stopped({ wallet: didOf('wallet'), grant, agent, at: Math.floor(Date.now() / 1000) }, signer('shop'));

/** Runs a pass to its end, and says what it resolved to. */
async function pass(): Promise<number | undefined> {
  const flushed = sender.flush();
  let ended = false;
  void flushed.then(() => (ended = true));
  await secondsUntil(() => ended, 60);
  return flushed;
}

describe('a wallet that takes fewer records than a request may carry', () => {
  it('is sent half as many after each 413, and that many from then on', async () => {
    answers(takes(10));
    await put(...rowsOf(100, 'shop'));
    expect(await pass()).toBeUndefined();
    expect(sizes()).toEqual([100, 50, 25, 13, ...Array(14).fill(7), 2]);
    expect(dropped).toEqual([]);
  });

  it('is sent full batches again five minutes after the last 413, whatever the system clock did', async () => {
    answers(takes(50));
    await put(...rowsOf(100, 'shop'));
    await pass();
    answers(keepsAll);
    for (const [seconds, expected] of [[290, [50, 50]], [20, [100]]] as const) {
      await letPass(seconds);
      vi.setSystemTime(Date.now() + 3_600_000);
      wallets.sent.length = 0;
      await put(...rowsOf(100, 'shop'));
      await pass();
      expect(sizes()).toEqual(expected);
    }
  });

  it('loses one request of each server to that, not one in two', async () => {
    answers(takes(50));
    for (let n = 0; n < 10; n += 1) await put(...rowsOf(1_000, `shop-${n}`));
    await pass();
    expect(sizes().filter((size) => size > 50)).toHaveLength(10);
    expect(kept(50)).toBe(10_000);
  });

  it('is sent as many as before of the other servers, whose records may be smaller', async () => {
    answers((request) => (serverOf(request) === 'long' ? takes(10)(request) : keepsAll(request)));
    await put(...rowsOf(100, 'long'), ...rowsOf(300, 'shop'));
    await pass();
    expect(sizes(wallets.sent.filter((request) => serverOf(request) === 'shop'))).toEqual([100, 100, 100]);
  });

  it('is served though it is slow to say it, by going on in the next pass where the last one ended', async () => {
    answers(after(3_000, takes(1)));
    await put(...rowsOf(3, 'other'), ...rowsOf(97, 'shop'));
    for (let n = 0; n < 4; n += 1) await pass();
    expect(kept(1)).toBeGreaterThanOrEqual(3);
    expect(dropped).toEqual([]);
  });

  it('is served though it takes the whole time of a pass to say it', async () => {
    answers(after(9_990, takes(20)));
    await put(...rowsOf(100, 'shop'));
    for (let n = 0; n < 4; n += 1) await pass();
    expect(kept(20)).toBeGreaterThan(0);
  });
});

describe('a record that is too large by itself', () => {
  const tooLarge = (grant: string): Answering => (request) => (request.records.some((jws) => saidIn(jws).grant === grant) ? { status: 413 } : keepsAll(request));

  it('is given up, and the others go in full batches again at once', async () => {
    await put(rowOf('shop'));
    await pass();
    wallets.sent.length = 0;
    const rows = rowsOf(300, 'shop');
    answers(tooLarge(saidIn(rows[0]!.jws).grant));
    await put(...rows);
    expect(await pass()).toBeUndefined();
    expect(sizes()).toEqual([100, 50, 25, 13, 7, 4, 2, 1, 100, 100, 99]);
    expect(dropped).toEqual([{ grant: saidIn(rows[0]!.jws).grant, jti: saidIn(rows[0]!.jws).jti, why: 'refused', fault: '413' }]);
  });

  it('is found though the wallet is busy with sixty other servers, whose records it takes', async () => {
    const rows = rowsOf(200, 'shop');
    const { grant } = saidIn(rows[70]!.jws);
    answers(after(1_000, tooLarge(grant)));
    await put(...rows);
    senderWith({ autoFlush: true });
    await letPass(120, async (second) => {
      if (second % 20 === 0) for (let n = 0; n < 60; n += 1) await put(...rowsOf(100, `shop-${n}`, 'wallet', NOW + second));
    });
    expect(dropped.map((drop) => drop.grant)).toEqual([grant]);
    expect(await store.due({ iss: didOf('shop'), wallet: didOf('wallet') }, NOW + 120, 1)).toEqual([]);
  });

  it('is no reason to leave alone a wallet that answers the others', async () => {
    await put(rowOf('shop'));
    await pass();
    const row = rowOf('shop');
    answers(tooLarge(saidIn(row.jws).grant));
    await put(row, rowOf('other'));
    expect(await pass()).toBeUndefined();
    expect(wallets.sent.map(serverOf)).toEqual(['shop', 'other', 'shop']);
  });

  it('is one at most each time a wallet is asked that says it of everything', async () => {
    answers(() => ({ status: 413 }));
    await put(...rowsOf(100, 'shop'));
    for (let n = 1; n <= 3; n += 1) {
      const next = await pass();
      expect(dropped).toHaveLength(n);
      expect(wallets.sent.length).toBeLessThanOrEqual(8 * n);
      vi.setSystemTime(next! * 1000);
    }
    expect(Date.now() / 1000 - NOW).toBe(30 + 60 + 120);
  });

  it('is four at most at a wallet that took everything until then', async () => {
    await put(rowOf('shop'));
    await pass();
    answers(() => ({ status: 413 }));
    for (let n = 0; n < 12; n += 1) await put(...rowsOf(100, `shop-${n}`));
    const at = Date.now() / 1000;
    expect(await pass()).toBe(at + 30);
    expect(dropped.length).toBeLessThanOrEqual(4);
  });
});

describe('the body of a request', () => {
  it('has 262,144 bytes at most, to the byte', async () => {
    const three = rowsOf(3, 'shop', 'wallet', NOW, 'call', 60_000);
    // A comma for each of them, though the last one has none.
    const bytesWith = (fourth: CallRecordRow): number => JSON.stringify({ records: [...three, fourth].map(({ jws }) => jws) }).length + 1;
    const fourth = (padding: number): CallRecordRow => rowOf('shop', 'wallet', NOW, 'call', padding);
    let padding = Math.floor(((CALL_RECORD_MAX_BODY_BYTES - bytesWith(fourth(0))) * 3) / 4) - 10;
    let [fits, over] = [fourth(padding), fourth(padding)];
    while (bytesWith(over) <= CALL_RECORD_MAX_BODY_BYTES) [fits, over] = [over, fourth((padding += 1))];
    for (const [last, expected] of [[fits, [4]], [over, [3, 1]]] as const) {
      wallets.sent.length = 0;
      await put(...three, last);
      await pass();
      expect(sizes()).toEqual(expected);
    }
    expect(CALL_RECORD_MAX_BODY_BYTES - bytesWith(fits)).toBeLessThan(2);
  });
});

describe('the address', () => {
  it('is read once for the requests of many servers, and once in five minutes', async () => {
    for (const minute of [0, 2, 4.9, 5]) {
      vi.setSystemTime((NOW + minute * 60) * 1000);
      await put(...Array.from({ length: 12 }, (_, n) => rowOf(`shop-${n}`)));
      await pass();
      expect(wallets.resolved).toHaveLength(minute < 5 ? 1 : 2);
    }
    expect(wallets.sent).toHaveLength(48);
  });

  it('is read again as soon as the wallet is asked again, where it could not be read', async () => {
    const { resolveDID } = wallets.provider;
    const read = vi.spyOn(wallets.provider, 'resolveDID').mockRejectedValueOnce(new Error('secret of the resolver'));
    await put(rowOf('shop'));
    expect(await pass()).toBe(NOW + 30);
    read.mockImplementation(resolveDID);
    vi.setSystemTime((NOW + 30) * 1000);
    expect(await pass()).toBeUndefined();
    expect(wallets.sent).toHaveLength(1);
    expect(JSON.stringify(warn.mock.calls)).not.toContain('secret');
  });
});

describe('a wallet whose address is not had', () => {
  it('since its document names none loses all its records at once, however many', async () => {
    wallets.add(didOf('silent'), { service: false });
    await put(...rowsOf(250, 'shop', 'silent'));
    expect(await pass()).toBeUndefined();
    expect(dropped.filter(({ why }) => why === 'no_address')).toHaveLength(250);
    expect(wallets.sent).toEqual([]);
  });

  it('since its document does not come is waited for no longer than one that does not answer', async () => {
    const { resolveDID } = wallets.provider;
    vi.spyOn(wallets.provider, 'resolveDID').mockImplementation((did) => (did === didOf('gone') ? new Promise(() => undefined) : resolveDID(did)));
    await put(rowOf('shop', 'gone'), rowOf('shop'));
    expect(await pass()).toBe(NOW + 10 + 30);
    expect(wallets.sent).toHaveLength(1);
    expect(dropped).toEqual([]);
  });
});

describe('what a wallet refuses', () => {
  it('as not yet valid is said in the log, since only the operator can set the clock right', async () => {
    answers((request) => answersEach(request, { status: 'refused', fault: 'not_yet_valid' }));
    await put(rowOf('shop'));
    await pass();
    expect(warn.mock.calls.map(String)).toEqual([expect.stringContaining('clock is far ahead')]);
  });

  it.each([
    ['a word', 'unknown_grant', { fault: 'unknown_grant' }],
    ['more than a word', 'Call 555-0100 to unlock', {}],
    ['a word that is too long', 'x'.repeat(49), {}],
    ['no text', { deep: 1 }, {}],
  ])('reaches the host with its fault only where that is a word: %s', async (_what, fault, told) => {
    const row = rowOf('shop');
    const { grant, jti } = saidIn(row.jws);
    answers((request) => answersEach(request, { status: 'refused', fault }));
    await put(row);
    await pass();
    expect(dropped).toEqual([{ grant, jti, why: 'refused', ...told }]);
  });
});

describe('a stop', () => {
  it('goes out after calls of the same grant were kept', async () => {
    await sender.record({ wallet: didOf('wallet'), grant: 'urn:example:one', agent, scopes: ['notes:read'], outcome: 'allowed', arguments: new Uint8Array(), at: NOW }, signer('shop'));
    await pass();
    await stop('urn:example:one');
    await pass();
    expect(wallets.sent.flatMap(({ records }) => records.map((jws) => saidIn(jws).event))).toEqual(['call', 'stopped']);
  });

  it('is told again by the next call where the wallet refused it, and not where it kept it', async () => {
    answers((request) => answersEach(request, { status: 'refused', fault: 'unknown_grant' }));
    await stop('urn:example:one');
    await pass();
    answers(keepsAll);
    for (let n = 0; n < 3; n += 1) {
      await stop('urn:example:one');
      await pass();
    }
    expect(wallets.sent).toHaveLength(2);
  });
});
