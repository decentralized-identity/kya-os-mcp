/**
 * The default sender of call records (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"):
 * it signs a record once, queues the signed text, and sends it in batches to the address the wallet's
 * DID document names, one wallet and one server to a request. A wallet that kept a record or refused it
 * ends it; a wallet that cannot answer yet leaves it queued, for up to 23 hours. It never throws into
 * the call it records, and one wallet that does not answer holds up no other.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import type { AgentIdentity } from '../../providers/base.js';
import {
  CALL_RECORD_MAX_BODY_BYTES,
  canonicalArgumentsOf,
  createCallRecordSender,
  createMemoryCallRecordStore,
  type CallRecordCall,
  type CallRecordSender,
  type CallRecordSigner,
  type CallRecordStore,
} from '../index.js';
import { anAgent, NOW, SHOP, serverAt } from './helpers/grant-requests.js';
import { keepsAll, testWallets, type SentRequest, type TestWallets, type WalletAnswer } from './helpers/call-record-wallets.js';

const WALLET = 'did:web:wallet.example';
const OTHER_WALLET = 'did:web:other-wallet.example';
const SECRET = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const results = (...statuses: unknown[]): WalletAnswer => ({ status: 200, body: { results: statuses } });

let key: AgentIdentity;
let other: AgentIdentity;
let agent: string;
let wallets: TestWallets;
let store: CallRecordStore;
let clock: number;
let dropped: Array<{ grant: string; why: string }>;
let sender: CallRecordSender;
let warn: ReturnType<typeof vi.spyOn>;

beforeAll(async () => {
  [{ key }, { key: other }, agent] = await Promise.all([serverAt(), serverAt('did:web:other-shop.example'), anAgent()]);
});

beforeEach(() => {
  wallets = testWallets();
  wallets.add(WALLET);
  wallets.add(OTHER_WALLET);
  store = createMemoryCallRecordStore();
  clock = NOW * 1000;
  dropped = [];
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  sender = makeSender();
});

afterEach(() => {
  vi.restoreAllMocks();
});

const makeSender = (options: Record<string, unknown> = {}): CallRecordSender =>
  createCallRecordSender({
    store, secret: SECRET, fetchProvider: wallets.provider, now: () => clock, autoFlush: false, timeoutMs: 200,
    onDrop: ({ grant, why }) => dropped.push({ grant, why }), ...options,
  });

const signer = (identity: AgentIdentity = key): CallRecordSigner => ({ did: identity.did, kid: identity.kid, privateKey: identity.privateKey });
const call = (changed: Partial<CallRecordCall> = {}): CallRecordCall => ({
  wallet: WALLET, grant: 'urn:uuid:3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d', agent, scopes: ['notes:write'], outcome: 'allowed',
  arguments: canonicalArgumentsOf({ note: 'buy milk' })!, at: NOW, ...changed,
});
const grantN = (n: number): string => `urn:uuid:00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const payloadOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));
const seconds = (n: number): void => {
  clock += n * 1000;
};

describe('a record the sender is given', () => {
  it('is signed, queued, and sent to the address the wallet names, and a record the wallet kept is gone', async () => {
    await sender.record(call(), signer());
    expect(await sender.flush()).toBeUndefined();
    expect(wallets.sent).toHaveLength(1);
    expect(wallets.sent[0]).toMatchObject({ url: 'https://wallet.example/api/call-records' });
    expect(payloadOf(wallets.sent[0]!.records[0]!)).toMatchObject({ iss: SHOP, aud: WALLET, event: 'call', outcome: 'allowed', scopes: ['notes:write'] });
    expect(await store.next()).toBeUndefined();
    expect(wallets.resolved).toEqual([WALLET]);
  });

  it('is sent as JSON with no credentials, over a request that follows no redirect', async () => {
    await sender.record(call(), signer());
    await sender.flush();
    expect(wallets.sent[0]!.init).toMatchObject({ method: 'POST', redirect: 'manual', credentials: 'omit', referrerPolicy: 'no-referrer', headers: { 'content-type': 'application/json' } });
  });

  it('is signed once, and sent as the same text again when it stays queued', async () => {
    wallets.add(WALLET, { answer: (request) => (wallets.sent.length < 2 ? { status: 503, headers: { 'retry-after': '30' } } : keepsAll(request)) });
    await sender.record(call(), signer());
    await sender.flush();
    seconds(31);
    await sender.flush();
    expect(wallets.sent).toHaveLength(2);
    expect(wallets.sent[1]!.records).toEqual(wallets.sent[0]!.records);
  });

  it('is a stopped record for a stop, sent once for a grant however many calls find it', async () => {
    const stop = { wallet: WALLET, grant: call().grant, agent, at: NOW };
    await sender.stopped(stop, signer());
    await sender.stopped(stop, signer());
    await sender.flush();
    await sender.stopped(stop, signer());
    await sender.flush();
    expect(wallets.sent).toHaveLength(1);
    expect(payloadOf(wallets.sent[0]!.records[0]!)).toMatchObject({ event: 'stopped' });
  });

  it('flushes a submission that is still being signed when the caller starts a flush', async () => {
    const queued = sender.record(call(), signer());
    expect(await sender.flush()).toBeUndefined();
    expect(await queued).toBe(true);
    expect(wallets.sent).toHaveLength(1);
  });

  it('deduplicates a stop independently per issuer, wallet and grant', async () => {
    const stop = { wallet: WALLET, grant: call().grant, agent, at: NOW };
    await sender.stopped(stop, signer());
    await sender.stopped({ ...stop, wallet: OTHER_WALLET }, signer());
    await sender.stopped(stop, signer(other));
    await sender.flush();
    expect(wallets.sent).toHaveLength(3);
  });

  it('can report a stop again once a missing service becomes available', async () => {
    const stop = { wallet: WALLET, grant: call().grant, agent, at: NOW };
    wallets.add(WALLET, { service: false });
    await sender.stopped(stop, signer());
    await sender.flush();
    wallets.add(WALLET);
    seconds(310);
    await sender.stopped(stop, signer());
    await sender.flush();
    expect(wallets.sent).toHaveLength(1);
  });

  it('is never thrown into the call: a signer that throws, a record the format refuses and a store that fails', async () => {
    const broken = { ...store, put: async () => { throw new Error('disk full'); } } as CallRecordStore;
    await expect(makeSender({ store: broken }).record(call(), signer())).resolves.toBe(false);
    await expect(sender.record(call({ scopes: [] }), signer())).resolves.toBe(false);
    await expect(sender.record(call(), { ...signer(), kid: 'did:web:other.example#key-1' })).resolves.toBe(false);
    await expect(sender.flush()).resolves.toBeUndefined();
    expect(wallets.sent).toEqual([]);
    expect(warn).toHaveBeenCalled();
  });
});

describe('a server the wallet cannot check, or an identity with no secret', () => {
  it.each(['did:web:localhost%3A4444', 'did:web:127.0.0.1', 'did:web:10.0.0.5'])('queues no record of %s, and says so once', async (did) => {
    const local = { did, kid: `${did}#key-1`, privateKey: key.privateKey };
    await sender.record(call(), local);
    await sender.record(call({ grant: grantN(2) }), local);
    await sender.flush();
    expect(wallets.sent).toEqual([]);
    expect(warn.mock.calls.filter(([line]) => String(line).includes(did))).toHaveLength(1);
  });

  describe('that signs with a CryptoKey, where the author gave no secret', () => {
    let handle: CallRecordSigner;
    let noSecret: CallRecordSender;
    beforeEach(async () => {
      const { privateKey } = (await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])) as CryptoKeyPair;
      handle = { did: SHOP, kid: key.kid, privateKey };
      noSecret = createCallRecordSender({ store, fetchProvider: wallets.provider, now: () => clock, autoFlush: false });
    });

    it('is refused as its records are asked for, on the web or not, and the error says what to give', () => {
      for (const did of [SHOP, 'did:web:localhost%3A4444']) {
        const asked = (): unknown => noSecret.forServer({ ...handle, did });
        expect(asked).toThrow(TypeError);
        expect(asked).toThrow(/createCallRecordSender\(\{ secret \}\).*32/);
      }
      expect(makeSender().forServer(handle).sends).toBe(true);
    });

    it('is not told that a record was kept, by a host that hands one over itself, and one log line says why', async () => {
      expect(await noSecret.record(call(), handle)).toBe(false);
      expect(await noSecret.stopped({ wallet: WALLET, grant: grantN(2), agent, at: NOW }, handle)).toBe(false);
      await noSecret.flush();
      expect(wallets.sent).toEqual([]);
      expect(warn.mock.calls.filter(([line]) => String(line).includes('secret'))).toHaveLength(1);
    });
  });

  it('takes the seed of a base64 private key as the secret, as the author gives none', async () => {
    const own = createCallRecordSender({ store, fetchProvider: wallets.provider, now: () => clock, autoFlush: false });
    await own.record(call(), signer());
    await own.flush();
    expect(wallets.sent).toHaveLength(1);
  });
});

describe('the batches', () => {
  it('are one wallet and one server to a request', async () => {
    await sender.record(call(), signer());
    await sender.record(call({ grant: grantN(2) }), signer());
    await sender.record(call({ grant: grantN(3), wallet: OTHER_WALLET }), signer());
    await sender.record(call({ grant: grantN(4) }), signer(other));
    await sender.flush();
    expect(wallets.sent.map(({ url, records }) => [url, records.length]).sort()).toEqual([
      ['https://other-wallet.example/api/call-records', 1],
      ['https://wallet.example/api/call-records', 1],
      ['https://wallet.example/api/call-records', 2],
    ]);
  });

  it('stop at 100 records', async () => {
    await Promise.all(Array.from({ length: 230 }, (_, n) => sender.record(call({ grant: grantN(n) }), signer())));
    await sender.flush();
    expect(wallets.sent.map(({ records }) => records.length).sort((a, b) => b - a)).toEqual([100, 100, 30]);
  });

  it('stop at 256 KiB of body, when that comes first', async () => {
    const long = `urn:example:${'a'.repeat(1900)}`;
    await Promise.all(Array.from({ length: 100 }, (_, n) => sender.record(call({ grant: `${long}${n}` }), signer())));
    await sender.flush();
    expect(wallets.sent.length).toBeGreaterThan(1);
    expect(wallets.sent.every(({ bytes, records }) => bytes <= CALL_RECORD_MAX_BODY_BYTES && records.length <= 100)).toBe(true);
    expect(wallets.sent.reduce((total, { records }) => total + records.length, 0)).toBe(100);
  });
});

describe('what the wallet answers', () => {
  const fate = async (answer: (request: SentRequest) => WalletAnswer, count = 3) => {
    wallets.add(WALLET, { answer });
    for (let n = 0; n < count; n += 1) await sender.record(call({ grant: grantN(n) }), signer());
    return sender.flush();
  };

  it('ends a record that was kept or refused, and keeps one that must come later, at the time the wallet says', async () => {
    const next = await fate(() => results({ status: 'kept' }, { status: 'refused', fault: 'unknown_grant' }, { status: 'later', retryAfter: 37 }));
    expect(next).toBe(NOW + 37);
    expect(dropped).toEqual([{ grant: grantN(1), why: 'refused' }]);
    expect((await store.due(NOW + 37, 10)).map(({ jws }) => payloadOf(jws).grant)).toEqual([grantN(2)]);
  });

  it('takes a status it does not know, and a result that is missing, as later', async () => {
    await fate(() => results({ status: 'kept' }, { status: 'maybe' }));
    expect((await store.due(NOW + 99_999, 10)).map(({ jws }) => payloadOf(jws).grant)).toEqual([grantN(1), grantN(2)]);
  });

  it.each([['seconds', '45', NOW + 45], ['a date', new Date((NOW + 90) * 1000).toUTCString(), NOW + 90]])('on 429 and 503 keeps every record and waits as Retry-After says, in %s', async (_what, header, at) => {
    for (const status of [429, 503]) {
      store = createMemoryCallRecordStore();
      sender = makeSender();
      expect(await fate(() => ({ status, headers: { 'retry-after': header } }))).toBe(at);
      expect(await store.due(at - 1, 10)).toEqual([]);
      expect(await store.due(at, 10)).toHaveLength(3);
    }
  });

  it.each([400, 415])('on %s makes just one attempt and defers the endpoint', async (status) => {
    expect(await fate(() => ({ status }), 100)).toBe(NOW + 30);
    expect(wallets.sent).toHaveLength(1);
    expect(await store.due(NOW + 30, 100)).toHaveLength(100);
    expect(dropped).toEqual([]);
  });

  it('bounds the number of splits for persistent 413 responses', async () => {
    expect(await fate(() => ({ status: 413 }), 100)).toBeGreaterThan(NOW);
    expect(wallets.sent.length).toBeLessThanOrEqual(15);
    expect((await store.due(NOW + 100, 100)).length + dropped.length).toBe(100);
  });

  it('preserves the wallet backoff across fresh rows from other issuers and sender restarts', async () => {
    await fate(() => ({ status: 429, headers: { 'retry-after': '1800' } }));
    seconds(1);
    const restarted = makeSender();
    await restarted.record(call(), signer(other));
    await restarted.record(call({ wallet: OTHER_WALLET }), signer());
    expect(await restarted.flush()).toBe(NOW + 1800);
    expect(wallets.sent.map(({ url }) => url)).toEqual(['https://wallet.example/api/call-records', 'https://other-wallet.example/api/call-records']);
    expect(await store.due(NOW + 1800, 10)).toHaveLength(4);
  });

  it('keeps private data out of logs even if a provider throws the body of a request', async () => {
    await fate(({ records }) => new Error('sensitive ' + records.join(' ')));
    expect(warn).toHaveBeenCalled();
    expect(JSON.stringify(warn.mock.calls)).not.toContain('sensitive');
  });

  it('splits a 413 batch and drops a single record that is still too large, with one line', async () => {
    const status = 413;
    const answer = (request: SentRequest): WalletAnswer => (request.records.some((jws) => payloadOf(jws).grant === grantN(2)) ? { status } : keepsAll(request));
    await fate(answer, 4);
    expect(wallets.sent.map(({ records }) => records.length)).toEqual([4, 2, 2, 1, 1]);
    expect(dropped).toEqual([{ grant: grantN(2), why: 'refused' }]);
    expect(warn.mock.calls.filter(([line]) => String(line).includes(String(status)))).toHaveLength(1);
  });

  it.each([
    ['a network failure', () => new Error('ECONNRESET')],
    ['a 500', () => ({ status: 500 })],
    ['a redirect', () => ({ status: 302, headers: { location: 'https://elsewhere.example/' } })],
    ['an answer that is no JSON', () => ({ status: 200, body: '<html>' })],
    ['an answer longer than 64 KiB', () => ({ status: 200, body: 'x'.repeat(70_000) })],
  ])('keeps every record after %s, to be tried again', async (_what, answer) => {
    const next = await fate(answer as () => WalletAnswer);
    expect(next).toBeGreaterThan(NOW);
    expect(await store.due(next!, 10)).toHaveLength(3);
  });

  it('keeps every record when the wallet does not answer in time, and a wallet that does not answer holds up no other', async () => {
    wallets.add(WALLET, { answer: () => 'hang' });
    await sender.record(call(), signer());
    await sender.record(call({ grant: grantN(2), wallet: OTHER_WALLET }), signer());
    const started = Date.now();
    await sender.flush();
    expect(Date.now() - started).toBeLessThan(2000);
    expect(wallets.sent.map(({ url }) => url).sort()).toEqual(['https://other-wallet.example/api/call-records', 'https://wallet.example/api/call-records']);
    expect(await store.due(NOW + 99_999, 10)).toHaveLength(1);
  });

  it('keeps a wallet whose document cannot be read, and drops the records of a wallet that names no address', async () => {
    wallets.add('did:web:silent.example', { service: false });
    await sender.record(call({ wallet: 'did:web:silent.example' }), signer());
    await sender.record(call({ grant: grantN(2), wallet: 'did:web:missing.example' }), signer());
    await sender.flush();
    expect(dropped).toEqual([{ grant: call().grant, why: 'no_address' }]);
    expect(await store.due(NOW + 99_999, 10)).toHaveLength(1);
    expect(wallets.sent).toEqual([]);
  });

  it('refuses an address that is not https', async () => {
    wallets.add(WALLET, { address: 'http://wallet.example/api/call-records' });
    await sender.record(call(), signer());
    await sender.flush();
    expect(wallets.sent).toEqual([]);
    expect(dropped).toEqual([{ grant: call().grant, why: 'no_address' }]);
  });
});

describe('the queue', () => {
  it('keeps a record for 23 hours, and drops it after', async () => {
    wallets.add(WALLET, { answer: () => ({ status: 503, headers: { 'retry-after': '3600' } }) });
    await sender.record(call(), signer());
    for (let hour = 0; hour < 23; hour += 1) {
      await sender.flush();
      seconds(3600);
    }
    expect(dropped).toEqual([]);
    seconds(1);
    await sender.flush();
    expect(dropped).toEqual([{ grant: call().grant, why: 'too_old' }]);
    expect(await store.next()).toBeUndefined();
  });

  it('holds 10,000 records and drops the oldest over them, saying so', async () => {
    const small = makeSender({ limit: 3 });
    for (let n = 1; n <= 4; n += 1) await small.record(call({ grant: grantN(n) }), signer());
    expect(dropped).toEqual([{ grant: grantN(1), why: 'queue_full' }]);
  });

  it('returns false when a call itself was dropped to protect a queued stop', async () => {
    const small = makeSender({ limit: 1 });
    await small.stopped({ wallet: WALLET, grant: grantN(0), agent, at: NOW }, signer());
    expect(await small.record(call(), signer())).toBe(false);
    expect(dropped).toEqual([{ grant: call().grant, why: 'queue_full' }]);
  });

  it('names a dropped record by its grant, even where the grant has spaces in it', async () => {
    const small = makeSender({ limit: 1 });
    await small.record(call({ grant: 'urn:example:a grant with spaces' }), signer());
    await small.record(call({ grant: grantN(2) }), signer());
    expect(dropped).toEqual([{ grant: 'urn:example:a grant with spaces', why: 'queue_full' }]);
  });

  it('drops the oldest calls before a stop, which the person is never told of otherwise', async () => {
    const small = makeSender({ limit: 3 });
    await small.stopped({ wallet: WALLET, grant: grantN(0), agent, at: NOW }, signer());
    for (let n = 1; n <= 4; n += 1) await small.record(call({ grant: grantN(n) }), signer());
    expect(dropped).toEqual([{ grant: grantN(1), why: 'queue_full' }, { grant: grantN(2), why: 'queue_full' }]);
    expect((await store.due(NOW, 10)).map(({ event }) => event)).toEqual(['stopped', 'call', 'call']);
  });

  it('includes a record submitted between two overlapping flushes', async () => {
    const first = sender.flush();
    const queued = sender.record(call(), signer());
    await Promise.all([first, queued, sender.flush()]);
    expect(wallets.sent).toHaveLength(1);
    expect(await store.next()).toBeUndefined();
  });

  it('joins a second flush to the first, with one request', async () => {
    await sender.record(call(), signer());
    const [one, two] = await Promise.all([sender.flush(), sender.flush()]);
    expect([one, two]).toEqual([undefined, undefined]);
    expect(wallets.sent).toHaveLength(1);
  });

  it('says when the next record is due, and that none is', async () => {
    expect(await sender.flush()).toBeUndefined();
    wallets.add(WALLET, { answer: () => ({ status: 503, headers: { 'retry-after': '120' } }) });
    await sender.record(call(), signer());
    expect(await sender.flush()).toBe(NOW + 120);
  });

  it('sends by itself, with a timer that does not keep a process alive', async () => {
    vi.useFakeTimers({ now: NOW * 1000 });
    try {
      const timers = vi.spyOn(globalThis, 'setTimeout');
      const own = createCallRecordSender({ secret: SECRET, fetchProvider: wallets.provider });
      await own.record(call(), signer());
      const timer = timers.mock.results.at(-1)!.value as { hasRef?: () => boolean };
      expect(timer.hasRef?.()).toBe(false);
      await vi.advanceTimersByTimeAsync(5_000);
      expect(wallets.sent).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('a pass of the sender', () => {
  it('lets a record for a healthy wallet go out soon, though another wallet\'s retry is an hour away', async () => {
    vi.useFakeTimers({ now: NOW * 1000 });
    try {
      wallets.add(WALLET, { answer: () => ({ status: 429, headers: { 'retry-after': '1800' } }) });
      const own = createCallRecordSender({ secret: SECRET, fetchProvider: wallets.provider });
      await own.record(call(), signer());
      await vi.advanceTimersByTimeAsync(1_500);
      expect(wallets.sent.map(({ url }) => url)).toEqual(['https://wallet.example/api/call-records']);
      await own.record(call({ grant: grantN(2), wallet: OTHER_WALLET }), signer());
      await vi.advanceTimersByTimeAsync(5_000);
      expect(wallets.sent.map(({ url }) => url)).toEqual(['https://wallet.example/api/call-records', 'https://other-wallet.example/api/call-records']);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ['a 429', () => ({ status: 429, headers: { 'retry-after': '60' } }) as WalletAnswer, 60],
    ['a 503', () => ({ status: 503 }) as WalletAnswer, 30],
    ['no answer', () => 'hang' as WalletAnswer, 30],
    ['an answer that cannot be read', () => ({ status: 200, body: '<html>' }) as WalletAnswer, 30],
  ])('stops sending to a wallet after %s, and keeps what it did not send for later', async (_what, answer, wait) => {
    wallets.add(WALLET, { answer });
    for (let n = 0; n < 250; n += 1) await sender.record(call({ grant: grantN(n) }), signer());
    const next = await sender.flush();
    expect(wallets.sent).toHaveLength(1);
    expect(next).toBe(NOW + wait);
    expect(await store.due(NOW + wait - 1, 1000)).toEqual([]);
    expect(await store.due(NOW + wait, 1000)).toHaveLength(250);
  });

  it('says when to try again after it failed to read what was due, and goes on at the next pass', async () => {
    let failures = 1;
    const flaky = { ...store, due: (now: number, limit: number) => (failures-- > 0 ? Promise.reject(new Error('disk gone')) : store.due(now, limit)) } as CallRecordStore;
    const own = makeSender({ store: flaky });
    await own.record(call(), signer());
    const next = await own.flush();
    expect(next).toBeGreaterThan(NOW);
    expect(warn).toHaveBeenCalled();
    expect(JSON.stringify(warn.mock.calls)).not.toContain('disk gone');
    expect(await own.flush()).toBeUndefined();
    expect(wallets.sent).toHaveLength(1);
  });

  it('logs what a wallet\'s group failed with, and keeps its records', async () => {
    wallets.add(WALLET, { answer: () => ({ status: 503 }) });
    const broken = { ...store, later: async () => { throw new Error('store refused'); } } as CallRecordStore;
    const own = makeSender({ store: broken });
    await own.record(call(), signer());
    await expect(own.flush()).resolves.toBeDefined();
    expect(warn).toHaveBeenCalled();
    expect(JSON.stringify(warn.mock.calls)).not.toContain('store refused');
  });
});

describe('a stop the sender could not keep', () => {
  it('is told again by the next call, and once kept is not told again', async () => {
    let failures = 1;
    const flaky = { ...store, put: (rows: Parameters<CallRecordStore['put']>[0], max: number) => (failures-- > 0 ? Promise.reject(new Error('disk full')) : store.put(rows, max)) } as CallRecordStore;
    const own = makeSender({ store: flaky });
    const stop = { wallet: WALLET, grant: call().grant, agent, at: NOW };
    expect(await own.stopped(stop, signer())).toBe(false);
    expect(await own.stopped(stop, signer())).toBe(true);
    expect(await own.stopped(stop, signer())).toBe(true);
    expect(await store.due(NOW, 10)).toHaveLength(1);
  });
});
