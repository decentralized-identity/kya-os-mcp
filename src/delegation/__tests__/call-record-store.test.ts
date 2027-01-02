/**
 * The store of call records a sender keeps until a wallet answers: the port a runtime gives its own
 * storage to, and the default that keeps rows in memory (REFERENCE-IMPLEMENTATION.md, "A call record a
 * server signs").
 */
import { describe, expect, it } from 'vitest';
import { callRecordRow, createMemoryCallRecordStore, signCallRecord, type CallRecordRow } from '../index.js';
import { dueAt } from './helpers/call-record-due.js';
import { serverAt, NOW, SHOP, WALLET, anAgent } from './helpers/grant-requests.js';

const row = (n: number, changed: Partial<CallRecordRow> = {}): CallRecordRow => ({
  key: `jti-${n} grant-${n}`, event: 'call', iss: 'did:web:shop.example', wallet: 'did:web:wallet.example', jws: `jws-${n}`, iat: 1000 + n, tries: 0, nextTry: 0, ...changed,
});

describe('createMemoryCallRecordStore', () => {
  it('holds rows, and a row put again changes nothing', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2)], 10);
    await store.put([row(1, { jws: 'other' })], 10);
    expect((await dueAt(store, 5000)).map(({ jws }) => jws)).toEqual(['jws-1', 'jws-2']);
  });

  it('drops the oldest over the limit, and gives back what it dropped', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2)], 3);
    const dropped = await store.put([row(3), row(4)], 3);
    expect(dropped.map(({ jws }) => jws)).toEqual(['jws-1']);
    expect((await dueAt(store, 5000)).map(({ jws }) => jws)).toEqual(['jws-2', 'jws-3', 'jws-4']);
  });

  it('gives the rows of a queue due now, its stops first and then the oldest, at most the limit asked', async () => {
    const store = createMemoryCallRecordStore();
    const queue = { iss: row(1).iss, wallet: row(1).wallet };
    const due = async (now: number, limit: number) => (await store.due(queue, now, limit)).map(({ jws }) => jws);
    await store.put([row(1, { nextTry: 50 }), row(2), row(3, { nextTry: 10 }), row(4, { event: 'stopped' }), row(5, { wallet: 'other' }), row(6, { iss: 'other' })], 10);
    expect(await due(20, 10)).toEqual(['jws-4', 'jws-2', 'jws-3']);
    expect(await due(100, 3)).toEqual(['jws-4', 'jws-1', 'jws-2']);
    expect(await store.due({ iss: 'nobody', wallet: queue.wallet }, 100, 10)).toEqual([]);
  });

  it('names each server and wallet with a row due once, and none of a wallet that is deferred', async () => {
    const store = createMemoryCallRecordStore();
    const [shop, wallet] = [row(1).iss, row(1).wallet];
    await store.put([row(1), row(2), row(3, { wallet: 'other' }), row(4, { iss: 'did:web:second.example' }), row(5, { iss: 'did:web:later.example', nextTry: 900 })], 10);
    expect(await store.queues(20)).toEqual([{ iss: shop, wallet }, { iss: shop, wallet: 'other' }, { iss: 'did:web:second.example', wallet }]);
    await store.defer(wallet, 100);
    expect(await store.queues(20)).toEqual([{ iss: shop, wallet: 'other' }]);
    expect(await store.queues(900)).toHaveLength(4);
  });

  it('names the queue whose row has been due longest first', async () => {
    const store = createMemoryCallRecordStore();
    const at = (n: number, nextTry: number) => row(n, { iss: `did:web:shop-${n}.example`, nextTry });
    await store.put([at(3, 20), at(1, 15), at(2, 10), { ...at(4, 40), iss: 'did:web:shop-1.example' }], 10);
    const order = async () => (await store.queues(100)).map(({ iss }) => iss.slice('did:web:shop-'.length)[0]);
    expect(await order()).toEqual(['2', '1', '3']);
    await store.later([{ key: at(2, 10).key, nextTry: 90 }]);
    expect(await order()).toEqual(['1', '3', '2']);
  });

  it('ends a row done, and puts one later with one more try', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2)], 10);
    await store.done([row(1).key]);
    await store.later([{ key: row(2).key, nextTry: 900 }]);
    expect(await dueAt(store, 500)).toEqual([]);
    expect(await dueAt(store, 900)).toMatchObject([{ jws: 'jws-2', tries: 1, nextTry: 900 }]);
  });

  it('drops the oldest calls first, and a stop only when no call is left', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2, { event: 'stopped' }), row(3)], 3);
    const dropped = await store.put([row(4)], 3);
    expect(dropped.map(({ jws }) => jws)).toEqual(['jws-1']);
    expect((await dueAt(store, 5000)).map(({ jws }) => jws)).toEqual(['jws-2', 'jws-3', 'jws-4']);
    expect((await store.put([row(5), row(6)], 3)).map(({ jws }) => jws)).toEqual(['jws-3', 'jws-4']);
    expect((await dueAt(store, 5000)).map(({ jws }) => jws)).toEqual(['jws-2', 'jws-5', 'jws-6']);
  });

  it('applies its limit to each server: one busy server fills its own share, and another\'s stop survives', async () => {
    const store = createMemoryCallRecordStore();
    const busy = (n: number, changed: Partial<CallRecordRow> = {}) => row(n, { iss: 'did:web:busy.example', ...changed });
    const quiet = (n: number, changed: Partial<CallRecordRow> = {}) => row(n, { iss: 'did:web:quiet.example', ...changed });
    await store.put([quiet(100, { event: 'stopped' }), quiet(101)], 3);
    const dropped = await store.put(Array.from({ length: 10 }, (_, n) => busy(n)), 3);
    expect(dropped.map(({ iss }) => iss)).toEqual(Array(7).fill('did:web:busy.example'));
    expect((await dueAt(store, 5000)).map(({ jws }) => jws).filter((jws) => ['jws-100', 'jws-101'].includes(jws))).toEqual(['jws-100', 'jws-101']);
    expect((await dueAt(store, 5000)).filter(({ iss }) => iss === 'did:web:busy.example')).toHaveLength(3);
  });

  it('keeps a stop of the busy server too, until no call of its own is left', async () => {
    const store = createMemoryCallRecordStore();
    const busy = (n: number, changed: Partial<CallRecordRow> = {}) => row(n, { iss: 'did:web:busy.example', ...changed });
    await store.put([busy(1, { event: 'stopped' }), ...Array.from({ length: 5 }, (_, n) => busy(10 + n))], 3);
    expect((await dueAt(store, 5000)).map(({ event }) => event).sort()).toEqual(['call', 'call', 'stopped']);
  });

  it('drops the oldest stop when only stops are held', async () => {
    const store = createMemoryCallRecordStore();
    const stop = (n: number) => row(n, { event: 'stopped' });
    await store.put([stop(1), stop(2)], 2);
    expect((await store.put([stop(3)], 2)).map(({ jws }) => jws)).toEqual(['jws-1']);
  });

  it('says when the next row is due, or that none is', async () => {
    const store = createMemoryCallRecordStore();
    expect(await store.next()).toBeUndefined();
    await store.put([row(1, { nextTry: 70 }), row(2, { nextTry: 30 })], 10);
    expect(await store.next()).toBe(30);
    await store.done([row(2).key]);
    expect(await store.next()).toBe(70);
  });

  it('applies a wallet deadline to both held and new rows, preserving any later deadlines', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2, { nextTry: 1000 })], 10);
    await store.defer(row(1).wallet, 100);
    await store.defer(row(1).wallet, 80);
    await store.put([row(3), row(4, { wallet: 'other' })], 10);
    expect(await dueAt(store, 99)).toEqual([row(4, { wallet: 'other' })]);
    await store.done([row(4).key]);
    expect(await store.next()).toBe(100);
    expect((await dueAt(store, 100)).map(({ tries }) => tries)).toEqual([0, 0]);
    await store.done([row(1).key, row(3).key]);
    expect(await store.next()).toBe(1000);
  });

  it('answers for a key it does not hold', async () => {
    const store = createMemoryCallRecordStore();
    await expect(store.done(['nothing'])).resolves.toBeUndefined();
    await expect(store.later([{ key: 'nothing', nextTry: 5 }])).resolves.toBeUndefined();
  });
});

describe('callRecordRow', () => {
  it('makes the row of a signed record: its key, server, wallet, time and event', async () => {
    const { key } = await serverAt();
    const agent = await anAgent();
    const signer = { did: SHOP, kid: key.kid, privateKey: key.privateKey };
    const secret = new Uint8Array(32).fill(7);
    const grant = 'urn:uuid:3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d';
    const call = await signCallRecord({ wallet: WALLET, grant, agent, scopes: ['notes:read'], outcome: 'allowed', arguments: new TextEncoder().encode('{}'), at: NOW }, signer, secret);
    const stop = await signCallRecord({ wallet: WALLET, grant, agent, at: NOW }, signer, secret);
    expect(callRecordRow(call, 99)).toMatchObject({ iss: SHOP, wallet: WALLET, iat: NOW, event: 'call', tries: 0, nextTry: 99, jws: call });
    expect(JSON.parse(callRecordRow(call, 99).key)).toEqual([SHOP, WALLET, 'call', expect.stringMatching(/^[A-Za-z0-9_-]{24}$/), grant]);
    expect(callRecordRow(call, 99).key).not.toContain('\u0000');
    expect(callRecordRow(stop, 99)).toMatchObject({ event: 'stopped' });
  });

  it('throws a TypeError for text that is no record', () => {
    expect(() => callRecordRow('a.b.c', 0)).toThrow(TypeError);
  });
});
