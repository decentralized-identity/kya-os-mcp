/**
 * The store of call records a sender keeps until a wallet answers: the port a runtime gives its own
 * storage to, and the default that keeps rows in memory (REFERENCE-IMPLEMENTATION.md, "A call record a
 * server signs").
 */
import { describe, expect, it } from 'vitest';
import { createMemoryCallRecordStore, type CallRecordRow } from '../index.js';

const row = (n: number, changed: Partial<CallRecordRow> = {}): CallRecordRow => ({
  key: `grant-${n}\u0000jti-${n}`, iss: 'did:web:shop.example', wallet: 'did:web:wallet.example', jws: `jws-${n}`, iat: 1000 + n, tries: 0, nextTry: 0, ...changed,
});

describe('createMemoryCallRecordStore', () => {
  it('holds rows, and a row put again changes nothing', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2)], 10);
    await store.put([row(1, { jws: 'other' })], 10);
    expect((await store.due(5000, 10)).map(({ jws }) => jws)).toEqual(['jws-1', 'jws-2']);
  });

  it('drops the oldest over the limit, and gives back what it dropped', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2)], 3);
    const dropped = await store.put([row(3), row(4)], 3);
    expect(dropped.map(({ jws }) => jws)).toEqual(['jws-1']);
    expect((await store.due(5000, 10)).map(({ jws }) => jws)).toEqual(['jws-2', 'jws-3', 'jws-4']);
  });

  it('gives the rows due now, oldest first, at most the limit asked', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1, { nextTry: 50 }), row(2), row(3, { nextTry: 10 })], 10);
    expect((await store.due(20, 10)).map(({ jws }) => jws)).toEqual(['jws-2', 'jws-3']);
    expect((await store.due(100, 2)).map(({ jws }) => jws)).toEqual(['jws-1', 'jws-2']);
  });

  it('ends a row done, and puts one later with one more try', async () => {
    const store = createMemoryCallRecordStore();
    await store.put([row(1), row(2)], 10);
    await store.done([row(1).key]);
    await store.later([row(2).key], 900);
    expect(await store.due(500, 10)).toEqual([]);
    expect(await store.due(900, 10)).toMatchObject([{ jws: 'jws-2', tries: 1, nextTry: 900 }]);
  });

  it('says when the next row is due, or that none is', async () => {
    const store = createMemoryCallRecordStore();
    expect(await store.next()).toBeUndefined();
    await store.put([row(1, { nextTry: 70 }), row(2, { nextTry: 30 })], 10);
    expect(await store.next()).toBe(30);
    await store.done([row(2).key]);
    expect(await store.next()).toBe(70);
  });

  it('answers for a key it does not hold', async () => {
    const store = createMemoryCallRecordStore();
    await expect(store.done(['nothing'])).resolves.toBeUndefined();
    await expect(store.later(['nothing'], 5)).resolves.toBeUndefined();
  });
});
