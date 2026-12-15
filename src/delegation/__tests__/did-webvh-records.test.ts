/**
 * A did:webvh version store over an operator's storage, given as a read and a compare-and-set of
 * one record for each DID (SPEC-ENTITY-CARD.md §5.5).
 */

import { beforeAll, describe, expect, it, vi } from 'vitest';
import type { DIDLogEntry } from 'didwebvh-ts';
import type { FetchProvider } from '../../providers/base.js';
import { createWebvhVersionStore, WEBVH_RECORD_ATTEMPTS, type WebvhVersionRecords } from '../did-webvh-records.js';
import { DidWebvhResolver } from '../did-webvh-resolver.js';
import { evaluateWebvhVersionStoreContract } from '../testing/index.js';
import { MemoryWebvhRecords, SparingWebvhRecords } from './helpers/webvh-records.js';
import {
  createWebvhLog,
  deactivateWebvhLog,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhLogUrl,
  type WebvhLog,
} from './helpers/webvh-logs.js';

const DID = 'did:webvh:QmScid:agent.example.com';
const log = (versionIds: string[], deactivated = false) => ({ versionIds, deactivated });
const storageDown = () => new Error('the storage is down');

describe('createWebvhVersionStore', () => {
  it('passes the version store contract over records whose compare-and-set is one step', async () => {
    const records = new MemoryWebvhRecords();
    const failing: WebvhVersionRecords = {
      read: async () => {
        throw storageDown();
      },
      compareAndSet: async () => {
        throw storageDown();
      },
    };
    const report = await evaluateWebvhVersionStoreContract(() => createWebvhVersionStore(records), {
      createFailingStore: () => createWebvhVersionStore(failing),
    });
    expect(report.checks.filter((item) => !item.passed || item.skipped !== undefined)).toEqual([]);
    expect(report.passed).toBe(true);
  });

  describe('the time of a status list', () => {
    const KEY = 'statuslist:did%3Aweb%3Aissuer.example:https%3A%2F%2Fissuer.example%2Fstatus%2F1';
    const TIME = Date.UTC(2026, 11, 1, 12, 0, 0);

    it('is kept as a record any store of versions can hold: a number of 1, so a column of 32-bit integers keeps it, and the time as text', async () => {
      const records = new MemoryWebvhRecords();
      const store = createWebvhVersionStore(records);
      expect(await store.admitStatusList!(KEY, TIME)).toBeUndefined();
      expect(records.kept.get(KEY)).toEqual({ number: 1, versionId: String(TIME), deactivated: false });
      expect(records.kept.get(KEY)!.number).toBeLessThanOrEqual(2 ** 31 - 1);
      expect(await store.admitStatusList!(KEY, TIME - 1)).toMatch(/older than one this verifier has seen/);
      expect(records.kept.get(KEY)!.versionId).toBe(String(TIME));
    });

    it('holds a time to the record another verifier kept between its read and its compare-and-set', async () => {
      const records = new MemoryWebvhRecords();
      records.kept.set(KEY, { number: 1, versionId: String(TIME), deactivated: false });
      vi.spyOn(records, 'compareAndSet').mockImplementationOnce(async (key, expected, next) => {
        records.kept.set(key, { number: 1, versionId: String(TIME + 60_000), deactivated: false });
        return MemoryWebvhRecords.prototype.compareAndSet.call(records, key, expected, next);
      });
      expect(await createWebvhVersionStore(records).admitStatusList!(KEY, TIME + 1000)).toMatch(/older than one this verifier has seen/);
      expect(records.kept.get(KEY)!.versionId).toBe(String(TIME + 60_000));
    });

    it('fails, rather than take a list, when the record kept is no time', async () => {
      const records = new MemoryWebvhRecords();
      records.kept.set(KEY, { number: 1, versionId: '1-a', deactivated: false });
      await expect(createWebvhVersionStore(records).admitStatusList!(KEY, TIME)).rejects.toThrow(/not a time in milliseconds/);
    });
  });

  it('holds a log to the record another verifier kept between its read and its compare-and-set', async () => {
    const records = new MemoryWebvhRecords();
    records.kept.set(DID, { number: 1, versionId: '1-a', deactivated: false });
    vi.spyOn(records, 'compareAndSet').mockImplementationOnce(async (did, expected, next) => {
      records.kept.set(did, { number: 2, versionId: '2-b', deactivated: false });
      return MemoryWebvhRecords.prototype.compareAndSet.call(records, did, expected, next);
    });
    expect(await createWebvhVersionStore(records).admit(DID, log(['1-a', '2-a']))).toMatch(/holds another entry at version 2/);
    expect(records.kept.get(DID)).toEqual({ number: 2, versionId: '2-b', deactivated: false });
  });

  it('fails, so the DID is refused as unavailable, rather than take an older log a read behind the record would take', async () => {
    const records = new MemoryWebvhRecords();
    records.kept.set(DID, { number: 2, versionId: '2-a', deactivated: false });
    const behind = { number: 1, versionId: '1-a', deactivated: false };
    const read = vi.spyOn(records, 'read').mockResolvedValue(behind);
    await expect(createWebvhVersionStore(records).admit(DID, log(['1-a']))).rejects.toThrow(/read answers from a replica or a cache behind the record/);
    expect(read).toHaveBeenCalledTimes(WEBVH_RECORD_ATTEMPTS);
    expect(records.kept.get(DID)).toEqual({ number: 2, versionId: '2-a', deactivated: false });
  });

  it('passes the version store contract over records that write nothing when the record kept is the version to keep', async () => {
    const records = new SparingWebvhRecords();
    const report = await evaluateWebvhVersionStoreContract(() => createWebvhVersionStore(records));
    expect(report.checks.filter((item) => !item.passed)).toEqual([]);
  });

  it('has such records compare each log that ends at the record kept, and write the record once', async () => {
    const records = new SparingWebvhRecords();
    const compareAndSet = vi.spyOn(records, 'compareAndSet');
    const store = createWebvhVersionStore(records);
    for (let admitted = 0; admitted < 3; admitted++) expect(await store.admit(DID, log(['1-a', '2-a']))).toBeUndefined();
    expect(compareAndSet).toHaveBeenCalledTimes(3);
    expect(records.writes).toBe(1);
    // A deactivation of that version differs from the record kept, and is written.
    expect(await store.admit(DID, log(['1-a', '2-a'], true))).toBeUndefined();
    expect(records.writes).toBe(2);
    expect(records.kept.get(DID)).toEqual({ number: 2, versionId: '2-a', deactivated: true });
  });

  it('fails over such records too, rather than take the older log a read behind the record would take', async () => {
    const records = new SparingWebvhRecords();
    records.kept.set(DID, { number: 2, versionId: '2-a', deactivated: false });
    vi.spyOn(records, 'read').mockResolvedValue({ number: 1, versionId: '1-a', deactivated: false });
    await expect(createWebvhVersionStore(records).admit(DID, log(['1-a']))).rejects.toThrow(/read answers from a replica or a cache behind the record/);
    expect(records.writes).toBe(0);
    expect(records.kept.get(DID)).toEqual({ number: 2, versionId: '2-a', deactivated: false });
  });

  it('keeps a deactivation of the entry its record holds without one', async () => {
    const records = new MemoryWebvhRecords();
    const store = createWebvhVersionStore(records);
    expect(await store.admit(DID, log(['1-a', '2-a']))).toBeUndefined();
    expect(await store.admit(DID, log(['1-a', '2-a'], true))).toBeUndefined();
    expect(await store.lastSeen(DID)).toEqual({ number: 2, versionId: '2-a', deactivated: true });
  });

  it('takes a log its records kept though compareAndSet answered other than true, by reading the record again', async () => {
    const records = new MemoryWebvhRecords();
    vi.spyOn(records, 'compareAndSet').mockImplementationOnce(async (did, expected, next) => {
      await MemoryWebvhRecords.prototype.compareAndSet.call(records, did, expected, next);
      return 1 as unknown as boolean;
    });
    expect(await createWebvhVersionStore(records).admit(DID, log(['1-a']))).toBeUndefined();
    expect(records.reads).toBe(2);
    expect(records.kept.get(DID)).toEqual({ number: 1, versionId: '1-a', deactivated: false });
  });

  it(`fails, having kept nothing, after ${WEBVH_RECORD_ATTEMPTS} compare-and-sets that each answer that the record changed`, async () => {
    const records = new MemoryWebvhRecords();
    const compareAndSet = vi.spyOn(records, 'compareAndSet').mockResolvedValue(false);
    await expect(createWebvhVersionStore(records).admit(DID, log(['1-a']))).rejects.toThrow(
      `compareAndSet answered each of the ${WEBVH_RECORD_ATTEMPTS} times that the record kept was not the one read`,
    );
    expect(compareAndSet).toHaveBeenCalledTimes(WEBVH_RECORD_ATTEMPTS);
    expect(records.kept.size).toBe(0);
  });

  it('asks its records nothing more once the call it serves is aborted', async () => {
    const records = new MemoryWebvhRecords();
    const controller = new AbortController();
    const compareAndSet = vi.spyOn(records, 'compareAndSet').mockImplementation(async () => {
      controller.abort();
      return false;
    });
    await expect(createWebvhVersionStore(records).admit(DID, log(['1-a']), { signal: controller.signal })).rejects.toMatchObject({ name: 'AbortError' });
    expect(compareAndSet).toHaveBeenCalledTimes(1);
  });

  it('passes its records the signal of each call, and not whether the DID is pinned', async () => {
    const records = new MemoryWebvhRecords();
    const read = vi.spyOn(records, 'read');
    const compareAndSet = vi.spyOn(records, 'compareAndSet');
    const { signal } = new AbortController();
    const store = createWebvhVersionStore(records);
    await store.admit(DID, log(['1-a']), { pinned: true, signal });
    await store.lastSeen(DID, { signal });
    await store.lastSeen(DID);
    expect(read.mock.calls).toEqual([[DID, { signal }], [DID, { signal }], [DID, {}]]);
    expect(read.mock.calls[0]![1]!.signal).toBe(signal);
    expect(compareAndSet.mock.calls).toEqual([[DID, undefined, { number: 1, versionId: '1-a', deactivated: false }, { signal }]]);
  });

  it('reads a null record as none', async () => {
    const records: WebvhVersionRecords = { read: vi.fn(async () => null), compareAndSet: vi.fn(async () => true) };
    const store = createWebvhVersionStore(records);
    expect(await store.lastSeen(DID)).toBeUndefined();
    expect(await store.admit(DID, log(['1-a']))).toBeUndefined();
    expect(records.compareAndSet).toHaveBeenCalledWith(DID, undefined, { number: 1, versionId: '1-a', deactivated: false }, {});
  });

  it('answers the record it reads without the record\'s other fields', async () => {
    const store = createWebvhVersionStore({
      read: async () => ({ number: 1, versionId: '1-a', deactivated: false, did: DID, updatedAt: '2026-12-08T00:00:00Z' }) as never,
      compareAndSet: async () => true,
    });
    expect(await store.lastSeen(DID)).toStrictEqual({ number: 1, versionId: '1-a', deactivated: false });
  });

  it.each([
    [{ number: '2', versionId: '2-a', deactivated: false }, 'whose number is a value "2", not a whole number of 1 or more'],
    [{ number: 0, versionId: '0-a', deactivated: false }, 'whose number is 0, not a whole number of 1 or more'],
    [{ number: 1.5, versionId: '1-a', deactivated: false }, 'whose number is 1.5, not a whole number of 1 or more'],
    [{ number: 2, versionId: '', deactivated: false }, 'whose versionId is a value "", not a string that is not empty'],
    [{ number: 2, versionId: 2, deactivated: false }, 'whose versionId is 2, not a string that is not empty'],
    [{ number: 2, versionId: '2-a', deactivated: 'false' }, 'whose deactivated is a value "false", not a boolean'],
    [{ number: 2, versionId: '2-a' }, 'whose deactivated is a value of type undefined, not a boolean'],
    ['2-a', `answered a value "2-a" for ${DID}, not a record`],
  ])('fails, so the DID is refused as unavailable, on reading %j', async (record, message) => {
    const records: WebvhVersionRecords = { read: async () => record as never, compareAndSet: vi.fn(async () => true) };
    const store = createWebvhVersionStore(records);
    await expect(store.lastSeen(DID)).rejects.toThrow(message);
    await expect(store.admit(DID, log(['1-a', '2-a']))).rejects.toThrow(TypeError);
    expect(records.compareAndSet).not.toHaveBeenCalled();
  });

  it('fails as its records fail, a read that throws at once included', async () => {
    const down = storageDown();
    const unreadable = createWebvhVersionStore({
      read: () => {
        throw down;
      },
      compareAndSet: async () => true,
    });
    await expect(unreadable.lastSeen(DID)).rejects.toBe(down);
    await expect(unreadable.admit(DID, log(['1-a']))).rejects.toBe(down);
    const unwritable = createWebvhVersionStore({
      read: async () => undefined,
      compareAndSet: async () => {
        throw down;
      },
    });
    await expect(unwritable.admit(DID, log(['1-a']))).rejects.toBe(down);
  });
});

describe('verifiers of a deployment that share one store over records', () => {
  const updateKey = webvhKey('records-update');
  const firstDocumentKey = webvhKey('records-document-1');
  const secondDocumentKey = webvhKey('records-document-2');
  let rotated: WebvhLog;
  let deactivated: WebvhLog;

  beforeAll(async () => {
    const created = await createWebvhLog({
      location: { host: 'records.example.com' },
      updateKey,
      documentKey: firstDocumentKey,
      created: '2026-01-01T00:00:00Z',
    });
    rotated = await updateWebvhLog(created, { signer: updateKey, updated: '2026-02-01T00:00:00Z', documentKey: secondDocumentKey });
    deactivated = await deactivateWebvhLog(rotated, updateKey, '2026-03-01T00:00:00Z');
  });

  /** A provider serving `entries` as the log of `did`, and nothing else. */
  function serving(did: string, entries: readonly DIDLogEntry[]): FetchProvider {
    return {
      fetch: vi.fn(async (url: string) =>
        url === webvhLogUrl(did) ? new Response(webvhLogText(entries), { status: 200 }) : new Response('not found', { status: 404 }),
      ),
    } as unknown as FetchProvider;
  }

  /** A resolver as a process of the deployment, or the same process restarted, makes it: with a store of its own over `records`. */
  function process(records: MemoryWebvhRecords, did: string, entries: readonly DIDLogEntry[]): DidWebvhResolver {
    return new DidWebvhResolver(serving(did, entries), { cacheTtl: 0, versionsSeen: createWebvhVersionStore(records) });
  }

  it('refuses in another process, and after a restart, a log older than one a process has seen', async () => {
    const records = new MemoryWebvhRecords();
    expect(await process(records, rotated.did, rotated.log).resolve(rotated.did)).not.toBeNull();
    const other = process(records, rotated.did, rotated.log.slice(0, 1));
    expect(await other.resolve(rotated.did)).toBeNull();
    expect(other.lastFailure(rotated.did)?.detail).toMatch(/ends at version 1, before version 2, which this verifier has seen/);
    const restarted = process(records, rotated.did, rotated.log.slice(0, 1));
    expect(await restarted.resolve(rotated.did)).toBeNull();
    expect(restarted.lastFailure(rotated.did)?.detail).toMatch(/ends at version 1, before version 2/);
  });

  it('keeps a deactivation one process has seen from being rolled back in another', async () => {
    const records = new MemoryWebvhRecords();
    const first = process(records, deactivated.did, deactivated.log);
    expect(await first.resolve(deactivated.did)).toBeNull();
    expect(first.lastFailure(deactivated.did)?.detail).toMatch(/deactivated/);
    expect(records.kept.get(deactivated.did)).toMatchObject({ number: 3, deactivated: true });
    const other = process(records, deactivated.did, rotated.log);
    expect(await other.resolve(deactivated.did)).toBeNull();
    expect(other.lastFailure(deactivated.did)?.detail).toMatch(/ends at version 2, before version 3/);
  });
});
