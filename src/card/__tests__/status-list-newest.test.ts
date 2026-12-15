/**
 * A reader that verifies a status list's proof also keeps the newest time of each list it accepts, and refuses an older list
 * (`utils/statuslist-newest.ts`): an earlier version of a list, signed before a credential was revoked, still verifies, and without
 * this it could be served in place of the current one for the rest of its window.
 *
 * But a cache or a replica that is behind serves the older list for a minute after each new one, and that must refuse no good
 * credential, so the newest list is held for its own window and answers while it runs. After a restart nothing is held, and a store
 * over shared storage refuses the older list as older than the time it kept; a store in memory has forgotten it, and takes it.
 */

import { beforeAll, describe, expect, it, vi } from 'vitest';
import { createRevocationChecker, createStatusListProofVerifier, isTransientRefusal, type BitstringRevocationChecker, type RevocationStatusEntry, type SafeFetch } from '../index.js';
import { WebvhVersionsSeen, createWebvhVersionStore, type WebvhVersionStore } from '../../delegation/index.js';
import { DidWebvhResolver } from '../../delegation/did-webvh-resolver.js';
import { documentsOf, signedStatusList, webParty, type WebParty } from '../../__tests__/utils/adopter-issuers.js';
import { MemoryWebvhRecords } from '../../delegation/__tests__/helpers/webvh-records.js';
import { createWebvhLog, updateWebvhLog, webvhKey, webvhLogText, webvhLogUrl, type WebvhLog } from '../../delegation/__tests__/helpers/webvh-logs.js';
import { logger } from '../../logging/index.js';

const SET = 7;
const CLEAR = 3;
const T0 = Date.UTC(2026, 11, 1, 12, 0, 0);
const minute = (n: number): number => T0 + n * 60_000;
const iso = (ms: number): string => new Date(ms).toISOString().replace('.000Z', 'Z');

let issuer: WebParty;
let other: WebParty;
let urls = 0;
beforeAll(async () => {
  [issuer, other] = await Promise.all([webParty('did:web:issuer.example'), webParty('did:web:other.example')]);
});

/** A list of its own URL for each case, so that the process's shared store keeps no time from another case. */
const newUrl = (): string => `https://issuer.example/status/${(urls += 1)}-${Math.random().toString(36).slice(2)}`;

/** The list at `url` signed for the window that starts at minute `n` and runs 5 minutes, with `revoked` set. */
const listAt = (url: string, n: number, revoked: readonly number[] = [], signer: WebParty = issuer): Promise<Record<string, unknown>> =>
  signedStatusList(signer, url, revoked, { validFrom: iso(minute(n)), validUntil: iso(minute(n) + 300_000) });

const entryAt = (url: string, index: number): RevocationStatusEntry =>
  ({ id: `${url}#${index}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(index), statusListCredential: url }) as RevocationStatusEntry;

/** What the verifier reads: the list it is served now, which a case changes, and the clock. */
function network(first: Record<string, unknown>) {
  const state = { served: first, now: minute(1), fetches: 0 };
  const fetch: SafeFetch = async () => {
    state.fetches += 1;
    return { ok: true, status: 200, json: async () => state.served };
  };
  return { state, fetch };
}

function checkerOf(net: ReturnType<typeof network>, versionsSeen?: WebvhVersionStore, signer: WebParty = issuer): BitstringRevocationChecker {
  return createRevocationChecker({
    fetch: net.fetch,
    verifyStatusList: createStatusListProofVerifier({ didResolver: documentsOf(issuer, other) }),
    now: () => net.state.now,
    ...(versionsSeen === undefined ? {} : { versionsSeen }),
  });
}
const context = (party: WebParty = issuer) => ({ credentialIssuer: party.did });

describe('an older list after a newer one, in one process', () => {
  it('is answered from the newer list, so a credential revoked in the newer one is still refused and a good one is not', async () => {
    const url = newUrl();
    const net = network(await listAt(url, 1, [SET]));
    const check = checkerOf(net, new WebvhVersionsSeen());
    expect(await check(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'delegation_revoked' });
    net.state.served = await listAt(url, 0, []);
    // The older copy has SET clear; the newer one is the answer.
    expect(await check(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'delegation_revoked' });
    expect(await check(entryAt(url, CLEAR), context())).toEqual({ revoked: false, fresh: true });
  });

  it('refuses no good credential while two caches alternate the old and the new list for a minute, and every revoked one stays refused', async () => {
    const url = newUrl();
    const older = await listAt(url, 0, []);
    const newer = await listAt(url, 1, [SET]);
    const net = network(newer);
    const check = checkerOf(net, new WebvhVersionsSeen());
    expect(await check(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'delegation_revoked' });
    const answers: Array<[boolean, string | undefined]> = [];
    for (let second = 0; second < 60; second += 2) {
      net.state.now = minute(1) + second * 1000;
      net.state.served = second % 4 === 0 ? older : newer;
      const good = await check(entryAt(url, CLEAR), context());
      const bad = await check(entryAt(url, SET), context());
      answers.push([good.revoked, good.code], [bad.revoked, bad.code]);
    }
    expect(new Set(answers.map(([revoked, code]) => `${revoked}/${code}`))).toEqual(new Set(['false/undefined', 'true/delegation_revoked']));
    expect(answers.filter(([revoked, code]) => !revoked && code !== undefined)).toEqual([]);
  });

  it('answers from the newer list only while its window runs: once it has ended, no list is read', async () => {
    const url = newUrl();
    const net = network(await listAt(url, 1, [SET]));
    const check = checkerOf(net, new WebvhVersionsSeen());
    await check(entryAt(url, CLEAR), context());
    net.state.served = await listAt(url, 0, []);
    net.state.now = minute(1) + 300_000 + 120_001;
    expect(await check(entryAt(url, CLEAR), context())).toMatchObject({ revoked: true, code: 'status_unavailable' });
  });

  it('takes a list with the same time again, and a newer one in place of the older, then answers from it', async () => {
    const url = newUrl();
    const net = network(await listAt(url, 1, []));
    const check = checkerOf(net, new WebvhVersionsSeen());
    expect(await check(entryAt(url, CLEAR), context())).toEqual({ revoked: false, fresh: true });
    expect(await check(entryAt(url, CLEAR), context())).toEqual({ revoked: false, fresh: true });
    net.state.served = await listAt(url, 2, [SET]);
    net.state.now = minute(2);
    expect(await check(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
    net.state.served = await listAt(url, 1, []);
    expect(await check(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
  });
});

describe('a revocation inside one signing window', () => {
  it('is not lost to an older list: the latest list of the same time replaces the one held, so the older one is answered from it', async () => {
    const url = newUrl();
    const clear = await listAt(url, 1, []);
    const revoked = await listAt(url, 1, [SET]);
    const net = network(clear);
    const check = checkerOf(net, new WebvhVersionsSeen());
    expect(await check(entryAt(url, SET), context())).toEqual({ revoked: false, fresh: true });
    net.state.served = revoked;
    expect(await check(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'delegation_revoked' });
    // The older list arrives next, from a cache that is behind: the revocation already seen stands.
    net.state.served = await listAt(url, 0, []);
    expect(await check(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'delegation_revoked' });
  });
});

describe('a store that never answers', () => {
  const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

  it('is refused in time, and its call is told to stop', async () => {
    const url = newUrl();
    const signals: Array<AbortSignal | undefined> = [];
    const store: WebvhVersionStore = {
      admit: () => undefined,
      lastSeen: () => undefined,
      admitStatusList: (_key, _time, options) => {
        signals.push(options?.signal);
        return new Promise<string | undefined>(() => undefined);
      },
    };
    const net = network(await listAt(url, 1, [SET]));
    const check = createRevocationChecker({
      fetch: net.fetch,
      verifyStatusList: createStatusListProofVerifier({ didResolver: documentsOf(issuer, other) }),
      now: () => net.state.now,
      versionsSeen: store,
      dependencyTimeoutMs: 100,
    });
    const started = Date.now();
    const status = await check(entryAt(url, CLEAR), context());
    expect(Date.now() - started).toBeLessThan(2000);
    expect(status).toMatchObject({ revoked: true, fresh: false });
    expect(['deadline_exceeded', 'status_unavailable']).toContain(status.code);
    await sleep(200);
    expect(signals).toHaveLength(1);
    expect(signals[0]?.aborted).toBe(true);
  });

  it('warns for each check it fails, in the words the DID store uses, and gives no word of the store to the presenter', async () => {
    const url = newUrl();
    const store: WebvhVersionStore = {
      admit: () => undefined,
      lastSeen: () => undefined,
      admitStatusList: async () => {
        throw new Error('the storage password is hunter2');
      },
    };
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const check = checkerOf(network(await listAt(url, 1, [SET])), store);
    const reasons: string[] = [];
    for (let i = 0; i < 3; i++) reasons.push((await check(entryAt(url, CLEAR), context())).reason ?? '');
    expect(warn.mock.calls.map((call) => String(call[0])).filter((line) => /versions seen failed/.test(line))).toHaveLength(3);
    expect(reasons.join(' ')).not.toMatch(/hunter2/);
    warn.mockRestore();
  });
});

describe('what the store is asked', () => {
  it('is asked once for a list that arrives again as the very one held, however many checks read it', async () => {
    const url = newUrl();
    const calls: string[] = [];
    const store: WebvhVersionStore = {
      admit: () => undefined,
      lastSeen: () => undefined,
      admitStatusList: (key, time) => (calls.push(`${key}@${time}`), undefined),
    };
    // A reader that keeps the list it fetched hands back the same object each time.
    const net = network(await listAt(url, 1, [SET]));
    const check = checkerOf(net, store);
    for (let i = 0; i < 100; i++) {
      expect(await check(entryAt(url, i % 2 === 0 ? SET : CLEAR), context())).toMatchObject({ revoked: i % 2 === 0 });
    }
    expect(calls).toHaveLength(1);
  });

  it('is asked once more for a list that is another, though it has the same time', async () => {
    const url = newUrl();
    const calls: string[] = [];
    const store: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined, admitStatusList: (key) => (calls.push(key), undefined) };
    const net = network(await listAt(url, 1, []));
    const check = checkerOf(net, store);
    await check(entryAt(url, CLEAR), context());
    net.state.served = await listAt(url, 1, [SET]);
    await check(entryAt(url, CLEAR), context());
    expect(calls).toHaveLength(2);
  });

  it('is not asked while the list is a copy of what is held that has not run out, but is asked again once the held list has', async () => {
    const url = newUrl();
    let asked = 0;
    const store: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined, admitStatusList: () => (asked += 1, undefined) };
    const net = network(await listAt(url, 1, []));
    const check = checkerOf(net, store);
    await check(entryAt(url, CLEAR), context());
    await check(entryAt(url, CLEAR), context());
    expect(asked).toBe(1);
    net.state.now = minute(1) + 300_000 + 121_000;
    net.state.served = await listAt(url, 6, []);
    await check(entryAt(url, CLEAR), context());
    expect(asked).toBe(2);
  });
});

describe('an older list after a restart', () => {
  it('is refused as older than the time a store over shared storage kept, where nothing of the newer list is held', async () => {
    const url = newUrl();
    const records = new MemoryWebvhRecords();
    const before = checkerOf(network(await listAt(url, 1, [SET])), createWebvhVersionStore(records));
    expect(await before(entryAt(url, CLEAR), context())).toEqual({ revoked: false, fresh: true });
    // A new process: a checker that holds nothing, on the same records.
    const after = checkerOf(network(await listAt(url, 0, [])), createWebvhVersionStore(records));
    const refused = await after(entryAt(url, SET), context());
    expect(refused).toMatchObject({ revoked: true, code: 'status_unavailable' });
    expect(refused.reason).toMatch(/older than one this verifier has seen/);
    expect(isTransientRefusal(refused.code!)).toBe(true);
    // The newer list, and one with the same time, are read as before.
    const again = checkerOf(network(await listAt(url, 1, [SET])), createWebvhVersionStore(records));
    expect(await again(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
  });

  it('is taken by a verifier with only the in-memory store, which a restart empties: that is what the README says', async () => {
    const url = newUrl();
    const before = checkerOf(network(await listAt(url, 1, [SET])), new WebvhVersionsSeen());
    expect(await before(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
    const after = checkerOf(network(await listAt(url, 0, [])), new WebvhVersionsSeen());
    expect(await after(entryAt(url, SET), context())).toEqual({ revoked: false, fresh: true });
  });

  it('is refused by a new checker of the same process: the shared store has the time, though this checker holds nothing', async () => {
    const url = newUrl();
    const before = checkerOf(network(await listAt(url, 1, [SET])));
    expect(await before(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
    const second = checkerOf(network(await listAt(url, 0, [])));
    expect(await second(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'status_unavailable' });
  });
});

describe('a restart on a shared store, an old log and an old list', () => {
  let rotated: WebvhLog;
  const updateKey = webvhKey('update-1');
  beforeAll(async () => {
    const created = await createWebvhLog({ location: { host: 'agent.example.com' }, updateKey, documentKey: webvhKey('document-1'), created: '2026-01-01T00:00:00Z' });
    rotated = await updateWebvhLog(created, { signer: updateKey, updated: '2026-02-01T00:00:00Z', documentKey: webvhKey('document-2') });
  });

  const providerServing = (files: Record<string, string>) =>
    ({
      resolveDID: vi.fn(),
      fetchStatusList: vi.fn(),
      fetchDelegationChain: vi.fn(),
      fetch: vi.fn(async (url: string) => (files[url] === undefined ? new Response('no', { status: 404 }) : new Response(files[url], { status: 200 }))),
    }) as never;

  it('refuses both, through one store of shared records that a new verifier is made over', async () => {
    const url = newUrl();
    const records = new MemoryWebvhRecords();
    const logUrl = webvhLogUrl(rotated.did);
    // Before the restart: the newer log and the newer list are taken.
    const first = new DidWebvhResolver(providerServing({ [logUrl]: webvhLogText(rotated.log) }), { cacheTtl: 0, versionsSeen: createWebvhVersionStore(records) });
    expect(await first.resolve(rotated.did)).not.toBeNull();
    const taken = checkerOf(network(await listAt(url, 1, [SET])), createWebvhVersionStore(records));
    expect(await taken(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
    // After it: a verifier built again over the same records, served the log and the list from before.
    const store = createWebvhVersionStore(records);
    const replayedLog = new DidWebvhResolver(providerServing({ [logUrl]: webvhLogText(rotated.log.slice(0, 1)) }), { cacheTtl: 0, versionsSeen: store });
    expect(await replayedLog.resolve(rotated.did)).toBeNull();
    expect(replayedLog.lastFailure(rotated.did)?.detail).toMatch(/ends at version 1, before version 2, which this verifier has seen/);
    const replayedList = checkerOf(network(await listAt(url, 0, [])), store);
    expect(await replayedList(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'status_unavailable' });
  });
});

describe('what keeps a time, and what does not', () => {
  const recording = () => {
    const keys: string[] = [];
    const store: WebvhVersionStore = {
      admit: () => undefined,
      lastSeen: () => undefined,
      admitStatusList: (key) => (keys.push(key), undefined),
    };
    return { keys, store };
  };

  it('refuses the list as unavailable, without a word of the store, when the store cannot be read, and takes it again once it can', async () => {
    const url = newUrl();
    let down = true;
    const store: WebvhVersionStore = {
      admit: () => undefined,
      lastSeen: () => undefined,
      admitStatusList: async () => {
        if (down) throw new Error('connection to the secret database host failed');
        return undefined;
      },
    };
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const check = checkerOf(network(await listAt(url, 1, [SET])), store);
    const refused = await check(entryAt(url, CLEAR), context());
    expect(refused).toMatchObject({ revoked: true, code: 'status_unavailable' });
    expect(refused.reason ?? '').not.toMatch(/secret database/);
    expect(warn.mock.calls.flat().join(' ')).toMatch(/secret database host failed/);
    warn.mockRestore();
    down = false;
    expect(await check(entryAt(url, CLEAR), context())).toEqual({ revoked: false, fresh: true });
  });

  it('keeps nothing of a list that states no time, and reads it as before', async () => {
    const url = newUrl();
    const { keys, store } = recording();
    const list = await signedStatusList(issuer, url, [SET], { validFrom: false });
    const check = checkerOf(network(list), store);
    expect(await check(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
    expect(keys).toEqual([]);
  });

  it('keeps nothing of a list whose proof was not checked', async () => {
    const url = newUrl();
    const { keys, store } = recording();
    const net = network(await listAt(url, 1, [SET]));
    const check = createRevocationChecker({ fetch: net.fetch, now: () => net.state.now, versionsSeen: store });
    await check(entryAt(url, SET));
    expect(keys).toEqual([]);
  });

  it('keeps the time of a list by its signer and its URL, so that another signer of the same URL has a time of its own', async () => {
    const url = newUrl();
    const { keys, store } = recording();
    await checkerOf(network(await listAt(url, 1, [])), store)(entryAt(url, CLEAR), context());
    await checkerOf(network(await listAt(url, 0, [], other)), store, other)(entryAt(url, CLEAR), context(other));
    expect(keys).toHaveLength(2);
    expect(new Set(keys).size).toBe(2);
    expect(keys.every((key) => key.startsWith('statuslist:'))).toBe(true);
  });

  it('keeps the times of a store that has no admitStatusList in memory, in the process', async () => {
    const url = newUrl();
    const plain: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined };
    const first = checkerOf(network(await listAt(url, 1, [SET])), plain);
    expect(await first(entryAt(url, SET), context())).toMatchObject({ code: 'delegation_revoked' });
    const second = checkerOf(network(await listAt(url, 0, [])), plain);
    expect(await second(entryAt(url, SET), context())).toMatchObject({ revoked: true, code: 'status_unavailable' });
  });

  it('refuses a versionsSeen that is no store, naming the option', () => {
    expect(() => createRevocationChecker({ fetch: network({}).fetch, versionsSeen: {} as never })).toThrow(/versionsSeen/);
  });
});

describe('the in-memory store, when it is full', () => {
  it('forgets the list it has held longest, and says so once', () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const store = new WebvhVersionsSeen({ maxLists: 2 });
    expect(store.admitStatusList('statuslist:a', 10)).toBeUndefined();
    expect(store.admitStatusList('statuslist:b', 10)).toBeUndefined();
    expect(store.admitStatusList('statuslist:c', 10)).toBeUndefined();
    expect(store.admitStatusList('statuslist:d', 10)).toBeUndefined();
    expect(store.listCount).toBe(2);
    // The first it forgot can be replayed: its time is gone.
    expect(store.admitStatusList('statuslist:a', 1)).toBeUndefined();
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0]![0])).toMatch(/full at 2 lists/);
    warn.mockRestore();
  });

  it('keeps its bound for lists apart from its bound for DIDs, so lists push no DID out', () => {
    const store = new WebvhVersionsSeen({ maxLists: 1, maxDids: 1 });
    expect(store.admit('did:webvh:a', { versionIds: ['1-a', '2-a'], deactivated: false })).toBeUndefined();
    for (const key of ['statuslist:a', 'statuslist:b', 'statuslist:c']) store.admitStatusList(key, 1);
    expect(store.lastSeen('did:webvh:a')?.number).toBe(2);
  });

  it('refuses a maxLists that is not a whole number above zero, naming the option', () => {
    for (const bad of [0, -1, 1.5, '2']) expect(() => new WebvhVersionsSeen({ maxLists: bad as never })).toThrow(/maxLists/);
  });
});
