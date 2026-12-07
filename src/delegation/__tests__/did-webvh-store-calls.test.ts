/**
 * How a did:webvh resolution asks the store of the versions seen (SPEC.md §4.4.2): within what is
 * left of its deadline, one pending call to the store for each DID and version however many
 * resolutions wait on it, with a signal aborted once none waits any longer.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DeadlineExceededError } from '../../utils/deadline.js';
import { logger } from '../../logging/index.js';
import type { CheckedWebvhLog, SeenWebvhVersion, WebvhAdmitOptions, WebvhStoreCallOptions } from '../did-webvh-seen.js';
import { admitWithin, keepVersion, lastSeenWithin } from '../did-webvh-store-calls.js';

const DID = 'did:webvh:QmScid:agent.example.com';
const log = (...versionIds: string[]): CheckedWebvhLog => ({ versionIds, deactivated: false });

/** A store that never answers, recording each call and the options it was given. */
function hung() {
  const admits: { did: string; log: CheckedWebvhLog; options: WebvhAdmitOptions | undefined }[] = [];
  const lastSeens: { did: string; options: WebvhStoreCallOptions | undefined }[] = [];
  return {
    admits,
    lastSeens,
    admit: (did: string, checked: CheckedWebvhLog, options?: WebvhAdmitOptions) => {
      admits.push({ did, log: checked, options });
      return new Promise<string | undefined>(() => undefined);
    },
    lastSeen: (did: string, options?: WebvhStoreCallOptions) => {
      lastSeens.push({ did, options });
      return new Promise<SeenWebvhVersion | undefined>(() => undefined);
    },
  };
}

/** What `work` came to, caught as it settles, so a rejection is never left unhandled while time is advanced. */
function outcome<T>(work: Promise<T>): Promise<{ value: T } | { error: unknown }> {
  return work.then((value) => ({ value }), (error: unknown) => ({ error }));
}

/** Whether `wait` was given up at the deadline. */
const gaveUp = async (wait: Promise<{ value: unknown } | { error: unknown }>) => {
  const settled = await wait;
  return 'error' in settled && settled.error instanceof DeadlineExceededError;
};

/** Whether `work` has settled, once the microtasks queued so far have run. */
async function isSettled(work: Promise<unknown>): Promise<boolean> {
  let settled = false;
  void work.then(() => (settled = true), () => (settled = true));
  await vi.advanceTimersByTimeAsync(0);
  return settled;
}

describe('the calls a did:webvh resolution makes of the store of versions', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
  });
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('asks the store once to keep a version, however many resolutions wait on it, and once more for another version', async () => {
    const store = hung();
    const waits = [
      admitWithin(store, DID, log('1-a', '2-b'), false, 1_000),
      admitWithin(store, DID, log('1-a', '2-b'), false, 1_000),
      admitWithin(store, DID, log('1-a', '2-b'), false, 1_000),
      admitWithin(store, DID, log('1-a', '2-b', '3-c'), false, 1_000),
    ].map(outcome);
    await vi.advanceTimersByTimeAsync(0);
    expect(store.admits.map(({ log: checked }) => checked.versionIds.length)).toEqual([2, 3]);
    expect(store.admits.every(({ options }) => options?.signal?.aborted === false)).toBe(true);
    await vi.advanceTimersByTimeAsync(1_000);
    for (const wait of waits) expect(await gaveUp(wait)).toBe(true);
    expect(store.admits.every(({ options }) => options?.signal?.aborted === true)).toBe(true);
  });

  it('keeps one call while any resolution still waits, and aborts it when the last gives up', async () => {
    const store = hung();
    const first = outcome(admitWithin(store, DID, log('1-a'), false, 1_000));
    await vi.advanceTimersByTimeAsync(600);
    const second = outcome(admitWithin(store, DID, log('1-a'), false, 1_000));
    await vi.advanceTimersByTimeAsync(400);
    expect(await gaveUp(first)).toBe(true);
    expect(await isSettled(second)).toBe(false);
    expect(store.admits).toHaveLength(1);
    expect(store.admits[0]!.options?.signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(600);
    expect(await gaveUp(second)).toBe(true);
    expect(store.admits[0]!.options?.signal?.aborted).toBe(true);
    // Given up by every resolution, the call is asked again by the next.
    void admitWithin(store, DID, log('1-a'), false, 1_000).catch(() => undefined);
    await vi.advanceTimersByTimeAsync(0);
    expect(store.admits).toHaveLength(2);
  });

  it('tells the store a DID is pinned, and asks apart for a pinned and an unpinned keep of one version', async () => {
    const store = hung();
    void admitWithin(store, DID, log('1-a'), true, 1_000).catch(() => undefined);
    void admitWithin(store, DID, log('1-a'), false, 1_000).catch(() => undefined);
    await vi.advanceTimersByTimeAsync(0);
    expect(store.admits.map(({ options }) => options?.pinned)).toEqual([true, undefined]);
  });

  it('asks the store once for the version of a DID, however many resolutions wait on it', async () => {
    const store = hung();
    const waits = [lastSeenWithin(store, DID, 500), lastSeenWithin(store, DID, 500), lastSeenWithin(store, 'did:webvh:QmOther:b.example', 500)].map(outcome);
    await vi.advanceTimersByTimeAsync(0);
    expect(store.lastSeens.map(({ did }) => did)).toEqual([DID, 'did:webvh:QmOther:b.example']);
    await vi.advanceTimersByTimeAsync(500);
    for (const wait of waits) expect(await gaveUp(wait)).toBe(true);
    expect(store.lastSeens.every(({ options }) => options?.signal?.aborted === true)).toBe(true);
  });

  it('answers each waiting resolution with the one answer, and asks again after it', async () => {
    let calls = 0;
    let answer!: (refusal: string | undefined) => void;
    const store = {
      admit: () => {
        calls += 1;
        return new Promise<string | undefined>((resolve) => (answer = resolve));
      },
      lastSeen: () => undefined,
    };
    const waits = [admitWithin(store, DID, log('1-a'), false, 1_000), admitWithin(store, DID, log('1-a'), false, 1_000)];
    await vi.advanceTimersByTimeAsync(0);
    answer('ends at version 1, before version 2');
    expect(await Promise.all(waits)).toEqual(['ends at version 1, before version 2', 'ends at version 1, before version 2']);
    void admitWithin(store, DID, log('1-a'), false, 1_000);
    await vi.advanceTimersByTimeAsync(0);
    expect(calls).toBe(2);
  });

  it('starts a keep that no resolution waits on, never aborts it, and logs its failure', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    let signal: AbortSignal | undefined;
    let fail!: (error: Error) => void;
    const store = {
      admit: (_did: string, _log: CheckedWebvhLog, options?: WebvhAdmitOptions) => {
        signal = options?.signal;
        return new Promise<string | undefined>((_, reject) => (fail = reject));
      },
      lastSeen: () => undefined,
    };
    keepVersion(store, DID, log('1-a', '2-b'), false);
    await vi.advanceTimersByTimeAsync(0);
    const joined = outcome(admitWithin(store, DID, log('1-a', '2-b'), false, 1_000));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await gaveUp(joined)).toBe(true);
    expect(signal?.aborted).toBe(false);
    fail(new Error('the database is down'));
    await vi.advanceTimersByTimeAsync(0);
    expect(warn.mock.calls.map(([line]) => String(line))).toEqual([
      expect.stringMatching(/store of the did:webvh versions seen failed for did:webvh:QmScid:agent\.example\.com: .*database is down/),
    ]);
  });

  it('aborts no call a keep has joined, once the resolutions waiting on it give up', async () => {
    const store = hung();
    const wait = outcome(admitWithin(store, DID, log('1-a', '2-b'), false, 1_000));
    await vi.advanceTimersByTimeAsync(0);
    keepVersion(store, DID, log('1-a', '2-b'), false);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await gaveUp(wait)).toBe(true);
    expect(store.admits).toHaveLength(1);
    expect(store.admits[0]!.options?.signal?.aborted).toBe(false);
  });

  it('logs no failure of a call it aborted', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const store = {
      admit: (_did: string, _log: CheckedWebvhLog, options?: WebvhAdmitOptions) =>
        new Promise<string | undefined>((_, reject) => options?.signal?.addEventListener('abort', () => reject(new Error('the query was cancelled')))),
      lastSeen: () => undefined,
    };
    const wait = outcome(admitWithin(store, DID, log('1-a'), false, 1_000));
    await vi.advanceTimersByTimeAsync(1_000);
    expect(await gaveUp(wait)).toBe(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(warn).not.toHaveBeenCalled();
  });
});
