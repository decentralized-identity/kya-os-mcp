/**
 * What a verifier does with a status list whose proof verified and a newest time it keeps (`../status-list-newest.ts`): the held newer list
 * answers an older copy and the very list that arrives again, while its window runs and it passes what the arriving one passed; otherwise the
 * store is asked, within a deadline, with a signal it aborts when no check waits any longer.
 */
import { describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { statusListKey, type HeldStatusList } from '../../utils/statuslist-newest.js';
import { WebvhVersionsSeen, type WebvhVersionStore } from '../did-webvh-seen.js';
import { admitNewestStatusList, type NewestStatusListAsk } from '../status-list-newest.js';

const T = Date.UTC(2026, 11, 1, 12, 0, 0);
const iso = (ms: number): string => new Date(ms).toISOString();
const KEY = statusListKey('did:web:issuer.example', 'https://issuer.example/status/1');
const listAt = (time: number, extra: Record<string, unknown> = {}): Record<string, unknown> => ({ validFrom: iso(time), validUntil: iso(time + 300_000), ...extra });
const heldAt = (time: number): HeldStatusList => ({ time, list: listAt(time) });

function ask(over: Partial<NewestStatusListAsk> = {}): NewestStatusListAsk {
  return { store: new WebvhVersionsSeen(), key: KEY, time: T, list: listAt(T), held: undefined, nowMs: T + 60_000, skewMs: 0, timeoutMs: 1000, holdsUp: () => true, saysStopped: async () => false, ...over };
}

const recording = (answer: string | undefined = undefined) => {
  const calls: string[] = [];
  const store: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined, admitStatusList: (key, time) => (calls.push(`${key}@${time}`), answer) };
  return { calls, store };
};

describe('a held list', () => {
  it('answers an older copy while its window runs and it holds up, asking the store nothing', async () => {
    const { calls, store } = recording('older');
    const held = heldAt(T + 60_000);
    const answer = await admitNewestStatusList(ask({ store, held, time: T, list: listAt(T) }));
    expect(answer).toEqual({ list: held.list, taken: false });
    expect(calls).toEqual([]);
  });

  it('answers the very list that arrives again, asking the store nothing', async () => {
    const { calls, store } = recording();
    const held = heldAt(T);
    expect(await admitNewestStatusList(ask({ store, held, list: held.list }))).toEqual({ list: held.list, taken: false });
    expect(calls).toEqual([]);
  });

  it('is not answered from when it does not hold up, as if none were held: the store is asked, and refuses the older copy', async () => {
    const { calls, store } = recording('older');
    const held = heldAt(T + 60_000);
    await expect(admitNewestStatusList(ask({ store, held, holdsUp: () => false }))).rejects.toThrow('older');
    expect(calls).toHaveLength(1);
  });

  it('is not answered from once its window has ended, and the very list that arrives again is then asked of the store', async () => {
    const { calls, store } = recording();
    const held = heldAt(T);
    await admitNewestStatusList(ask({ store, held, list: held.list, nowMs: T + 300_001 }));
    expect(calls).toHaveLength(1);
  });

  it('is replaced by a list of the same time, which the store takes', async () => {
    const { store } = recording();
    const held = heldAt(T);
    const arriving = listAt(T, { other: true });
    expect(await admitNewestStatusList(ask({ store, held, list: arriving }))).toEqual({ list: arriving, taken: true });
  });
});

describe('the store', () => {
  it('gets the call within a deadline, and its signal is aborted when no check waits any longer', async () => {
    const signals: Array<AbortSignal | undefined> = [];
    const store: WebvhVersionStore = {
      admit: () => undefined,
      lastSeen: () => undefined,
      admitStatusList: (_key, _time, options) => (signals.push(options?.signal), new Promise<string | undefined>(() => undefined)),
    };
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    await expect(admitNewestStatusList(ask({ store, timeoutMs: 50 }))).rejects.toThrow(/did not answer in time/);
    expect(signals[0]?.aborted).toBe(true);
    expect(String(warn.mock.calls[0]![0])).toMatch(/did not answer/);
    warn.mockRestore();
  });

  it('is asked once for checks of one list at one time that wait together', async () => {
    const { calls, store } = recording();
    await Promise.all([1, 2, 3, 4].map(() => admitNewestStatusList(ask({ store }))));
    expect(calls).toHaveLength(1);
  });

  it('is the process\'s shared one, in memory, where it has no admitStatusList', async () => {
    const plain: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined };
    const key = statusListKey('did:web:other.example', `https://other.example/status/${Math.random()}`);
    await admitNewestStatusList(ask({ store: plain, key, time: T + 60_000, list: listAt(T + 60_000) }));
    await expect(admitNewestStatusList(ask({ store: plain, key, time: T }))).rejects.toThrow(/older than one this verifier has seen/);
  });
});
