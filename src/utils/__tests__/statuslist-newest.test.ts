import { describe, expect, it } from 'vitest';
import {
  AcceptedStatusLists,
  UNBOUNDED_LIST_HOLD_MS,
  statusListEndOf,
  statusListKey,
  statusListTimeOf,
  statusListTimeRefusal,
} from '../statuslist-newest.js';

const T = Date.UTC(2026, 11, 1, 12, 0, 0);
const at = (ms: number): string => new Date(ms).toISOString();

describe('the time a status list states', () => {
  it('is its validFrom, or its issuanceDate where it states no validFrom', () => {
    expect(statusListTimeOf({ validFrom: at(T) })).toBe(T);
    expect(statusListTimeOf({ issuanceDate: at(T) })).toBe(T);
    expect(statusListTimeOf({ validFrom: at(T + 60_000), issuanceDate: at(T) })).toBe(T + 60_000);
  });

  it('is none for a list that states none, a date that is no RFC 3339 date-time with its zone, or a value that is no list', () => {
    for (const list of [{}, { validFrom: null }, { validFrom: '2026-12-01' }, { validFrom: '2026-12-01T12:00:00' }, { validFrom: 7 }, { validFrom: null, issuanceDate: at(T) }, null, 'list', []]) {
      expect(statusListTimeOf(list), JSON.stringify(list)).toBeUndefined();
    }
  });

  it('is read with the end beside it as the validity rule reads them: validUntil, else expirationDate', () => {
    expect(statusListEndOf({ validUntil: at(T) })).toBe(T);
    expect(statusListEndOf({ expirationDate: at(T) })).toBe(T);
    expect(statusListEndOf({ validUntil: at(T + 1000), expirationDate: at(T) })).toBe(T + 1000);
    expect(statusListEndOf({})).toBeUndefined();
  });
});

describe('the key a time is kept under', () => {
  it('names the signer and the URL, so that no pair is another', () => {
    const keys = [
      statusListKey('did:web:a.example', 'https://a.example/status/1'),
      statusListKey('did:web:b.example', 'https://a.example/status/1'),
      statusListKey('did:web:a.example', 'https://a.example/status/2'),
      statusListKey('did:web:a.example:x', 'https://a.example/status/1'),
      statusListKey('did:web:a.example', ':https://a.example/status/1'),
    ];
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('begins statuslist:, as no DID does', () => {
    expect(statusListKey('did:web:a.example', 'https://a.example/s/1').startsWith('statuslist:')).toBe(true);
  });
});

describe('the rule', () => {
  it('takes a time that is newer than or equal to the time kept, or when none is kept, and refuses an older one', () => {
    expect(statusListTimeRefusal(undefined, T)).toBeUndefined();
    expect(statusListTimeRefusal(T, T)).toBeUndefined();
    expect(statusListTimeRefusal(T, T + 1)).toBeUndefined();
    expect(statusListTimeRefusal(T + 60_000, T)).toMatch(/older than one this verifier has seen/);
  });
});

describe('the accepted lists a verifier holds', () => {
  const list = (time: number, filler = ''): Record<string, unknown> => ({ validFrom: at(time), validUntil: at(time + 300_000), filler });

  it('holds a list while its own window runs, with the clock tolerance, and no longer', () => {
    let now = T;
    const held = new AcceptedStatusLists({ now: () => now });
    held.hold('k', list(T), T, now, 120_000);
    now = T + 300_000 + 119_999;
    expect(held.get('k')?.time).toBe(T);
    now = T + 300_000 + 120_000;
    expect(held.get('k')).toBeUndefined();
  });

  it('holds a list that states no end for a while, not for ever', () => {
    let now = T;
    const held = new AcceptedStatusLists({ now: () => now });
    held.hold('k', { validFrom: at(T) }, T, now, 0);
    now = T + UNBOUNDED_LIST_HOLD_MS - 1;
    expect(held.get('k')).toBeDefined();
    now = T + UNBOUNDED_LIST_HOLD_MS;
    expect(held.get('k')).toBeUndefined();
  });

  it('keeps a newer list in place of an older one, an older one leaves the list held, and one of the same time replaces it', () => {
    const now = T + 120_000;
    const held = new AcceptedStatusLists({ now: () => now });
    held.hold('k', list(T), T, now, 0);
    held.hold('k', list(T + 60_000), T + 60_000, now, 0);
    expect(held.get('k')?.time).toBe(T + 60_000);
    held.hold('k', list(T, 'older'), T, now, 0);
    expect(held.get('k')?.list.filler).toBe('');
    held.hold('k', list(T + 60_000, 'equal'), T + 60_000, now, 0);
    expect(held.get('k')?.list.filler).toBe('equal');
  });

  it('holds no more lists than its bound, dropping the one held longest', () => {
    const held = new AcceptedStatusLists({ maxLists: 3, now: () => T });
    for (const key of ['a', 'b', 'c', 'd']) held.hold(key, list(T), T, T, 0);
    expect(['a', 'b', 'c', 'd'].map((key) => held.get(key) !== undefined)).toEqual([false, true, true, true]);
  });

  it('holds no more than its bound in size, and does not hold a list too big for it', () => {
    const held = new AcceptedStatusLists({ maxChars: 1000, now: () => T });
    held.hold('big', list(T, 'x'.repeat(5000)), T, T, 0);
    expect(held.get('big')).toBeUndefined();
    held.hold('one', list(T, 'x'.repeat(400)), T, T, 0);
    held.hold('two', list(T, 'x'.repeat(400)), T, T, 0);
    held.hold('three', list(T, 'x'.repeat(400)), T, T, 0);
    expect(['one', 'two', 'three'].map((key) => held.get(key) !== undefined)).toEqual([false, true, true]);
  });
});
