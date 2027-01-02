/** The process's record of when it last read each DID: 30 seconds each, by the clock, and no more DIDs than its bound. */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { didReadLately, MAX_RECENT_READS, noteDidRead } from '../did-recent-reads.js';

const START = Date.parse('2026-12-01T12:00:00Z');
beforeEach(() => { vi.useFakeTimers({ toFake: ['Date'], now: START }); });
afterEach(() => { vi.useRealTimers(); });

it('says a DID was read lately for 30 seconds after its last read began, and never of one not read', () => {
  expect(didReadLately('did:web:a.example')).toBe(false);
  noteDidRead('did:web:a.example');
  expect(didReadLately('did:web:a.example')).toBe(true);
  vi.setSystemTime(START + 20_000);
  noteDidRead('did:web:a.example');
  vi.setSystemTime(START + 49_999);
  expect(didReadLately('did:web:a.example')).toBe(true);
  vi.setSystemTime(START + 50_000);
  expect(didReadLately('did:web:a.example')).toBe(false);
  expect(didReadLately('did:web:b.example')).toBe(false);
});

it('does not hold a DID as read lately under a clock set back', () => {
  noteDidRead('did:web:back.example');
  vi.setSystemTime(START - 1);
  expect(didReadLately('did:web:back.example')).toBe(false);
});

it('remembers 4,096 DIDs, and forgets the one read longest ago first', () => {
  const did = (index: number) => `did:web:many-${index}.example`;
  for (let i = 0; i < 4_096; i++) noteDidRead(did(i));
  noteDidRead(did(0));
  expect(MAX_RECENT_READS).toBe(4_096);
  noteDidRead('did:web:one-more.example');
  expect([did(0), did(1), did(2), 'did:web:one-more.example'].map(didReadLately)).toEqual([true, false, true, true]);
});
