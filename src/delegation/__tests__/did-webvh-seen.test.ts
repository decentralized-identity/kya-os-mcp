/**
 * The last version of each did:webvh log a verifier has seen (SPEC-ENTITY-CARD.md §5.5): a log that
 * ends before it, or holds another entry at it, is refused, and a deactivation once seen stays seen.
 */

import { describe, expect, it } from 'vitest';
import { sharedWebvhVersionsSeen, WebvhVersionsSeen } from '../did-webvh-seen.js';

const DID = 'did:webvh:QmScid:agent.example.com';

describe('WebvhVersionsSeen', () => {
  it('takes a log that reaches the version seen, and refuses one that ends before it or forks at it', () => {
    const seen = new WebvhVersionsSeen();
    expect(seen.admit(DID, { versionIds: ['1-a', '2-b'], deactivated: false })).toBeUndefined();
    expect(seen.admit(DID, { versionIds: ['1-a'], deactivated: false })).toMatch(/ends at version 1, before version 2/);
    expect(seen.admit(DID, { versionIds: ['1-a', '2-c'], deactivated: false })).toMatch(/another entry at version 2/);
    expect(seen.admit(DID, { versionIds: ['1-a', '2-b', '3-c'], deactivated: false })).toBeUndefined();
  });

  it('keeps a deactivation it has seen: a later log of the DID that does not end in it is refused', () => {
    const seen = new WebvhVersionsSeen();
    expect(seen.admit(DID, { versionIds: ['1-a', '2-b'], deactivated: true })).toBeUndefined();
    expect(seen.admit(DID, { versionIds: ['1-a', '2-b', '3-c'], deactivated: false })).toMatch(/deactivat/);
    expect(seen.admit(DID, { versionIds: ['1-a', '2-b'], deactivated: true })).toBeUndefined();
  });
});

describe('the bound of a WebvhVersionsSeen', () => {
  const log = (...versionIds: string[]) => ({ versionIds, deactivated: false });

  it('forgets the DIDs it has seen at version 1 alone first, then the least recently held', () => {
    const seen = new WebvhVersionsSeen({ maxDids: 3 });
    seen.admit('did:webvh:Qm:a.example', log('1-a', '2-a'));
    seen.admit('did:webvh:Qm:b.example', log('1-b'));
    seen.admit('did:webvh:Qm:c.example', log('1-c'));
    seen.admit('did:webvh:Qm:d.example', log('1-d'));
    expect(seen.size).toBe(3);
    expect(seen.lastSeen('did:webvh:Qm:a.example')?.number).toBe(2);
    expect(seen.lastSeen('did:webvh:Qm:b.example')).toBeUndefined();
    seen.admit('did:webvh:Qm:e.example', log('1-e', '2-e'));
    seen.admit('did:webvh:Qm:f.example', log('1-f', '2-f'));
    expect(seen.lastSeen('did:webvh:Qm:a.example')?.number).toBe(2);
    expect(seen.lastSeen('did:webvh:Qm:d.example')).toBeUndefined();
    seen.admit('did:webvh:Qm:g.example', log('1-g', '2-g'));
    expect(seen.lastSeen('did:webvh:Qm:a.example')).toBeUndefined();
    expect(['e', 'f', 'g'].map((host) => seen.lastSeen(`did:webvh:Qm:${host}.example`)?.number)).toEqual([2, 2, 2]);
  });

  it('holds 16,384 DIDs by default, and refuses a bound that is not a whole number of 1 or more', () => {
    const seen = new WebvhVersionsSeen();
    for (let index = 0; index < 16_385; index++) seen.admit(`did:webvh:Qm:host-${index}.example`, log('1-a'));
    expect(seen.size).toBe(16_384);
    for (const maxDids of [0, 1.5, -1, Number.NaN, '10']) {
      expect(() => new WebvhVersionsSeen({ maxDids: maxDids as number })).toThrow(/maxDids/);
    }
  });

  it('is one store a process shares unless a verifier is given its own', () => {
    expect(sharedWebvhVersionsSeen()).toBe(sharedWebvhVersionsSeen());
    expect(sharedWebvhVersionsSeen()).toBeInstanceOf(WebvhVersionsSeen);
  });
});
