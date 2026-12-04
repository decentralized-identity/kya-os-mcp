/**
 * The last version of each did:webvh log a verifier has seen (SPEC-ENTITY-CARD.md §5.5): a log that
 * ends before it, or holds another entry at it, is refused, and a deactivation once seen stays seen.
 */

import { describe, expect, it } from 'vitest';
import { WebvhVersionsSeen } from '../did-webvh-seen.js';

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
