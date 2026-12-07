/**
 * What a did:webvh resolver remembers stays bounded however many DIDs it meets (SPEC.md §4.4.2), so
 * a flood of DIDs minted for it costs a bounded amount of memory: the logs it verified, by count
 * and by bytes, the least recently used forgotten first, and its refusals of logs, by count, the
 * oldest forgotten first.
 */

import { describe, expect, it } from 'vitest';
import { MAX_CACHED_BYTES, MAX_CACHED_DOCUMENTS } from '../did-resource-policy.js';
import { MAX_REMEMBERED_REFUSALS, RememberedRefusals, VerifiedLogs } from '../did-webvh-caches.js';
import type { VerifiedWebvhLog } from '../did-webvh-session.js';
import type { DidResolutionFailure } from '../vc-verifier.types.js';

const MINUTE = 60_000;

/** A verified log said to hold `bytes` bytes. */
function verified(bytes: number): VerifiedWebvhLog {
  return { logUrl: 'https://host.example/did.jsonl', logText: '', verifiedChecks: new Set(), version: '1-a', bytes };
}

/** The `index`th DID of a flood. */
const did = (index: number): string => `did:webvh:Qm:host-${index}.example`;

describe('the logs a did:webvh resolver keeps verified', () => {
  it(`keeps at most ${MAX_CACHED_DOCUMENTS}, forgetting the least recently used first`, () => {
    const logs = new VerifiedLogs();
    for (let index = 0; index < MAX_CACHED_DOCUMENTS; index++) logs.set(did(index), verified(1), MINUTE);
    // Used again, the first is now the most recently used, and the second the least.
    expect(logs.get(did(0))).toBeDefined();
    logs.set(did(MAX_CACHED_DOCUMENTS), verified(1), MINUTE);
    expect(logs.get(did(1))).toBeUndefined();
    expect(logs.get(did(0))).toBeDefined();
    expect(logs.get(did(MAX_CACHED_DOCUMENTS))).toBeDefined();
  });

  it('keeps no more bytes than its bound, and never keeps a log larger than the bound, nor forgets one for it', () => {
    const logs = new VerifiedLogs();
    const half = Math.floor(MAX_CACHED_BYTES / 2);
    for (const index of [0, 1, 2]) logs.set(did(index), verified(half), MINUTE);
    expect(logs.get(did(0))).toBeUndefined();
    expect(logs.get(did(1))).toBeDefined();
    expect(logs.get(did(2))).toBeDefined();
    logs.set(did(3), verified(MAX_CACHED_BYTES + 1), MINUTE);
    expect(logs.get(did(3))).toBeUndefined();
    expect(logs.get(did(1))).toBeDefined();
    expect(logs.get(did(2))).toBeDefined();
  });
});

describe('the refusals of logs a did:webvh resolver remembers', () => {
  it(`remembers at most ${MAX_REMEMBERED_REFUSALS.toLocaleString('en-US')}, forgetting the oldest first`, () => {
    const refusals = new RememberedRefusals();
    const refusal: DidResolutionFailure = { cause: 'invalid_document', detail: 'The DID is refused: its log fails verification' };
    for (let index = 0; index <= MAX_REMEMBERED_REFUSALS; index++) refusals.remember(did(index), refusal, MINUTE);
    expect(refusals.get(did(0))).toBeUndefined();
    expect(refusals.get(did(1))).toBe(refusal);
    expect(refusals.get(did(MAX_REMEMBERED_REFUSALS))).toBe(refusal);
  });
});
