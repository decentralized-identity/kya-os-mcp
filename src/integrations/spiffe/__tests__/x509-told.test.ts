/**
 * The keys the X.509-SVID verifier's lines are paced by, at the pace of the path: a resumed session
 * by its trust domain, and a malformed chain by the rule it broke and whether its leaf broke it. On
 * the test's timers.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { tellMalformed, tellResumed } from '../x509-told.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** The log, on the test's timers. */
function onTestTimers() {
  vi.useFakeTimers();
  const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  return () => warn.mock.calls.map((call) => String(call[0]));
}

describe('the keys of the X.509-SVID verifier lines', () => {
  it('pace a resumed session by its trust domain, and count those held back when the minute ends', () => {
    const told = onTestTimers();
    tellResumed('a.example', 'resumed of a');
    tellResumed('b.example', 'resumed of b');
    tellResumed('a.example', 'held back');
    tellResumed('a.example', 'held back');
    expect(told()).toEqual(['resumed of a', 'resumed of b']);
    vi.advanceTimersByTime(60_000);
    expect(told()).toEqual(['resumed of a', 'resumed of b', '[x509-svid] 2 more held back in the last minute: X.509-SVIDs of a.example refused on a resumed session']);
  });

  it('pace a malformed chain by the rule it broke and whether its leaf broke it', () => {
    const told = onTestTimers();
    tellMalformed('critical-false', true, 'leaf 1');
    tellMalformed('critical-false', true, 'leaf 2');
    tellMalformed('critical-false', false, 'past the leaf 1');
    tellMalformed('extension-twice', true, 'twice 1');
    tellMalformed(undefined, true, 'unread 1');
    tellMalformed(undefined, true, 'unread 2');
    expect(told()).toEqual(['leaf 1', 'past the leaf 1', 'twice 1', 'unread 1']);
    vi.advanceTimersByTime(60_000);
    expect(told().slice(4)).toEqual([
      '[x509-svid] 1 more held back in the last minute: malformed chains of this kind, whose leaf broke the rule critical-false',
      '[x509-svid] 1 more held back in the last minute: malformed chains of this kind, whose leaf is not a certificate it can read',
    ]);
  });
});
