/**
 * The hash a workload proof token binds a token by, held to the draft's own example and to
 * Node's SHA-256.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { provesUnder, tokenHash } from '../token-hash.js';

/** The WIT of draft-ietf-wimse-wpt-02 figure 5, whose WPT states its `wth` in figure 4. */
const DRAFT_WIT =
  'eyJhbGciOiJFUzI1NiIsImtpZCI6Ikp1bmUgNSIsInR5cCI6IndpdCtqd3QifQ.eyJjbmYiOnsiandrIjp7ImFsZyI6IkVkRFNBIiwiY3J2IjoiRWQyNTUxOSIsImt0eSI6Ik9LUCIsIngiOiIxQ1hYdmZsTl9MVlZzSXNZWHNVdkIwM0ptbEdXZUNIcVFWdW91Q0Y5MmJnIn19LCJleHAiOjE3NDU1MTI1MTAsImlhdCI6MTc0NTUwODkxMCwianRpIjoieC1fMUNUTDJjY2EzQ1NFNGN3Yl9sIiwic3ViIjoid2ltc2U6Ly9leGFtcGxlLmNvbS9zcGVjaWZpYy13b3JrbG9hZCJ9.ohKJ50QaW8ydALJwaA0Sz4ys3hcN_1S-aTZBytMGc3u8QWUmn5uxUDSonoZFAfZk1Ro1kR4vE_xa7mvoE37R-Q';

describe('the hash a workload proof token binds a token by', () => {
  it('is the one the draft states for its example WIT', async () => {
    expect(await tokenHash(DRAFT_WIT)).toBe('X9wiPgq3jlSGzAegHCGhNO1lJgUbDoI1Mjkat5QHJB0');
  });

  it('is the base64url of the SHA-256 of the token, with no padding', async () => {
    for (const token of ['', 'a', 'eyJ0eXAiOiJ0eG4rand0In0.e30.c2ln']) {
      expect(await tokenHash(token)).toBe(createHash('sha256').update(token, 'ascii').digest('base64url'));
      expect(await tokenHash(token)).not.toMatch(/[=+/]/);
    }
  });
});

describe('whether a workload identity proved a request made under a transaction token', () => {
  const TXN = 'eyJ0eXAiOiJ0eG4rand0In0.eyJ0eG4iOiJ0LTEifQ.c2ln';
  const OTHER = 'eyJ0eXAiOiJ0eG4rand0In0.eyJ0eG4iOiJ0LTIifQ.c2ln';

  it('holds a WIT to the token its WPT binds: that token, and no other, or none', async () => {
    const bound = { form: 'wit' as const, transactionToken: await tokenHash(TXN) };
    expect([await provesUnder(bound, TXN), await provesUnder(bound, OTHER), await provesUnder(bound, undefined)]).toEqual([true, false, false]);
    const unbound = { form: 'wit' as const };
    expect([await provesUnder(unbound, TXN), await provesUnder(unbound, undefined)]).toEqual([false, true]);
  });

  it('holds a JWT-SVID or an X.509-SVID to no request, since neither binds one', async () => {
    for (const form of ['jwt-svid', 'x509-svid'] as const) {
      expect([await provesUnder({ form }, TXN), await provesUnder({ form }, undefined)]).toEqual([true, true]);
    }
  });
});
