/**
 * What is kept of verdicts is bounded: a peer that cycles chains can neither grow it past its bound
 * nor turn a verdict it pushes out into another. One pushed out is searched again, and the search
 * reaches the verdict that was dropped. A file of its own, so that what is kept starts empty.
 *
 * The peer cycles one leaf with its signature altered, as a peer that makes chains to cost the
 * search would: each is a chain of its own, searched and refused, and the refusal is kept too.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createTestX509Authority, testTlsPeer, testX509Bundles } from '../testing-x509.js';
import { verifyX509Svid } from '../x509-svid.js';
import { MAX_KEPT_VERDICTS, keptVerdictCount } from '../x509-verdicts.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');

/** `der` with the last two octets of its signature changed by `n`: another chain for each `n`, none of them signed. */
function altered(der: Uint8Array, n: number): Uint8Array {
  const copy = der.slice();
  copy[copy.length - 2] = (copy[copy.length - 2] as number) ^ ((n + 1) >> 8);
  copy[copy.length - 1] = (copy[copy.length - 1] as number) ^ ((n + 1) & 0xff);
  return copy;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the verdicts kept', () => {
  // 1100 searches, each a signature checked: what they take is the machine's, so the test is given a
  // minute, as the suite gives its other tests of many signatures, not the default five seconds.
  it('are 1024 at most, the least recently given dropped first, and one dropped is searched again to the same verdict', async () => {
    expect(MAX_KEPT_VERDICTS).toBe(1024);
    const authority = await createTestX509Authority('prod.example', { now: () => T0 });
    const options = { bundles: testX509Bundles(authority), now: () => T0 };
    const given = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const dropped = await authority.issueX509Svid({ path: '/ns/agents/sa/reviewer' });
    const [cycler] = (await authority.issueX509Svid({ path: '/ns/agents/sa/cycler' })).chain;
    const checks = vi.spyOn(crypto.subtle, 'verify');
    /** The verdict on `given`, which must be the one kept: no signature is checked for it. */
    const givenAgain = async (): Promise<void> => {
      checks.mockClear();
      expect((await verifyX509Svid(testTlsPeer(given.chain), options)).ok).toBe(true);
      expect(checks).not.toHaveBeenCalled();
    };
    expect((await verifyX509Svid(testTlsPeer(given.chain), options)).ok).toBe(true);
    const first = await verifyX509Svid(testTlsPeer(dropped.chain), options);
    expect(first).toMatchObject({ ok: true, svid: { spiffeId: { id: 'spiffe://prod.example/ns/agents/sa/reviewer' } } });
    let most = 0;
    for (let cycled = 0; cycled < 1100; cycled += 1) {
      expect(await verifyX509Svid(testTlsPeer([altered(cycler as Uint8Array, cycled)]), options)).toMatchObject({ ok: false, reason: 'trust-domain' });
      // Given again now and then, it is never the least recently given, so it is never dropped.
      if (cycled % 256 === 0) await givenAgain();
      most = Math.max(most, keptVerdictCount());
    }
    expect(most).toBe(1024);
    await givenAgain();
    checks.mockClear();
    expect(await verifyX509Svid(testTlsPeer(dropped.chain), options)).toEqual(first);
    expect(checks).toHaveBeenCalled();
    expect(keptVerdictCount()).toBe(1024);
  }, 60_000);
});
