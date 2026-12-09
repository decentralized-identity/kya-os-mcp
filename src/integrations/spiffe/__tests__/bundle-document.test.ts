/**
 * The trust bundle of one trust domain, read from its SPIFFE bundle document as
 * `spire-server bundle show -format spiffe` prints it, and a verifier of this package reading its
 * own authorities from it.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { bundleDocumentSource, verifyJwtSvid } from '../index.js';
import { createTestTrustDomain } from '../testing.js';

const T0 = Date.parse('2026-11-20T09:00:00Z');
const now = (): number => T0;
const AUDIENCE = 'https://records.lab.example';
const RUNBOOK = { path: '/agents/runbook', audience: AUDIENCE };

describe('a trust bundle source over a SPIFFE bundle document', () => {
  it('answers its trust domain and no other', async () => {
    const domain = await createTestTrustDomain('lab.example', { now });
    const document = { keys: domain.bundle(), spiffe_sequence: 1, spiffe_refresh_hint: 300 };
    const read = vi.fn(() => document);
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read });

    expect(await bundles('lab.example', undefined, 'jwt-svid')).toEqual(document.keys);
    expect(read).toHaveBeenCalledTimes(1);
    expect(await bundles('other.example', undefined, 'jwt-svid')).toBeUndefined();
    expect(read).toHaveBeenCalledTimes(1);

    const svid = await domain.issueJwtSvid(RUNBOOK);
    expect(await verifyJwtSvid(svid, { bundles, audience: AUDIENCE, now })).toMatchObject({ ok: true });
    const elsewhere = await (await createTestTrustDomain('other.example', { now })).issueJwtSvid(RUNBOOK);
    expect(await verifyJwtSvid(elsewhere, { bundles, audience: AUDIENCE, now })).toMatchObject({ ok: false, reason: 'trust-domain' });
  });

  it('reads again on every question', async () => {
    const before = await createTestTrustDomain('lab.example', { now });
    const after = await createTestTrustDomain('lab.example', { now });
    let document: unknown = { keys: before.bundle() };
    const read = vi.fn(async () => document);
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read });

    expect(await verifyJwtSvid(await before.issueJwtSvid(RUNBOOK), { bundles, audience: AUDIENCE, now })).toMatchObject({ ok: true });
    // The authorities are rotated, and the next question is answered from the document as it is now.
    document = { keys: after.bundle() };
    const reads = read.mock.calls.length;
    expect(await bundles('lab.example')).toEqual(after.bundle());
    expect(await bundles('lab.example')).toEqual(after.bundle());
    expect(read).toHaveBeenCalledTimes(reads + 2);
    expect(await verifyJwtSvid(await after.issueJwtSvid(RUNBOOK), { bundles, audience: AUDIENCE, now })).toMatchObject({ ok: true });
    expect(await verifyJwtSvid(await before.issueJwtSvid(RUNBOOK), { bundles, audience: AUDIENCE, now })).toMatchObject({ ok: false });
  });

  it('a document that is not one throws', async () => {
    const domain = await createTestTrustDomain('lab.example', { now });
    const svid = await domain.issueJwtSvid(RUNBOOK);
    for (const document of [undefined, null, 'keys', domain.bundle(), {}, { keys: 'all of them' }, { keys: { 0: domain.bundle()[0] } }]) {
      const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read: () => document });
      // Asked through an async function, so a source that throws at once and one that rejects are held alike.
      await expect((async () => bundles('lab.example'))()).rejects.toThrow(/not a SPIFFE bundle document/);
      expect(await verifyJwtSvid(svid, { bundles, audience: AUDIENCE, now })).toMatchObject({ ok: false, reason: 'unavailable' });
    }
  });
});

describe('how often a bundle document source reads', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  /** A read held until the test lets it go, with the document it then gives, or the error it then fails with. */
  function heldRead(answer: () => unknown) {
    const gates: Array<() => void> = [];
    const read = vi.fn(
      () =>
        new Promise<unknown>((resolve, reject) => {
          gates.push(() => {
            try {
              resolve(answer());
            } catch (error) {
              reject(error);
            }
          });
        }),
    );
    const release = (): void => {
      for (const gate of gates.splice(0)) gate();
    };
    return { read, release };
  }

  it('reads once for every question asked while a read is under way, and each is answered from it', async () => {
    const domain = await createTestTrustDomain('lab.example', { now });
    const { read, release } = heldRead(() => ({ keys: domain.bundle() }));
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read });
    const asked = Array.from({ length: 8 }, () => bundles('lab.example'));
    release();
    expect(await Promise.all(asked)).toEqual(Array(8).fill(domain.bundle()));
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('reads once for tokens verified at once, junk among them, before any signature is checked', async () => {
    const domain = await createTestTrustDomain('lab.example', { now });
    const { read, release } = heldRead(() => ({ keys: domain.bundle() }));
    const source = bundleDocumentSource({ trustDomain: 'lab.example', read });
    // Junk: a token shaped as a JWT-SVID, naming an authority the bundle does not hold, signed by nobody.
    const encoded = (value: object): string => Buffer.from(JSON.stringify(value)).toString('base64url');
    const junk = `${encoded({ alg: 'ES256', kid: 'junk', typ: 'JWT' })}.${encoded({ sub: 'spiffe://lab.example/agents/runbook', aud: [AUDIENCE], exp: T0 / 1000 + 60, iat: T0 / 1000 })}.${'A'.repeat(86)}`;
    const tokens = [await domain.issueJwtSvid(RUNBOOK), ...Array(7).fill(junk)];
    // The read is let go once every verifier has asked the source.
    let asked = 0;
    const bundles: typeof source = (...args) => {
      const answer = source(...args);
      asked += 1;
      if (asked === tokens.length) release();
      return answer;
    };
    const results = await Promise.all(tokens.map((token) => verifyJwtSvid(token, { bundles, audience: AUDIENCE, now })));
    expect(results.map((result) => result.ok)).toEqual([true, ...Array(7).fill(false)]);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('reads again for a question asked once the read has settled, where it is given no maxAgeMs', async () => {
    const domain = await createTestTrustDomain('lab.example', { now });
    const read = vi.fn(async () => ({ keys: domain.bundle() }));
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read });
    await bundles('lab.example');
    await bundles('lab.example');
    expect(read).toHaveBeenCalledTimes(2);
  });

  it('reuses a read for maxAgeMs from when it began, and reads again after', async () => {
    vi.useFakeTimers({ toFake: ['performance'] });
    const before = await createTestTrustDomain('lab.example', { now });
    const after = await createTestTrustDomain('lab.example', { now });
    let document = { keys: before.bundle() };
    const read = vi.fn(async () => document);
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read, maxAgeMs: 2_000 });
    expect(await bundles('lab.example')).toEqual(before.bundle());
    // The authorities are rotated: a question within the age is answered from the read it reuses.
    document = { keys: after.bundle() };
    vi.advanceTimersByTime(1_999);
    expect(await bundles('lab.example')).toEqual(before.bundle());
    expect(read).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1);
    expect(await bundles('lab.example')).toEqual(after.bundle());
    expect(read).toHaveBeenCalledTimes(2);
  });

  it.each<[string, () => unknown]>([
    ['rejects', () => {
      throw new Error('bundle endpoint unavailable');
    }],
    ['gives no bundle document', () => ({ keys: 'all of them' })],
  ])('does not reuse a read that %s: each question asked while it was under way fails with it, and the next reads again', async (_name, failing) => {
    const domain = await createTestTrustDomain('lab.example', { now });
    let answer = failing;
    const { read, release } = heldRead(() => answer());
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read, maxAgeMs: 60_000 });
    const asked = [bundles('lab.example'), bundles('lab.example')];
    release();
    for (const outcome of await Promise.allSettled(asked)) expect(outcome.status).toBe('rejected');
    expect(read).toHaveBeenCalledTimes(1);
    answer = () => ({ keys: domain.bundle() });
    const next = bundles('lab.example');
    release();
    expect(await next).toEqual(domain.bundle());
    expect(read).toHaveBeenCalledTimes(2);
  });

  it.each([Number.NaN, -1, Number.POSITIVE_INFINITY, 2 ** 31, '50', null])('refuses a maxAgeMs of %s when it is made, and reads nothing', (maxAgeMs) => {
    const read = vi.fn(() => ({ keys: [] }));
    expect(() => bundleDocumentSource({ trustDomain: 'lab.example', read, maxAgeMs: maxAgeMs as number })).toThrow(RangeError);
    expect(read).not.toHaveBeenCalled();
  });

  it('takes a maxAgeMs of 0, which reuses nothing once a read has settled', async () => {
    const domain = await createTestTrustDomain('lab.example', { now });
    const read = vi.fn(async () => ({ keys: domain.bundle() }));
    const bundles = bundleDocumentSource({ trustDomain: 'lab.example', read, maxAgeMs: 0 });
    await bundles('lab.example');
    await bundles('lab.example');
    expect(read).toHaveBeenCalledTimes(2);
  });
});
