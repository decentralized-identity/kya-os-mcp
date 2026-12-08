/**
 * The trust bundle of one trust domain, read from its SPIFFE bundle document as
 * `spire-server bundle show -format spiffe` prints it, and a verifier of this package reading its
 * own authorities from it.
 */
import { describe, expect, it, vi } from 'vitest';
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
