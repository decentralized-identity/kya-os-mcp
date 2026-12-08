/**
 * A workload's own side of a WIMSE call, made as a production workload makes it: the WIT-SVID its
 * Workload API answers, held with its key, and a proof signed for one request, which the library's
 * own verifier takes.
 */
import { decodeJwt, decodeProtectedHeader, exportJWK, generateKeyPair } from 'jose';
import { describe, expect, it } from 'vitest';
import { MemoryNonceCacheProvider } from '../../../providers/index.js';
import type { WorkloadApiWitSvidResponse } from '../../spiffe/index.js';
import { createTestTrustDomain, createTestWorkloadApi, testTrustBundles, type TestTrustDomain } from '../../spiffe/testing.js';
import { createWorkloadIdentityVerifier, holdWit, signWorkloadProof, tokenHash, type IssuedWit, type WorkloadProofRequest } from '../index.js';

const T0 = Date.parse('2026-11-20T09:00:00Z');
const now = (): number => T0;
const ORIGIN = 'https://records.lab.example';
const PATH = '/records/read';
const TARGET = `${ORIGIN}${PATH}`;
const REQUEST: WorkloadProofRequest = { method: 'POST', path: PATH };
const REQUEST_PROOF = 'eyJhbGciOiJFZERTQSJ9..c2lnbmF0dXJl';
const TRANSACTION = 'eyJ0eXAiOiJ0eG4rand0In0.eyJ0eG4iOiJ0LTEifQ.c2ln';

/** The one WIT-SVID the Workload API answers the workload at `path` with. */
async function issuedTo(domain: TestTrustDomain, path: string): Promise<IssuedWit> {
  const api = createTestWorkloadApi({ domain, path });
  const answer: WorkloadApiWitSvidResponse = await (api.fetchWitSvid as NonNullable<typeof api.fetchWitSvid>)({});
  const [issued] = answer.svids;
  if (issued === undefined) throw new Error('the Workload API served no WIT-SVID');
  return { spiffeId: issued.spiffeId, witSvid: issued.witSvid, witSvidKey: issued.witSvidKey };
}

async function setup() {
  const domain = await createTestTrustDomain('lab.example', { now });
  const issued = await issuedTo(domain, '/agents/runbook');
  const verifier = createWorkloadIdentityVerifier({
    bundles: testTrustBundles(domain),
    audience: ORIGIN,
    workloadProofs: { targets: [ORIGIN], replay: new MemoryNonceCacheProvider() },
    now,
  });
  const verify = (wit: string, proof: string, request: WorkloadProofRequest = REQUEST) => verifier.verify({ wit, proof, request });
  return { domain, issued, verify };
}

describe('a workload holds its WIT and signs the proof of each request', () => {
  it('a proof it signs verifies', async () => {
    const { issued, verify } = await setup();
    const held = await holdWit(issued);
    expect(held.token).toBe(issued.witSvid);
    expect(held.alg).toBe('ES256');

    const proof = await signWorkloadProof(held, { target: `${TARGET}?page=2`, method: 'POST' }, { now });
    expect(decodeProtectedHeader(proof)).toMatchObject({ typ: 'wpt+jwt', alg: 'ES256' });
    const claims = decodeJwt(proof);
    expect(claims).toMatchObject({ aud: TARGET, exp: T0 / 1000 + 60, htm: 'POST', wth: await tokenHash(issued.witSvid) });
    expect(claims.jti).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(claims).not.toHaveProperty('tth');
    expect(claims).not.toHaveProperty('oth');
    const second = decodeJwt(await signWorkloadProof(held, { target: TARGET, method: 'POST' }, { now }));
    expect(second.jti).not.toBe(claims.jti);

    expect(await verify(held.token, proof)).toMatchObject({ ok: true, identity: { spiffeId: issued.spiffeId, form: 'wit' } });
    expect(await verify(held.token, proof)).toMatchObject({ ok: false, reason: 'proof-replayed' });
  });

  it('it binds each other token', async () => {
    const { issued, verify } = await setup();
    const held = await holdWit(issued);
    const otherTokens = { 'Kya-Os-Proof': REQUEST_PROOF, 'x-second': 'second-token' };
    const input = { target: TARGET, method: 'POST', transactionToken: TRANSACTION, otherTokens };
    const proof = await signWorkloadProof(held, input, { now });
    expect(decodeJwt(proof)).toMatchObject({
      tth: await tokenHash(TRANSACTION),
      oth: { 'kya-os-proof': await tokenHash(REQUEST_PROOF), 'x-second': await tokenHash('second-token') },
    });

    const carried = { 'kya-os-proof': REQUEST_PROOF, 'x-second': 'second-token' };
    expect(await verify(held.token, proof, { ...REQUEST, transactionToken: TRANSACTION, otherTokens: carried })).toMatchObject({ ok: true });
    // The same proof, joined to a request that carries another proof of its own, proves nothing.
    const joined = await signWorkloadProof(held, input, { now });
    const elsewhere = { ...carried, 'kya-os-proof': 'eyJhbGciOiJFZERTQSJ9..YW5vdGhlcg' };
    expect(await verify(held.token, joined, { ...REQUEST, transactionToken: TRANSACTION, otherTokens: elsewhere })).toMatchObject({
      ok: false,
      reason: 'proof-other-tokens',
    });
  });

  it('a key that is not the WIT\'s is refused', async () => {
    const { domain, issued } = await setup();
    const intruder = await issuedTo(domain, '/workloads/intruder');
    // The agent's WIT, copied, with a key of the intruder's own.
    await expect(holdWit({ ...issued, witSvidKey: intruder.witSvidKey })).rejects.toThrow(/is not the key the WIT confirms/);
    await expect(holdWit({ ...intruder, witSvidKey: issued.witSvidKey })).rejects.toThrow(/is not the key the WIT confirms/);
    // The WIT's own public key, with another key's private part: only a signature tells them apart.
    const mixed = { ...(JSON.parse(issued.witSvidKey) as object), d: (JSON.parse(intruder.witSvidKey) as { d: string }).d };
    await expect(holdWit({ ...issued, witSvidKey: JSON.stringify(mixed) })).rejects.toThrow(/is not the key the WIT confirms/);
    await expect(holdWit(intruder)).resolves.toMatchObject({ token: intruder.witSvid });
    // The agent's WIT and key, under a SPIFFE ID the WIT does not name.
    await expect(holdWit({ ...issued, spiffeId: intruder.spiffeId })).rejects.toThrow(/is not the SPIFFE ID the WIT names/);
    // A WIT that confirms no key with its algorithm, or none at all, or is no WIT.
    const key = await generateKeyPair('ES256', { extractable: true });
    const { alg: _alg, ...publicJwk } = await exportJWK(key.publicKey);
    const witSvidKey = JSON.stringify(await exportJWK(key.privateKey));
    for (const cnf of [{ jwk: publicJwk }, undefined]) {
      const wit = await domain.issueWit({ path: '/agents/runbook', claims: { cnf } });
      await expect(holdWit({ spiffeId: wit.spiffeId, witSvid: wit.token, witSvidKey })).rejects.toThrow(/does not confirm a key with its alg/);
    }
    await expect(holdWit({ ...issued, witSvid: 'not-a-wit' })).rejects.toThrow(/does not confirm a key with its alg/);
  });

  it("SPIRE's key with no alg is held", async () => {
    const { issued, verify } = await setup();
    const { alg: _alg, ...spireKey } = JSON.parse(issued.witSvidKey) as Record<string, unknown>;
    expect(Object.keys(spireKey).sort()).toEqual(['crv', 'd', 'kty', 'x', 'y']);
    const held = await holdWit({ ...issued, witSvidKey: JSON.stringify(spireKey) });
    expect(held.alg).toBe('ES256');
    const proof = await signWorkloadProof(held, { target: TARGET, method: 'POST' }, { now });
    expect(await verify(held.token, proof)).toMatchObject({ ok: true, identity: { spiffeId: issued.spiffeId } });
  });
});
