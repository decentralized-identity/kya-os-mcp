import { decodeJwt } from 'jose';
import { describe, expect, it } from 'vitest';
import { createTestIdentity, createTestTrustDomain, testDidResolver } from '../testing.js';

describe('a test identity', () => {
  it.each<[string, `did:web:${string}` | undefined]>([
    ['an accountable entity’s did:web', 'did:web:acme.example'],
    ['an agent’s did:key', undefined],
  ])('publishes, as %s, its signing key under assertionMethod, the relationship a proof is held to', async (_name, didWeb) => {
    const identity = await createTestIdentity(didWeb);
    expect(identity.document.assertionMethod).toEqual([identity.signer.kid]);
    expect(identity.document.verificationMethod?.map(({ id }) => id)).toEqual([identity.signer.kid]);
    // A resolver serves the document that says so, whichever kind of DID it is.
    const resolved = await testDidResolver(identity).resolve(identity.did);
    expect(resolved?.assertionMethod).toEqual([identity.signer.kid]);
  });
});

describe('a test trust domain', () => {
  it('is not made with a clock that is not a function', async () => {
    await expect(createTestTrustDomain('prod.example', { now: 42 as never })).rejects.toThrow(new TypeError('now must be a function'));
  });

  it('dates what it issues by the system clock when it is given none', async () => {
    const domain = await createTestTrustDomain('prod.example');
    const before = Math.floor(Date.now() / 1000);
    const { iat } = decodeJwt(await domain.issueJwtSvid({ path: '/ns/agents/sa/planner', audience: 'kya' }));
    expect(iat).toBeGreaterThanOrEqual(before);
    expect(iat).toBeLessThanOrEqual(Math.floor(Date.now() / 1000));
  });

  it('issues nothing on a clock that gives no instant', async () => {
    const domain = await createTestTrustDomain('prod.example', { now: () => Number.NaN });
    await expect(domain.issueJwtSvid({ path: '/ns/agents/sa/planner', audience: 'kya' })).rejects.toThrow(
      new RangeError('The clock a test JWT-SVID is dated by gives no instant: got NaN'),
    );
  });
});
