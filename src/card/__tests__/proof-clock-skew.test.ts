/**
 * How far a proof's window may stand from the verifier's clock (SPEC-ENTITY-CARD.md §8.2): 5 seconds
 * by default, and never more than 600, the largest skew of SPEC.md §10.1.
 *
 * The skew is added to a window of at most 60 seconds, so without a limit it decides alone how long
 * a captured proof stays good, and how long its nonce must be kept.
 */
import { describe, expect, it, vi } from 'vitest';
import { buildCardProof, verifyCardProof, type CardProofMeta, type ProofSigner, type VerifyProofDeps } from '../index.js';
import { requireProof } from '../middleware.js';
import { AUD, NONCE, PROOF_KEY, REQ, T0, clock, deps, keypair } from './proof-helpers.js';

/** A `skewSec` as a JavaScript caller may give it, whatever its type. */
const skewed = (skewSec: unknown): Partial<VerifyProofDeps> => ({ skewSec }) as Partial<VerifyProofDeps>;

async function mint(signer: ProofSigner): Promise<CardProofMeta> {
  return (await buildCardProof(REQ, signer, { audience: AUD, nonce: NONCE, now: clock }))[PROOF_KEY];
}

/** Values no verifier may be told to allow, and how the error names each. */
const REFUSED: [string, unknown, string][] = [
  ['a second more than the limit', 601, '601'],
  ['an hour', 3600, '3600'],
  ['no limit at all', Number.POSITIVE_INFINITY, 'Infinity'],
  ['NaN, such as Number(process.env.UNSET)', Number.NaN, 'NaN'],
  ['less than none', -1, '-1'],
  ['a numeric string', '5', 'a value "5"'],
  ['null', null, 'a value of type null'],
];

describe('the clock skew a card proof verifier allows', () => {
  it.each(REFUSED)('refuses %s where the guard is built', async (_name, skewSec, named) => {
    const { publicJwk } = await keypair();

    expect(() => requireProof(deps(publicJwk, skewed(skewSec)))).toThrow(
      new TypeError(`[kya-os] skewSec must be a number of seconds from 0 to 600 (got ${named})`),
    );
  });

  it.each(REFUSED)('refuses %s in verifyCardProof, before any seam is asked', async (_name, skewSec, named) => {
    const { signer, publicJwk } = await keypair();
    const resolveKey = vi.fn(() => publicJwk);
    const consumeNonceIfFresh = vi.fn(() => true);

    await expect(
      verifyCardProof(await mint(signer), REQ, deps(publicJwk, { resolveKey, consumeNonceIfFresh, ...skewed(skewSec) })),
    ).rejects.toThrow(new TypeError(`[kya-os] skewSec must be a number of seconds from 0 to 600 (got ${named})`));
    expect(resolveKey).not.toHaveBeenCalled();
    expect(consumeNonceIfFresh).not.toHaveBeenCalled();
  });

  it.each([
    ['none', 0],
    ['the default', undefined, 5],
    ['the most there may be', 600],
  ])('holds the window with %s', async (_name, skewSec, allowed = skewSec as number) => {
    const { signer, publicJwk } = await keypair();
    const proof = await mint(signer);
    const at = async (seconds: number) =>
      (await verifyCardProof(proof, REQ, deps(publicJwk, { ...skewed(skewSec), now: () => T0 + seconds * 1000 }))).reasons;

    expect(await at(-allowed)).toEqual([]);
    expect(await at(-allowed - 1)).toEqual(['created_in_future']);
    expect(await at(60 + allowed)).toEqual([]);
    expect(await at(60 + allowed + 1)).toEqual(['expired']);
  });
});
