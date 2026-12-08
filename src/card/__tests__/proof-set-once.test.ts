/**
 * SPEC-ENTITY-CARD.md §12.12: a Card credential's proof set that holds one proof many times costs
 * one check of it, counted by the signature checks the proof check makes.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import { RFC_8785 } from '../attestation-credential.js';
import { checkEddsaJcs2022Proof } from '../data-integrity.js';
import { ed25519VerifyRaw } from '../proof/canonical.js';
import { kybCredential } from './attestation-helpers.js';
import { identity } from './signed-chain-helpers.js';

vi.mock('../proof/canonical.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../proof/canonical.js')>();
  return { ...actual, ed25519VerifyRaw: vi.fn(actual.ed25519VerifyRaw) };
});

const didResolver = createDidKeyResolver();
const issuer = identity();
const vc = kybCredential(issuer, 'did:web:example.com');
const proof = vc.proof as Record<string, unknown>;
const check = (proofs: unknown) =>
  checkEddsaJcs2022Proof({ ...vc, proof: proofs }, didResolver, 'assertionMethod', undefined, { canonical: RFC_8785, cardCredential: true });

describe('a proof set of a Card credential', () => {
  beforeEach(() => vi.mocked(ed25519VerifyRaw).mockClear());

  it('checks a proof it holds many times once, its members in any order', async () => {
    const reordered = Object.fromEntries(Object.entries(proof).reverse());
    expect(await check([...Array<unknown>(500).fill(proof), reordered])).toEqual({ valid: true });
    expect(ed25519VerifyRaw).toHaveBeenCalledTimes(1);
  });

  it('checks each distinct proof, and stops at the first whose signature does not verify', async () => {
    const forged = { ...proof, created: '2026-01-02T00:00:00Z' };
    expect(await check([proof, forged, forged, { ...forged, created: '2026-01-03T00:00:00Z' }])).toMatchObject({ valid: false, code: 'invalid_proof' });
    expect(vi.mocked(ed25519VerifyRaw).mock.calls.length).toBeLessThanOrEqual(2);
  });
});
