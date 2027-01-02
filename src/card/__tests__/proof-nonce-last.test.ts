/**
 * `verifyCardProof` consumes a proof's nonce last (SPEC-ENTITY-CARD.md §11.2 step 11).
 *
 * The nonce travels in the clear. Were it consumed before every other check held, anyone who saw a
 * request could send a forged copy first, and the request itself would then be refused as a replay.
 */
import { describe, expect, it } from 'vitest';
import { buildCardProof, InMemoryNonceCache, verifyCardProof, type CardProofMeta, type ProofSigner, type VerifyProofDeps } from '../index.js';
import { AUD, NONCE, PROOF_KEY, REQ, T0, clock, deps, es256Keypair, keypair } from './proof-helpers.js';

const mint = async (signer: ProofSigner): Promise<CardProofMeta> =>
  (await buildCardProof(REQ, signer, { audience: AUD, nonce: NONCE, now: clock }))[PROOF_KEY];

/** `proof` with the first character of its signature changed. */
function withChangedSignature(proof: CardProofMeta): CardProofMeta {
  const [header, , signature] = proof.jws.split('.') as [string, string, string];
  return { ...proof, jws: `${header}..${signature.startsWith('A') ? 'B' : 'A'}${signature.slice(1)}` };
}

/** Copies of a request's proof that carry its nonce and are refused once a key has been read, and what refuses each. */
const REFUSED: [string, string, (proof: CardProofMeta) => Promise<CardProofMeta>, Partial<VerifyProofDeps>][] = [
  ['whose signature was changed', 'invalid_signature', async (proof) => withChangedSignature(proof), {}],
  ['signed with a key of its sender', 'invalid_signature', async () => mint((await keypair()).signer), {}],
  ['signed with a key of another type', 'alg_key_mismatch', async () => mint((await es256Keypair()).signer), {}],
  ['whose key its DID does not list', 'kid_not_in_did_document', async (proof) => proof, { resolveDidKeys: () => [] }],
  ['whose token is bound to another key', 'cnf_token_mismatch', async (proof) => proof, { tokenCnfJkt: 'another-key' }],
];

describe('the nonce of a proof is consumed last', () => {
  it.each(REFUSED)('leaves the nonce to the request when a copy %s came first', async (_name, reason, copyOf, over) => {
    const { signer, publicJwk } = await keypair();
    const seams = deps(publicJwk, { consumeNonceIfFresh: new InMemoryNonceCache({ now: () => T0 }).consume });
    const proof = await mint(signer);

    expect((await verifyCardProof(await copyOf(proof), REQ, { ...seams, ...over })).reasons).toContain(reason);
    expect((await verifyCardProof(proof, REQ, seams)).reasons).toEqual([]);
    expect((await verifyCardProof(proof, REQ, seams)).reasons).toEqual(['nonce_replayed']);
  });
});
