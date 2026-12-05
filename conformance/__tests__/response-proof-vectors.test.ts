/**
 * The `signed-proof/response-proof-*` vectors (suite 1.15.0) each have to turn on one rule of how a caller
 * holds a response proof to the request proof it sent (SPEC.md §7.8), and nothing else. A negative
 * one that failed for a broken signature would pass an implementation that never reads
 * `requestProofDigest`, so each is held here to the reason the reference refuses it for, and the
 * committed file to what its generator writes.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  MemoryNonceCacheProvider,
  PROOF_VERIFICATION_ERROR_CODES,
  ProofVerifier,
  requestProofDigest,
  type DetachedProof,
  type ProofVerificationResult,
} from '../../src/index.js';
import { ClockProvider, FetchProvider } from '../../src/providers/base.js';
import type { Ed25519JWK } from '../../src/utils/crypto-service.js';
import { VECTORS_DIR, loadVectors } from '../loader.js';
import { vectorFileText } from '../numbers-as-written.js';
import { ReferenceConformanceAdapter } from '../reference-adapter.js';
import { responseProofVectorFile } from '../response-proof-vectors.js';
import type { SignedProofInput } from '../types.js';
import { crypto, hash } from './helpers/delegation-vectors.js';

const vectors = loadVectors();
const responseProofs = vectors.filter(({ id }) => id.startsWith('signed-proof/response-proof-'));
const inputOf = (name: string): SignedProofInput => {
  const vector = responseProofs.find(({ id }) => id === `signed-proof/response-proof-${name}`);
  if (vector === undefined) throw new Error(`missing vector signed-proof/response-proof-${name}`);
  return vector.input as SignedProofInput;
};
const proofOf = (name: string) => inputOf(name).proof as DetachedProof;

class PinnedClock extends ClockProvider {
  constructor(private readonly nowMs: number) {
    super();
  }
  now = (): number => this.nowMs;
  isWithinSkew = (timestampMs: number, skewSeconds: number): boolean => Math.abs(this.nowMs - timestampMs) <= skewSeconds * 1000;
  hasExpired = (expiresAt: number): boolean => this.nowMs > expiresAt;
  calculateExpiry = (ttlSeconds: number): number => this.nowMs + ttlSeconds * 1000;
  format = (timestamp: number): string => new Date(timestamp).toISOString();
}
class NoFetch extends FetchProvider {
  resolveDID = async (): Promise<null> => null;
  fetchStatusList = async (): Promise<null> => null;
  fetchDelegationChain = async (): Promise<never[]> => [];
  fetch = async (): Promise<Response> => new Response('not found', { status: 404 });
}

/** How the reference verifier holds the vector's proof to what its caller holds. */
function verified(name: string): Promise<ProofVerificationResult> {
  const input = inputOf(name);
  const verifier = new ProofVerifier({
    cryptoProvider: crypto,
    clockProvider: new PinnedClock(input.now * 1000),
    nonceCacheProvider: new MemoryNonceCacheProvider(),
    fetchProvider: new NoFetch(),
    timestampSkewSeconds: input.skewSeconds,
  });
  return verifier.verifyProof(input.proof as DetachedProof, input.publicKeyJwk as Ed25519JWK, input.expected as never);
}

describe('the committed response proof vector file', () => {
  it('is what its generator writes, on every run', async () => {
    const committed = readFileSync(join(VECTORS_DIR, 'signed-proof-response-proof.json'), 'utf8').replace(/\r\n/g, '\n');
    expect(vectorFileText(await responseProofVectorFile(), 'signed-proof-response-proof.json', [])).toBe(committed);
  });
});

describe('signed-proof/response-proof-* vectors', () => {
  it('own, identical-call: two calls of one tool with the same arguments have one requestHash and two request proofs', async () => {
    expect(proofOf('own').meta.requestHash).toBe(proofOf('identical-call-own').meta.requestHash);
    const [first, second] = [inputOf('own').expected!.requestProof, inputOf('identical-call-own').expected!.requestProof];
    expect(await requestProofDigest(first, hash)).not.toBe(await requestProofDigest(second, hash));
    expect(proofOf('own').meta.requestProofDigest).toBe(await requestProofDigest(first, hash));
    expect(await verified('own')).toMatchObject({ valid: true });
  });

  it.each(['identical-call', 'identical-call-crossed', 'card-identical-call', 'delegation-chain-other-call', 'refused-other-call'])(
    '%s: is refused for naming another request proof, and verifies once held to its own',
    async (name) => {
      expect(await verified(name)).toMatchObject({
        valid: false,
        errorCode: PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH,
        details: { binding: 'request-proof' },
      });
    },
  );

  it.each(['padded', 'white-space', 'card-attached'])(
    '%s: the request proof held has no signed form, so the response proof is refused as naming another',
    async (name) => {
      await expect(requestProofDigest(inputOf(name).expected!.requestProof, hash)).rejects.toThrow();
      expect(await verified(name)).toMatchObject({
        valid: false,
        errorCode: PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH,
        details: { binding: 'request-proof' },
      });
    },
  );

  it('unbound: a response proof that names its session alone is refused for naming no request proof', async () => {
    expect(proofOf('unbound').meta.requestProofDigest).toBeUndefined();
    expect(await verified('unbound')).toMatchObject({
      valid: false,
      errorCode: PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH,
      details: { binding: 'request-proof-unbound' },
    });
  });

  it('digest-swapped: the claim is covered by the signature', async () => {
    expect(proofOf('digest-swapped').meta.requestProofDigest).toBe(
      await requestProofDigest(inputOf('digest-swapped').expected!.requestProof, hash),
    );
    expect(await verified('digest-swapped')).toMatchObject({
      valid: false,
      errorCode: PROOF_VERIFICATION_ERROR_CODES.INVALID_JWS_SIGNATURE,
    });
  });

  it('card, card-names-neither: a Card response proof has no session, and one that names neither is no proof', async () => {
    expect(proofOf('card').meta).not.toHaveProperty('sessionId');
    expect(await verified('card')).toMatchObject({ valid: true });
    expect(proofOf('card-names-neither').meta).not.toHaveProperty('sessionId');
    expect(proofOf('card-names-neither').meta).not.toHaveProperty('requestProofDigest');
    expect(await verified('card-names-neither')).toMatchObject({
      valid: false,
      errorCode: PROOF_VERIFICATION_ERROR_CODES.INVALID_PROOF_STRUCTURE,
    });
  });

  it('delegation-chain, refused: a response proof names the call and the chain, on an allowed call and on a refusal', async () => {
    for (const name of ['delegation-chain', 'refused']) {
      expect(proofOf(name).meta).toMatchObject({
        requestProofDigest: expect.stringMatching(/^sha256:/),
        delegationRef: expect.any(String),
        delegationChainDigest: expect.stringMatching(/^sha256:/),
      });
      expect(await verified(name)).toMatchObject({ valid: true });
    }
    expect(proofOf('refused').meta).toMatchObject({ outcome: 'denied' });
  });

  it('detached, spare-bits, card-spare-bits: another writing of one request proof has its digest', async () => {
    for (const name of ['detached', 'spare-bits', 'card-spare-bits']) {
      const held = inputOf(name).expected!.requestProof as { jws: string };
      expect(held.jws).not.toBe((inputOf(name.startsWith('card') ? 'card' : 'own').expected!.requestProof as { jws: string }).jws);
      expect(await verified(name)).toMatchObject({ valid: true });
    }
  });

  it('have the verdict the reference adapter reaches', async () => {
    const adapter = new ReferenceConformanceAdapter();
    expect(responseProofs).toHaveLength(20);
    for (const vector of responseProofs) {
      expect((await adapter.verifySignedProof(vector.input as SignedProofInput)).outcome, vector.id).toBe(vector.expected);
    }
  });
});
