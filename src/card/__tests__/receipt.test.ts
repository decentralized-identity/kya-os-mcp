/**
 * The server's receipt for an Entity Card call (`createCardReceipts`, SPEC.md §7.8).
 *
 * The Card form has no session. A receipt that names the request proof it answers needs none, so a
 * Card server can sign one; and because the request proof is the call's own, the receipt is for
 * that call and not for every call with the same tool and arguments.
 *
 * On an allowed call the receipt names only the request proof `requireProof` verified, which it
 * takes from the guard's pass. A request proof read from the call and never verified could be
 * copied from another caller's call, and that caller would take the receipt as its own.
 *
 * Every receipt is verified as the caller verifies it: with the server's key, the call it sent, the
 * result it received, and the request proof it sent with the call.
 */
import { describe, expect, it } from 'vitest';
import {
  buildCardProof,
  createCardReceipts,
  requestProofDigest,
  requireProof,
  type CardProofMeta,
  type CardProofPass,
  type CardReceiptCall,
} from '../index.js';
import { digestDelegationChain } from '../../delegation/chain-digest.js';
import { delegationRefOf } from '../../delegation/delegation-ref.js';
import { NoSignedFormError } from '../../delegation/signed-form.js';
import { PROOF_VERIFICATION_ERROR_CODES } from '../../proof/errors.js';
import type { ToolRequest } from '../../proof/generator.js';
import {
  CHAIN,
  jwkFor,
  makeIdentity,
  makeVerifier,
  payloadOf,
} from '../../proof/__tests__/helpers/chain-bound-proofs.js';
import { nodeCrypto, nodeHash as hash } from '../../__tests__/utils/node-crypto-provider.js';
import { AUD, NONCE, PROOF_KEY, REQ, clock, deps, keypair } from './proof-helpers.js';

const RESULT = { data: [{ type: 'text', text: 'three ledgers' }] };

/** A Card call of REQ as it arrives, its request proof in `params._meta`, and the guard's pass on it. */
async function cardCall(nonce = NONCE): Promise<{ request: ToolRequest; requestProof: CardProofMeta; verified: CardProofPass }> {
  const { signer, publicJwk } = await keypair();
  const meta = await buildCardProof(REQ, signer, { audience: AUD, nonce, now: clock });
  const request = { ...REQ, params: { ...REQ.params, _meta: meta } };
  const verdict = await requireProof(deps(publicJwk))(request, meta);
  if (!verdict.ok) throw new Error(`the guard refused the proof: ${verdict.error.reasons.join(', ')}`);
  return { request, requestProof: meta[PROOF_KEY], verified: verdict };
}

/** The guard's verdict on `request` under a key that did not sign its proof: a refusal. */
async function refusedByGuard(request: ToolRequest) {
  const { publicJwk: otherKey } = await keypair();
  return requireProof(deps(otherKey))(request, (request.params as { _meta?: unknown } | undefined)?._meta);
}

/** The receipts of a server with a fresh key, and what its caller verifies them with. */
async function server(options: { bindResponseProofs?: boolean } = { bindResponseProofs: true }) {
  const identity = await makeIdentity();
  return { identity, receipts: createCardReceipts({ identity, crypto: nodeCrypto, ...options }), jwk: jwkFor(identity) };
}

describe("requireProof's pass", () => {
  it('carries the request proof it verified, as it read it', async () => {
    const { requestProof, verified } = await cardCall();
    expect(verified.requestProof).toBe(requestProof);
  });
});

describe('a Card receipt', () => {
  it('names the request proof the guard verified, with no session, and verifies against the call', async () => {
    const { identity, receipts, jwk } = await server();
    const { request, requestProof, verified } = await cardCall();

    const receipt = await receipts.sign({ request, verified, response: RESULT });

    expect(receipt.meta).not.toHaveProperty('sessionId');
    expect(payloadOf(receipt)).not.toHaveProperty('sessionId');
    expect(receipt.meta.audience).toBe(identity.did);
    expect(receipt.meta.requestProofDigest).toBe(await requestProofDigest(requestProof, hash));
    // The caller verifies with the call it sent, `_meta` and all.
    const result = await makeVerifier().verifyProof(receipt, jwk, { request, response: RESULT, requestProof });
    expect(result).toMatchObject({ valid: true });
  });

  it('is refused for another call with the same tool and arguments', async () => {
    const { receipts, jwk } = await server();
    const first = await cardCall();
    const second = await cardCall(`${NONCE}-second`);

    const receipt = await receipts.sign({ request: first.request, verified: first.verified, response: RESULT });

    expect(receipt.meta.requestHash).toBe(
      (await receipts.sign({ request: second.request, verified: second.verified, response: RESULT })).meta.requestHash,
    );
    const result = await makeVerifier().verifyProof(receipt, jwk, {
      request: second.request, response: RESULT, requestProof: second.requestProof,
    });
    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
    expect(result.details).toEqual({ binding: 'request-proof' });
  });

  it('records a refusal, naming the request proof and the chain it was shown', async () => {
    const { receipts, jwk } = await server();
    const { request, requestProof } = await cardCall();

    const receipt = await receipts.sign({
      request, requestProof, outcome: 'denied', reason: 'insufficient_scope', delegationChain: CHAIN,
    });

    expect(receipt.meta).toMatchObject({
      outcome: 'denied',
      reason: 'insufficient_scope',
      requestProofDigest: await requestProofDigest(requestProof, hash),
      delegationRef: await delegationRefOf(CHAIN[2], hash),
      delegationChainDigest: (await digestDelegationChain(CHAIN, hash)).chain,
    });
    expect(receipt.meta).not.toHaveProperty('responseHash');
    const result = await makeVerifier().verifyProof(receipt, jwk, {
      request, requestProof, delegationChain: CHAIN, outcome: 'denied',
    });
    expect(result).toMatchObject({ valid: true });
  });

  it('records the refusal of a request proof the guard refused, naming it as evidence', async () => {
    const { receipts, jwk } = await server();
    const { request, requestProof } = await cardCall();
    expect((await refusedByGuard(request)).ok).toBe(false);

    const receipt = await receipts.sign({ request, requestProof, outcome: 'denied', reason: 'proof_invalid' });

    expect(receipt.meta.requestProofDigest).toBe(await requestProofDigest(requestProof, hash));
    const result = await makeVerifier().verifyProof(receipt, jwk, { request, requestProof, outcome: 'denied' });
    expect(result).toMatchObject({ valid: true });
  });

  it('names its session too when the call has one', async () => {
    const { receipts, jwk } = await server();
    const { request, requestProof, verified } = await cardCall();

    const receipt = await receipts.sign({ request, verified, response: RESULT, sessionId: 'sess_card', scopeId: 'search:read' });

    expect(receipt.meta).toMatchObject({ sessionId: 'sess_card', scopeId: 'search:read' });
    expect((await makeVerifier().verifyProof(receipt, jwk, { request, requestProof, response: RESULT })).valid).toBe(true);
  });

  it('is not signed for a request proof with no signed form and no session: it would name no call', async () => {
    const { receipts } = await server();
    const { request, requestProof, verified } = await cardCall();
    const padded = { ...requestProof, jws: `${requestProof.jws}==` };
    const passOfPadded = { ...verified, requestProof: padded };

    await expect(receipts.sign({ request, verified: passOfPadded, response: RESULT })).rejects.toThrow(NoSignedFormError);
    await expect(receipts.sign({ request, requestProof: padded, outcome: 'denied' })).rejects.toThrow(NoSignedFormError);
    await expect(receipts.sign({ request, outcome: 'denied' })).rejects.toThrow(NoSignedFormError);
    // With a session, it names that and no request proof.
    const named = await receipts.sign({ request, verified: passOfPadded, response: RESULT, sessionId: 'sess_card' });
    expect(named.meta).not.toHaveProperty('requestProofDigest');
  });

  describe('of an allowed call', () => {
    it('is not signed for a request proof read from the call and not verified', async () => {
      const { receipts } = await server();
      // Another caller's request proof, copied into this call: the guard never verified it for it.
      const { request } = await cardCall();
      const { requestProof: copied } = await cardCall(`${NONCE}-copied`);
      const raw = { request, requestProof: copied, response: RESULT } as unknown as CardReceiptCall;

      await expect(receipts.sign(raw)).rejects.toThrow(new TypeError(
        '[kya-os] createCardReceipts: an allowed call names only the request proof requireProof verified: pass its pass as verified, not a requestProof',
      ));
      await expect(receipts.sign({ ...raw, outcome: 'allowed' } as CardReceiptCall)).rejects.toThrow(TypeError);
      // Without bindResponseProofs too: what an allowed call takes does not depend on the option.
      const { receipts: plain } = await server({});
      await expect(plain.sign({ ...raw, sessionId: 'sess_card' } as CardReceiptCall)).rejects.toThrow(TypeError);
    });

    it('is not signed with no pass, unless a session names the call', async () => {
      const { receipts } = await server();
      const { request } = await cardCall();

      await expect(receipts.sign({ request, response: RESULT })).rejects.toThrow(new TypeError(
        '[kya-os] createCardReceipts: an allowed call needs the pass requireProof gave it (verified), or the sessionId that names it',
      ));
      const named = await receipts.sign({ request, response: RESULT, sessionId: 'sess_card' });
      expect(named.meta.sessionId).toBe('sess_card');
      expect(named.meta).not.toHaveProperty('requestProofDigest');
    });

    it('is not signed with a refused verdict, or anything else, given as the pass', async () => {
      const { receipts } = await server();
      const { request } = await cardCall();
      const refused = await refusedByGuard(request);
      expect(refused.ok).toBe(false);

      for (const verified of [refused, { ok: true }, 'pass']) {
        const call = { request, verified, response: RESULT } as unknown as CardReceiptCall;
        await expect(receipts.sign(call)).rejects.toThrow(
          new TypeError('[kya-os] createCardReceipts: verified must be the pass requireProof gave the call'),
        );
      }
    });
  });

  it('is not signed for a refusal given a pass', async () => {
    const { receipts } = await server();
    const { request, verified } = await cardCall();
    const call = { request, verified, outcome: 'denied' } as unknown as CardReceiptCall;

    await expect(receipts.sign(call)).rejects.toThrow(new TypeError(
      '[kya-os] createCardReceipts: a refusal names the request proof the call carried, as requestProof, not a pass as verified',
    ));
  });

  describe('without bindResponseProofs, as the 1.x default', () => {
    it('names the session it is given, and no request proof', async () => {
      const { receipts, jwk } = await server({});
      const { request, requestProof, verified } = await cardCall();

      const receipt = await receipts.sign({ request, verified, response: RESULT, sessionId: 'sess_card' });

      expect(receipt.meta.sessionId).toBe('sess_card');
      expect(receipt.meta).not.toHaveProperty('requestProofDigest');
      const asked = await makeVerifier().verifyProof(receipt, jwk, { request, requestProof, response: RESULT });
      expect(asked.details).toEqual({ binding: 'request-proof-unbound' });
    });

    it('is not signed without a session, nor with a chain it would not sign', async () => {
      const { receipts } = await server({});
      const { request, verified } = await cardCall();

      await expect(receipts.sign({ request, verified, response: RESULT })).rejects.toThrow(TypeError);
      await expect(
        receipts.sign({ request, verified, response: RESULT, sessionId: 'sess_card', delegationChain: CHAIN }),
      ).rejects.toThrow(new TypeError('[kya-os] createCardReceipts: a delegationChain is signed only under bindResponseProofs'));
    });
  });

  it('refuses a bindResponseProofs that is not a boolean', async () => {
    const identity = await makeIdentity();
    expect(() => createCardReceipts({ identity, bindResponseProofs: 'yes' as unknown as boolean })).toThrow(
      new TypeError('[kya-os] createCardReceipts: bindResponseProofs must be true or false'),
    );
  });
});
