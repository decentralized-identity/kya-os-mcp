/**
 * The server's receipt for an Entity Card call (`createCardReceipts`, SPEC.md §7.8).
 *
 * The Card form has no session. A receipt that names the request proof it answers needs none, so a
 * Card server can sign one; and because the request proof is the call's own, the receipt is for
 * that call and not for every call with the same tool and arguments.
 *
 * Every receipt is verified as the caller verifies it: with the server's key, the call it sent, the
 * result it received, and the request proof it sent with the call.
 */
import { describe, expect, it } from 'vitest';
import { buildCardProof, createCardReceipts, requestProofDigest, type CardProofMeta } from '../index.js';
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
import { AUD, NONCE, PROOF_KEY, REQ, clock, keypair } from './proof-helpers.js';

const RESULT = { data: [{ type: 'text', text: 'three ledgers' }] };

/** A Card call of REQ as it arrives: its request proof in `params._meta`. */
async function cardCall(nonce = NONCE): Promise<{ request: ToolRequest; requestProof: CardProofMeta }> {
  const { signer } = await keypair();
  const meta = await buildCardProof(REQ, signer, { audience: AUD, nonce, now: clock });
  return { request: { ...REQ, params: { ...REQ.params, _meta: meta } }, requestProof: meta[PROOF_KEY] };
}

/** The receipts of a server with a fresh key, and what its caller verifies them with. */
async function server(options: { bindResponseProofs?: boolean } = { bindResponseProofs: true }) {
  const identity = await makeIdentity();
  return { identity, receipts: createCardReceipts({ identity, crypto: nodeCrypto, ...options }), jwk: jwkFor(identity) };
}

describe('a Card receipt', () => {
  it('names the request proof it answers, with no session, and verifies against the call', async () => {
    const { identity, receipts, jwk } = await server();
    const { request, requestProof } = await cardCall();

    const receipt = await receipts.sign({ request, requestProof, response: RESULT });

    expect(receipt.meta).not.toHaveProperty('sessionId');
    expect(payloadOf(receipt)).not.toHaveProperty('sessionId');
    expect(receipt.meta.audience).toBe(identity.did);
    expect(receipt.meta.requestProofDigest).toBe(await requestProofDigest(requestProof, hash));
    // The caller verifies with the call it sent, `_meta` and all.
    const result = await makeVerifier().verifyProof(receipt, jwk, { request, response: RESULT, requestProof });
    expect(result).toMatchObject({ valid: true });
  });

  it("is refused for another call with the same tool and arguments", async () => {
    const { receipts, jwk } = await server();
    const first = await cardCall();
    const second = await cardCall(`${NONCE}-second`);

    const receipt = await receipts.sign({ ...first, response: RESULT });

    expect(receipt.meta.requestHash).toBe(
      (await receipts.sign({ ...second, response: RESULT })).meta.requestHash,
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
    const call = await cardCall();

    const receipt = await receipts.sign({ ...call, outcome: 'denied', reason: 'insufficient_scope', delegationChain: CHAIN });

    expect(receipt.meta).toMatchObject({
      outcome: 'denied',
      reason: 'insufficient_scope',
      delegationRef: await delegationRefOf(CHAIN[2], hash),
      delegationChainDigest: (await digestDelegationChain(CHAIN, hash)).chain,
    });
    expect(receipt.meta).not.toHaveProperty('responseHash');
    const result = await makeVerifier().verifyProof(receipt, jwk, {
      request: call.request, requestProof: call.requestProof, delegationChain: CHAIN, outcome: 'denied',
    });
    expect(result).toMatchObject({ valid: true });
  });

  it('names its session too when the call has one', async () => {
    const { receipts, jwk } = await server();
    const call = await cardCall();

    const receipt = await receipts.sign({ ...call, response: RESULT, sessionId: 'sess_card', scopeId: 'search:read' });

    expect(receipt.meta).toMatchObject({ sessionId: 'sess_card', scopeId: 'search:read' });
    expect((await makeVerifier().verifyProof(receipt, jwk, { ...call, response: RESULT })).valid).toBe(true);
  });

  it('is not signed for a request proof with no signed form and no session: it would name no call', async () => {
    const { receipts } = await server();
    const { request, requestProof } = await cardCall();
    const padded = { ...requestProof, jws: `${requestProof.jws}==` };

    await expect(receipts.sign({ request, requestProof: padded, response: RESULT })).rejects.toThrow(NoSignedFormError);
    await expect(receipts.sign({ request, requestProof: undefined, response: RESULT })).rejects.toThrow(NoSignedFormError);
    // With a session, it names that and no request proof.
    const named = await receipts.sign({ request, requestProof: padded, response: RESULT, sessionId: 'sess_card' });
    expect(named.meta).not.toHaveProperty('requestProofDigest');
  });

  describe('without bindResponseProofs, as the 1.x default', () => {
    it('names the session it is given, and no request proof', async () => {
      const { receipts, jwk } = await server({});
      const call = await cardCall();

      const receipt = await receipts.sign({ ...call, response: RESULT, sessionId: 'sess_card' });

      expect(receipt.meta.sessionId).toBe('sess_card');
      expect(receipt.meta).not.toHaveProperty('requestProofDigest');
      const asked = await makeVerifier().verifyProof(receipt, jwk, { ...call, response: RESULT });
      expect(asked.details).toEqual({ binding: 'request-proof-unbound' });
    });

    it('is not signed without a session, nor with a chain it would not sign', async () => {
      const { receipts } = await server({});
      const call = await cardCall();

      await expect(receipts.sign({ ...call, response: RESULT })).rejects.toThrow(TypeError);
      await expect(
        receipts.sign({ ...call, response: RESULT, sessionId: 'sess_card', delegationChain: CHAIN }),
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
