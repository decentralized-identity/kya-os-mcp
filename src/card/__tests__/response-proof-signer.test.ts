/**
 * The server's response proof for an Entity Card call (`createResponseProofSigner`, SPEC.md §7.8).
 *
 * The Card form has no session. A response proof that names the request proof it answers needs
 * none, so a Card server can sign one; and because the request proof is the call's own, the
 * response proof is for that call and not for every call with the same tool and arguments.
 *
 * On an allowed call the response proof names only the request proof `requireProof` verified,
 * which it takes from the guard's pass. A request proof read from the call and never verified could
 * be copied from another caller's call, and that caller would take the response proof as its own.
 *
 * Every response proof is verified as the caller verifies it: with the server's key, the call it
 * sent, the result it received, and the request proof it sent with the call.
 */
import { describe, expect, it } from 'vitest';
import {
  buildCardProof,
  createResponseProofSigner,
  requestProofDigest,
  requireProof,
  type CardProofMeta,
  type CardProofPass,
  type CardResponseProofCall,
} from '../index.js';
import { digestDelegationChain } from '../../delegation/chain-digest.js';
import { delegationRefOf } from '../../delegation/delegation-ref.js';
import { NoSignedFormError } from '../../delegation/signed-form.js';
import { PROOF_VERIFICATION_ERROR_CODES } from '../../proof/errors.js';
import { LEGACY_CARD_PROOF_META_KEY } from '../proof/types.js';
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

/** The response proof signer of a server with a fresh key, and what its caller verifies its proofs with. */
async function server(options: { bindResponseProofs?: boolean } = { bindResponseProofs: true }) {
  const identity = await makeIdentity();
  return { identity, signer: createResponseProofSigner({ identity, crypto: nodeCrypto, ...options }), jwk: jwkFor(identity) };
}

describe("requireProof's pass", () => {
  it('carries the request proof it verified, as it read it', async () => {
    const { requestProof, verified } = await cardCall();
    expect(verified.requestProof).toBe(requestProof);
  });
});

describe('a Card response proof', () => {
  it('names the request proof the guard verified, with no session, and verifies against the call', async () => {
    const { identity, signer, jwk } = await server();
    const { request, requestProof, verified } = await cardCall();

    const proof = await signer.sign({ request, verified, response: RESULT });

    expect(proof.meta).not.toHaveProperty('sessionId');
    expect(payloadOf(proof)).not.toHaveProperty('sessionId');
    expect(proof.meta.audience).toBe(identity.did);
    expect(proof.meta.requestProofDigest).toBe(await requestProofDigest(requestProof, hash));
    // The caller verifies with the call it sent, `_meta` and all.
    const result = await makeVerifier().verifyProof(proof, jwk, { request, response: RESULT, requestProof });
    expect(result).toMatchObject({ valid: true });
  });

  it('is refused for another call with the same tool and arguments', async () => {
    const { signer, jwk } = await server();
    const first = await cardCall();
    const second = await cardCall(`${NONCE}-second`);

    const proof = await signer.sign({ request: first.request, verified: first.verified, response: RESULT });

    expect(proof.meta.requestHash).toBe(
      (await signer.sign({ request: second.request, verified: second.verified, response: RESULT })).meta.requestHash,
    );
    const result = await makeVerifier().verifyProof(proof, jwk, {
      request: second.request, response: RESULT, requestProof: second.requestProof,
    });
    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
    expect(result.details).toEqual({ binding: 'request-proof' });
  });

  it('records a refusal, naming the request proof and the chain it was shown', async () => {
    const { signer, jwk } = await server();
    const { request, requestProof } = await cardCall();

    const proof = await signer.sign({
      request, requestProof, outcome: 'denied', reason: 'insufficient_scope', delegationChain: CHAIN,
    });

    expect(proof.meta).toMatchObject({
      outcome: 'denied',
      reason: 'insufficient_scope',
      requestProofDigest: await requestProofDigest(requestProof, hash),
      delegationRef: await delegationRefOf(CHAIN[2], hash),
      delegationChainDigest: (await digestDelegationChain(CHAIN, hash)).chain,
    });
    expect(proof.meta).not.toHaveProperty('responseHash');
    const result = await makeVerifier().verifyProof(proof, jwk, {
      request, requestProof, delegationChain: CHAIN, outcome: 'denied',
    });
    expect(result).toMatchObject({ valid: true });
  });

  it('records the refusal of a request proof the guard refused, naming it as evidence', async () => {
    const { signer, jwk } = await server();
    const { request, requestProof } = await cardCall();
    expect((await refusedByGuard(request)).ok).toBe(false);

    const proof = await signer.sign({ request, requestProof, outcome: 'denied', reason: 'proof_invalid' });

    expect(proof.meta.requestProofDigest).toBe(await requestProofDigest(requestProof, hash));
    const result = await makeVerifier().verifyProof(proof, jwk, { request, requestProof, outcome: 'denied' });
    expect(result).toMatchObject({ valid: true });
  });

  it('names its session too when the call has one', async () => {
    const { signer, jwk } = await server();
    const { request, requestProof, verified } = await cardCall();

    const proof = await signer.sign({ request, verified, response: RESULT, sessionId: 'sess_card', scopeId: 'search:read' });

    expect(proof.meta).toMatchObject({ sessionId: 'sess_card', scopeId: 'search:read' });
    expect((await makeVerifier().verifyProof(proof, jwk, { request, requestProof, response: RESULT })).valid).toBe(true);
  });

  it('is not signed for a request proof with no signed form and no session: it would name no call', async () => {
    const { signer } = await server();
    const call = await cardCall();
    const { requestProof, verified } = call;
    let { request } = call;
    const padded = { ...requestProof, jws: `${requestProof.jws}==` };
    const passOfPadded = { ...verified, requestProof: padded };
    // The pass is this call's: the call carries the request proof it names.
    request = { ...request, params: { ...request.params, _meta: { [PROOF_KEY]: padded } } };

    await expect(signer.sign({ request, verified: passOfPadded, response: RESULT })).rejects.toThrow(NoSignedFormError);
    await expect(signer.sign({ request, requestProof: padded, outcome: 'denied' })).rejects.toThrow(NoSignedFormError);
    await expect(signer.sign({ request, outcome: 'denied' })).rejects.toThrow(NoSignedFormError);
    // With a session, it names that and no request proof.
    const named = await signer.sign({ request, verified: passOfPadded, response: RESULT, sessionId: 'sess_card' });
    expect(named.meta).not.toHaveProperty('requestProofDigest');
  });

  describe('of an allowed call', () => {
    it('is not signed for a request proof read from the call and not verified', async () => {
      const { signer } = await server();
      // Another caller's request proof, copied into this call: the guard never verified it for it.
      const { request } = await cardCall();
      const { requestProof: copied } = await cardCall(`${NONCE}-copied`);
      const raw = { request, requestProof: copied, response: RESULT } as unknown as CardResponseProofCall;

      await expect(signer.sign(raw)).rejects.toThrow(new TypeError(
        '[kya-os] createResponseProofSigner: an allowed call names only the request proof requireProof verified: pass its pass as verified, not a requestProof',
      ));
      await expect(signer.sign({ ...raw, outcome: 'allowed' } as CardResponseProofCall)).rejects.toThrow(TypeError);
      // Without bindResponseProofs too: what an allowed call takes does not depend on the option.
      const { signer: plain } = await server({});
      await expect(plain.sign({ ...raw, sessionId: 'sess_card' } as CardResponseProofCall)).rejects.toThrow(TypeError);
    });

    it('is not signed with no pass, unless a session names the call', async () => {
      const { signer } = await server();
      const { request } = await cardCall();

      await expect(signer.sign({ request, response: RESULT })).rejects.toThrow(new TypeError(
        '[kya-os] createResponseProofSigner: an allowed call needs the pass requireProof gave it (verified), or the sessionId that names it',
      ));
      const named = await signer.sign({ request, response: RESULT, sessionId: 'sess_card' });
      expect(named.meta.sessionId).toBe('sess_card');
      expect(named.meta).not.toHaveProperty('requestProofDigest');
    });

    it('is not signed with a refused verdict, or anything else, given as the pass', async () => {
      const { signer } = await server();
      const { request } = await cardCall();
      const refused = await refusedByGuard(request);
      expect(refused.ok).toBe(false);

      for (const verified of [refused, { ok: true }, 'pass']) {
        const call = { request, verified, response: RESULT } as unknown as CardResponseProofCall;
        await expect(signer.sign(call)).rejects.toThrow(
          new TypeError('[kya-os] createResponseProofSigner: verified must be the pass requireProof gave the call'),
        );
      }
    });
  });

  describe("is not signed with another call's pass", () => {
    it('even one with the same tool and arguments', async () => {
      const { signer } = await server();
      const first = await cardCall();
      const second = await cardCall(`${NONCE}-second`);
      expect(second.verified.ok && second.request).toEqual({ ...first.request, params: { ...first.request.params, _meta: second.request.params?._meta } });

      await expect(signer.sign({ request: first.request, verified: second.verified, response: RESULT })).rejects.toThrow(new TypeError(
        "[kya-os] createResponseProofSigner: verified must be this call's pass: its request proof is not the one the call carries in params._meta",
      ));
      // Without bindResponseProofs too: the pass is the call's or it is refused.
      const { signer: plain } = await server({});
      await expect(plain.sign({ request: first.request, verified: second.verified, response: RESULT, sessionId: 'sess_card' })).rejects.toThrow(TypeError);
    });

    it('or a pass for a call that carries no request proof', async () => {
      const { signer } = await server();
      const { request, verified } = await cardCall();
      const { _meta: _dropped, ...params } = request.params as Record<string, unknown>;

      for (const stripped of [{ ...request, params }, { method: request.method }]) {
        await expect(signer.sign({ request: stripped as ToolRequest, verified, response: RESULT })).rejects.toThrow(TypeError);
      }
    });

    it('and takes its own pass from a copy of the call, and under the earlier draft key', async () => {
      const { signer } = await server();
      const { request, verified } = await cardCall();
      const copy = structuredClone(request);
      await expect(signer.sign({ request: copy, verified, response: RESULT })).resolves.toBeDefined();

      const meta = request.params?._meta as Record<string, unknown>;
      const legacy = { ...request, params: { ...request.params, _meta: { [LEGACY_CARD_PROOF_META_KEY]: meta[PROOF_KEY] } } };
      await expect(signer.sign({ request: legacy, verified, response: RESULT })).resolves.toBeDefined();
    });
  });

  it('is not signed for a refusal given a pass', async () => {
    const { signer } = await server();
    const { request, verified } = await cardCall();
    const call = { request, verified, outcome: 'denied' } as unknown as CardResponseProofCall;

    await expect(signer.sign(call)).rejects.toThrow(new TypeError(
      '[kya-os] createResponseProofSigner: a refusal names the request proof the call carried, as requestProof, not a pass as verified',
    ));
  });

  describe('without bindResponseProofs, as the 1.x default', () => {
    it('names the session it is given, and no request proof', async () => {
      const { signer, jwk } = await server({});
      const { request, requestProof, verified } = await cardCall();

      const proof = await signer.sign({ request, verified, response: RESULT, sessionId: 'sess_card' });

      expect(proof.meta.sessionId).toBe('sess_card');
      expect(proof.meta).not.toHaveProperty('requestProofDigest');
      const asked = await makeVerifier().verifyProof(proof, jwk, { request, requestProof, response: RESULT });
      expect(asked.details).toEqual({ binding: 'request-proof-unbound' });
    });

    it('is not signed without a session, nor with a chain it would not sign', async () => {
      const { signer } = await server({});
      const { request, verified } = await cardCall();

      await expect(signer.sign({ request, verified, response: RESULT })).rejects.toThrow(TypeError);
      await expect(
        signer.sign({ request, verified, response: RESULT, sessionId: 'sess_card', delegationChain: CHAIN }),
      ).rejects.toThrow(new TypeError('[kya-os] createResponseProofSigner: a delegationChain is signed only under bindResponseProofs'));
    });
  });

  it('refuses a bindResponseProofs that is not a boolean', async () => {
    const identity = await makeIdentity();
    expect(() => createResponseProofSigner({ identity, bindResponseProofs: 'yes' as unknown as boolean })).toThrow(
      new TypeError('[kya-os] createResponseProofSigner: bindResponseProofs must be true or false'),
    );
  });
});
