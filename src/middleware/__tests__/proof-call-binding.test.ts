/**
 * A response proof names the call it answers (SPEC.md §7.8), under `bindResponseProofs`.
 *
 * `requestHash` covers the tool and its business arguments, so two calls of one tool with the same
 * arguments have one hash, and without more one call's response proof verifies as the other's. The server
 * therefore signs the digest of the request proof the call carried (`requestProofDigest`), and the
 * delegation it presented (`delegationRef`, `delegationChainDigest`), on every outcome: an allowed
 * call, a challenge, a denial and a step-up. A client holds the proof to the request proof it sent.
 *
 * Every proof is verified as a client verifies it: with the server's key, the request it sent, the
 * result it received, and the request proof it sent with the call.
 */
import { describe, expect, it } from 'vitest';
import { createKyaOsMiddleware, type KyaOsToolHandler } from '../with-kya-os.js';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import { digestDelegationChain } from '../../delegation/chain-digest.js';
import { delegationRefOf } from '../../delegation/delegation-ref.js';
import { PROOF_VERIFICATION_ERROR_CODES } from '../../proof/errors.js';
import { requestProofDigest } from '../../proof/request-proof-digest.js';
import type { PolicyEngine } from '../../policy/engine.js';
import type { PolicyDecision } from '../../policy/types.js';
import type { DetachedProof } from '../../types/protocol.js';
import { crypto, hash, makeServer, type OtherConfig } from './helpers/delegation-gate-server.js';
import { ARGS, CONSENT, TOOL, released } from './helpers/delegated-call.js';
import { threeHops } from './helpers/delegation-chains.js';
import { proofOf, verifyReceived } from './helpers/received-proof.js';
import { delegationClaims, refusal } from './helpers/server-answers.js';
import type { Party } from './helpers/delegating-party.js';

const BINDING: OtherConfig = { bindResponseProofs: true };

/** A request proof the holder makes for one call of TOOL with `args`, to `audience`. */
const requestProof = (holder: Party, args: Record<string, unknown>, audience: string): Promise<DetachedProof> =>
  generateRequestProof({ identity: holder, crypto, toolName: TOOL, args, audience });

/**
 * A server that enforces holder binding and signs what each proof answers (unless `config` says
 * otherwise), with a three-hop chain, its ancestors resolved.
 */
async function bindingServer(config: OtherConfig = BINDING) {
  const made = await makeServer({ holderBinding: 'enforce' }, {}, config);
  const chain = await threeHops(made.server.did);
  made.ancestors.push(chain.root, chain.middle);
  const handler = made.kyaos.wrapWithDelegation(TOOL, CONSENT, made.kyaos.wrapWithProof(TOOL, released));
  return { ...made, ...chain, handler };
}

/** A policy engine that decides every call `decision`. */
const deciding = (decision: PolicyDecision): PolicyEngine => ({ evaluate: async () => decision });

describe('a response proof that names the call it answers', () => {
  it('names the request proof and the chain of an allowed call, and verifies against them', async () => {
    const { server, leaf, chain, subAgent, handler } = await bindingServer();
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(result.isError).toBeUndefined();
    const meta = proofOf(result)!.meta;
    expect(meta.requestProofDigest).toBe(await requestProofDigest(sent, hash));
    // The session form keeps naming its session.
    expect(meta.sessionId).toEqual(expect.any(String));
    expect(delegationClaims(result)).toEqual({
      delegationRef: await delegationRefOf(leaf, hash),
      delegationChainDigest: (await digestDelegationChain(chain, hash)).chain,
    });
    const verified = await verifyReceived(result, {
      signer: server.did, toolName: TOOL, params: ARGS, binds: 'content', requestProof: sent, delegationChain: chain,
    });
    expect(verified).toEqual({ valid: true });
  });

  it("tells two identical calls apart: neither response proof verifies against the other's request proof", async () => {
    const { server, leaf, subAgent, handler } = await bindingServer();
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const first = await requestProof(subAgent, args, server.did);
    const second = await requestProof(subAgent, args, server.did);

    const answers = [await handler({ ...args, _kyaos_proof: first }), await handler({ ...args, _kyaos_proof: second })];

    // One request hash: the calls are the same tool with the same arguments.
    expect(proofOf(answers[0]!)!.meta.requestHash).toBe(proofOf(answers[1]!)!.meta.requestHash);
    for (const [answer, own, other] of [[answers[0]!, first, second], [answers[1]!, second, first]] as const) {
      const check = (sentWithIt: DetachedProof) =>
        verifyReceived(answer, { signer: server.did, toolName: TOOL, params: ARGS, binds: 'content', requestProof: sentWithIt });
      expect(await check(own)).toEqual({ valid: true });
      const crossed = await check(other);
      expect(crossed.valid).toBe(false);
      expect(crossed.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
      expect(crossed.details).toEqual({ binding: 'request-proof' });
    }
  });

  it('reads a request proof given as the JSON text of one, as the gate reads it', async () => {
    const { server, leaf, subAgent, handler } = await bindingServer();
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: JSON.stringify(sent) });

    expect(result.isError).toBeUndefined();
    expect(proofOf(result)!.meta.requestProofDigest).toBe(await requestProofDigest(sent, hash));
  });

  it('names the request proof and the chain of a call refused on scope, as what was presented', async () => {
    const { kyaos, server, leaf, chain, subAgent } = await bindingServer();
    // The tool asks for a scope the chain does not grant: the gate refuses it after the chain verified.
    const handler = kyaos.wrapWithDelegation(TOOL, { ...CONSENT, scopeId: 'records:write' }, kyaos.wrapWithProof(TOOL, released));
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(refusal(result).error).toBe('insufficient_scope');
    expect(proofOf(result)!.meta.outcome).toBe('denied');
    const verified = await verifyReceived(result, {
      signer: server.did, toolName: TOOL, params: ARGS, binds: 'nothing',
      requestProof: sent, delegationChain: chain, outcome: 'denied',
    });
    expect(verified).toEqual({ valid: true });
  });

  it('names the request proof a refused holder binding carried, though it did not bind', async () => {
    const { server, leaf, chain, user, handler } = await bindingServer();
    const args = { ...ARGS, _kyaos_delegation: leaf };
    // Made by a party that is not the delegation's subject: it does not bind the call.
    const sent = await requestProof(user, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(refusal(result).error).toBe('holder_binding_failed');
    const verified = await verifyReceived(result, {
      signer: server.did, toolName: TOOL, params: ARGS, binds: 'nothing',
      requestProof: sent, delegationChain: chain, outcome: 'denied',
    });
    expect(verified).toEqual({ valid: true });
  });

  it('names the request proof and the chain of a delegation that does not verify', async () => {
    const { server, ancestors, leaf, chain, subAgent, handler } = await bindingServer();
    // The resolver hands back no ancestors, so the chain does not reach a root.
    ancestors.splice(0);
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(refusal(result).error).toBe('delegation_invalid');
    const meta = proofOf(result)!.meta;
    expect(meta.requestProofDigest).toBe(await requestProofDigest(sent, hash));
    expect(meta.delegationRef).toBe(await delegationRefOf(leaf, hash));
    // Refused before any ancestor was examined: the digest covers the presented credential alone.
    expect(meta.delegationChainDigest).toBe((await digestDelegationChain([leaf], hash)).chain);
    expect(meta.delegationChainDigest).not.toBe((await digestDelegationChain(chain, hash)).chain);
  });

  it('names the request proof of a call challenged for want of a delegation', async () => {
    const { server, subAgent, handler } = await bindingServer();
    const sent = await requestProof(subAgent, ARGS, server.did);

    const result = await handler({ ...ARGS, _kyaos_proof: sent });

    const meta = proofOf(result)!.meta;
    expect(meta.outcome).toBe('needs_authorization');
    expect(delegationClaims(result)).toEqual({});
    const verified = await verifyReceived(result, {
      signer: server.did, toolName: TOOL, params: ARGS, binds: 'content',
      requestProof: sent, outcome: 'needs_authorization',
    });
    expect(verified).toEqual({ valid: true });
  });

  it.each([
    ['a denial', deciding({ decision: 'deny', reason: 'never on a Sunday' }), 'denied'],
    ['a step-up', deciding({ decision: 'step_up', reason: 'review', quorum: { n: 1, approvers: ['did:key:z6Mkreviewer'] } }), 'step_up_required'],
  ] as const)('names the request proof and the chain on %s the policy gate decides', async (_, engine, outcome) => {
    const { kyaos, server, leaf, chain, subAgent } = await bindingServer();
    const handler = kyaos.wrapWithDelegation(TOOL, CONSENT, kyaos.withPolicyGate!(TOOL, kyaos.wrapWithProof(TOOL, released), { engine }));
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(proofOf(result)!.meta.outcome).toBe(outcome);
    const verified = await verifyReceived(result, {
      signer: server.did, toolName: TOOL, params: ARGS, binds: 'nothing',
      requestProof: sent, delegationChain: chain, outcome,
    });
    expect(verified).toEqual({ valid: true });
  });

  it('names the call on an outcome a handler proves itself, given the context it was handed', async () => {
    const { kyaos, server, leaf, chain, subAgent } = await bindingServer();
    const holding: KyaOsToolHandler = async (handed, _sessionId, context) =>
      kyaos.proveOutcome!({
        toolName: TOOL,
        args: handed,
        outcome: 'denied',
        reason: 'the record is held',
        result: { content: [{ type: 'text', text: 'held' }], isError: true },
        ...(context === undefined ? {} : { context }),
      });
    const handler = kyaos.wrapWithDelegation(TOOL, CONSENT, holding);
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    const verified = await verifyReceived(result, {
      signer: server.did, toolName: TOOL, params: ARGS, binds: 'nothing',
      requestProof: sent, delegationChain: chain, outcome: 'denied',
    });
    expect(verified).toEqual({ valid: true });
  });

  it('names no request proof on an allowed call whose request proof the server did not verify', async () => {
    const made = await makeServer({}, {}, BINDING);
    const { leaf, chain, subAgent, root, middle } = await threeHops(made.server.did);
    made.ancestors.push(root, middle);
    const handler = made.kyaos.wrapWithDelegation(TOOL, CONSENT, made.kyaos.wrapWithProof(TOOL, released));
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, made.server.did);

    // Holder binding is off: the server never checks the request proof the call carries.
    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(result.isError).toBeUndefined();
    expect(proofOf(result)!.meta.requestProofDigest).toBeUndefined();
    const asked = await verifyReceived(result, {
      signer: made.server.did, toolName: TOOL, params: ARGS, binds: 'content', requestProof: sent, delegationChain: chain,
    });
    expect(asked.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
    expect(asked.details).toEqual({ binding: 'request-proof-unbound' });
  });

  it('signs none of the claims by default, as the 1.x line does', async () => {
    const { server, leaf, subAgent, handler } = await bindingServer({});
    const args = { ...ARGS, _kyaos_delegation: leaf };
    const sent = await requestProof(subAgent, args, server.did);

    const result = await handler({ ...args, _kyaos_proof: sent });

    expect(result.isError).toBeUndefined();
    expect(proofOf(result)!.meta.requestProofDigest).toBeUndefined();
    expect(delegationClaims(result)).toEqual({});
  });

  it('refuses a bindResponseProofs that is not a boolean', async () => {
    const { server } = await bindingServer();
    expect(() =>
      createKyaOsMiddleware({ identity: server, bindResponseProofs: 'yes' as unknown as boolean }, crypto),
    ).toThrow(new TypeError('[kya-os] bindResponseProofs must be true or false (got a value "yes")'));
  });
});
