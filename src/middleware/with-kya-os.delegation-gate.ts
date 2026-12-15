/**
 * KYA-OS Middleware — the delegation gate (`wrapWithDelegation`).
 *
 * Requires a valid W3C Delegation Credential (or a durable grant / no-paste
 * retry), enforces holder-of-key binding (spec §11.8) and scope, then strips the
 * `_kyaos*` control namespace and runs the handler. Extracted from
 * `./with-kya-os.ts`; verification plumbing lives in `./with-kya-os.delegation-verify.ts`.
 */

import { scopeSatisfies } from "../delegation/scope-matcher.js";
import { getDelegationScopes } from "../delegation/chain-enforcement.js";
import { NO_DELEGATION_ID } from "../delegation/delegation-id.js";
import { logger } from "../logging/index.js";
import { KYA_OS_ERROR_CODES } from "../errors.js";
import { OPERATOR_REASON_LENGTH } from "../utils/revocation-answer.js";
import { coded } from "../utils/refusal.js";
import type {
  KyaOsCallContext,
  KyaOsToolHandler,
  KyaOsDelegationGate,
} from "./with-kya-os.types.js";
import type { MiddlewareDeps, AttachOutcomeProof, RequireProofLayer } from "./with-kya-os.deps.js";
import type { GrantResolution } from "./with-kya-os.grants.js";
import type { ChallengeBuilder, DelegationGateConfig } from "./with-kya-os.challenge.js";
import { sanitizeForMessage, withoutControlArgs } from "./with-kya-os.helpers.js";
import { checkHolder, type HolderRule } from "./with-kya-os.holder.js";
import {
  carried,
  KYA_OS_APPROVALS_META_KEY,
  KYA_OS_DELEGATION_META_KEY,
  KYA_OS_ENTRY_NOTE_META_KEY,
  KYA_OS_HOLDER_PROOF_META_KEY,
} from "./request-meta.js";
import {
  type DelegationRecords,
  type DelegationVerification,
} from "./with-kya-os.delegation-verify.js";
import type { AuthorizationEvidence } from "../audit/types.js";
import { carriedRequestProofDigest, withCallBinding, type CallBinding } from "./with-kya-os.call-binding.js";
import type { TakenCall } from "../delegation/call-record-sink.js";
import { grantIdOf } from "../delegation/operator-list.js";
import type { DelegationCredential } from "../types/protocol.js";

/**
 * Approval grants for a composed policy gate. They ride the call's
 * `params._meta`, or the reserved `_kyaos_approvals` argument of a 1.x client,
 * which is withheld from the handler like every control argument, so they
 * travel on in the call context instead.
 */
function forwardedApprovals(
  args: Record<string, unknown>,
  requestMeta: Readonly<Record<string, unknown>> | undefined,
): Pick<KyaOsCallContext, "approvals"> {
  const approvals = carried(KYA_OS_APPROVALS_META_KEY, args, requestMeta);
  return approvals === undefined ? {} : { approvals };
}

/**
 * `context` for an audit event that records the gate's verdict on a
 * delegation: its authorization evidence, with the digest of each credential
 * evaluated. The list is recorded with the verdict and not carried with the
 * call, whose later events refer to the credential by reference and digest.
 */
function withChainEvidence<C extends { authorization: AuthorizationEvidence }>(
  context: C,
  records: Pick<DelegationRecords, "chainEvidence">,
): C {
  return { ...context, authorization: { ...context.authorization, ...records.chainEvidence } };
}

/**
 * The delegation a check found, for the proofs about its call (SPEC §7.8): the reference of the
 * credential presented, where it shows an id, and the digest of the chain, where the server made one.
 */
function chainOf(
  records: Pick<DelegationRecords, "evidence" | "delegationChainDigest">,
): Pick<CallBinding, "delegationRef" | "delegationChainDigest"> {
  const { delegationRef } = records.evidence;
  return {
    ...(delegationRef === undefined ? {} : { delegationRef }),
    ...(records.delegationChainDigest === undefined ? {} : { delegationChainDigest: records.delegationChainDigest }),
  };
}

/** Collaborators the delegation gate borrows from its sibling sub-factories. */
export interface DelegationGateWiring {
  delegationVerification: DelegationVerification;
  challenges: ChallengeBuilder;
  attachOutcomeProof: AttachOutcomeProof;
  requireProofLayer: RequireProofLayer;
  resolveExistingGrant: GrantResolution["resolveExistingGrant"];
  bindGrantOnSuccess: GrantResolution["bindGrantOnSuccess"];
}

export function createDelegationGate(
  deps: MiddlewareDeps,
  wiring: DelegationGateWiring,
): Pick<KyaOsDelegationGate, "wrapWithDelegation"> {
  const { identity, holderBindingMode, holderBindingVerifier, requestBindingMode, cryptoProvider, audit, bindResponseProofs } = deps;
  const callRecords = deps.delegationConfig?.callRecords;
  if (callRecords !== undefined && (typeof callRecords.take !== "function" || typeof callRecords.stop !== "function")) {
    throw new TypeError("[kya-os] delegation.callRecords must be createCallRecordSender() or callRecordSink(sink)");
  }
  const signer = { did: identity.did, kid: identity.kid, privateKey: identity.privateKey };
  /** The credential's own id (SPEC §7.8), which a call record names its grant by. */
  const credentialId = (vc: DelegationCredential): string => grantIdOf(vc, vc.credentialSubject.delegation.id);
  /** The operator's list denies the grant: told once to the sink. */
  const stop = (wallet: string | undefined, grant: string, agent: string): void => callRecords?.stop({ wallet, grant, agent }, signer);
  const hash = (bytes: Uint8Array): Promise<string> => cryptoProvider.hash(bytes);
  const { attachOutcomeProof, requireProofLayer, resolveExistingGrant, bindGrantOnSuccess } =
    wiring;

  /** What the holder proof of every call is held to. */
  const holderRule: HolderRule = {
    serverDid: identity.did,
    holderBinding: holderBindingMode,
    requestBinding: requestBindingMode,
    proofVerifier: holderBindingVerifier,
    hash,
  };
  const {
    verifyEncodableDelegation,
    buildDelegationErrorResponse,
  } = wiring.delegationVerification;

  function wrapWithDelegation(
    toolName: string,
    config: DelegationGateConfig,
    handler: KyaOsToolHandler,
  ): KyaOsToolHandler {
    const buildChallenge = wiring.challenges.forTool(toolName, config);
    return async (args: Record<string, unknown>, sessionId?: string, incoming?: KyaOsCallContext) => {
      requireProofLayer();
      // What the call carries in its params._meta, or in the _kyaos_* arguments of a 1.x client (SPEC.md §14).
      const requestMeta = incoming?.requestMeta;
      const delegationArg = carried(KYA_OS_DELEGATION_META_KEY, args, requestMeta);
      // The session a call names is its own claim (SPEC.md §14): it is never a
      // grant's session, and an outcome is proved under it only where the
      // proof layer would prove a call that names none, from the call context
      // passed with each outcome proof. Grants are bound to, and resolved
      // from, only a session the host threads.
      const proofSession = sessionId;
      const forwardedMeta = requestMeta === undefined ? {} : { requestMeta };
      // The holder's request proof, in params._meta or the 1.x `_kyaos_proof` argument.
      const proofArg = carried(KYA_OS_HOLDER_PROOF_META_KEY, args, requestMeta);
      // What every proof about this call says of it beyond its request hash, when the server signs
      // it (`bindResponseProofs`): the request proof it carried, and the chain it presented.
      const carriedProofDigest = bindResponseProofs ? await carriedRequestProofDigest(proofArg, hash) : undefined;
      const binding = (found: Omit<CallBinding, "requestProofDigest">): CallBinding | undefined =>
        bindResponseProofs
          ? { ...(carriedProofDigest === undefined ? {} : { requestProofDigest: carriedProofDigest }), ...found }
          : undefined;

      if (delegationArg === undefined || delegationArg === null) {
        // No delegation pasted — a durable grant may already authorize this call
        // (the no-paste retry), even on a fresh instance with empty memory.
        // Holder-of-key first, then policy-permitted session reuse. The resolver
        // revalidates signed evidence on both paths. On a hit, run the handler
        // with exactly the call shape a verified delegation would have produced.
        const { resolved: resolvedGrant, provenAgent, denied } = await resolveExistingGrant(
          toolName,
          args,
          sessionId,
          config.scopeId,
          requestMeta,
        );
        // The operator's list denies a grant the server kept, and the agent that holds it called with nothing to present.
        if (denied !== undefined) stop(denied.wallet, denied.grantId, denied.agentDid);
        if (resolvedGrant) {
          const existingGrant = resolvedGrant.grant;
          const grantArgs = withoutControlArgs(args);
          logger.debug(
            `[kya-os] Grant resolved for "${toolName}" (scope "${config.scopeId}") — no re-paste required`,
          );
          const grantContext = {
            scopeId: config.scopeId,
            actor: { kind: 'pairwise_did' as const, did: existingGrant.agentDid },
            responsibleParty: { kind: 'pairwise_did' as const, did: resolvedGrant.rootIssuer },
            // A grant stands for the delegation it was minted from, verified
            // again just now, so its events refer to that delegation too.
            authorization: {
              source: 'grant' as const,
              decision: 'allowed' as const,
              scopeId: config.scopeId,
              grantRef: existingGrant.id,
              ...resolvedGrant.evidence,
              verificationCode: 'DURABLE_GRANT_RESOLVED',
            },
          };
          await audit?.authorization('grant_used', {
            outcome: 'succeeded',
            grantRef: existingGrant.id,
            context: withChainEvidence(grantContext, resolvedGrant),
          });
          // Taken before the tool runs, which may change the arguments it is given.
          const taken = callRecords?.take({
            wallet: resolvedGrant.rootWallet,
            bound: resolvedGrant.holderProofBound === true,
            grant: resolvedGrant.credentialId,
            agent: existingGrant.agentDid,
            scopeId: config.scopeId,
            args: grantArgs,
          }, signer);
          try {
            return await handler(grantArgs, sessionId, withCallBinding({
              ...grantContext,
              principal: {
                agentDid: existingGrant.agentDid,
                responsibleParty: resolvedGrant.rootIssuer,
                delegatedScopes: resolvedGrant.delegatedScopes,
                ...(resolvedGrant.rootWallet === undefined ? {} : { wallet: resolvedGrant.rootWallet }),
              },
              ...forwardedApprovals(args, requestMeta),
              ...forwardedMeta,
            }, binding({ requestProofVerified: resolvedGrant.holderProofBound === true, ...chainOf(resolvedGrant) })));
          } finally {
            // The call was allowed, whatever the tool then did with it.
            taken?.allowed();
          }
        }

        // No delegation provided — sign & return the needs_authorization
        // challenge. The proof binds a responseHash over the EMITTED challenge
        // (incl. the authorizationUrl; the envelope under the envelope profile),
        // so a verifier that recomputes it over what it received detects a
        // tampered/MITM-swapped consent URL. Best-effort: attachOutcomeProof
        // no-ops if no session resolves.
        const { challenge, message } = await buildChallenge(provenAgent);
        return attachOutcomeProof(
          challenge,
          toolName,
          args,
          proofSession,
          message,
          "needs_authorization",
          withCallBinding(incoming, binding({})),
        );
      }

      // Authenticate the presented delegation (object embedded-proof OR VC-JWT
      // string) and normalize it to a verified credential. verifyDelegation owns
      // the wire-form-specific signature checks — the gate never sets
      // skipSignature itself, so a JWT envelope can't be silently skipped. The
      // gate hands the credential's values on, so it refuses those it cannot encode.
      // The entry note a listed wallet gave for the credential, in params._meta or the 1.x-style argument.
      const entryNote = carried(KYA_OS_ENTRY_NOTE_META_KEY, args, requestMeta);
      const check = await verifyEncodableDelegation(delegationArg, entryNote);
      if (!check.valid) {
        if (check.denied !== undefined && check.vc !== undefined) {
          // The operator's list denied a grant that verified: its stop, told to the person's wallet.
          stop(check.denied.rootWallet, credentialId(check.vc), check.vc.credentialSubject.id);
        }
        try {
          await audit?.delegation('rejected', {
            delegationRef: check.evidence.delegationRef ?? NO_DELEGATION_ID,
            outcome: 'failed',
            reasonCode: 'DELEGATION_VERIFICATION_FAILED',
            // What was refused, by reference and digest, and what its verification came to, as
            // DELEGATION_CHAIN_VALID records it for one that passed: the refusal code. The event
            // carries no reason text.
            context: withChainEvidence(
              {
                authorization: {
                  source: 'delegation',
                  decision: 'denied',
                  ...check.evidence,
                  verificationCode: check.code,
                },
              },
              check,
            ),
          });
        } catch (error) {
          logger.error('[kya-os] Failed to record rejected delegation audit event', {
            tool: toolName,
            error: error instanceof Error ? error.message : String(error),
          });
        }
        // The operator's log line carries the code and the full reason, up to the length an operator
        // reads, so a statusListIssuers remedy it ends with is whole; the client's reason stays cut at 256.
        logger.warn(
          `[kya-os] Delegation verification failed for "${toolName}": ${sanitizeForMessage(check.reason, OPERATOR_REASON_LENGTH)}`,
          { code: check.code, transient: check.transient },
        );
        return attachOutcomeProof(
          buildDelegationErrorResponse(KYA_OS_ERROR_CODES.delegation_invalid, check.reason),
          toolName,
          args,
          proofSession,
          check.reason,
          "denied",
          withCallBinding(incoming, binding(chainOf(check))),
        );
      }
      const { vc, isJwt } = check;
      // Whether the holder's request proof bound the call, so that an allowed call's proof names it.
      let requestProofVerified = false;
      const decided = (): CallBinding | undefined => binding({ requestProofVerified, ...chainOf(check) });

      // Holder binding (spec §11.8): the delegation is valid, but a valid
      // *credential* is a bearer token until we also prove the caller holds the
      // delegation SUBJECT's key. `delegation.holderBinding` says whether it must, and a root a
      // wallet admitted always needs it (./with-kya-os.holder.ts). Runs after identity is
      // established, before scope.
      const holder = await checkHolder(check, { toolName, args, proof: proofArg }, holderRule);
      requestProofVerified = holder.proved;
      if (!holder.proved && holder.refused !== undefined) {
        return attachOutcomeProof(
          buildDelegationErrorResponse(KYA_OS_ERROR_CODES.holder_binding_failed, holder.refused),
          toolName,
          args,
          proofSession,
          holder.refused,
          "denied",
          withCallBinding(incoming, decided()),
        );
      }

      /** The call as the sink is told of it: of a grant a listed wallet admitted, with the agent's proof of it. */
      const took = (args: Record<string, unknown>): TakenCall | undefined =>
        callRecords?.take({ wallet: check.rootWallet, bound: holder.proved, grant: credentialId(vc), agent: vc.credentialSubject.id, scopeId: config.scopeId, args }, signer);

      // Safe to call directly: the structural guard + validateDelegationChain
      // above guarantee a well-formed credential here, and scopeSatisfies is
      // bounded (ReDoS-guarded) and returns rather than throws.
      const scopeResult = scopeSatisfies(config.scopeId, vc);
      if (scopeResult.usedNonExactMatcher) {
        logger.warn(
          `[kya-os] Scope "${config.scopeId}" for "${toolName}" granted via a non-exact ` +
            `(prefix/regex) matcher. Verify this is intended — non-exact matchers widen authority.`,
        );
      }
      if (!scopeResult.satisfied) {
        const reason = `Required scope "${config.scopeId}" not in delegation scopes`;
        logger.warn(
          `[kya-os] Delegation missing required scope "${config.scopeId}" for "${toolName}"`,
          coded("insufficient_scope"),
        );
        // The agent's proof of the call verified, so the call is the agent's: told as refused.
        took(withoutControlArgs(args))?.refused('insufficient_scope');
        return attachOutcomeProof(
          buildDelegationErrorResponse(KYA_OS_ERROR_CODES.insufficient_scope, reason),
          toolName,
          args,
          proofSession,
          reason,
          "denied",
          withCallBinding(incoming, decided()),
        );
      }

      const actor = { kind: 'pairwise_did' as const, did: vc.credentialSubject.id };
      // The Responsible Party is the chain's root issuer, which the check verified (SPEC.md §2),
      // never the `controller` a credential's own issuer writes.
      const responsibleParty = check.rootIssuer;
      const authorization = {
        source: 'delegation' as const,
        decision: 'allowed' as const,
        scopeId: config.scopeId,
        ...check.evidence,
        verificationCode: 'DELEGATION_CHAIN_VALID',
      };
      const callContext = {
        scopeId: config.scopeId,
        actor,
        responsibleParty: { kind: 'pairwise_did' as const, did: responsibleParty },
        authorization,
      };

      await audit?.delegation('verified', {
        delegationRef: check.evidence.delegationRef ?? NO_DELEGATION_ID,
        outcome: 'succeeded',
        parentRef: vc.credentialSubject.delegation.parentId,
        context: withChainEvidence(callContext, check),
      });
      await audit?.authorization('approved', {
        outcome: 'succeeded',
        context: callContext,
      });

      // Strip the reserved _kyaos* control namespace before passing to the
      // handler — same predicate the bound request hash uses, so the handler
      // receives exactly the call the subject signed (no smuggled control arg).
      const cleanArgs = withoutControlArgs(args);

      // Mint a durable grant from this verified delegation so the next call —
      // on any instance — resolves via resolveExistingGrant with no re-paste.
      await bindGrantOnSuccess(
        vc, delegationArg, isJwt, sessionId, config.scopeId, responsibleParty, check.expiresAt, entryNote,
      );

      logger.debug(
        `[kya-os] Delegation verified for "${toolName}", scope "${config.scopeId}"`,
      );
      const taken = took(cleanArgs);
      try {
        return await handler(cleanArgs, sessionId, withCallBinding({
          ...callContext,
          principal: {
            agentDid: vc.credentialSubject.id,
            responsibleParty,
            delegatedScopes: getDelegationScopes(vc),
            ...(check.rootWallet === undefined ? {} : { wallet: check.rootWallet }),
          },
          ...forwardedApprovals(args, requestMeta),
          ...forwardedMeta,
        }, decided()));
      } finally {
        taken?.allowed();
      }
    };
  }

  return { wrapWithDelegation };
}
