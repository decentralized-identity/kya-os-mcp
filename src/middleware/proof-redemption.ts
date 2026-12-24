/**
 * KYA-OS Middleware — outer-layer proof redemption, signing, and outgoing scrubbing.
 *
 * Signs deferred response proofs over the final MCP result as the KYA-OS transport
 * sends it (after MCP SDK result normalization), closes unsent/leaked/mismatched
 * pending proofs in the audit trail, and connects transports via `attachOuterProofLayer`.
 * Extracted from `./with-kya-os.session.ts`.
 */

import {
  KYA_OS_PROOF_META_KEY,
  LEGACY_PROOF_META_KEY,
  PRECOMPUTED_REQUEST_HASH,
  RESPONSE_PROOF_PROFILE_ENVELOPE,
  type InternalProofOptions,
  type ToolRequest,
  type ToolResponse,
} from "../proof/generator.js";
import { logger } from "../logging/index.js";
import type { DetachedProof, SessionContext } from "../types/protocol.js";
import type { McpAuditContext } from "../audit/adapters/mcp.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import type { KyaOsToolResult } from "./with-kya-os.types.js";
import type { CallBindingClaims } from "./with-kya-os.call-binding.js";
import type {
  PendingAllowedProof,
  PendingOutcomeProof,
  PendingProof,
  PendingProofs,
} from "./with-kya-os.pending-proofs.js";
import {
  PENDING_PROOF_META_KEY,
  PROOF_META_KEYS,
  scrubPrivateMeta,
  withoutMetaKeys,
  withoutOutcomeMeta,
  type Scrubbed,
} from "./meta-scrubber.js";
import type { AuditEmitter } from "./session-handshake.js";

type ToolResult = KyaOsToolResult;

/** `proofError` on a result whose proof was left to the transport and could not be made. */
export const UNPROVEN_PROOF_ERROR = "Proof generation failed — response is unproven";

/** Tells the operator why the session a proof of `tool` is made under could not be read. The caller is not told. */
export function logUnreadSession(tool: string, error: unknown): void {
  logger.error("[kya-os] Proof session lookup failed", { tool, error: error instanceof Error ? error.message : String(error) });
}

/** What the outer layer (the withKyaOs transport) does with a middleware's results. */
export interface OuterProofLayer {
  /**
   * Count one more open transport, until the returned function is called.
   * The wrappers refuse to run while none is open.
   * Calling the returned function again does nothing.
   */
  open(): () => void;
  /** Whether the middleware's wrappers returned `result`: it carries their stamp. */
  owns(result: ToolResult): boolean;
  /**
   * `result` as it may leave the process: without the private members, and,
   * when a wrapper left its proof to the transport, carrying that proof, made
   * over `result` as it is now. Never throws: a proof that cannot be made is
   * reported on the result, as one that fails in a wrapper is. A pending
   * proof is redeemed once, and, when the result answers a `tools/call` the
   * transport tracked, only by a proof left for that tool (`answering`).
   */
  send(result: ToolResult, answering?: { toolName: string }): Promise<ToolResult>;
  /**
   * Any other part of an outgoing message (a notification's or request's
   * `params`, an error's `data`) as it may leave the process: without the
   * private members at any depth. A waiting proof whose id is found there
   * is closed, so nothing can redeem it. Never throws.
   */
  scrub(value: unknown): unknown;
}

/**
 * Each middleware's hook for an outer auto-proof layer, keyed by its
 * `wrapWithProof` so the transport can reach it from whatever
 * `KyaOsMiddleware` it is handed without widening the public interface; a
 * custom implementation simply has no entry.
 */
const outerProofLayerHooks = new WeakMap<object, () => OuterProofLayer>();

/** Register an outer proof layer factory for a middleware's `wrapWithProof` function. */
export function registerOuterProofLayer(wrapWithProof: object, factory: () => OuterProofLayer): void {
  outerProofLayerHooks.set(wrapWithProof, factory);
}

/**
 * Tell the middleware behind `wrapWithProof` that an outer layer (the withKyaOs
 * transport) reads its results. From then on its wrappers stamp what they
 * return with the middleware's token and leave their proofs to the layer.
 * Returns the layer's view of those results, or
 * undefined for a middleware this module did not create, whose results are
 * then never treated as its own.
 */
export function attachOuterProofLayer(wrapWithProof: object): OuterProofLayer | undefined {
  return outerProofLayerHooks.get(wrapWithProof)?.();
}

/** Options that sign over `requestHash` instead of a request the caller still holds. */
function signedOver(requestHash: string, options: InternalProofOptions): InternalProofOptions {
  return { ...options, [PRECOMPUTED_REQUEST_HASH]: requestHash };
}

/**
 * The claims a waiting proof names of its call beyond the request hash (SPEC §7.8): the request
 * proof the call carried and the delegation it presented, each where the delegation gate found one.
 */
function boundClaims(pending: CallBindingClaims): CallBindingClaims {
  return {
    ...(pending.requestProofDigest === undefined ? {} : { requestProofDigest: pending.requestProofDigest }),
    ...(pending.delegationRef === undefined ? {} : { delegationRef: pending.delegationRef }),
    ...(pending.delegationChainDigest === undefined ? {} : { delegationChainDigest: pending.delegationChainDigest }),
  };
}

/** The request a proof names when its hash was computed earlier: the hash is what is signed. */
const hashedRequest = (toolName: string): ToolRequest => ({ method: toolName });

export interface ProofRedemptionDeps {
  deps: Pick<
    MiddlewareDeps,
    "identity" | "sessionManager" | "proofGenerator" | "auditLog" | "audit" | "emitLegacyProofKey" | "responseProofProfile"
  >;
  pendingProofs: PendingProofs;
  getLifecycleStamp: () => string | undefined;
  hasOwnStamp: (response: ToolResult) => boolean;
  withMembers: (response: ToolResult, members: { _meta: Record<string, unknown>; isError?: true }) => ToolResult;
  emitAudit: AuditEmitter;
  markAuditDegraded: (response: ToolResult, reason: string, stripSuccessProof: boolean) => ToolResult;
}

export interface ProofRedemption {
  allowedProofFailed(
    result: ToolResult,
    toolName: string,
    context: McpAuditContext | undefined,
    error: unknown,
  ): Promise<ToolResult>;
  outcomeProofFailed(
    toolName: string,
    error: unknown,
    terminalAuditDelivered: boolean,
  ): Promise<void>;
  markUnproven(response: ToolResult): ToolResult;
  closeTaken(
    pending: PendingProof,
    verificationCode?: 'PROOF_NOT_SENT' | 'PROOF_TOOL_MISMATCH',
  ): Promise<void>;
  closeAllUnsentProofs(): void;
  scrubOutgoing(value: unknown): unknown;
  sendResult(result: ToolResult, answering?: { toolName: string }): Promise<ToolResult>;
}

export function createProofRedemption(ctx: ProofRedemptionDeps): ProofRedemption {
  const {
    deps: {
      identity,
      sessionManager,
      proofGenerator,
      auditLog,
      audit,
      emitLegacyProofKey,
      responseProofProfile,
    },
    pendingProofs,
    getLifecycleStamp,
    hasOwnStamp,
    withMembers,
    emitAudit,
    markAuditDegraded,
  } = ctx;
  const bindsEnvelope = responseProofProfile === RESPONSE_PROOF_PROFILE_ENVELOPE;
  const { take: takePendingProof, closeUnsent: closeUnsentProof } = pendingProofs;

  /**
   * The handler's `_meta` members a proof or proof error is merged into: every
   * member except the proofs, proof error, audit marker and stamp, which only
   * the middleware sets. A handler relaying an upstream result could
   * otherwise ship them next to this middleware's proof.
   */
  const handlerMeta = (response: ToolResult): Record<string, unknown> =>
    (withoutOutcomeMeta(response)._meta as Record<string, unknown> | undefined) ?? {};

  /**
   * Place a detached proof into a `_meta` object: always under the namespaced
   * key, and (when {@link emitLegacyProofKey}) mirrored under the legacy bare
   * key. The single place both emit paths build `_meta`, so they cannot drift.
   */
  const withProofMeta = (
    base: Record<string, unknown>,
    proof: DetachedProof,
  ): Record<string, unknown> => ({
    ...base,
    [KYA_OS_PROOF_META_KEY]: proof,
    ...(emitLegacyProofKey ? { [LEGACY_PROOF_META_KEY]: proof } : {}),
  });

  /** A copy of `response` that says it goes out without the proof it was meant to carry. */
  const markUnproven = (response: ToolResult): ToolResult =>
    withMembers(response, {
      _meta: {
        ...((withoutMetaKeys(response, PROOF_META_KEYS)._meta as Record<string, unknown> | undefined) ?? {}),
        proofError: UNPROVEN_PROOF_ERROR,
      },
    });

  /**
   * Close, in the audit trail, a proof that was never sent: the SDK dropped
   * its result (a cancelled call, or one the SDK replaced), or no transport
   * is left to send it. Both record the proof rejected with `PROOF_NOT_SENT`.
   * An allowed call, whose result the client never saw, then records the
   * call failed with `RESULT_NOT_SENT`, never completed. An outcome's terminal
   * events were recorded in the handler.
   */
  async function closeTaken(
    pending: PendingProof,
    verificationCode: 'PROOF_NOT_SENT' | 'PROOF_TOOL_MISMATCH' = 'PROOF_NOT_SENT',
  ): Promise<void> {
    if (pending.kind === 'outcome') {
      if (pending.terminalAuditDelivered) {
        await emitAudit(
          'Failed to record unsent outcome proof',
          () => audit?.proof('rejected', { outcome: 'failed', verificationCode }),
          pending.toolName,
        );
      }
      return;
    }
    const { toolName, context } = pending;
    const proofAuditDelivered = await emitAudit(
      'Failed to record unsent proof',
      () => audit?.proof('rejected', { outcome: 'failed', verificationCode, context }),
      toolName,
    );
    if (proofAuditDelivered) {
      await emitAudit(
        'Failed to record unsent tool outcome',
        () => audit?.tool('failed', { toolName, outcome: 'failed', reasonCode: 'RESULT_NOT_SENT', context }),
        toolName,
      );
    }
  }

  /** Close every waiting proof as not sent: no KYA-OS transport is left to send it. */
  const closeAllUnsentProofs = (): void => {
    for (const id of [...pendingProofs.keys()]) void closeUnsentProof(id);
  };

  /**
   * An allowed call whose proof could not be made: the result goes out with
   * `proofError`, and the audit trail records the rejection.
   */
  async function allowedProofFailed(
    result: ToolResult,
    toolName: string,
    context: McpAuditContext | undefined,
    error: unknown,
  ): Promise<ToolResult> {
    logger.error("[kya-os] Proof generation failed", {
      tool: toolName,
      error: error instanceof Error ? error.message : String(error),
    });
    const unproven = withMembers(result, {
      _meta: { ...handlerMeta(result), proofError: UNPROVEN_PROOF_ERROR },
    });
    const rejectionAuditDelivered = await emitAudit(
      'Failed to record proof-generation rejection',
      () => audit?.proof('rejected', {
        outcome: 'failed',
        verificationCode: 'PROOF_GENERATION_FAILED',
        context,
      }),
      toolName,
    );
    if (!rejectionAuditDelivered) {
      return markAuditDegraded(
        unproven,
        'Required proof-failure audit delivery failed after tool completion',
        true,
      );
    }
    return unproven;
  }

  /**
   * Sign an allowed call's result, record the proof and the call's
   * completion, and hand the call to the audit sink. Run by the outer layer,
   * over the result it sends.
   */
  async function proveAllowedCall(
    result: ToolResult,
    pending: PendingAllowedProof,
    session: SessionContext,
  ): Promise<ToolResult> {
    const { toolName, requestHash, scopeId, context } = pending;
    let proved: ToolResult;
    try {
      // The envelope profile binds the FULL result envelope (hashing strips the top-level
      // `_meta`, where the proof itself is attached below); the body profile binds the
      // content array only — the original wire contract.
      const response: ToolResponse = {
        data: bindsEnvelope ? result : result.content,
      };

      const proof = await proofGenerator.generateProof(
        hashedRequest(toolName),
        response,
        session,
        signedOver(requestHash, { scopeId, ...boundClaims(pending), profile: responseProofProfile }),
      );

      // Attach proof under the namespaced _meta key (rendered by MCP
      // Inspector, invisible to LLMs), plus the legacy bare key when enabled.
      // Keys the handler set (traceparent, related-task, ...) are kept: the
      // middleware does not own `_meta` (SPEC §7.6).
      proved = withMembers(result, { _meta: withProofMeta(handlerMeta(result), proof) });

      const proofAuditDelivered = await emitAudit(
        'Required generated-proof audit delivery failed',
        () => audit?.proof('generated', {
          outcome: 'succeeded',
          context,
        }),
        toolName,
      );
      const terminalAuditDelivered = proofAuditDelivered && await emitAudit(
        'Required completed-tool audit delivery failed',
        () => audit?.tool('completed', {
          toolName,
          outcome: 'succeeded',
          context,
        }),
        toolName,
      );
      if (!terminalAuditDelivered) {
        return markAuditDegraded(
          proved,
          'Required terminal audit delivery failed after tool completion',
          true,
        );
      }

      // Hand the verified call to the audit sink. A sink failure MUST NOT
      // break the tool response, so it is logged and swallowed.
      try {
        await auditLog.logAuditRecord({
          identity: { did: identity.did, kid: identity.kid },
          session: { sessionId: session.sessionId, audience: session.audience },
          requestHash: proof.meta.requestHash,
          responseHash: proof.meta.responseHash,
          verified: "yes",
          scopeId: proof.meta.scopeId,
        });
      } catch (auditError) {
        logger.error("[kya-os] Audit log failed", {
          tool: toolName,
          error:
            auditError instanceof Error
              ? auditError.message
              : String(auditError),
        });
      }
    } catch (error) {
      return allowedProofFailed(result, toolName, context, error);
    }

    return proved;
  }

  async function outcomeProofFailed(
    toolName: string,
    error: unknown,
    terminalAuditDelivered: boolean,
  ): Promise<void> {
    logger.error("[kya-os] Outcome proof generation failed", {
      tool: toolName,
      error: error instanceof Error ? error.message : String(error),
    });
    if (terminalAuditDelivered) {
      await emitAudit(
        'Failed to record outcome-proof rejection',
        () => audit?.proof('rejected', {
          outcome: 'failed',
          verificationCode: 'OUTCOME_PROOF_GENERATION_FAILED',
        }),
        toolName,
      );
    }
  }

  /**
   * Sign an authorization outcome and record the proof. Run by the outer
   * layer, over the result it sends; a proof that fails is reported on the
   * result, as an allowed call's is.
   */
  async function proveAuthorizationOutcome(
    response: ToolResult,
    pending: PendingOutcomeProof,
    session: SessionContext,
  ): Promise<ToolResult> {
    const { toolName, requestHash, outcome, reason, terminalAuditDelivered } = pending;
    let proved = response;
    try {
      // A needs_authorization challenge has a body to bind; denial / step-up
      // proofs stay body-free under every profile (SPEC §7.4). WHAT gets bound
      // is profile-selected: the envelope profile binds the full response
      // envelope the client receives (hashing strips `_meta`, where the proof
      // lands below), the body profile the bare challenge content — the
      // original wire contract.
      const proofResponse: ToolResponse | undefined =
        outcome === "needs_authorization"
          ? { data: bindsEnvelope ? response : response.content }
          : undefined;
      const proof = await proofGenerator.generateProof(hashedRequest(toolName), proofResponse, session, signedOver(requestHash, {
        outcome,
        reason,
        ...boundClaims(pending),
        profile: responseProofProfile,
      }));
      proved = withMembers(response, {
        _meta: withProofMeta((response._meta as Record<string, unknown> | undefined) ?? {}, proof),
      });
      if (terminalAuditDelivered) {
        const proofAuditDelivered = await emitAudit(
          'Failed to record generated outcome proof',
          () => audit?.proof('generated', { outcome: 'succeeded' }),
          toolName,
        );
        if (!proofAuditDelivered) {
          // markAuditDegraded sets isError on the copy it returns. Under the body profile that
          // member is outside proof coverage, so the already-attached
          // challenge proof stays verifiable and is kept. Under the envelope profile the
          // envelope binding COVERS isError — keeping the proof would ship a
          // binding the client must reject as tampering — so the degraded
          // path strips it (mirroring wrapWithProof's degraded semantics):
          // a degraded envelope-profile challenge ships unproven, never falsely "MITM'd".
          proved = markAuditDegraded(
            proved,
            'Required proof audit delivery failed for authorization outcome',
            bindsEnvelope,
          );
        }
      }
    } catch (error) {
      await outcomeProofFailed(toolName, error, terminalAuditDelivered);
      return markUnproven(proved);
    }
    return proved;
  }

  /**
   * A result sent without the proof left for it: its session is gone
   * (`PROOF_SESSION_NOT_FOUND`) or could not be read
   * (`PROOF_SESSION_UNAVAILABLE`), or it carries the middleware's private
   * members where they cannot be removed (`PRIVATE_MEMBER_IN_RESULT`). The
   * result goes out unproven and says so, and the audit trail records why,
   * closing an allowed call as a wrapper does when its session is missing.
   */
  async function unprovenAtSend(
    response: ToolResult,
    pending: PendingProof,
    verificationCode: 'PROOF_SESSION_NOT_FOUND' | 'PROOF_SESSION_UNAVAILABLE' | 'PRIVATE_MEMBER_IN_RESULT',
  ): Promise<ToolResult> {
    const unproven = markUnproven(response);
    const { toolName } = pending;
    const context = pending.kind === 'allowed' ? pending.context : undefined;
    if (pending.kind === 'outcome' && !pending.terminalAuditDelivered) return unproven;
    const proofAuditDelivered = await emitAudit(
      'Failed to record unproven result',
      () => audit?.proof('rejected', { outcome: 'failed', verificationCode, context }),
      toolName,
    );
    if (pending.kind === 'allowed' && proofAuditDelivered) {
      await emitAudit(
        'Failed to record completed tool outcome',
        () => audit?.tool('completed', { toolName, outcome: 'succeeded', context }),
        toolName,
      );
    }
    return unproven;
  }

  /**
   * Close every waiting proof other than `except` that `found` names: ids
   * found in a nested stamped `_meta`, or inside strings that hold the stamp.
   * Such a proof's result was not sent as itself, so nothing may redeem it.
   */
  const closeFoundProofs = (found: Scrubbed<unknown>, except?: unknown): void => {
    for (const waiting of found.ids) if (waiting !== except) void closeUnsentProof(waiting);
    if (found.leaked.length === 0) return;
    for (const waiting of [...pendingProofs.keys()]) {
      if (waiting !== except && found.leaked.some((text) => text.includes(waiting))) void closeUnsentProof(waiting);
    }
  };

  function scrubOutgoing(value: unknown): unknown {
    const found = scrubPrivateMeta(value, getLifecycleStamp(), false);
    closeFoundProofs(found);
    if (found.leaked.length > 0) {
      logger.error("[kya-os] An outgoing message carries the middleware's private members inside a string");
    }
    return found.value;
  }

  async function sendResult(result: ToolResult, answering?: { toolName: string }): Promise<ToolResult> {
    const id = hasOwnStamp(result)
      ? (result._meta as Record<string, unknown>)[PENDING_PROOF_META_KEY]
      : undefined;
    // The result gets its proof members (or a proofError) in the `_meta` its
    // private members leave, at the same place among its members.
    const found = scrubPrivateMeta(result, getLifecycleStamp(), id !== undefined);
    const { value: sent, leaked } = found;
    // A wrapped result nested in this one was not sent as itself.
    closeFoundProofs(found, id);
    if (leaked.length > 0) {
      // The stamp is inside a string, a wrapped result serialized into a
      // text item say, where it cannot be removed. Every waiting proof whose
      // id is there with it is closed above, so nothing can redeem it, and
      // this result is not signed.
      logger.error("[kya-os] A result carries the middleware's private members inside a string; it is sent unproven");
      const own = typeof id === 'string' ? takePendingProof(id) : undefined;
      if (own !== undefined) return unprovenAtSend(sent, own, 'PRIVATE_MEMBER_IN_RESULT');
      return id === undefined ? sent : markUnproven(sent);
    }
    if (id === undefined) return sent;
    const pending = typeof id === 'string' ? takePendingProof(id) : undefined;
    if (pending !== undefined && answering !== undefined && pending.toolName !== answering.toolName) {
      // A proof left for one tool, named by the answer to a call of another:
      // a copied stamp and id. The proof is closed unmade, and the answer is
      // sent unproven.
      logger.error("[kya-os] A result names a proof left for another tool; it is sent unproven", {
        tool: answering.toolName,
      });
      await closeTaken(pending, 'PROOF_TOOL_MISMATCH');
      return markUnproven(sent);
    }
    if (pending === undefined) {
      // The proof this result named is no longer waiting: its window passed,
      // it was evicted, or it was already sent (a task result fetched again).
      const closed = typeof id === 'string' ? pendingProofs.closed(id) : undefined;
      await emitAudit(
        'Failed to record expired proof',
        () => audit?.proof('rejected', {
          outcome: 'failed',
          verificationCode: 'PROOF_EXPIRED',
          ...(closed?.context === undefined ? {} : { context: closed.context }),
        }),
        closed?.toolName,
      );
      return markUnproven(sent);
    }
    let session: SessionContext | null;
    try {
      session = await sessionManager.getSession(pending.sessionId);
    } catch (error) {
      logUnreadSession(pending.toolName, error);
      return unprovenAtSend(sent, pending, 'PROOF_SESSION_UNAVAILABLE');
    }
    if (!session) return unprovenAtSend(sent, pending, 'PROOF_SESSION_NOT_FOUND');
    return pending.kind === 'allowed'
      ? proveAllowedCall(sent, pending, session)
      : proveAuthorizationOutcome(sent, pending, session);
  }

  return {
    allowedProofFailed,
    outcomeProofFailed,
    markUnproven,
    closeTaken,
    closeAllUnsentProofs,
    scrubOutgoing,
    sendResult,
  };
}
