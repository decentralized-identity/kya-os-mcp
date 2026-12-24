/**
 * KYA-OS Middleware — session establishment + proof attachment orchestrator.
 *
 * Composes `./meta-scrubber.ts` (`_meta` scrubbing), `./session-handshake.ts`
 * (handshake + single-process fallback session tracking), and `./proof-redemption.ts`
 * (outer-layer deferred signing and outgoing scrubbing) behind the `createSessionProof`
 * seam consumed by `./with-kya-os.ts`.
 *
 * Neither `wrapWithProof` nor `attachOutcomeProof` signs in the handler. The MCP
 * SDK mutates results after a handler returns, so both paths leave the proof to
 * the outer layer (the `withKyaOs` transport), which signs over the exact result
 * that leaves the process.
 */

import {
  KYA_OS_PROOF_META_KEY,
  LEGACY_PROOF_META_KEY,
} from "../proof/generator.js";
import { base64urlEncodeFromBytes } from "../utils/base64.js";
import { logger } from "../logging/index.js";
import type { SessionContext } from "../types/protocol.js";
import type {
  KyaOsCallContext,
  KyaOsToolHandler,
  KyaOsToolResult,
} from "./with-kya-os.types.js";
import type { MiddlewareDeps, AttachOutcomeProof, RequireProofLayer } from "./with-kya-os.deps.js";
import { allowedCallClaims, outcomeClaims } from "./with-kya-os.call-binding.js";
import { sanitizeForMessage, withoutControlArgs } from "./with-kya-os.helpers.js";
import {
  createPendingProofs,
  type PendingAllowedProof,
  type PendingOutcomeProof,
  type PendingProof,
} from "./with-kya-os.pending-proofs.js";
import type { McpAuditContext } from "../audit/adapters/mcp.js";
import {
  AUDIT_META_KEY,
  LIFECYCLE_STAMP_META_KEY,
  PENDING_PROOF_META_KEY,
  withoutOutcomeMeta,
  withoutPrivateMeta,
  withoutPrivateMembers,
} from "./meta-scrubber.js";
import {
  AMBIGUOUS_SESSION_PROOF_ERROR,
  createSessionTracker,
  type FallbackSession,
} from "./session-handshake.js";
import {
  attachOuterProofLayer,
  createProofRedemption,
  logUnreadSession,
  registerOuterProofLayer,
  UNPROVEN_PROOF_ERROR,
  type OuterProofLayer,
} from "./proof-redemption.js";

export {
  LIFECYCLE_STAMP_META_KEY,
  PENDING_PROOF_META_KEY,
  withoutOutcomeMeta,
  withoutPrivateMeta,
  withoutPrivateMembers,
  attachOuterProofLayer,
  type OuterProofLayer,
  type FallbackSession,
};

type ToolResult = KyaOsToolResult;

/**
 * A copy of `value` that later changes to the original cannot reach; the
 * value itself if it cannot be copied (audit context is plain data).
 */
function snapshotOf<T>(value: T): T {
  try {
    return structuredClone(value);
  } catch {
    return value;
  }
}

/**
 * Thrown by a wrapper, on entry, while no KYA-OS transport is open for this
 * middleware.
 */
const PROOF_NEEDS_TRANSPORT =
  '[kya-os] A response proof is made where the KYA-OS transport sends the result, ' +
  'after the MCP SDK has finished it, and no KYA-OS transport is open. Connect the ' +
  'server with withKyaOs() (with proofAllTools left on; excludeTools leaves an ' +
  'unwrapped tool unproven), or wrap the transport you connect with ' +
  'createKyaOsTransport().';

export interface SessionProof {
  /** Establish a session from a handshake and cache it as the fallback. */
  handleHandshake(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }>;
  /**
   * Resolve the single-process fallback session for a call that threaded none —
   * or auto-create one when `config.autoSession` is set. Returns no session
   * (skip the proof) when there is none, or, marked `ambiguous`, when
   * attribution would be ambiguous (multiple live sessions).
   */
  ensureSession(): Promise<FallbackSession>;
  /** Wrap a tool handler to attach a holder-of-key proof to success responses. */
  wrapWithProof<T extends Record<string, unknown> = Record<string, unknown>>(
    toolName: string,
    handler: KyaOsToolHandler<T>,
  ): KyaOsToolHandler;
  /** Attach a signed proof recording an authorization outcome to a response. */
  attachOutcomeProof: AttachOutcomeProof;
  /** Refuse a wrapped call whose proof could not be made where it is sent. */
  requireProofLayer: RequireProofLayer;
}

export function createSessionProof(deps: MiddlewareDeps): SessionProof {
  const { config, sessionManager, proofGenerator, audit } = deps;
  const auditedTerminalResponses = new WeakSet<object>();
  // This middleware's lifecycle token, minted once an outer layer reads its
  // results. Only wrappers holding it can stamp a result as their own.
  let lifecycleStamp: string | undefined;
  // KYA-OS transports open for this middleware. The wrappers refuse to run
  // while there are none.
  let openTransports = 0;

  const hasOwnStamp = (response: ToolResult): boolean =>
    lifecycleStamp !== undefined &&
    (response._meta as Record<string, unknown> | undefined)?.[LIFECYCLE_STAMP_META_KEY] === lifecycleStamp;

  /**
   * A copy of `response` with `members` set. Every member the middleware
   * attaches goes on a copy: a handler may return one object from every call
   * (a module-level constant, a cached result) or freeze it, and a member set
   * on that object would reach the next call. Each `_meta` passed here is a
   * new object, so the handler's `_meta` is never changed either. A copy of
   * an outcome this middleware audited counts as that outcome.
   */
  const withMembers = (
    response: ToolResult,
    members: { _meta: Record<string, unknown>; isError?: true },
  ): ToolResult => {
    const copy: ToolResult = { ...response, ...members };
    if (auditedTerminalResponses.has(response)) auditedTerminalResponses.add(copy);
    return copy;
  };

  const emitAudit = async (
    label: string,
    operation: () => Promise<void> | undefined,
    toolName?: string,
  ): Promise<boolean> => {
    try {
      await operation();
      return true;
    } catch (error) {
      logger.error(`[kya-os] ${label}`, {
        ...(toolName === undefined ? {} : { tool: toolName }),
        error: error instanceof Error ? error.message : String(error),
      });
      return false;
    }
  };

  /** A copy of `response` marked as an error whose audit delivery failed. */
  const markAuditDegraded = (
    response: ToolResult,
    reason: string,
    stripSuccessProof: boolean,
  ): ToolResult => {
    const metadata = {
      ...((response._meta as Record<string, unknown> | undefined) ?? {}),
    };
    if (stripSuccessProof) {
      delete metadata[KYA_OS_PROOF_META_KEY];
      delete metadata[LEGACY_PROOF_META_KEY];
    }
    metadata[AUDIT_META_KEY] = {
      ...(typeof metadata[AUDIT_META_KEY] === 'object' && metadata[AUDIT_META_KEY] !== null
        ? metadata[AUDIT_META_KEY] as Record<string, unknown>
        : {}),
      status: 'degraded',
      reason,
    };
    return withMembers(response, { _meta: metadata, isError: true });
  };

  const auditUnavailableResponse = (reason: string): ToolResult => ({
    content: [{
      type: 'text',
      text: JSON.stringify({
        success: false,
        error: { code: 'audit_delivery_failed', message: reason },
      }),
    }],
    isError: true,
    _meta: { [AUDIT_META_KEY]: { status: 'degraded', reason } },
  });

  // In-process trust boundary: handlers run inside the same process as this
  // middleware, so a handler can set the terminal marker on its own error
  // responses to take over terminal-outcome auditing. The marker is not a
  // defense against untrusted handler code; it only prevents double-auditing
  // by cooperating code paths.
  const hasTerminalAuditMarker = (response: ToolResult): boolean => {
    if (auditedTerminalResponses.has(response)) return true;
    const metadata = response._meta as Record<string, unknown> | undefined;
    const auditMetadata = metadata?.[AUDIT_META_KEY];
    return typeof auditMetadata === 'object' && auditMetadata !== null &&
      (auditMetadata as Record<string, unknown>).terminal === true;
  };

  const handlerMeta = (response: ToolResult): Record<string, unknown> =>
    (withoutOutcomeMeta(response)._meta as Record<string, unknown> | undefined) ?? {};

  const stampLifecycle = (response: ToolResult): ToolResult =>
    withMembers(response, {
      _meta: {
        ...((response._meta as Record<string, unknown> | undefined) ?? {}),
        [LIFECYCLE_STAMP_META_KEY]: lifecycleStamp,
      },
    });

  const auditContext = (
    context: KyaOsCallContext | undefined,
  ): McpAuditContext | undefined => context === undefined
    ? undefined
    : {
        ...(context.actor === undefined ? {} : { actor: context.actor }),
        ...(context.responsibleParty === undefined
          ? {}
          : { responsibleParty: context.responsibleParty }),
        ...(context.authorization === undefined
          ? {}
          : { authorization: context.authorization }),
        ...(context.correlationId === undefined
          ? {}
          : { correlationId: context.correlationId }),
        ...(context.causationId === undefined ? {} : { causationId: context.causationId }),
      };

  const requireProofLayer: RequireProofLayer = (): void => {
    if (openTransports === 0) {
      throw new Error(PROOF_NEEDS_TRANSPORT);
    }
  };

  // Proofs left for the transport, by one-time id, each closed as not sent
  // once its window passes. The claims never leave the middleware.
  const pendingProofs = createPendingProofs(config.pendingProofTtlMs, (pending) => redemption.closeTaken(pending));

  const redemption = createProofRedemption({
    deps,
    pendingProofs,
    getLifecycleStamp: () => lifecycleStamp,
    hasOwnStamp,
    withMembers,
    emitAudit,
    markAuditDegraded,
  });

  const { handleHandshake, ensureSession, unthreadedProofSession } = createSessionTracker(
    deps,
    emitAudit,
    auditUnavailableResponse,
  );

  const leaveToOuterLayer = (response: ToolResult, pending: PendingProof): ToolResult =>
    withMembers(response, {
      _meta: {
        ...((response._meta as Record<string, unknown> | undefined) ?? {}),
        [PENDING_PROOF_META_KEY]: pendingProofs.leave(pending),
      },
    });

  /**
   * The session an allowed call's result is proved under, or why there is none: the one the host
   * passes, else the one the call names in its params._meta where a call naming none would be proved
   * under it (SPEC.md §14), else the server's latest, else a new one. The tool has run by now, so a
   * session that cannot be read costs the result its proof, and never the caller the result.
   */
  async function proofSession(
    toolName: string,
    sessionId: string | undefined,
    context: KyaOsCallContext | undefined,
  ): Promise<{ session: SessionContext } | { verificationCode: string; proofError?: string }> {
    try {
      // `== null`: a plain-JS caller may pass null.
      const fallback = sessionId == null ? await unthreadedProofSession(context) : undefined;
      const id = sessionId ?? fallback?.sessionId;
      if (!id) {
        // Refusing to borrow another client's session must not look like a server that never
        // proves: the result says it is unproven, as it does when proof generation fails.
        const ambiguous = fallback !== undefined && fallback.sessionId === undefined && fallback.ambiguous;
        return { verificationCode: 'PROOF_SESSION_UNAVAILABLE', ...(ambiguous && { proofError: AMBIGUOUS_SESSION_PROOF_ERROR }) };
      }
      const session = await sessionManager.getSession(id);
      return session ? { session } : { verificationCode: 'PROOF_SESSION_NOT_FOUND' };
    } catch (error) {
      logUnreadSession(toolName, error);
      return { verificationCode: 'PROOF_SESSION_UNAVAILABLE', proofError: UNPROVEN_PROOF_ERROR };
    }
  }

  function wrapWithProof<T extends Record<string, unknown> = Record<string, unknown>>(
    toolName: string,
    handler: KyaOsToolHandler<T>,
  ): KyaOsToolHandler {
    const run = async (
      args: Record<string, unknown>,
      sessionId?: string,
      context?: KyaOsCallContext,
    ): Promise<ToolResult> => {
      // What the proof and the audit trail record of the call is read before
      // the handler runs: the handler is handed the same context object and
      // could change it, choosing the scope the proof would claim.
      const callAudit = snapshotOf(auditContext(context));
      const scopeId = context?.scopeId;
      // What the proof names of the call beyond its hash, read now for the same reason.
      const claims = allowedCallClaims(context);
      const intentDelivered = await emitAudit(
        'Required tool intent audit delivery failed',
        () => audit?.tool('started', {
          toolName,
          outcome: 'unknown',
          context: callAudit,
        }),
        toolName,
      );
      if (!intentDelivered) {
        return auditUnavailableResponse(
          'Required intent audit delivery failed before tool execution',
        );
      }
      let result: ToolResult;
      try {
        result = await handler(args as T, sessionId, context);
      } catch (error) {
        await emitAudit(
          'Failed to record thrown tool outcome; preserving original handler error',
          () => audit?.tool('failed', {
            toolName,
            outcome: 'failed',
            reasonCode: 'HANDLER_THROWN',
            context: callAudit,
          }),
          toolName,
        );
        throw error;
      }

      // An outcome the gates or proveOutcome already proved and audited (a
      // challenge need not be an error result): signing it again would replace
      // its outcome proof with one that records the call as allowed. Matched by
      // identity, so a relayed result's own markers never qualify.
      if (auditedTerminalResponses.has(result)) return result;

      if (result.isError) {
        if (!hasTerminalAuditMarker(result)) {
          const delivered = await emitAudit(
            'Failed to record error tool outcome',
            () => audit?.tool('failed', {
              toolName,
              outcome: 'failed',
              reasonCode: 'HANDLER_ERROR_RESULT',
              context: callAudit,
            }),
            toolName,
          );
          if (!delivered) {
            return markAuditDegraded(
              result,
              'Required terminal audit delivery failed for an error response',
              false,
            );
          }
        }
        return result;
      }

      const found = await proofSession(toolName, sessionId, context);
      if (!('session' in found)) {
        const { verificationCode, proofError } = found;
        if (proofError !== undefined) result = withMembers(result, { _meta: { ...handlerMeta(result), proofError } });
        const proofAuditDelivered = await emitAudit(
          'Failed to record a result without a proof session',
          () => audit?.proof('rejected', { outcome: 'failed', verificationCode, context: callAudit }),
          toolName,
        );
        const terminalAuditDelivered = proofAuditDelivered && await emitAudit(
          'Failed to record completed tool outcome',
          () => audit?.tool('completed', {
            toolName,
            outcome: 'succeeded',
            context: callAudit,
          }),
          toolName,
        );
        if (!terminalAuditDelivered) {
          return markAuditDegraded(
            result,
            'Required terminal audit delivery failed after tool completion',
            true,
          );
        }
        return result;
      }
      const { session } = found;

      // The request is hashed now, as the wrapper saw it; the arguments are
      // not kept. Arguments that cannot be hashed fail the proof here.
      let requestHash: string;
      try {
        requestHash = await proofGenerator.hashRequest({ method: toolName, params: args });
      } catch (error) {
        return redemption.allowedProofFailed(result, toolName, callAudit, error);
      }
      const pending: PendingAllowedProof = {
        kind: 'allowed',
        toolName,
        requestHash,
        sessionId: session.sessionId,
        ...(scopeId === undefined ? {} : { scopeId }),
        ...claims,
        ...(callAudit === undefined ? {} : { context: callAudit }),
      };
      return leaveToOuterLayer(result, pending);
    };
    return async (
      args: Record<string, unknown>,
      sessionId?: string,
      context?: KyaOsCallContext,
    ) => {
      requireProofLayer();
      return stampLifecycle(await run(args, sessionId, context));
    };
  }

  const outcomeProof: AttachOutcomeProof = async (
    response,
    toolName,
    args,
    sessionId,
    reason,
    outcome = "denied",
    context,
  ) => {
    const phase = outcome === 'denied' ? 'denied' : 'step_up_required';
    const reasonCode = outcome === 'needs_authorization'
      ? 'NEEDS_AUTHORIZATION'
      : outcome === 'step_up_required' ? 'STEP_UP_REQUIRED' : 'AUTHORIZATION_DENIED';
    const authorizationAuditDelivered = await emitAudit(
      'Failed to record authorization outcome',
      () => audit?.authorization(phase, {
        outcome: outcome === 'denied' ? 'denied' : 'challenged',
        reasonCode,
      }),
      toolName,
    );
    const terminalAuditDelivered = authorizationAuditDelivered && await emitAudit(
      'Failed to record terminal authorization tool outcome',
      () => audit?.tool(outcome === 'denied' ? 'denied' : 'challenged', {
        toolName,
        outcome: outcome === 'denied' ? 'denied' : 'challenged',
        reasonCode,
      }),
      toolName,
    );
    // The copy is the outcome, not the response it was made from: a gate or
    // a caller may hand in one object for many calls.
    const audited = withMembers(response, {
      _meta: {
        ...((response._meta as Record<string, unknown> | undefined) ?? {}),
        [AUDIT_META_KEY]: {
          terminal: true,
          outcome,
          ...(!terminalAuditDelivered
            ? {
                status: 'degraded',
                reason: 'Required terminal audit delivery failed for authorization outcome',
              }
            : {}),
        },
      },
    });
    auditedTerminalResponses.add(audited);
    let session: SessionContext | null | undefined;
    try {
      const resolvedSessionId = sessionId ?? (await unthreadedProofSession(context)).sessionId;
      session = resolvedSessionId ? await sessionManager.getSession(resolvedSessionId) : undefined;
    } catch (error) {
      await redemption.outcomeProofFailed(toolName, error, terminalAuditDelivered);
      return redemption.markUnproven(audited);
    }
    if (!session) return audited;

    // Hashed now, as with an allowed call; the arguments are not kept. The
    // request is SPEC §7.3's legacy shape, every control argument removed, so
    // a client or auditor recomputes it from the call as sent.
    let requestHash: string;
    try {
      requestHash = await proofGenerator.hashRequest({ method: toolName, params: withoutControlArgs(args) });
    } catch (error) {
      await redemption.outcomeProofFailed(toolName, error, terminalAuditDelivered);
      return redemption.markUnproven(audited);
    }
    const pending: PendingOutcomeProof = {
      kind: 'outcome',
      toolName,
      requestHash,
      sessionId: session.sessionId,
      outcome,
      reason: sanitizeForMessage(reason),
      terminalAuditDelivered,
      ...outcomeClaims(context),
    };
    return leaveToOuterLayer(audited, pending);
  };

  // Outcome results are stamped like wrapper results, so the outer layer
  // passes a signed denial or challenge through instead of re-proving it.
  const attachOutcomeProof: AttachOutcomeProof = async (...outcome) =>
    stampLifecycle(await outcomeProof(...outcome));

  registerOuterProofLayer(wrapWithProof, () => {
    lifecycleStamp ??= base64urlEncodeFromBytes(
      globalThis.crypto.getRandomValues(new Uint8Array(16)),
    );
    const open = (): (() => void) => {
      openTransports += 1;
      let released = false;
      return () => {
        if (released) return;
        released = true;
        openTransports -= 1;
        // No transport is left to send what is waiting.
        if (openTransports === 0) redemption.closeAllUnsentProofs();
      };
    };
    return { open, owns: hasOwnStamp, send: redemption.sendResult, scrub: redemption.scrubOutgoing };
  });

  return { handleHandshake, ensureSession, wrapWithProof, attachOutcomeProof, requireProofLayer };
}
