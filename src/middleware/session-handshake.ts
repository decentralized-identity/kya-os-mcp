/**
 * KYA-OS Middleware — session handshake and single-process fallback tracking.
 *
 * Owns `activeSessionId`, handshake validation (`handleHandshake`), expired-session
 * sweeping (`liveSessionCount`), and unthreaded proof-session attribution
 * (`ensureSession` / `unthreadedProofSession`). Extracted from `./with-kya-os.session.ts`.
 */

import {
  validateHandshakeFormat,
  type HandshakeResult,
} from "../session/manager.js";
import { KYA_OS_PROTOCOL_VERSION, protocolVersionRefusal } from "../session/protocol-version.js";
import { base64urlEncodeFromBytes } from "../utils/base64.js";
import { logger } from "../logging/index.js";
import { answerWithinDeadline } from "../utils/deadline.js";
import { KYA_OS_ERROR_CODES } from "../errors.js";
import { sessionNamedIn } from "./request-meta.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import type { KyaOsCallContext, KyaOsToolResult } from "./with-kya-os.types.js";

/**
 * The fallback session for a call that threaded none, or why there is none:
 * `ambiguous` when several sessions are live and the middleware refuses to
 * pick one, which might be another client's.
 */
export type FallbackSession =
  | { sessionId: string }
  | { sessionId: undefined; ambiguous: boolean };

/** `proofError` on an allow result the fallback could not attribute. */
export const AMBIGUOUS_SESSION_PROOF_ERROR =
  "Proof session is ambiguous (several live sessions, none threaded) — response is unproven";

export type AuditEmitter = (
  label: string,
  operation: () => Promise<void> | undefined,
  toolName?: string,
) => Promise<boolean>;

export interface SessionTracker {
  handleHandshake(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }>;
  ensureSession(): Promise<FallbackSession>;
  unthreadedProofSession(context?: KyaOsCallContext): Promise<FallbackSession>;
}

export function createSessionTracker(
  deps: Pick<MiddlewareDeps, "identity" | "config" | "cryptoProvider" | "sessionManager" | "dependencyTimeoutMs" | "audit">,
  emitAudit: AuditEmitter,
  auditUnavailableResponse: (reason: string) => KyaOsToolResult,
): SessionTracker {
  const { identity, config, cryptoProvider, sessionManager, dependencyTimeoutMs, audit } = deps;

  // Single-process fallback for the established (handshake or auto) session, used
  // ONLY when no sessionId was threaded into the wrapper — e.g. non-KYA-OS clients
  // (MCP Inspector) and the transport auto-proof path, which never thread one. The
  // PRIMARY resolver is the explicit `sessionId` parameter, so a KYA-OS-aware call
  // never depends on this fallback.
  let activeSessionId: string | undefined;

  async function handleHandshake(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }> {
    // The version before the format (SPEC.md §13): a request of another major
    // version may be shaped otherwise, and is refused for its version.
    const versionRefusal = protocolVersionRefusal(args.clientProtocolVersion);
    if (versionRefusal !== undefined) {
      await emitAudit(
        'Failed to record rejected session audit event',
        () => audit?.session('rejected', { succeeded: false, reasonCode: versionRefusal.code }),
      );
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ success: false, protocolVersion: KYA_OS_PROTOCOL_VERSION, error: versionRefusal }),
          },
        ],
        isError: true,
      };
    }
    if (!validateHandshakeFormat(args)) {
      await emitAudit(
        'Failed to record rejected session audit event',
        () => audit?.session('rejected', {
          succeeded: false,
          reasonCode: KYA_OS_ERROR_CODES.handshake_failed,
        }),
      );
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              success: false,
              protocolVersion: KYA_OS_PROTOCOL_VERSION,
              error: {
                code: KYA_OS_ERROR_CODES.handshake_failed,
                message:
                  "Invalid handshake format: requires nonce (string), audience (string), and timestamp (positive integer)",
              },
            }),
          },
        ],
        isError: true,
      };
    }

    const result: HandshakeResult = await sessionManager.validateHandshake(args);

    const auditPhase = result.success
      ? 'established'
      : result.error?.code === KYA_OS_ERROR_CODES.nonce_replay
        ? 'replay_rejected'
        : 'rejected';
    const sessionAuditDelivered = await emitAudit(
      `Failed to record ${auditPhase} session audit event`,
      () => audit?.session(auditPhase, {
        succeeded: result.success,
        ...(result.error === undefined ? {} : { reasonCode: result.error.code }),
      }),
    );

    if (result.success && !sessionAuditDelivered) {
      const failed = auditUnavailableResponse(
        'Required session audit delivery failed after handshake validation',
      );
      return { content: failed.content, isError: true };
    }

    // Cache the established session as the single-process fallback for callers
    // that do not thread a sessionId (e.g. the transport auto-proof path).
    if (result.success && result.session) {
      activeSessionId = result.session.sessionId;
    }

    return {
      content: [
        {
          type: "text",
          // The response of SPEC.md §5.3: a refusal states the version too,
          // so a client of another major version learns the one spoken here.
          text: JSON.stringify({
            success: result.success,
            ...(result.session && {
              sessionId: result.session.sessionId,
              serverDid: identity.did,
              serverKid: identity.kid,
            }),
            protocolVersion: KYA_OS_PROTOCOL_VERSION,
            ...(result.session && { sessionTtl: result.session.ttlMinutes * 60 }),
            ...(result.error && { error: result.error }),
          }),
        },
      ],
      ...(result.error && { isError: true }),
    };
  }

  // The store keeps an expired session until something deletes it, so its raw
  // size overcounts live sessions: one stale session would leave the fallback
  // ambiguous for good. A count above one triggers a sweep first, at most once
  // per interval so a genuinely multi-client deployment does not scan the
  // whole store on every unthreaded call.
  const sessionSweepIntervalMs = 60_000;
  let lastSessionSweepAt: number | undefined;

  async function liveSessionCount(): Promise<number> {
    const count = sessionManager.getStats().activeSessions;
    const now = Date.now();
    if (
      count <= 1 ||
      (lastSessionSweepAt !== undefined && now - lastSessionSweepAt < sessionSweepIntervalMs)
    ) {
      return count;
    }
    lastSessionSweepAt = now;
    try {
      // A call waits for this, so the whole sweep has one deadline, however many sessions it drops.
      await answerWithinDeadline("the session sweep", () => sessionManager.cleanup(), dependencyTimeoutMs);
    } catch (error) {
      logger.error("[kya-os] Session sweep failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      return count;
    }
    return sessionManager.getStats().activeSessions;
  }

  // Concurrent first calls share one in-flight auto session: one per caller
  // would leave several live sessions, and every later call ambiguous.
  let autoSessionInFlight: Promise<string | undefined> | undefined;

  async function createAutoSession(): Promise<string | undefined> {
    // Generate a server-side session with cryptographically random nonce (SPEC.md §4)
    const nonceBytes = await cryptoProvider.randomBytes(16);
    const nonce = base64urlEncodeFromBytes(nonceBytes);
    const timestamp = Math.floor(Date.now() / 1000);

    const result = await sessionManager.validateHandshake({
      nonce,
      audience: identity.did,
      timestamp,
    });

    if (result.success && result.session) {
      activeSessionId = result.session.sessionId;
      return activeSessionId;
    }

    return undefined;
  }

  async function ensureSession(): Promise<FallbackSession> {
    if (activeSessionId) {
      const existing = await sessionManager.getSession(activeSessionId);
      if (existing) {
        if ((await liveSessionCount()) <= 1) {
          return { sessionId: activeSessionId };
        }
        // Ambiguous: more than one session and none threaded — do NOT borrow.
        logger.warn(
          "[kya-os] Multiple sessions active and no sessionId threaded; skipping " +
            "proof attribution to avoid signing with another client's session. " +
            "Thread the sessionId (the auto-proof path is single-session only).",
        );
        return { sessionId: undefined, ambiguous: true };
      }
    }

    if (!config.autoSession) return { sessionId: undefined, ambiguous: false };

    autoSessionInFlight ??= createAutoSession().finally(() => {
      autoSessionInFlight = undefined;
    });
    const sessionId = await autoSessionInFlight;
    return sessionId === undefined
      ? { sessionId: undefined, ambiguous: false }
      : { sessionId };
  }

  /**
   * The session a call's result is proved under when no host threads one
   * (SPEC.md §14). The session a call names in its params._meta is the
   * caller's claim, and every proof carries session ids, so the call is
   * proved as one that names no session is, but never under a session other
   * than the one it names: the session it names is taken only when it is the
   * session a call naming none is proved under, this server's latest and only
   * live session. That is chosen by the server's own record of its latest
   * handshake, which no caller sets, and not by the store's count alone, which
   * a durable store gives only roughly (SessionStore.size). The sessions are
   * counted before the named one is read, so a caller renews no session but
   * one the server would have proved its call under anyway.
   */
  async function unthreadedProofSession(context?: KyaOsCallContext): Promise<FallbackSession> {
    const named = sessionNamedIn(context?.requestMeta);
    if (named === undefined) return ensureSession();
    if (named !== activeSessionId) return { sessionId: undefined, ambiguous: false };
    if ((await liveSessionCount()) > 1) return { sessionId: undefined, ambiguous: true };
    const fallback = await ensureSession();
    return fallback.sessionId === named ? fallback : { sessionId: undefined, ambiguous: false };
  }

  return { handleHandshake, ensureSession, unthreadedProofSession };
}
