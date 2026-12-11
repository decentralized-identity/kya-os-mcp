/**
 * KYA-OS Middleware — delegation verification plumbing.
 *
 * Builds the DID resolver, the embedded-proof signature verifier, the
 * `DelegationCredentialVerifier`, and the framework-agnostic chain-validation
 * adapter (chain-enforcement.ts) once per middleware instance. Extracted from
 * `wrapWithDelegation` so the gate module holds only the request flow.
 */

import { assertOperatorList } from "../delegation/operator-list.js";
import { assertTrustedRootIssuers, assertTrustedRootWallets } from "../delegation/root-admission.js";
import { logger } from "../logging/index.js";
import { createNeedsAuthorizationError } from "../types/protocol.js";
import { isRecord } from "../utils/guards.js";
import type { DelegationCheck } from "./with-kya-os.delegation-check.js";
import type { DelegationRecords } from "./with-kya-os.delegation-records.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { sanitizeForMessage } from "./with-kya-os.helpers.js";
import { createPresentationCheck, type CallTrust } from "./with-kya-os.presentation.js";
import { withoutOutcomeMeta } from "./with-kya-os.session.js";
import type {
  KyaOsChallengeFormatter,
  KyaOsToolHandler,
  KyaOsToolResult,
} from "./with-kya-os.types.js";

/** Per-tool delegation-gate config shared by the gate + its challenge builder. */
export interface DelegationGateConfig {
  scopeId: string;
  consentUrl: string;
  formatChallenge?: KyaOsChallengeFormatter;
}

/**
 * The challenge result a `formatChallenge` hook returned, in either form: its
 * content alone (an array), or content with `structuredContent`, `isError` and
 * `_meta`. All of it is set before the challenge is signed. The `_meta`
 * members only the middleware may set are dropped, never trusted. Undefined
 * for a value of neither form.
 */
function toChallengeResult(formatted: unknown): KyaOsToolResult | undefined {
  if (Array.isArray(formatted)) return { content: formatted };
  if (!isRecord(formatted) || !Array.isArray(formatted.content)) return undefined;
  const { content, structuredContent, isError, _meta } = formatted;
  return withoutOutcomeMeta({
    content,
    ...(isRecord(structuredContent) ? { structuredContent } : {}),
    ...(typeof isError === "boolean" ? { isError } : {}),
    ...(isRecord(_meta) ? { _meta } : {}),
  });
}

export type { DelegationCheck, DelegationRecords };

export interface DelegationVerification {
  /**
   * Authenticate and normalize a presented `_kyaos_delegation`, in either wire
   * form, into a single verified credential. A VC-JWT **string** is verified by
   * its compact-JWS ENVELOPE signature against the issuer's published key; an
   * **object** is verified by its embedded Data-Integrity proof. Both then run
   * the full chain / scope-superset / expiry / status / revocation walk. The
   * chain admits the root by the issuer it names before verifying any
   * signature, and the leaf is always authenticated in its own wire form.
   * Returns a {@link DelegationCheck}, never throws on normal or
   * structurally-malformed input. `entryNote` is the entry note the call carries beside the
   * credential, unread, which may admit its root under `delegation.trustedRootWallets`.
   */
  verifyDelegation(delegationArg: unknown, entryNote?: unknown): Promise<DelegationCheck>;
  /**
   * {@link verifyDelegation}, for a caller that hands the credential's values on, as the gate and
   * a session grant do: it also refuses a credential holding one that has no RFC 8785 encoding
   * (./with-kya-os.delegation-encoding.ts), with the records of what was presented.
   */
  verifyEncodableDelegation(delegationArg: unknown, entryNote?: unknown): Promise<DelegationCheck>;
  /** A structured `{ error, reason }` tool response with a sanitized reason. */
  buildDelegationErrorResponse(
    error: string,
    reason: string,
  ): Awaited<ReturnType<KyaOsToolHandler>>;
  /**
   * Build the signed-later `needs_authorization` challenge for a call that
   * arrived without a delegation or resolvable grant: a fresh resume token, a
   * 5-minute expiry, and the result to emit (respecting `config.formatChallenge`,
   * which falls back to the default JSON challenge if it throws or returns
   * neither content nor a challenge result).
   */
  buildNeedsAuthorizationChallenge(
    toolName: string,
    config: DelegationGateConfig,
  ): Promise<{
    challenge: KyaOsToolResult;
    message: string;
  }>;
}

export function createDelegationVerification(
  deps: MiddlewareDeps,
): DelegationVerification {
  const { identity, cryptoProvider, delegationConfig } = deps;

  // Whether a tool may be wrapped without the list is decided as it is wrapped (./with-kya-os.root-issuers.ts).
  const trustedRootIssuers = delegationConfig?.trustedRootIssuers;
  assertTrustedRootIssuers(trustedRootIssuers, "delegation.");
  const trustedRootWallets = delegationConfig?.trustedRootWallets;
  assertTrustedRootWallets(trustedRootWallets, "delegation.");
  const operatorList = delegationConfig?.operatorList;
  assertOperatorList(operatorList, "delegation.");
  // This server's trust, the same for every call: its check is that of any server, under it.
  const trust: CallTrust = {
    serverDid: identity.did,
    ...(trustedRootIssuers === undefined ? {} : { trustedRootIssuers }),
    ...(trustedRootWallets === undefined ? {} : { trustedRootWallets }),
    ...(operatorList === undefined ? {} : { operatorList }),
  };
  const presentation = createPresentationCheck(deps);

  const buildDelegationErrorResponse = (
    error: string,
    reason: string,
  ): Awaited<ReturnType<KyaOsToolHandler>> => ({
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({ error, reason: sanitizeForMessage(reason) }),
      },
    ],
    isError: true,
  });

  async function buildNeedsAuthorizationChallenge(
    toolName: string,
    config: DelegationGateConfig,
  ): Promise<{
    challenge: KyaOsToolResult;
    message: string;
  }> {
    const tokenBytes = await cryptoProvider.randomBytes(16);
    const hex = Array.from(tokenBytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    const resumeToken = [
      hex.slice(0, 8),
      hex.slice(8, 12),
      hex.slice(12, 16),
      hex.slice(16, 20),
      hex.slice(20),
    ].join("-");
    const expiresAt = Math.floor(Date.now() / 1000) + 300;

    const authError = createNeedsAuthorizationError({
      message: `Tool "${toolName}" requires delegation with scope: ${config.scopeId}`,
      authorizationUrl: config.consentUrl,
      resumeToken,
      expiresAt,
      scopes: [config.scopeId],
    });

    // config.formatChallenge lets a server render the challenge (e.g. a markdown
    // link for LLM clients, or an error result with structuredContent) BEFORE
    // it is signed, so the proof binds exactly what the client receives. A
    // throwing hook, or one returning neither form, gets the default challenge.
    const defaultChallenge = (): KyaOsToolResult => ({
      content: [{ type: "text", text: JSON.stringify(authError) }],
    });
    let challenge = defaultChallenge();
    if (config.formatChallenge) {
      try {
        const formatted = toChallengeResult(config.formatChallenge(authError));
        if (formatted) {
          challenge = formatted;
        } else {
          logger.error(
            "[kya-os] formatChallenge returned neither content nor a challenge result; using the default challenge",
            { tool: toolName },
          );
        }
      } catch (error) {
        logger.error("[kya-os] formatChallenge threw; using the default challenge", {
          tool: toolName,
          error: error instanceof Error ? error.message : String(error),
        });
      }
    }
    return { challenge, message: authError.message };
  }

  return {
    verifyDelegation: (delegationArg, entryNote) => presentation.verifyDelegation(delegationArg, entryNote, trust),
    verifyEncodableDelegation: (delegationArg, entryNote) => presentation.verifyEncodableDelegation(delegationArg, entryNote, trust),
    buildDelegationErrorResponse,
    buildNeedsAuthorizationChallenge,
  };
}
