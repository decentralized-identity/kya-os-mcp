/**
 * KYA-OS Middleware — public API-surface types.
 *
 * The tool, call-context, and role interfaces for `createKyaOsMiddleware` /
 * `withKyaOs`, separated from the implementation (`./with-kya-os.ts`). The
 * configuration INPUT types live in `./with-kya-os.config-types.ts` and are
 * re-exported below, so every existing `import { KyaOsConfig } from './with-kya-os'`
 * is unchanged.
 */

import type { SessionManager } from "../session/manager.js";
import type { PersonGrantRefusalReport } from "./person-grant-refusals.js";
import type { ProofGenerator } from "../proof/generator.js";
import type { NeedsAuthorizationError } from "../types/protocol.js";
import type { PolicyEngine } from "../policy/engine.js";
import type { RiskClassifier } from "../policy/classifier.js";
import type { ApprovalGrant } from "../policy/approval.js";
import type { ApprovalRequest } from "./with-kya-os.approval-page.js";
import type { KyaOsIdentityConfig } from "./with-kya-os.config-types.js";
import type { AuthorizationEvidence, PartyRef } from "../audit/types.js";
import type { AttestationCheck, PersonAttestation } from "../delegation/attestations-asked.js";

// The configuration input types (KyaOsConfig, KyaOsDelegationConfig, …) live in
// ./with-kya-os.config-types.ts; re-export them so importers are unchanged.
export * from "./with-kya-os.config-types.js";

export interface KyaOsToolDefinition {
  name: string;
  description?: string;
  inputSchema: {
    type: "object";
    properties?: Record<string, unknown>;
    required?: string[];
    [key: string]: unknown;
  };
}

/**
 * Per-call context threaded through the middleware wrappers (not part of the
 * tool's public arguments). `wrapWithDelegation` populates `scopeId` so the
 * proof and audit record reflect the scope the call was authorized under.
 */
export interface KyaOsCallContext {
  scopeId?: string;
  actor?: PartyRef;
  responsibleParty?: PartyRef;
  authorization?: AuthorizationEvidence;
  correlationId?: string;
  causationId?: string;
  /**
   * The principal `wrapWithDelegation` authenticated: the delegation subject,
   * its Responsible Party (the root issuer of its chain, SPEC.md §2, never a
   * `controller` a credential states), and the scopes the verified credential
   * (or durable grant) carries. A composed `withPolicyGate` evaluates these instead of re-reading
   * `_kyaos_delegation`, which the delegation gate has already stripped.
   */
  principal?: {
    agentDid: string;
    responsibleParty?: string;
    delegatedScopes: readonly string[];
    /**
     * The listed wallet whose entry note admitted the grant's root (`delegation.trustedRootWallets`), as the gate verified it
     * for this call, on the first call under a grant and on a call that reuses the grant the gate kept. Absent where no wallet
     * admitted the root: one that `trustedRootIssuers` names was admitted by none, though the call carries a note.
     */
    wallet?: string;
    /**
     * What the person showed of themselves, as the gate checked it for this call: the kind, the issuer, the level and the
     * date of each credential the tool asks for, and nothing else of the person. Absent for a tool that asks for none.
     */
    attestations?: readonly PersonAttestation[];
  };
  /**
   * Approval grants the caller supplied as `_kyaos_approvals`. The delegation
   * gate withholds every `_kyaos*` argument from the handler (and from the
   * holder-binding hash), so it forwards these here for a composed
   * `withPolicyGate` to verify on a step-up resume.
   */
  approvals?: unknown;
  /**
   * The `params._meta` the call arrived with, as the MCP tool adapter
   * (`toMcpToolCallback`) read it from the SDK's request context. The
   * delegation gate and the policy gate read the call's delegation, holder
   * proof and approval grants from it (SPEC.md §14).
   */
  requestMeta?: Readonly<Record<string, unknown>>;
}

export interface KyaOsToolHandler<
  T extends Record<string, unknown> = Record<string, unknown>,
> {
  (
    args: T,
    sessionId?: string,
    context?: KyaOsCallContext,
  ): Promise<{
    content: Array<{ type: string; text: string; [key: string]: unknown }>;
    isError?: boolean;
    [key: string]: unknown;
  }>;
}

/** A tool result as a {@link KyaOsToolHandler} returns it. */
export type KyaOsToolResult = Awaited<ReturnType<KyaOsToolHandler>>;

/**
 * The authorization outcome a proof records for a call whose action did not
 * run (SPEC §7.2): a challenge for missing authority, a step-up, or a denial.
 */
export type KyaOsAuthorizationOutcome =
  | "needs_authorization"
  | "step_up_required"
  | "denied";

/**
 * A `needs_authorization` challenge as a `formatChallenge` hook may return
 * it. The middleware sets every member before the challenge is signed, so
 * under the envelope response-proof profile the proof covers
 * `structuredContent` and `isError` as well as `content`; under the body
 * profile it covers `content` only. `_meta` is never covered (SPEC §7.6), and
 * the `_meta` members the middleware owns (its proofs, `proofError`,
 * `org.kya-os/audit` and its private members) are dropped from it, never
 * trusted.
 */
export interface KyaOsChallengeResult {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  _meta?: Record<string, unknown>;
}

/**
 * Renders the structured `needs_authorization` challenge as the tool result
 * to emit: either its content alone (an array, the original form) or a whole
 * {@link KyaOsChallengeResult}. A hook that throws, or returns neither form,
 * gets the default challenge: its JSON as text content.
 */
export type KyaOsChallengeFormatter = (
  challenge: NeedsAuthorizationError,
) => Array<{ type: "text"; text: string }> | KyaOsChallengeResult;

/** What {@link KyaOsOutcomeProver.proveOutcome} proves. */
export interface KyaOsOutcomeProofRequest<R extends KyaOsToolResult = KyaOsToolResult> {
  /** The tool the call named. */
  toolName: string;
  /**
   * The call's arguments, as the client sent them where the handler can tell.
   * The reserved `_kyaos*` control arguments are left out of the signed
   * request, as the gates leave them out.
   */
  args: Record<string, unknown>;
  outcome: KyaOsAuthorizationOutcome;
  /** Why; signed into the proof's `reason` claim after control characters are replaced. */
  reason: string;
  /**
   * The result to return to the client, complete: set `isError`,
   * `structuredContent` and `_meta` here, not on the returned copy. A
   * `needs_authorization` proof binds the result (its content under the body
   * profile, under the envelope profile every member but `_meta`, as the
   * client receives it); a denial or step-up proof binds none, as SPEC §7.4
   * has it. `_meta` is outside every proof, so repeat anything
   * security-relevant carried there (an OAuth `resource_metadata`, `scope` or
   * `error`) in `content` or `structuredContent`. The middleware's own
   * `_meta` members are dropped from it.
   */
  result: R;
  /**
   * The KYA-OS session to attribute the proof to. Omitted, the proof uses the
   * session the gates fall back to: the single established (handshake or
   * auto) session. Never open a session in the middleware's `sessionManager`
   * for this: a second live session makes that fallback ambiguous, and
   * unthreaded results then go out unproven.
   */
  sessionId?: string;
  /**
   * The call context the handler was given. Pass it on so the proof names
   * what the gates found of the call: under `bindResponseProofs`, the
   * request proof the call carried and the delegation chain it presented
   * (SPEC.md §7.8), as a gate's own outcome proofs do. Its `params._meta`
   * also names the session a call that names none is proved under.
   */
  context?: KyaOsCallContext;
}

/** Prove an authorization outcome that application code decided itself. */
export interface KyaOsOutcomeProver {
  /**
   * Return a copy of `request.result`, typed as it was, for the response
   * proof the middleware's own gates attach to their outcomes: the same
   * claims, the same `_meta` keys, the configured response-proof profile, and
   * the same audit events. Return it from the tool handler. The withKyaOs
   * transport makes the proof when it sends the result, after the MCP SDK has
   * finished it, so the proof covers what the client receives; the copy
   * carries only a one-time id for it, and what the proof claims stays in
   * the middleware. The transport removes the copy's private members, so do
   * not call this on a result that has already left the transport, and send
   * the copy through a KYA-OS transport: once one has been created for the
   * middleware, every wrapper result must go out through one. Without a
   * resolvable session the result goes out unproven but audited, as a gate's
   * outcome does. Throws a `TypeError` for an unknown outcome, and an `Error`
   * while no KYA-OS transport is open.
   */
  proveOutcome<R extends KyaOsToolResult>(request: KyaOsOutcomeProofRequest<R>): Promise<R>;
}

/**
 * Server interface — minimal subset of @modelcontextprotocol/sdk Server.
 * This avoids a hard dependency on the SDK at the type level.
 */
export interface KyaOsServer {
  setRequestHandler(
    schema: unknown,
    handler: (...args: unknown[]) => unknown,
  ): void;
}

// ── Role interfaces (ISP) ────────────────────────────────────────────────────
// The middleware surface is decomposed into four focused ROLES. Depend on the
// single role you need (e.g. a function that only attaches proofs takes a
// `KyaOsProofAttacher`, not the whole middleware). `KyaOsMiddleware` composes
// them, so the existing flat API (`middleware.wrapWithProof(...)`) is unchanged.

/** Route the unified `_kyaos` protocol action (and the deprecated handshake). */
export interface KyaOsProtocolHandler {
  /**
   * Handle a unified `_kyaos` action. Use this in your CallToolRequest handler
   * when `request.params.name === '_kyaos'`.
   */
  handleKyaOs(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }>;

  /**
   * @deprecated Use `handleKyaOs` with `action: "handshake"`.
   * Handle a handshake call. Use this in your CallToolRequest handler
   * when `request.params.name === '_kyaos_handshake'`.
   */
  handleHandshake(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }>;
}

/** Wrap a tool handler to automatically attach holder-of-key proofs. */
export interface KyaOsProofAttacher {
  /**
   * Wrap a tool handler to automatically generate proofs.
   * Returns a new handler whose result the withKyaOs transport proves when
   * it sends it. The handler throws, before it runs, while no KYA-OS
   * transport is open.
   */
  wrapWithProof<T extends Record<string, unknown> = Record<string, unknown>>(
    toolName: string,
    handler: KyaOsToolHandler<T>,
  ): KyaOsToolHandler;
}

/** Wrap a tool handler to require a valid W3C Delegation Credential. */
export interface KyaOsDelegationGate {
  /**
   * Wrap a tool handler to require a valid W3C Delegation Credential.
   *
   * The caller presents the VC in the call's `params._meta`, under
   * `org.kya-os/delegation-credential` (SPEC.md §14), which the MCP tool
   * adapter hands the gate as the call context's `requestMeta`; a 1.x client
   * may pass it as the `_kyaos_delegation` argument instead.
   * - If absent: returns a `needs_authorization` response with the consentUrl. On a server that
   *   lists wallets it also names the server's DID and those wallets, and for an agent whose
   *   holder proof the call carries it holds the grant request the server signed for it.
   * - If present but invalid: returns a structured error with reason.
   * - If valid with correct scope: strips every `_kyaos*` argument and calls the handler.
   */
  wrapWithDelegation(
    toolName: string,
    config: {
      scopeId: string;
      /**
       * The page the challenge links to, where the server explains what it asks. May be left out
       * where `delegation.trustedRootWallets` lists a wallet: the link is then `delegation.approvalPage`,
       * or the first wallet's sheet on a server that sets none.
       */
      consentUrl?: string;
      /**
       * The longest grant a person's wallet is asked for, in whole seconds (default 30 days). This
       * and the next two are what the server asks of a grant beside `scopeId`, in the grant request it
       * signs, so they need `delegation.trustedRootWallets`.
       */
      maxGrantSeconds?: number;
      /** What the person's approval must meet: `["passkey:webauthn"]` for a passkey touch (default nothing). */
      assurance?: readonly string[];
      /** Where the wallet sends the person's browser once they answered: an https address on the host of the server's DID. */
      returnTo?: string;
      /**
       * What the person must show beside the grant, such as that an issuer you name checked their identity: the value
       * `checkedPerson` of `@kya-os/mcp/checked-person` returns. The person's wallet gives the agent a showing only this
       * server can read, which the agent brings with the grant, and the gate checks it at each call: a credential that was
       * withdrawn since is refused. The handler is told what it came to as `context.principal.attestations`. It needs
       * `delegation.trustedRootWallets`, and a server whose DID is a did:web or a did:webvh.
       */
      attestations?: AttestationCheck;
      /**
       * Optional presentation hook for the `needs_authorization` challenge.
       * Given the structured challenge, return the tool-response content to emit
       * (e.g. a markdown "Authorize" link for LLM / chat-style MCP clients that
       * won't parse raw JSON), or a whole {@link KyaOsChallengeResult} to also
       * set `structuredContent`, `isError` or `_meta`. Everything it returns is
       * set before the challenge is signed, so the signed challenge proof binds a
       * `responseHash` over it (see {@link KyaOsChallengeResult} for what each
       * profile covers) and the `authorizationUrl` stays tamper-evident
       * regardless of presentation. Defaults to the structured challenge as JSON,
       * with no `isError`.
       */
      formatChallenge?: KyaOsChallengeFormatter;
    },
    handler: KyaOsToolHandler,
  ): KyaOsToolHandler;
}

/** Wrap a tool handler with a per-action policy / step-up gate. */
export interface KyaOsPolicyGate {
  /**
   * Wrap a tool handler with a per-action policy / step-up gate.
   *
   * Compose after `wrapWithDelegation`. Classifies the action's risk and asks a
   * pluggable PolicyEngine: allow → run handler; deny → signed denial proof;
   * step_up → `needs_approval` until N-of-M signed approval grants (bound to the
   * request hash) are supplied.
   *
   * The engine is told the Responsible Party only when `wrapWithDelegation`
   * precedes this gate and verified one. Standalone, the gate verifies no
   * `_kyaos_delegation`: the engine gets the subject and scopes that argument
   * claims, and no `principal.responsibleParty`.
   */
  withPolicyGate(
    toolName: string,
    handler: KyaOsToolHandler,
    opts?: PolicyGateOptions,
  ): KyaOsToolHandler;
}

/**
 * The full middleware surface = the exposed components PLUS the four wrapping
 * ROLES ({@link KyaOsProtocolHandler}, {@link KyaOsProofAttacher},
 * {@link KyaOsDelegationGate}, {@link KyaOsPolicyGate}). Prefer depending on a
 * single role where a caller only needs one; this composition keeps the flat API
 * for back-compat while satisfying the Interface Segregation Principle.
 */
export interface KyaOsMiddleware
  extends KyaOsProtocolHandler,
    KyaOsProofAttacher,
    KyaOsDelegationGate {
  /**
   * Report from an opt-in startup check, or `undefined` until one completes.
   * A deployment check returns its own report and leaves this value unchanged.
   */
  refusalReport?(): PersonGrantRefusalReport | undefined;

  /** The identity config used by this middleware instance */
  identity: KyaOsIdentityConfig;

  /** The SessionManager instance for manual session operations */
  sessionManager: SessionManager;

  /** The ProofGenerator instance for manual proof operations */
  proofGenerator: ProofGenerator;

  /**
   * Unified tool definition for `_kyaos`.
   * Include this in your ListToolsRequest handler's tool list.
   */
  kyaOsTool: KyaOsToolDefinition;

  /**
   * @deprecated Use `kyaOsTool` (`_kyaos` with `action: "handshake"`).
   * Tool definition for `_kyaos_handshake`.
   * Include this in your ListToolsRequest handler's tool list.
   */
  handshakeTool: KyaOsToolDefinition;

  // Optional so external structural implementers / mocks of KyaOsMiddleware are
  // not broken by this additive method (the KyaOsPolicyGate role requires it).
  withPolicyGate?: KyaOsPolicyGate["withPolicyGate"];

  // Optional for the same reason; the KyaOsOutcomeProver role requires it.
  // createKyaOsMiddleware and withKyaOs always provide it.
  proveOutcome?: KyaOsOutcomeProver["proveOutcome"];

  /**
   * What the server asks a person under `id`, for the server's own approval page
   * (`delegation.approvalPage`), which has the id as its address's fragment. `undefined` for an id the
   * server signed nothing under in the last quarter of an hour. All of it may be sent to the page: whoever
   * has the link may know it. Ask again while the page waits, to learn that the agent has been let in.
   *
   * Rejects where the store fails, so say so and ask again, and on a server that sets no such page.
   * Optional as `proveOutcome` is; createKyaOsMiddleware and withKyaOs always provide it.
   */
  approvalRequest?(id: string): Promise<ApprovalRequest | undefined>;
}

export interface PolicyGateOptions {
  /** Policy decision engine. Defaults to a fail-closed DefaultPolicyEngine. */
  engine?: PolicyEngine;
  /** Risk classifier. Defaults to the built-in RiskClassifier. */
  classifier?: RiskClassifier;
  /** Derive the resource namespace from the tool args (defaults to the tool name). */
  resolveNamespace?: (args: Record<string, unknown>) => string;
  /**
   * Tool-arg key carrying approval grants on resume. Default "_kyaos_approvals".
   * Composed after `wrapWithDelegation`, the default key arrives through the
   * call context (the outer gate strips `_kyaos*` arguments and forwards only
   * `_kyaos_approvals`). A custom key outside that prefix is an ordinary
   * argument (SPEC §7.3): it passes through the outer gate and reaches the
   * handler. A custom `_kyaos`-prefixed key does not survive
   * `wrapWithDelegation`. A gate built with a custom key logs a warning saying
   * so.
   */
  approvalsArgKey?: string;
  /** Verifier for approval-grant signatures (identity-layer). Default: reject all. */
  isValidApprovalSignature?: (grant: ApprovalGrant) => Promise<boolean>;
  /**
   * Whether a prior step already authorized this action's scope/identity.
   *
   * Defaults to FALSE (fail-closed): used standalone, withPolicyGate enforces no
   * scope or identity, so it must NOT be trusted to allow on its own. When you
   * compose it AFTER wrapWithDelegation (the expected usage), pass
   * `scopeMatched: true` to signal that the delegated scope was already verified.
   * Composed that way, the engine sees the principal and scopes the delegation
   * gate authenticated (via the call context). Used standalone, principal facts
   * are projected from the (unverified) `_kyaos_delegation` arg on a best-effort
   * basis and must not be treated as authenticated.
   */
  scopeMatched?: boolean;
}
