/**
 * KYA-OS Middleware — the internal dependency bag.
 *
 * `createKyaOsMiddleware` constructs these collaborators once and threads this
 * bag into each sub-factory (session/proof, grant-resolution, delegation-gate,
 * policy-gate). Internal to the middleware package — not part of the public API.
 */

import type { CryptoProvider } from "../providers/base.js";
import type { AuditLogProvider } from "../providers/audit-log.js";
import type { GrantStore } from "../providers/grant-store.js";
import type { SessionManager } from "../session/manager.js";
import type { ProofGenerator, ProofAgentIdentity } from "../proof/generator.js";
import type { ProofVerifier } from "../proof/verifier.js";
import type { ServerCallRecords } from "../delegation/call-record-sink.js";
import type { RequestBindingMode } from "../delegation/stated-delegation.js";
import type { ResponseProofProfile } from "../types/protocol.js";
import type { McpAuditEventAdapter } from "../audit/adapters/mcp.js";
import type {
  KyaOsAuthorizationOutcome,
  KyaOsCallContext,
  KyaOsConfig,
  KyaOsDelegationConfig,
  KyaOsToolResult,
} from "./with-kya-os.types.js";

/**
 * Attach a signed proof recording an authorization OUTCOME (denied / step-up /
 * needs-authorization) to a response. Provided by the session/proof sub-factory
 * and consumed by the delegation- and policy-gate sub-factories and the public
 * `proveOutcome`, so it is typed here as the shared internal contract between
 * them. A `needs_authorization` proof binds the response (its content under
 * the body profile, its envelope under the envelope profile); denial and
 * step-up proofs bind none (SPEC §7.4). `args` are the call's arguments as
 * sent; the proof binds them without the `_kyaos*` control arguments.
 * `sessionId` is a session the host threaded; without one the proof is made
 * as for a call that names no session, under the session `context` names
 * only when that is the same session (SPEC.md §14).
 */
export type AttachOutcomeProof = (
  response: KyaOsToolResult,
  toolName: string,
  args: Record<string, unknown>,
  sessionId: string | undefined,
  reason: string,
  outcome?: KyaOsAuthorizationOutcome,
  context?: KyaOsCallContext,
) => Promise<KyaOsToolResult>;

/**
 * Refuse, by throwing, a wrapped call whose proof could not be made. A proof
 * is made where the result is sent, so every wrapper calls this on entry,
 * before it records or runs anything, and it throws while no KYA-OS
 * transport is open for the middleware. Provided by the session/proof
 * sub-factory.
 */
export type RequireProofLayer = () => void;

/** The constructed dependencies shared across the middleware sub-factories. */
export interface MiddlewareDeps {
  /** Proof-generation identity (DID + key material). */
  identity: ProofAgentIdentity;
  /** The full user config (for `identity.agentName`, `autoSession`, …). */
  config: KyaOsConfig;
  cryptoProvider: CryptoProvider;
  sessionManager: SessionManager;
  /** How long the middleware waits for a host's dependency (`delegation.dependencyTimeoutMs`). */
  dependencyTimeoutMs: number;
  proofGenerator: ProofGenerator;
  auditLog: AuditLogProvider;
  audit: McpAuditEventAdapter | undefined;
  grantStore: GrantStore;
  delegationConfig: KyaOsDelegationConfig | undefined;
  /** Where the calls and the stops of this server are told, where `delegation.callRecords` is set. */
  callRecords: ServerCallRecords | undefined;
  holderBindingMode: "off" | "warn" | "enforce";
  /** Present iff some call may need a holder proof: holder binding is on, or `trustedRootWallets` is set. */
  holderBindingVerifier: ProofVerifier | undefined;
  /** How a holder proof that does not name its delegation is taken (`delegation.requestBinding`). */
  requestBindingMode: RequestBindingMode;
  /** Mirror the proof under the legacy bare `_meta.proof` key (pre-1.1 back-compat). */
  emitLegacyProofKey: boolean;
  /**
   * Response-proof profile every minted proof is bound under (resolved from
   * `config.responseProofProfile`, default body-only). The envelope profile binds the full result
   * envelope minus `_meta`; the body profile binds the content array only.
   */
  responseProofProfile: ResponseProofProfile;
  /**
   * Whether response proofs name the request proof the call carried and the chain it presented
   * (`config.bindResponseProofs`, default off in 1.x; SPEC.md §7.8).
   */
  bindResponseProofs: boolean;
  /**
   * Whether `config.development` is on, checked once when the middleware is created: every
   * resolver and reader the middleware builds then admits private and local hosts.
   */
  development: boolean;
}
