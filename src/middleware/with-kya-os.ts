/**
 * KYA-OS Middleware — Core Implementation
 *
 * Adds identity, session management, and proof generation to MCP servers.
 *
 * For most use cases, prefer the high-level `withKyaOs()` adapter from
 * `./with-kya-os-server.ts` which (by default) auto-registers the handshake
 * tool and auto-attaches proofs to all tool responses:
 *
 *   import { withKyaOs } from '@kya-os/mcp';
 *   await withKyaOs(server, { crypto: new NodeCryptoProvider() });
 *
 * `createKyaOsMiddleware()` in this file is the lower-level API used
 * internally by `withKyaOs()` and for advanced use cases like the
 * low-level `Server` API or custom request handler patterns.
 */

import { serverRecords } from "../delegation/call-record-sink.js";
import { type CryptoProvider, type NonceCacheProvider } from "../providers/base.js";
import { RuntimeFetchProvider, NoopFetchProvider } from "../providers/runtime-fetch.js";
import { NoopAuditLogProvider } from "../providers/audit-log.js";
import { McpAuditEventAdapter } from "../audit/adapters/mcp.js";
import { assertAuditCapabilities } from "../audit/assurance.js";
import { MemoryGrantStore } from "../providers/grant-store.js";
import { SessionManager } from "../session/manager.js";
import {
  ProofGenerator,
  RESPONSE_PROOF_PROFILE_BODY,
  type ProofAgentIdentity,
} from "../proof/generator.js";
import { ProofVerifier } from "../proof/verifier.js";
import { requestBindingMode } from "../delegation/stated-delegation.js";
import { SystemClockProvider } from "../providers/system-clock.js";
import { ServerNonces, defaultNonceStore } from "../providers/server-nonces.js";
import { logger } from "../logging/index.js";
import { dependencyTimeout } from "../utils/deadline.js";
import { developmentMode } from "../utils/development-mode.js";
import { describeValue } from "../utils/describe-value.js";
import {
  type KyaOsConfig,
  type KyaOsMiddleware,
} from "./with-kya-os.types.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { createDelegationVerification } from "./with-kya-os.delegation-verify.js";
import { createChallengeBuilder } from "./with-kya-os.challenge.js";
import { onConnect } from "./with-kya-os.on-connect.js";
import { createGrantResolution } from "./with-kya-os.grants.js";
import { createApprovalPage } from "./with-kya-os.approval-page.js";
import { createPolicyGate } from "./with-kya-os.policy-gate.js";
import { assertAtomicNonces } from "./with-kya-os.holder.js";
import { createDelegationGate } from "./with-kya-os.delegation-gate.js";
import { requiringRootIssuers, rootIssuerRequirement } from "./with-kya-os.root-issuers.js";
import { createOutcomeProver } from "./with-kya-os.outcome.js";
import { createSessionProof } from "./with-kya-os.session.js";
import { registerProbeHost, setupRefusals, verificationOf } from "./person-grant-probe-kit.js";
import { createProtocol } from "./with-kya-os.protocol.js";

/** The longest timer a JavaScript runtime keeps (2^31 - 1 ms, about 24.8 days). */
const MAX_PENDING_PROOF_TTL_MS = 2_147_483_647;

// The public type surface lives in `./with-kya-os.types.ts`; re-export it here so
// `import { KyaOsConfig, ... } from './with-kya-os'` continues to resolve unchanged.
export * from "./with-kya-os.types.js";

/**
 * Create KYA-OS middleware for a standard MCP SDK Server.
 *
 * For most use cases, prefer {@link withKyaOs} from `./with-kya-os-server.ts`
 * which wraps this function and (by default) auto-registers handshake +
 * auto-attaches proofs.
 *
 * Use `createKyaOsMiddleware` directly when:
 * - You use the low-level `Server` API (not `McpServer`)
 * - You need custom request handler patterns
 * - You want per-tool control over proof/delegation wrapping
 *
 * Connect such a server through `createKyaOsTransport`: proofs are made where
 * that transport sends a result, and the wrappers refuse to run while no
 * KYA-OS transport is open.
 *
 * @param config - Agent identity and session configuration
 * @param cryptoProvider - Platform-specific crypto implementation
 * @returns Middleware components for session management and proof generation
 *
 * @remarks
 * **Session resolution**: proof generation resolves the session from the explicit
 * `sessionId` threaded into each wrapper. A single-process `activeSessionId`
 * fallback (the established handshake/auto session) is consulted ONLY when no
 * sessionId was threaded — e.g. non-KYA-OS clients (MCP Inspector) and the
 * transport auto-proof path; a KYA-OS-aware call never depends on it. By default
 * sessions live in an in-memory Map; for multi-instance deployments inject a
 * durable `SessionStore` via `config.session.sessionStore`.
 */

export function createKyaOsMiddleware(
  config: KyaOsConfig,
  cryptoProvider: CryptoProvider,
): KyaOsMiddleware {
  if (
    config.pendingProofTtlMs !== undefined &&
    !(
      Number.isFinite(config.pendingProofTtlMs) &&
      config.pendingProofTtlMs > 0 &&
      config.pendingProofTtlMs <= MAX_PENDING_PROOF_TTL_MS
    )
  ) {
    // A timer longer than this overflows, and Node and browsers fire it at once.
    throw new TypeError(
      `pendingProofTtlMs must be a positive number of milliseconds, at most ${MAX_PENDING_PROOF_TTL_MS}`,
    );
  }
  // Refused under NODE_ENV=production before anything is built, and warned of once.
  const development = developmentMode(config.development, "KyaOsConfig.development");
  // Whose authority a delegated tool trusts: a malformed or contradictory option is refused here,
  // and a missing one when a tool is wrapped (./with-kya-os.root-issuers.ts).
  const rootIssuers = rootIssuerRequirement(config.delegation, development);
  if (config.audit && config.auditLog) {
    throw new TypeError('Configure either audit or legacy auditLog, not both');
  }
  if (config.audit !== undefined && config.audit !== false) {
    if (config.audit.capabilities !== undefined) {
      assertAuditCapabilities(config.audit.capabilities);
      if (config.audit.auditProfile !== undefined &&
        config.audit.auditProfile !== config.audit.capabilities.profile) {
        throw new TypeError('Audit profile must match the validated capability profile');
      }
    } else if (config.audit.auditProfile !== undefined && config.audit.auditProfile !== 'AAP-0') {
      throw new TypeError('Audit profiles above AAP-0 require validated capabilities');
    }
  }
  const identity: ProofAgentIdentity = {
    did: config.identity.did,
    kid: config.identity.kid,
    privateKey: config.identity.privateKey,
    publicKey: config.identity.publicKey,
  };

  // One replay-protection store, shared by the handshake and holder binding.
  // Defaults to the process's one in-memory store, under this server's DID: a host may call this for
  // each session, and a proof one session took must not be good in the next.
  const nonceCache = config.nonceCache ?? new ServerNonces(defaultNonceStore(), identity.did);
  // SessionManager and ProofVerifier each check the cache at construction:
  // refused under requireAtomicNonce, otherwise one warning if not atomic.
  const requireAtomicNonce = config.requireAtomicNonce ?? false;
  // A delegation a wallet's note admits is good only with its agent's proof, so each proof must be taken once.
  const walletsListed = config.delegation?.trustedRootWallets !== undefined;
  if (walletsListed) assertAtomicNonces(nonceCache, "delegation.trustedRootWallets is set and");

  const dependencyTimeoutMs = dependencyTimeout(config.delegation?.dependencyTimeoutMs, "delegation.");
  const sessionManager = new SessionManager(cryptoProvider, {
    ...config.session,
    serverDid: identity.did,
    // Given none, it reads the same default store under the same DID, and warns that it is in memory.
    nonceCache: config.nonceCache,
    requireAtomicNonce,
    dependencyTimeoutMs,
  });

  const proofGenerator = new ProofGenerator(identity, cryptoProvider);
  const delegationConfig = config.delegation;
  const auditLog = config.auditLog ?? new NoopAuditLogProvider();
  const audit = config.audit !== undefined && config.audit !== false
    ? new McpAuditEventAdapter(config.audit, {
        includeToolNames: config.audit.includeToolNames ?? false,
      })
    : undefined;

  // Emit the proof under the legacy bare key as well, by default, for pre-1.1
  // back-compat. The value is identical under both keys and `_meta` is never
  // hashed (§7.6), so the mirror is purely additive.
  const emitLegacyProofKey = config.emitLegacyProofKey ?? true;

  // Response-proof profile: body-only coverage stays the default so
  // existing verifiers keep working; envelope coverage is an explicit
  // opt-in. See KyaOsConfig.responseProofProfile.
  const responseProofProfile =
    config.responseProofProfile ?? RESPONSE_PROOF_PROFILE_BODY;

  // Naming the call a proof answers, and the chain it presented, is an
  // explicit opt-in for the 1.x line, as a new signed claim is (SPEC.md §7.8).
  // A mistyped value is refused here, never read as the default.
  const bindResponseProofs = config.bindResponseProofs ?? false;
  if (typeof bindResponseProofs !== "boolean") {
    throw new TypeError(
      `[kya-os] bindResponseProofs must be true or false (got a value ${describeValue(bindResponseProofs)})`,
    );
  }

  // Durable grant store for the no-paste retry. Defaults to in-memory; inject a
  // shared, durable store for multi-instance / restart survival (mirrors the
  // nonceCache precedent and its production warning).
  const grantStore = config.grantStore ?? new MemoryGrantStore();
  if (!config.grantStore) {
    logger.warn(
      "[kya-os] Using MemoryGrantStore — grants are lost on restart and not " +
        "shared across instances. Inject a Redis / Durable Object / DB-backed " +
        "GrantStore via config.grantStore for production / multi-instance use.",
    );
  }

  // Holder binding (spec §11.8). Built once so all tools share one replay cache.
  // The verifier derives the subject key from the did:key DID directly, so its
  // fetchProvider is unused on the phase-1 path — a never-called stub keeps
  // enforcement active even where a runtime fetch is absent. It is built for
  // trustedRootWallets too: a root a wallet admits needs the proof in any mode.
  const holderBindingMode = delegationConfig?.holderBinding ?? "off";
  /** What checks a holder proof over `nonces`, the store of used proofs: the server's own, or a throwaway of the refusal suite's. */
  const holderVerifierOver = (nonces: NonceCacheProvider): ProofVerifier =>
    new ProofVerifier({
      cryptoProvider,
      clockProvider: new SystemClockProvider(),
      nonceCacheProvider: nonces,
      requireAtomicNonce,
      dependencyTimeoutMs,
      fetchProvider:
        delegationConfig?.fetchProvider ??
        (typeof globalThis.fetch === "function"
          ? new RuntimeFetchProvider({ allowPrivateNetworkHosts: development })
          : new NoopFetchProvider()),
    });
  const holderBindingVerifier = holderBindingMode === "off" && !walletsListed ? undefined : holderVerifierOver(nonceCache);

  // Refused at startup: a mistyped mode is never read as the default.
  const requestBinding = requestBindingMode(delegationConfig?.requestBinding, "delegation.requestBinding");

  // The constructed collaborators, threaded into each sub-factory.
  const deps: MiddlewareDeps = {
    identity,
    config,
    cryptoProvider,
    sessionManager,
    dependencyTimeoutMs,
    proofGenerator,
    auditLog,
    audit,
    grantStore,
    delegationConfig,
    callRecords: serverRecords(delegationConfig?.callRecords, identity),
    holderBindingMode,
    holderBindingVerifier,
    requestBindingMode: requestBinding,
    emitLegacyProofKey,
    responseProofProfile,
    bindResponseProofs,
    development,
  };

  // Session establishment + proof attachment (owns the activeSessionId fallback);
  // the `_kyaos` protocol surface routes to its handshake handler.
  const session = createSessionProof(deps);
  const protocol = createProtocol(deps, {
    handleHandshake: session.handleHandshake,
  });

  // Durable-grant resolution (the no-paste retry) re-verifies stored evidence
  // with the same delegation verification the gate applies to presented
  // credentials, which also refuses one holding a value the gate hands on and
  // cannot encode. Both depend only on the immutable deps above, so they lift
  // out cleanly with no shared session state.
  const delegationVerification = createDelegationVerification(deps);
  const { resolveExistingGrant, bindGrantOnSuccess } =
    createGrantResolution(deps, delegationVerification);

  const approvalPage = createApprovalPage(deps, delegationVerification);

  const challenges = createChallengeBuilder(deps, delegationVerification, approvalPage);

  // The gate is the only way a delegation, or a grant minted from one, is accepted, so a tool is
  // wrapped only once the server has said whose authority it trusts.
  const { wrapWithDelegation } = requiringRootIssuers(
    createDelegationGate(deps, {
      delegationVerification,
      challenges,
      approvalPage,
      attachOutcomeProof: session.attachOutcomeProof,
      requireProofLayer: session.requireProofLayer,
      resolveExistingGrant,
      bindGrantOnSuccess,
    }),
    rootIssuers,
  );

  const { withPolicyGate } = createPolicyGate(deps, {
    attachOutcomeProof: session.attachOutcomeProof,
    requireProofLayer: session.requireProofLayer,
  });

  // Application code proves the outcomes it decides through the same
  // attachOutcomeProof the gates use.
  const { proveOutcome } = createOutcomeProver({
    attachOutcomeProof: session.attachOutcomeProof,
    requireProofLayer: session.requireProofLayer,
  });

  const suite = delegationConfig?.refusalSuite;
  if (suite !== undefined && suite !== "off" && typeof suite?.[setupRefusals] !== "function") {
    throw new TypeError('[kya-os] delegation.refusalSuite must be "off" or personGrantRefusals(mode) from @kya-os/mcp/middleware/testing');
  }
  const startup = walletsListed && suite && suite !== "off"
    ? suite[setupRefusals](identity.did, delegationConfig, {
        cryptoProvider, development, requireAtomicNonce, holderBinding: holderBindingMode, requestBinding,
      })
    : undefined;
  const kyaos: KyaOsMiddleware = {
    identity: config.identity,
    sessionManager,
    proofGenerator,
    kyaOsTool: protocol.kyaOsTool,
    handshakeTool: protocol.handshakeTool,
    handleKyaOs: protocol.handleKyaOs,
    handleHandshake: session.handleHandshake,
    wrapWithProof: session.wrapWithProof,
    wrapWithDelegation,
    withPolicyGate,
    proveOutcome,
    approvalRequest: async (id) => {
      if (approvalPage === undefined) throw new Error("[kya-os] approvalRequest needs delegation.approvalPage, the page that asks it");
      return approvalPage.read(id);
    },
    refusalReport: () => startup?.report,
  };

  onConnect(kyaos, challenges.lookAhead);

  // Manual runs can use the server's own check even when automatic startup checks are off.
  registerProbeHost(kyaos, () => {
    const verification = verificationOf(deps);
    if (verification === undefined) return undefined;
    const { trust, presentation } = verification;
    return {
      cryptoProvider,
      serverDid: identity.did,
      trust,
      presentation,
      holderRule: (serverDid, nonces) => ({ serverDid, holderBinding: holderBindingMode, requestBinding, proofVerifier: holderVerifierOver(nonces), hash: (bytes: Uint8Array) => cryptoProvider.hash(bytes) }),
    };
  }, startup);
  return kyaos;
}
