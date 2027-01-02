/**
 * @kya-os/mcp — KYA-OS Protocol Reference Implementation
 *
 * Delegation, proof, and session for Model Context Protocol Identity.
 * This package is a DIF TAAWG protocol reference implementation.
 *
 * Related Spec: https://kya-os.org/mcp
 *
 * ## Error handling strategy
 *
 * - **Validation functions** (`verify*`, `validate*`) return result objects `{ valid, reason }` — never throw
 * - **Construction/setup functions** throw `Error` on invalid configuration
 * - **Resolution functions** (`resolve*`, `fetch*`) return `null` on failure — never throw
 *
 * This ensures callers can always handle failures without try/catch on validation paths.
 */

// Error contract
export {
  KYA_OS_ERROR_CODES,
  createKyaOsError,
  type KyaOsErrorCode,
  type KyaOsErrorResponse,
} from './errors.js';

// Refusal codes: why a verifier refused, beside each refusal's reason
export {
  REFUSAL_CODES,
  isRefusalCode,
  isTransientRefusal,
  type RefusalCode,
} from './refusal-codes.js';
export { RefusalError } from './utils/refusal.js';

// Encoding utilities (RFC 4648 base64url + standard base64, byte variants)
export {
  base64urlEncodeFromBytes,
  base64urlDecodeToBytes,
  bytesToBase64,
  base64ToBytes,
} from './utils/base64.js';

// Protocol types
export type {
  DelegationConstraints,
  DelegationRecord,
  DelegationCredential,
  DelegationStatus,
  CredentialStatus,
  StatusList2021Credential,
  BitstringStatusListCredential,
  StatusListCredential,
  Proof,
  HandshakeRequest,
  SessionContext,
  NonceCache,
  MCPClientInfo,
  MCPClientSessionInfo,
  SessionIdentityState,
  DetachedProof,
  ProofMeta,
  ResponseProofProfile,
  CanonicalHashes,
  AuditRecord,
  AuditContext,
  AuditEventContext,
  NeedsAuthorizationError,
  NeedsApprovalError,
  AuthorizationDisplay,
  CrispBudget,
  CrispScope,
} from './types/protocol.js';

export {
  wrapDelegationAsVC,
  extractDelegationFromVC,
  isDelegationCredentialExpired,
  isDelegationCredentialNotYetValid,
  validateDelegationCredential,
  validateDetachedProof,
  createNeedsAuthorizationError,
  isNeedsAuthorizationError,
  createNeedsApprovalError,
  isNeedsApprovalError,
  DELEGATION_CREDENTIAL_CONTEXT,
  DATA_INTEGRITY_V2_CONTEXT,
  isSupportedCredentialProof,
  type SupportedCredentialProofCheck,
  DEFAULT_SESSION_TTL_MINUTES,
  DEFAULT_TIMESTAMP_SKEW_SECONDS,
  NONCE_LENGTH_BYTES,
  AUTH_NONCE_TTL_MS,
  ANON_NONCE_TTL_MS,
  RESPONSE_PROOF_PROFILE_BODY,
  RESPONSE_PROOF_PROFILE_ENVELOPE,
  type MetaPolicy,
} from './types/protocol.js';

// Delegation module
export {
  DelegationCredentialIssuer,
  createDelegationIssuer,
  type IssueDelegationOptions,
  type VCSigningFunction,
  type IdentityProvider as DelegationIdentityProvider,
} from './delegation/vc-issuer.js';

export { embeddedSignatureVerifier } from './delegation/embedded-signature.js';

export {
  createEddsaJcs2022SigningFunction,
  type EddsaJcs2022SignerInput,
  type EddsaJcs2022SigningFunctionOptions,
} from './delegation/eddsa-jcs-signer.js';

export {
  DelegationCredentialVerifier,
  createDelegationVerifier,
  type DelegationVCVerificationResult,
  type RefusalCoding,
  type StatusOutcome,
  type VerifyDelegationVCOptions,
  type DIDResolver,
  type DidResolutionFailure,
  type DidResolutionFailureCause,
  type DIDDocument,
  type VerificationMethod,
  type StatusListResolver,
  type SignatureVerificationFunction,
} from './delegation/vc-verifier.js';

export {
  acceptEntrySize,
  acceptStatusList,
  statusListExpectationFor,
  statusListKeeperFor,
  type StatusCheckContext,
  type StatusListExpectation,
  type StatusListIssuers,
  type StatusListKeeper,
  type StatusListVerdict,
} from './utils/statuslist-acceptance.js';
export { acceptStatusListValidity } from './utils/statuslist-validity.js';

export {
  DelegationGraphManager,
  SubtreeRemovalError,
  createDelegationGraph,
  statusEntryKey,
  type DelegationNode,
  type DelegationGraphOptions,
  type RemoveDelegationOptions,
  type DelegationGraphStorageProvider,
  type StatusEntryClaim,
  type StatusEntryIndexedGraphStorageProvider,
} from './delegation/delegation-graph.js';

export {
  StatusList2021Manager,
  StatusListWriteConflictError,
  createStatusListManager,
  isStatusListWriteConflict,
  type ConditionalStatusListStorageProvider,
  type StatusList2021ManagerOptions,
  type StatusListEntryOf,
  type StatusListFormat,
  type StatusListStorageProvider,
  type StatusListIdentityProvider,
  type StatusListWriteRetryOptions,
  type StoredStatusList,
} from './delegation/statuslist-manager.js';
export type {
  StatusEntryAllocationOptions,
  StatusEntryOwner,
  StatusEntryOwners,
  StatusEntryOwnerStorageProvider,
} from './delegation/status-entry-owner.js';

export {
  CascadingRevocationManager,
  RevocationStalledError,
  StatusEntryUnchangedError,
  createCascadingRevocationManager,
  type RevocationReports,
  type StatusEntryUnchangedReason,
  type UnchangedStatusEntry,
  type UnrecordedRevocation,
  type RevocationEvent,
  type RevocationHook,
  type CascadingRevocationOptions,
} from './delegation/cascading-revocation.js';

export {
  BitstringManager,
  isIndexSet,
  type CompressionFunction,
  type DecompressionFunction,
} from './delegation/bitstring.js';

export { statusListGzipCodec } from './utils/statuslist-gzip.js';
export type { DecompressLimits } from './utils/statuslist-bits.js';

export {
  verifyDelegationAudience,
} from './delegation/audience-validator.js';

export {
  buildDelegationProofJWT,
  buildChainString,
  type DelegationProofOptions,
  type DelegationProofParties,
  type Ed25519PrivateJWK,
} from './delegation/outbound-proof.js';

export {
  buildOutboundDelegationHeaders,
  OUTBOUND_HEADER_NAMES,
  type OutboundDelegationContext,
  type OutboundDelegationHeaders,
} from './delegation/outbound-headers.js';

export {
  canonicalizeJSON,
  createUnsignedVCJWT,
  completeVCJWT,
  parseVCJWT,
  type VCJWTHeader,
  type VCJWTPayload,
} from './delegation/utils.js';

export {
  assertHolderBinding,
  generateRequestProof,
  toHolderBindingRequest,
  isHolderBindingApplicable,
  isKyaOsControlArg,
  withoutControlArgs,
  HOLDER_BINDING_ERROR,
  type AssertHolderBindingInput,
  type GenerateRequestProofInput,
  type HolderBindingResult,
  type HolderBindingStatus,
} from './delegation/holder-binding.js';

export {
  verifyDelegatedCallProof,
  admitsRetainedDelegation,
  type VerifyDelegatedCallProofInput,
  type DelegatedCallProofResult,
  type ProofDelegationClaims,
  type HeldDelegation,
} from './delegation/delegated-call-proof.js';
export type { PresentedDelegation } from './delegation/named-delegation.js';
export {
  DELEGATION_HEADER_PARAMETER,
  NO_DELEGATION,
  delegationStatement,
  statedDelegationOf,
  type RequestBindingMode,
  type StatedDelegation,
} from './delegation/stated-delegation.js';
export { PARENT_CREDENTIAL_DIGEST, parentCredentialDigestOf } from './delegation/parent-commitment.js';

export {
  delegationCredentialDigest,
  delegationChainDigest,
  digestDelegationChain,
  DELEGATION_CREDENTIAL_DIGEST_DOMAIN,
  DELEGATION_CHAIN_DIGEST_DOMAIN,
  type DelegationChainDigests,
  type ReceivedCredential,
  type Sha256,
} from './delegation/chain-digest.js';

export {
  delegationCredentialId,
  readsVcJwtClaims,
  delegationReference,
  delegationRefOf,
} from './delegation/delegation-ref.js';

export {
  signedForm,
  signingInput,
  NoSignedFormError,
  MAX_CREDENTIAL_NESTING_DEPTH,
  type SignedForm,
  type SignedCredential,
  type SignedJwt,
} from './delegation/signed-form.js';

export { MemoryStatusListStorage } from './delegation/storage/memory-statuslist-storage.js';

export { MemoryDelegationGraphStorage } from './delegation/storage/memory-graph-storage.js';

export {
  createDidKeyResolver,
  resolveDidKeySync,
  isEd25519DidKey,
  extractPublicKeyFromDidKey,
  publicKeyToJwk,
} from './delegation/did-key-resolver.js';

export {
  DidWebResolver,
  createDidWebResolver,
  isDidWeb,
  parseDidWeb,
  didWebToUrl,
  buildDidWebDocument,
  type BuildDidWebDocumentOptions,
} from './delegation/did-web-resolver.js';

export {
  DidWebvhResolver,
  createDidWebvhResolver,
  isDidWebvh,
  parseDidWebvh,
  didWebvhLocationUrl,
  type DidWebvhResolverOptions,
  type DidWebvhResolveOptions,
  type DidWebvhPolicy,
  type ParsedDidWebvh,
  WebvhVersionsSeen,
  sharedWebvhVersionsSeen,
  webvhVersionRefusal,
  lastVersionOf,
  DEFAULT_MAX_SEEN_DIDS,
  DEFAULT_MAX_DEACTIVATED_DIDS,
  type WebvhAdmitOptions,
  type WebvhStoreCallOptions,
  type WebvhVersionStore,
  type WebvhVersionsSeenOptions,
  type SeenWebvhVersion,
  type CheckedWebvhLog,
} from './delegation/did-webvh-resolver.js';
export {
  createWebvhVersionStore,
  type WebvhVersionRecords,
} from './delegation/did-webvh-records.js';

export {
  verifyDidLinkage,
  type DidLinkageVerificationResult,
  type VerifyDidLinkageOptions,
} from './delegation/did-linkage.js';

export {
  buildDidResolverRegistry,
  type DIDResolverFactory,
  type DIDResolverFactoryContext,
  type DIDResolverRegistry,
  type DIDResolverRegistryEntry,
} from './delegation/did-resolver-registry.js';

// Utils
export {
  base58Encode,
  base58Decode,
  isValidBase58,
  MAX_BASE58_DECODE_LENGTH,
} from './utils/base58.js';

export {
  isValidDid,
  getDidMethod,
  normalizeDid,
  compareDids,
  getServerDid,
  extractAgentId,
  extractAgentSlug,
  generateDidKeyFromBytes,
  generateDidKeyFromBase64,
  didKeyFragment,
} from './utils/did-helpers.js';

// Auth module
export {
  verifyOrHints,
  hasSensitiveScopes,
  MemoryResumeTokenStore,
  type AuthHandshakeConfig,
  type VerifyOrHintsResult,
  type AgentReputation,
  type ResumeTokenStore,
  type UnknownAgentPolicy,
  type DelegationVerifier,
  type VerifyDelegationResult,
} from './auth/index.js';

// Proof module
export {
  ProofGenerator,
  generateDetachedProof,
  createProofResponse,
  extractCanonicalData,
  computeCanonicalHashes,
  buildProofJwsPayload,
  KYA_OS_PROOF_META_KEY,
  LEGACY_NAMESPACED_PROOF_META_KEY,
  LEGACY_PROOF_META_KEY,
  type ProofAgentIdentity,
  type ToolRequest,
  type ToolResponse,
  type ProofOptions,
  type ProofSession,
  type ExpectedContent,
  type ProofBindingMismatch,
  requestProofDigest,
  requestProofSignedForm,
  REQUEST_PROOF_DIGEST_DOMAIN,
  type RequestProof,
  type RequestProofSignedForm,
} from './proof/index.js';

export {
  ProofVerifier,
  validateMetaStructure,
  extractProofFromMeta,
  isReservedMcpMetaKey,
  DEFAULT_CLOCK_SKEW_SECONDS,
  MIN_CLOCK_SKEW_SECONDS,
  MAX_CLOCK_SKEW_SECONDS,
  type ProofVerifierConfig,
  type ProofVerificationOptions,
  type ProofVerificationResult,
} from './proof/verifier.js';

export {
  ProofVerificationError,
  PROOF_VERIFICATION_ERROR_CODES,
  createProofVerificationError,
  type ProofVerificationErrorCode,
} from './proof/errors.js';

// Session module
export {
  SessionManager,
  createHandshakeRequest,
  validateHandshakeFormat,
  SessionStore,
  MemorySessionStore,
  type SessionConfig,
  type HandshakeResult,
  type MemorySessionStoreOptions,
} from './session/index.js';

// Providers
export {
  CryptoProvider,
  ClockProvider,
  FetchProvider,
  StorageProvider,
  NonceCacheProvider,
  IdentityProvider,
  type Identity,
  type AgentIdentity,
} from './providers/base.js';

export {
  MemoryStorageProvider,
  MemoryNonceCacheProvider,
  MemoryIdentityProvider,
} from './providers/memory.js';

export { NodeCryptoProvider } from './providers/node-crypto.js';
export { SystemClockProvider } from './providers/system-clock.js';
export { BaseRuntimeFetchProvider, type BaseRuntimeFetchProviderOptions } from './providers/runtime-fetch-base.js';
export { RuntimeFetchProvider, NoopFetchProvider, type RuntimeFetchProviderOptions } from './providers/runtime-fetch.js';
// The DNS and connection seams of RuntimeFetchProvider's reads, as SafeFetch takes them.
export { fetchTransport } from './utils/safe-fetch-transports.js';
export type { DnsAddress, DnsLookup, SafeFetchTransport, TransportInit, RawResponse } from './utils/safe-fetch-types.js';

export {
  AuditLogProvider,
  MemoryAuditLogProvider,
  NoopAuditLogProvider,
  buildAuditRecord,
} from './providers/audit-log.js';

// Auditability protocol and reference service
export * from './audit/index.js';

// Durable grant store (the no-paste retry authority) — also reachable via the
// ./providers subpath; re-exported here at the top level for discoverability.
export {
  GrantStore,
  MemoryGrantStore,
  type Grant,
  type MemoryGrantStoreOptions,
} from './providers/grant-store.js';

// Where a server keeps what its own approval page reads (`delegation.approvalPage`).
export { MemoryApprovalRequestStore, type ApprovalRequestStore } from './providers/approval-request-store.js';

// Pending OAuth/OIDC PKCE-flow store (durable resume across instances/restarts).
export {
  PendingFlowStore,
  MemoryPendingFlowStore,
  type PendingFlow,
  type MemoryPendingFlowStoreOptions,
} from './authz/oidc/pending-flow-store.js';

// Middleware
export {
  createKyaOsMiddleware,
  type KyaOsConfig,
  type KyaOsDelegationConfig,
  type KyaOsIdentityConfig,
  type KyaOsMiddleware,
  type KyaOsToolDefinition,
  type KyaOsToolHandler,
  type KyaOsCallContext,
  type KyaOsToolResult,
  type KyaOsServer,
  type KyaOsAuthorizationOutcome,
  type KyaOsOutcomeProofRequest,
  type KyaOsOutcomeProver,
  type KyaOsChallengeResult,
  type KyaOsChallengeFormatter,
  type ApprovalPageSettings,
  type ApprovalRequest,
  withKyaOs,
  generateIdentity,
  type WithKyaOsOptions,
  toMcpToolCallback,
  type McpToolCallback,
  type McpToolCallbackResult,
  KYA_OS_SESSION_META_KEY,
  KYA_OS_DELEGATION_META_KEY,
  KYA_OS_HOLDER_PROOF_META_KEY,
  KYA_OS_APPROVALS_META_KEY,
  KYA_OS_ENTRY_NOTE_META_KEY,
  KYA_OS_SHOWING_META_KEY,
  createPresentedGrantCheck,
  type ClaimedGrant,
  type PresentedGrantCall,
  type PresentedGrantCheck,
  type PresentedGrantCheckOptions,
  type PresentedGrantServer,
  type PresentedGrantVerdict,
  type UngrantedCall,
  type VerifiedGrant,
  createKyaOsTransport,
  serveInProcess,
  type InProcessServer,
} from './middleware/index.js';
export type { OperatorList, OperatorListEntry } from './delegation/operator-list.js';

// Policy-as-Code subsystem + step-up gate
export * from './policy/index.js';
export {
  matchScope,
  scopeSatisfies,
  type ScopeMatcher,
  type ScopeSatisfaction,
} from './delegation/scope-matcher.js';

// Logging
export {
  logger,
  createDefaultConsoleLogger,
  type Logger,
  type Level,
} from './logging/index.js';

// Ed25519 Constants
export {
  ED25519_PKCS8_DER_HEADER,
  ED25519_SPKI_DER_HEADER_LENGTH,
  ED25519_KEY_SIZE,
} from './utils/index.js';

// MCP extension negotiation (org.kya-os/decentralized-authority - SPEC-MCP-EXTENSION.md)
export {
  KYA_OS_EXTENSION_ID,
  MCP_CLIENT_CAPABILITIES_META_KEY,
  MISSING_REQUIRED_CLIENT_CAPABILITY_CODE,
  EXTENSION_NOT_DECLARED_REASON,
  KYA_OS_DOMAIN_ERROR_CODE,
  DEFAULT_EXEMPT_METHODS,
  ExtensionSettingsSchema,
  DEFAULT_EXTENSION_SETTINGS,
  parseExtensionSettings,
  resolveExtensionSettings,
  buildExtensionSettings,
  buildExtensionsEntry,
  readExtensionDeclaration,
  requireExtension,
  missingRequiredCapabilityError,
  proofGateToJsonRpcError,
  type KyaOsExtensionSettings,
  type ResolvedExtensionSettings,
  type DeclarationCarriage,
  type ExtensionDeclaration,
  type ReadDeclarationInput,
  type ExtensionGateResult,
  type ExtensionGuard,
  type JsonRpcErrorObject,
  type ProofGateErrorLike,
} from './extension/index.js';
