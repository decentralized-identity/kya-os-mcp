/**
 * `@kya-os/mcp/wimse`: workload identity, in every form a workload presents it.
 *
 * WIMSE, Workload Identity in Multi-System Environments, is the IETF's work on how one workload
 * proves to another who it is. Its workload identity token, the WIT, binds a key to a workload; its
 * workload proof token, the WPT, is the workload's signature with that key over the request it
 * makes. SPIRE issues WITs as WIT-SVIDs. This module verifies them, and joins them with the two
 * SPIFFE forms, the JWT-SVID and the X.509-SVID, under one rule:
 *
 * - `createWorkloadIdentityVerifier` verifies whatever a workload presents into one
 *   `WorkloadIdentity`: its SPIFFE ID, when the attestation ends, and the key it proved it holds.
 * - `readWorkloadProof` reads a WIT, its WPT and the tokens a WPT binds from a request's header
 *   fields: a Fetch `Headers`, or Node's `headersDistinct`, never its `headers`.
 * - An X.509-SVID is presented as the socket of the TLS connection the call arrived on (`TlsPeer`,
 *   from `@kya-os/mcp/spiffe`): the verifier reads the peer's chain from it itself.
 * - `holdWit` and `signWorkloadProof` are the workload's own side: the WIT-SVID its Workload API
 *   answered, held with its key, and the proof it signs with that key for each request.
 *
 * Every form is checked against one trust bundle source, the authorities of its own kind alone.
 * A WIT is never accepted without its proof, and a proof is accepted once, through a replay store
 * the operator shares across a fleet.
 *
 * Followed: draft-ietf-wimse-workload-creds-03, draft-ietf-wimse-wpt-02, and the SPIFFE WIT-SVID,
 * X509-SVID and JWT-SVID specifications at spiffe/spiffe 88f6cddc4a.
 */

export { TRANSACTION_TOKEN_FIELD, WORKLOAD_IDENTITY_TOKEN_FIELD, WPT_CHALLENGE, readWorkloadProof } from './headers.js';
export { holdWit, signWorkloadProof, type HeldWit, type IssuedWit, type WorkloadProofInput } from './present.js';
export type { HeaderFields, ProofCarryingRequest, ReadWorkloadProof, ReadWorkloadProofOptions } from './headers.js';
export { provesUnder, tokenHash } from './token-hash.js';
export { DEFAULT_MAX_WIT_LIFETIME_SEC, MAX_WIT_LIFETIME_SEC, WIT_ALGORITHMS, type WitAlgorithm, type WitRejection } from './wit.js';
export { DEFAULT_MAX_PROOF_LIFETIME_SEC, MAX_OTHER_TOKENS, MAX_PROOF_LIFETIME_SEC, type ProofRejection, type WorkloadProofRequest } from './wpt.js';
export type {
  PresentedWorkloadProof,
  WorkloadProofOptions,
  WorkloadProofRejection,
  WorkloadProofReplayStore,
} from './workload-proof.js';
export {
  createWorkloadIdentityVerifier,
  presentsOnly,
  type PresentedWorkload,
  WORKLOAD_CREDENTIAL_FORMS,
  type WorkloadCredentialForm,
  type WorkloadFormMember,
  type WorkloadIdentity,
  type WorkloadIdentityOptions,
  type WorkloadIdentityRejection,
  type WorkloadIdentityResult,
  type WorkloadIdentityVerifier,
} from './workload-identity.js';
