/**
 * KYA-OS Entity Card — v1.1 profile helpers
 *
 * Reference helpers for the typed, DID-anchored entity card. See
 * `SPEC-ENTITY-CARD.md` and `schemas/kya-os-card.schema.json`. Three moves, each in a
 * focused submodule re-exported here:
 *   - buildCard   (./build):   EMIT this entity's card from its identity + declared facts.
 *   - emit        (./emit):    PROJECT the card onto every discovery rail (DID service entry,
 *                              MCP `_meta`, catalog, A2A extension, NANDA AgentFacts).
 *   - resolveCard (./resolve): DISCOVER another entity's card (multi-surface, via SafeFetch).
 *   - verifyCard  (./verify):  VERIFY the card's claims — RECOMPUTING the conformance
 *                              level rather than trusting whatever the card declares.
 *   - createAttestationVerifier / createCapabilityVerifier (./credential-verifier): the
 *                              library's verifiers of the credentials a Card carries.
 *   - cimd        (./cimd):    BIND the L1 CIMD on-ramp — `client_id` ⇄ `did:web`, DID-keyed
 *                              JWKS, and the fail-closed origin/`alsoKnownAs` substitution graft.
 *   - proof       (./proof):   MINT + VERIFY the stateless per-request holder-of-key proof
 *                              (`org.kya-os/proof.v1`) — sender-constrained, fail-closed.
 *   - delegation  (./delegation): VALIDATE the W3C VC 2.0 + ZCAP-LD delegation chain — CRISP
 *                              attenuation + continuity, `responsibleParty`/leaf-invoker, fail-closed.
 *   - builder     (./builder):  the fluent `card()` chain — the 10-minute path to a valid card.
 *   - middleware  (./middleware): `withKyaOsCard` (mount the discovery artifacts) + `requireProof`
 *                              (the per-request holder-of-key guard, 401-shaped on fail).
 *
 * All cryptographic verification is injected via pluggable seams (the same pattern
 * `validateLevel2` already uses for its `signatureVerifier`), so `@kya-os/mcp` stays
 * free of any runtime (mcp-i-core) dependency. The conformance LEVEL is derived in
 * `./verify`, never baked into a function name.
 *
 * The card shape is defined once as a zod schema in `./schema` (mirroring the
 * published `schemas/kya-os-card.schema.json`); types are `z.infer`-derived.
 */

export * from './schema.js';
export * from './build.js';
export * from './emit.js';
export * from './resolve.js';
export * from './verify.js';
export * from './credential-verifier.js';
export { CAPABILITY_ATTESTATION_CREDENTIAL_TYPE } from './attestation-credential.js';
export type { AttestationRequirement, AttestationRequirementResult } from './attestation-requirements.js';
// How verifyCard compares two DIDs, a proof's with a Card's id among them (SPEC-ENTITY-CARD §4.1.2).
export { didNormalForm, sameDid } from './same-did.js';
export * from './cimd.js';
export * from './proof/index.js';
export * from './delegation.js';
export type { EffectiveCaveats } from './caveats.js';
export * from './caveat-refusal.js';
export * from './builder.js';
export * from './middleware.js';
// The server's response proof for one call, naming the request proof it answers (SPEC.md §7.8).
export * from './response-proof-signer.js';
export {
  requestProofDigest,
  REQUEST_PROOF_DIGEST_DOMAIN,
  type RequestProof,
} from '../proof/request-proof-digest.js';
export {
  createRevocationChecker, evaluateRevocationChain, acceptEntrySize, acceptStatusList, acceptStatusListValidity,
  statusListExpectationFor, statusListKeeperFor, CHECKER_REASON_LENGTH, STATUS_PURPOSE_REVOCATION,
  type RevocationChainEntry, type RevocationChainResult, type StatusCheckContext, type StatusListExpectation,
  type StatusListIssuers, type StatusListKeeper, type StatusListVerdict, type Decompress, type RevocationStatus,
  type RevocationStatusEntry, type BitstringRevocationChecker, type RevocationChecker, type RevocationCheckerDeps,
} from './revocation.js';
export * from './status-list-proof.js';
export type { EddsaJcs2022Proof } from './data-integrity.js';
export * from './delegation-proof.js';
export * from './request-delegation.js';
export type { RequestBinding } from './request-binding.js';
// The delegation a request proof states, and how a proof that names none is taken (SPEC.md §7.8).
export {
  DELEGATION_HEADER_PARAMETER,
  NO_DELEGATION,
  type RequestBindingMode,
  type StatedDelegation,
} from '../delegation/stated-delegation.js';

// The codes the card's refusals carry beside their reasons.
export { REFUSAL_CODES, isRefusalCode, isTransientRefusal, type RefusalCode } from '../refusal-codes.js';
export { RefusalError } from '../utils/refusal.js';
export type { RefusalCoding } from '../delegation/vc-verifier.types.js';
export type { CardRevocation } from './verify-revocation.js';

// The SSRF-hardened fetch is the card's production wiring for resolveCard / status-list
// resolution — export it (and the address classifier) so consumers can actually reach it,
// not just the mocked-transport unit tests.
export {
  createSafeFetch,
  fetchTransport,
  isBlockedAddress,
  type SafeFetch,
  type SafeFetchInit,
  type SafeFetchOptions,
  type SafeFetchResponse,
  type SafeFetchTransport,
  type TransportInit,
  type DnsLookup,
  type DnsAddress,
} from '../utils/safe-fetch.js';
