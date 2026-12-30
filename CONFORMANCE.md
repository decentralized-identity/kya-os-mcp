# KYA-OS Conformance Requirements

**Compliance levels for KYA-OS implementations**

Version: 1.19.0
Status: Stable

This document is for anyone implementing KYA-OS or checking an implementation, and nothing needs to be read before it.
Read it first to choose the level you are building to, then read [SPEC.md](./SPEC.md) and the specifications the [README](./README.md#start-here) lists after it.

---

## Overview

This document defines three compliance levels for KYA-OS implementations. Each level builds on the previous, with increasing capability requirements. Implementations MUST pass all tests for a given level to claim conformance at that level.

Three independent ladders live in this document, and two of them reuse the
names L1–L3. A conformance claim MUST name its ladder:

| Ladder | Levels | Measures |
|--------|--------|----------|
| Core (this section onward) | Core L1 / L2 / L3 | Crypto primitives, the legacy session-bound proof, W3C delegation credentials |
| Entity Card (§ Entity Card Conformance) | Card L1 / L2 / L3 | The typed card and the stateless `org.kya-os/proof.v1` request proof |
| Audit Assurance Profile (§ Audit Assurance Profile conformance) | AAP-0 … AAP-4 | Auditability mechanics an implementation can truthfully advertise |

A bare "L2" is ambiguous; write "Core L2", "Card L2", or "AAP-2".

> **v2.0 Naming Clarification:** Ahead of KYA-OS v2.0, the two overlapping `L1–L3` ladders are disambiguated explicitly in conformance statements as **Protocol Core L1–L3** (legacy session/delegation primitives) vs. **Entity Card Assurance L1–L3** (identity/attestation tier on `EntityCard`), while auditability remains **AAP-0 … AAP-4**.

### Two-Tier Conformance Model (Suite 1.18.0+)

To make independent implementations in Go, Rust, Python, or Java immediately approachable without weakening adversarial security verification, the 671-vector suite is partitioned into two cryptographically pinned tiers (`conformance/core-tier.json` and `conformance/SUITE-MANIFEST.json`):

| Conformance Claim / Badge | Tier Flag | Vectors | Dual Hash Pin | What It Certifies |
|---|---|---:|---|---|
| **KYA-OS Core Conformant** | `--tier core` | **86** | `coreVectorSetHash` | Positive paths + essential security rejections across `did:key`, `did:web`, SEP-2133 negotiation, Entity Cards, `org.kya-os/proof.v1` + `cnf.jkt`, multi-hop attenuated delegation + parent commitments, Bitstring Status Lists, bidirectional request/response proofs, and RFC 9162 audit integrity (including checkpoint equivocation & inclusion tampering). |
| **KYA-OS Adversarially Hardened** | `--tier all` (Tier A + Tier B) | **671** (86 + 585) | `fullVectorSetHash` (`vectorSetHash`) | Everything in Core **plus** all 585 Tier-B vectors: optional `did:webvh` log-history/witness/deactivation vectors, optional `SPEC-WORKLOAD.md` workload-identity and agent-deployment vectors, all 271 Entity Card KYC/KYB attestation precedence permutations, deep JSON/UTF-16/number-precision/base64url spare-bit parser differentials, small-order Ed25519 keys, and legacy 1.x compatibility cases. |

Both the TypeScript harness (`tsx conformance/bin.ts --tier core|adversarial|all`) and the zero-dependency Python verifier (`python3 conformance/verify.py --tier core|adversarial|all`) accept `--tier` and default to `all`. Modifying a Tier-B adversarial vector never alters `coreVectorSetHash`, giving second-language implementers a stable, independently pinned Core target.

---

## Level 1 — Core Crypto

Level 1 establishes the cryptographic foundation. An implementation at this level can generate identities, sign data, verify signatures, and expose discovery metadata.

### Requirements

| ID | Requirement | Test File | Test Name |
|----|-------------|-----------|-----------|
| L1.1 | Generate Ed25519 key pair and derive a `did:key` DID | `src/utils/__tests__/did-helpers.test.ts` | `generateDidKeyFromBytes` / `generateDidKeyFromBase64` |
| L1.2 | Implement SHA-256 hashing of canonicalized JSON (RFC 8785 JCS) | `src/proof/__tests__/proof-generator.test.ts` | `Canonical Hash Generation > should generate SHA-256 hashes with correct format` |
| L1.3 | Sign data with EdDSA (JWS compact serialization) | `src/proof/__tests__/proof-generator.test.ts` | `JWS Generation > should generate compact JWS in correct format` |
| L1.4 | Verify EdDSA signatures | `src/proof/__tests__/proof-generator.test.ts` | `Proof Verification > should verify valid proof structure` |
| L1.5 | Use EdDSA algorithm identifier in JWS header | `src/proof/__tests__/proof-generator.test.ts` | `JWS Generation > should use EdDSA algorithm` |
| L1.6 | Resolve `did:key` DIDs to DID Documents | `src/delegation/__tests__/did-key-resolver.test.ts` | `createDidKeyResolver > should resolve Ed25519 did:key to DID Document` |
| L1.7 | Extract Ed25519 public key from `did:key` | `src/delegation/__tests__/did-key-resolver.test.ts` | `extractPublicKeyFromDidKey > should extract public key bytes from valid did:key` |
| L1.8 | Convert public key bytes to JWK format | `src/delegation/__tests__/did-key-resolver.test.ts` | `publicKeyToJwk > should convert public key bytes to JWK format` |
| L1.9 | Implement base58btc encoding/decoding | `src/delegation/__tests__/did-key-resolver.test.ts` | `Base58 Utilities` (all tests) |
| L1.10 | Expose `/.well-known/mcp` endpoint (recommended) | — | Implementation-specific |
| L1.11 | Audit logging MAY be implemented | — | Implementation-specific |

### Detailed Requirements

#### L1.1 — Ed25519 Key Generation

Implementation MUST:
- Generate cryptographically secure random 32-byte private seed
- Derive 32-byte public key from seed
- Derive `did:key` DID from public key using multicodec prefix `0xed01` and base58btc encoding
- Key ID format: `<did>#<multibase>`, the W3C did:key verification method ID (SPEC.md §4.3)

#### L1.2 — SHA-256 Hashing

Implementation MUST:
- Accept arbitrary JSON input
- Canonicalize according to RFC 8785 (JCS): sorted keys, no whitespace, specific escaping
- Compute SHA-256 hash of UTF-8 encoded canonical JSON
- Return hash in format: `sha256:<64-char-lowercase-hex>`

#### L1.3 — EdDSA Signing

Implementation MUST:
- Accept data bytes and Ed25519 private key
- Produce JWS compact serialization: `<header>.<payload>.<signature>`
- Header MUST include `"alg": "EdDSA"` and `"kid": "<key-id>"`
- Signature MUST be 64 bytes, base64url-encoded

#### L1.4 — EdDSA Verification

Implementation MUST:
- Accept JWS compact string and public key (JWK format)
- Read the JWS as SPEC.md §7.4 has a verifier read a proof's: exactly three segments, each base64url and nothing looser, and the key's `x` the same way
- Verify signature against payload
- Verify `alg` in header is `EdDSA`
- Verify `kid` in header matches expected key
- Return boolean result

#### L1.11 — Audit Logging

Audit logging MAY be implemented at Level 1. If implemented, it SHOULD capture key generation events and signature operations.

---

## Level 2 — Full Session

Level 2 adds session management with replay prevention and proof generation. An implementation at this level can establish secure sessions and generate non-repudiation proofs.

### Requirements

All Level 1 requirements, plus:

| ID | Requirement | Test File | Test Name |
|----|-------------|-----------|-----------|
| L2.1 | Implement handshake request validation | `src/session/__tests__/session-manager.test.ts` | `Handshake validation > should create a valid session on correct handshake` |
| L2.2 | Validate nonce format (base64url, 22+ chars) | `src/session/__tests__/session-manager.test.ts` | `Nonce format > should generate nonce as base64url string` |
| L2.3 | Enforce timestamp skew ≤120 seconds (default) | `src/session/__tests__/session-manager.test.ts` | `Handshake validation > should reject request with stale timestamp` |
| L2.4 | Accept requests within timestamp skew | `src/session/__tests__/session-manager.test.ts` | `Handshake validation > should accept request within timestamp skew` |
| L2.5 | Enforce nonce uniqueness (replay prevention) | `src/session/__tests__/session-manager.test.ts` | `Handshake validation > should reject replayed nonce` |
| L2.6 | Generate unique nonces | `src/session/__tests__/session-manager.test.ts` | `Nonce format > should generate unique nonces` |
| L2.7 | Generate session IDs with `kyaos_` prefix | `src/session/__tests__/session-manager.test.ts` | `Handshake validation > should return session ID with kyaos_ prefix` |
| L2.8 | Maintain session TTL | `src/session/__tests__/session-manager.test.ts` | `Session expiry — TTL behaviour > should expire idle sessions after TTL` |
| L2.9 | Support configurable timestamp skew | `src/session/__tests__/session-manager.test.ts` | `Custom timestamp skew > should use custom timestampSkewSeconds when provided` |
| L2.10 | Update session `lastActivity` on access | `src/session/__tests__/session-manager.test.ts` | `Session lookup — getSession > should update lastActivity on each getSession call` |
| L2.11 | Generate detached proof with request/response hashes | `src/proof/__tests__/proof-generator.test.ts` | `Proof Metadata > should include all required metadata fields` |
| L2.12 | Include session context in proof metadata | `src/proof/__tests__/proof-generator.test.ts` | `Proof Metadata > should include all required metadata fields` |
| L2.13 | Verify proof against request/response | `src/proof/__tests__/proof-generator.test.ts` | `Proof Verification > should reject proof with mismatched request` |
| L2.14 | Validate handshake request format | `src/session/__tests__/session-manager.test.ts` | `validateHandshakeFormat` (all tests) |
| L2.15 | Create handshake request with current timestamp | `src/session/__tests__/session-manager.test.ts` | `createHandshakeRequest > should use current timestamp` |
| L2.16 | Audit logging SHOULD be implemented | — | Implementation-specific |
| L2.17 | Process only the KYA-OS proof `_meta` key; ignore (do not reject) reserved keys | — | Spec-defined behavior (SPEC §7.6) |

### Detailed Requirements

#### L2.1 — Handshake Validation

Implementation MUST validate:
- `nonce`: Non-empty string, base64url format, minimum 16 bytes entropy
- `audience`: Non-empty string matching server identity
- `timestamp`: Positive integer, within skew tolerance of server time
- `agentDid` (optional): Valid DID format if present

#### L2.5 — Nonce Replay Prevention

Implementation MUST:
- Store (nonce, agentDid) tuples at least until the nonce's timestamp leaves the acceptance window (`ts + skew`, SPEC §5.5)
- Reject any request with a previously-seen nonce for the same agentDid
- Support cleanup of expired nonces

#### L2.16 — Audit Logging

Audit logging SHOULD be implemented at Level 2. Implementations SHOULD record session lifecycle events (handshake, expiry, replay rejection) and proof generation events with enough detail to reconstruct the sequence of operations for a given session.

#### L2.11 — Detached Proof Generation

Proof metadata MUST include:
- `did`: Signer's DID
- `kid`: Key ID used for signing
- `ts`: Unix epoch seconds
- `nonce`: Fresh random nonce per proof
- `audience`: Session audience
- `sessionId`: Session identifier
- `requestHash`: SHA-256 of the canonicalized request (`sha256:<hex>`), over the covered request of SPEC §7.3 or, as 1.x implementations emit it, the legacy `{method: <tool name>, params: <arguments>}` shape; a verifier accepts either for the same call

`responseHash` (SHA-256 of the canonicalized response, `sha256:<hex>`) MUST be
present on proofs that carry a response body — success proofs and
`needs_authorization` challenges — and is ABSENT on `denied` / `step_up_required`
proofs (which have no response body). See SPEC §7.2 / §7.4 and the
`detached-proof` schema (`responseHash` is intentionally not in `required`).

A verifier that acts on a `needs_authorization` `authorizationUrl` — or
otherwise relies on the response body — MUST recompute `responseHash` over the
response it actually received and compare it to the bound value BEFORE trusting
it. The signature alone proves the proof is authentic, not that the received
content matches what was signed: an in-path intermediary can leave the signature
intact while swapping the `authorizationUrl`, and only the recompute detects it.

#### L2.17 — `_meta` Namespacing Tolerance

`_meta` is the MCP per-request metadata channel and is shared with reserved
reverse-DNS keys. A conformant verifier MUST:
- Read the detached response proof from `org.kya-os/response-proof`. Through
  1.x, also accept the prior keys `org.kya-os/proof` and bare `proof` (SPEC
  §7.6), in that order: the first key present wins. Servers write `org.kya-os/response-proof` and, unless configured with
  `emitLegacyProofKey: false`, mirror it under bare `proof`; nothing writes
  `org.kya-os/proof`.
- Treat the holder-of-key request proof, under `org.kya-os/request-proof`
  (SPEC-ENTITY-CARD §8.1), as a separate profile: never read one in place of
  the other.
- Process **only** the KYA-OS proof key; ignore every other `_meta` key (never
  hash it, never trust it).
- **Never reject** a response merely because `_meta` also carries non-KYA-OS
  keys, including the MCP-reserved `io.modelcontextprotocol/*` and the W3C Trace
  Context keys `traceparent` / `tracestate` / `baggage`.

This holds under the default `strict` `metaPolicy`; `allow-extensions` shares the
same trust boundary but additionally surfaces non-KYA-OS keys to the application
layer. See SPEC §7.6.

---

## Level 3 — Full Delegation

Level 3 adds W3C Verifiable Credential-based delegation with revocation support. An implementation at this level can issue, verify, and revoke delegations, and propagate delegation context on outbound calls.

### Requirements

All Level 2 requirements, plus:

| ID | Requirement | Test File | Test Name |
|----|-------------|-----------|-----------|
| L3.1 | Issue W3C DelegationCredentials | `src/delegation/__tests__/vc-issuer.test.ts` | `issueDelegationCredential > should issue a signed delegation credential` |
| L3.2 | Wrap DelegationRecord in VC structure | `src/delegation/__tests__/vc-issuer.test.ts` | `issueDelegationCredential > should call wrapDelegationAsVC with delegation record` |
| L3.3 | Support issuance options (id, dates, status) | `src/delegation/__tests__/vc-issuer.test.ts` | `issueDelegationCredential > should pass options to wrapDelegationAsVC` |
| L3.4 | Canonicalize VC before signing | `src/delegation/__tests__/vc-issuer.test.ts` | `issueDelegationCredential > should canonicalize VC before signing` |
| L3.5 | Verify DelegationCredential basic properties | `src/delegation/__tests__/vc-verifier.test.ts` | `verifyDelegationCredential - Basic Validation Stage` (all tests) |
| L3.5a | Reject claim-contaminated `credentialSubject` (only `id` + `delegation`) | `src/delegation/__tests__/vc-verifier.test.ts` | `Subject Shape (claim contamination) > rejects a credentialSubject carrying non-delegation (claim) fields` |
| L3.6 | Reject expired credentials | `src/delegation/__tests__/vc-verifier.test.ts` | `Basic Validation Stage > should reject expired credentials` |
| L3.7 | Reject not-yet-valid credentials | `src/delegation/__tests__/vc-verifier.test.ts` | `Basic Validation Stage > should reject not-yet-valid credentials` |
| L3.8 | Reject revoked credentials (status field) | `src/delegation/__tests__/vc-verifier.test.ts` | `Basic Validation Stage > should reject revoked credentials` |
| L3.9 | Verify credential signature | `src/delegation/__tests__/vc-verifier.test.ts` | `Signature Verification > should succeed when signature verification passes` |
| L3.9a | Verify it only with a key the issuer's DID document lists under `assertionMethod`, from a conforming method whose id is under the issuer's DID, whose `controller` is the issuer and that the document defines once; a VC-JWT by its non-empty `kid`, or with none by the first `assertionMethod` entry (SPEC §6.2) | `src/delegation/__tests__/delegation-key-relationship.test.ts`; `conformance/vectors/delegation-chain-key-relationship.json` and `conformance/vectors/status-list-key-relationship.json` | All tests; every vector in both files |
| L3.10 | Resolve issuer DID for signature verification | `src/delegation/__tests__/vc-verifier.test.ts` | `Signature Verification > should fail when DID resolution fails` |
| L3.11 | Check credential status via a status list, a Bitstring Status List v1.0 list or a StatusList2021 list | `src/delegation/__tests__/vc-verifier.test.ts` | `Status Checking > should fail when credential is revoked` |
| L3.12 | Cache verification results | `src/delegation/__tests__/vc-verifier.test.ts` | `Caching > should return cached result when available` |
| L3.13 | Enforce CRISP scope constraints | `src/delegation/__tests__/audience-validator.test.ts` | All tests |
| L3.14 | Register delegation in graph | `src/delegation/__tests__/delegation-graph.test.ts` | `registerDelegation > should register a root delegation` |
| L3.15 | Link child to parent in delegation graph | `src/delegation/__tests__/delegation-graph.test.ts` | `registerDelegation > should register a child delegation and link to parent` |
| L3.16 | Validate delegation chain (issuer/subject continuity) | `src/delegation/__tests__/delegation-graph.test.ts` | `validateChain > should validate correct chain` |
| L3.17 | Detect chain with mismatched issuer/subject | `src/delegation/__tests__/delegation-graph.test.ts` | `validateChain > should invalidate chain with mismatched issuer/subject` |
| L3.18 | Get delegation chain from leaf to root | `src/delegation/__tests__/delegation-graph.test.ts` | `getChain > should return chain from root to node` |
| L3.19 | Get all descendants of a delegation | `src/delegation/__tests__/delegation-graph.test.ts` | `getDescendants > should return all descendants recursively` |
| L3.20 | Create a status list credential and its entries in one format, a `BitstringStatusListCredential` with `BitstringStatusListEntry` entries (W3C Bitstring Status List v1.0 §2.1, §2.2) or a `StatusList2021Credential` with `StatusList2021Entry` entries | `src/delegation/__tests__/statuslist-manager.test.ts`, `src/delegation/__tests__/statuslist-manager-format.test.ts`, `src/delegation/__tests__/statuslist-format-readers.test.ts`, `conformance/__tests__/status-list-issuer.test.ts` | All tests |
| L3.21 | Set/check revocation status by index | `src/delegation/__tests__/bitstring.test.ts` | All tests |
| L3.22 | Cascading revocation of descendant delegations | `src/delegation/__tests__/cascading-revocation.test.ts` | All tests |
| L3.23 | Build delegation proof JWT for outbound calls | `src/delegation/__tests__/outbound-proof.test.ts` | All tests |
| L3.24 | Build delegation chain string | `src/delegation/__tests__/outbound-proof.test.ts` | `buildChainString` tests |
| L3.25 | Return `needs_authorization` hints | Implementation-specific | — |
| L3.26 | Audit logging MUST be implemented | — | Implementation-specific |
| L3.27 | Derive authorization from the VC; treat L2 chain/scope headers as advisory | — | Spec-defined behavior (SPEC §8.1) |
| L3.28 | Compute the delegation chain digest and the delegation reference, holding each credential to the nesting bound; reject a chain that is not the one a proof binds, a credential that is not the one it names, and an outcome that is not the one expected | `src/delegation/__tests__/chain-digest.test.ts`, `src/delegation/__tests__/delegation-ref.test.ts`, `src/delegation/__tests__/signed-form.test.ts`, `src/proof/__tests__/delegation-chain-binding.test.ts`, `src/proof/__tests__/outcome-binding.test.ts` | `reproduces the SPEC Appendix C.4 vector`; `delegationReference` (all tests); `of an object nested as deep as a credential may be` (all tests); `a verifier that holds the chain` and `the credential a proof names, for a verifier that holds the chain` (all tests); `a verifier that requires an outcome` (all tests) |
| L3.29 | State the delegation a request proof is made for in its JWS protected header, and hold a request proof to the credential its call presents: reject one that states another credential or a value that is neither a credential digest nor `none`, read the statement only from the header that verified, and, where naming is required, reject one that names no credential | `src/delegation/__tests__/stated-delegation.test.ts`, `src/delegation/__tests__/holder-binding.stated-delegation.test.ts`, `src/delegation/__tests__/delegated-call-proof.test.ts`, `src/delegation/__tests__/spec-appendix-c5.test.ts`, `src/middleware/__tests__/holder-binding-gate.stated-delegation.test.ts`, `src/card/__tests__/request-binding.test.ts` | All tests; `reproduces` SPEC Appendix C.5 in `SPEC Appendix C.5: a request proof that names its delegation` |
| L3.30 | Check the `parentCredentialDigest` a re-delegation states against its parent credential, and reject one stated by a credential with no parent | `src/delegation/__tests__/chain-enforcement.parent-commitment.test.ts` | All tests |
| L3.31 | Compute the digest of a request proof of either form, and hold a response proof to the request proof its caller sent: reject one that names another, names none, or is held to a request proof with no signed form; accept one that names its request proof and no session | `src/proof/__tests__/request-proof-digest.test.ts`, `src/proof/__tests__/spec-appendix-c6.test.ts`, `src/middleware/__tests__/proof-call-binding.test.ts`, `src/card/__tests__/response-proof-signer.test.ts`; `conformance/vectors/signed-proof-response-proof.json` | All tests; every vector in the file |

### Detailed Requirements

#### L3.1 — VC Issuance

Implementation MUST:
- Produce valid W3C Verifiable Credential structure
- Include `@context` with VC v1 and KYA-OS delegation context
- Include `type` array with `VerifiableCredential` and `DelegationCredential`
- Include `issuer` as DID string or object with `id`
- Include `issuanceDate` in ISO 8601 format
- Include `credentialSubject` with delegation details
- Include `proof` as SPEC.md §6.2 specifies: an Ed25519 signature over the JCS canonicalization of the credential without `proof`, in `proofValue` as unpadded base64url. This is not the W3C `Ed25519Signature2020` suite, despite the `proof.type` value ([#184](https://github.com/decentralized-identity/kya-os-mcp/issues/184))

#### L3.5 — VC Verification

Implementation MUST validate:
- `@context` starts with W3C VC v1 context
- `type` includes required types
- `issuer` is present and valid
- `issuanceDate` is present and in the past
- `expirationDate` (if present) is in the future
- `credentialSubject.delegation` has required fields
- `proof` is present and verifies as SPEC.md §6.2 specifies

#### L3.11 — StatusList2021 Checking

Implementation MUST:
- Fetch StatusList2021 credential from `credentialStatus.statusListCredential`
- Verify the list's `proof` as SPEC.md §6.2 specifies, and reject the credential when it does not verify
- Reject the credential unless the list's `issuer` is the one keeper of the entry's `statusListCredential` URL (SPEC.md §6.6), decided before the list is fetched: the issuer the verifier's configuration binds that exact URL to, else the issuer it binds the URL's `https:` origin to, else the root issuer of the credential's delegation chain when the verifier pins that root and the root's own credential's status entry names the same URL, else the credential's issuer
- Reject the credential when the list's `statusPurpose` does not include `credentialStatus.statusPurpose`, or is an array on any list, a `StatusList2021Credential` included, but a `BitstringStatusListCredential` whose subject's `type` is `BitstringStatusList`; read such a list when its array of strings includes `credentialStatus.statusPurpose` (W3C Bitstring Status List v1.0 §2.2)
- Reject the credential when the list's `id` is not, byte for byte, `credentialStatus.statusListCredential`; only a list the credential's own issuer signed, where the verifier pins no other root and its configuration names no other issuer, may state no `id`, and an implementation at this level reads such a list (`status-list/no-id-list`), though SPEC.md §6.6 lets a reader refuse it, as the reference `CheqdStatusListResolver` does
- Reject the credential when `credentialStatus.statusSize` is stated and is not an integer greater than zero (`status-list/status-size-zero`), and never read an entry of more than one bit from the bit at its `statusListIndex`, which is another entry's (`status-list/status-size-two-bits`); the reference readers reject every entry whose `statusSize` is not 1, and read one that states 1 as one that states none (`status-list/status-size-one`)
- Decode the list's `encodedList` in the form SPEC.md §6.6 has a publisher write and, for the 1.x line, in each legacy form it lists (`status-list/legacy-encoding-2021`), and decompress the bitstring
- Read a list of fewer than 131,072 entries for the 1.x line (`status-list/short-list`)
- Check bit at `statusListIndex`, which may be past 131,071 on a longer list (`status-list/index-past-minimum`), and reject the credential when the index is at or past the list's end (`status-list/index-past-end`)
- Return revoked status if bit is 1

#### L3.22 — Cascading Revocation

When revoking a delegation, implementation MUST:
- Mark the target delegation as revoked
- Recursively mark all descendants as revoked
- Update StatusList2021 for each revoked delegation
- Emit revocation events (implementation-specific)

#### L3.26 — Audit Logging

Audit logging MUST be implemented at Level 3. Implementations MUST record:
- Delegation issuance and revocation events (including cascading revocations), with issuer DID, subject DID, credential ID, and timestamp
- Delegation verification outcomes (pass/fail), including chain validation results
- Outbound delegation proof attachments, including the chain string and target audience
- Any `needs_authorization` hints returned to callers

A conformant implementation MAY satisfy part of this requirement using the
signed detached-JWS proof attached to each outcome: `denied`, `step_up_required`,
and `needs_authorization` responses carry a proof whose `meta.outcome` records
the authorization decision (success proofs omit `outcome`, implying `allowed`).
Such proofs are themselves tamper-evident signed records.

Audit records MUST be tamper-evident (e.g., append-only log, signed entries, or equivalent) and MUST be retained for at least the duration of the longest-lived delegation in the system.

> **Note:** Revocation is verifier-local (checked against the verifier's local list or cache). L1 implementations MAY use simple local checks; higher levels MAY use StatusList2021.

#### L3.27 — VC-Authoritative Layer-2 Headers

The Verifiable Credential is authoritative for granted authority. A conformant
verifier MUST:
- Derive granted scopes and the delegation chain from `KYA-OS-Delegation-Credential`
  (the VC-JWT) — its embedded scopes, its chain to a trusted root, and its
  StatusList revocation state — together with the `KYA-OS-Delegation-Proof` JWT.
- Check that `KYA-OS-Agent-DID` equals the Layer-1 signature's resolved DID.
- **NOT** use `KYA-OS-Delegation-Chain` or `KYA-OS-Granted-Scopes` for any
  authorization decision; these are OPTIONAL advisory transport hints and MUST be
  ignored when they disagree with the credential.

Because authority is derived only from signed artifacts (the VC and the proof
JWT), the Layer-2 headers are NOT required to be RFC 9421 covered components; a
tampered advisory header is ignored, not a vulnerability. See SPEC §8.1.

#### L3.28 - Delegation Chain Binding

A response proof may bind the delegation chain its server evaluated, as `delegationChainDigest` (SPEC §7.8).
Emitting the claim is OPTIONAL: a verifier that predates it rejects a proof that carries it, so a producer opts in.

An implementation that emits it MUST:
- Compute it as SPEC §7.8 defines, over every credential it evaluated, root to leaf, and reproduce the Appendix C.4 vector
- Verify each credential's signature over the same signed form the digest is taken over
- Derive `delegationRef` as SPEC §7.8 defines: the id the credential shows, or the SHA-256 of an id that is too long, holds a character that does not print or a lone surrogate, reads as a digest, or is the word `unknown`
- Set both on the proof of a refused call as well as an allowed one, over what it had examined when it refused, and set no digest where the presented value, or a credential it examined, has no signed form, or where a value it was handed for the chain could not be read

The reference implementation's server signs both claims only under `bindResponseProofs: true`, through 1.x, and its verifier checks both against a chain it is given (L3.31).

A verifier that is given the chain MUST:
- Reject a proof whose outcome is not the one it expects, which is an allowed call unless it is checking a refusal: a refusal binds what was presented, not what is valid
- Recompute the digest and reject the proof when it differs from the signed value
- Reject a proof that carries no `delegationChainDigest`: an equal `delegationRef` does not bind a chain
- Reject a proof whose `delegationRef` is not the reference of the chain's last credential

Both MUST hold every credential to the nesting bound of SPEC §7.8, counting before they parse, copy or canonicalize it.
A credential whose arrays and objects nest 64 levels deep is read.
A credential object nested deeper has no signed form, and the header or payload of a VC-JWT nested deeper is not read as JSON.
Neither reports its own failure to read a value, a call stack that ran out say, as a value with no signed form.

#### L3.29 - Request Proof Delegation Statement

A holder's request proof states the delegation its call presents, in the protected header of its JWS, as `org.kya-os/delegation` (SPEC §7.8).

A holder MUST:
- State, in every request proof, the credential digest of SPEC §7.8 of the credential the call presents, in the form it is sent, or `none` for a call that presents none, and reproduce the Appendix C.5 vector
- State the delegation it will attach, never `none`, when it makes the proof before attaching it

A verifier that checks a request proof for a delegated call MUST:
- Read the statement only from the protected header of the JWS whose signature it verified
- Reject a proof whose statement is neither a credential digest nor `none`
- Digest the presented credential in the form received, and reject a proof that states the digest of another
- Authorize a call that presents no delegation, under authority it retains, only under authority retained for the credential a proof states
- Reject a proof whose signed `delegationRef` or `delegationChainDigest` is that of another delegation

A verifier SHOULD reject a proof that names no credential: one that states nothing, or one that states `none` beside a presented credential.
One that accepts such a proof during the transition MUST NOT report the call as bound to its delegation by the holder.
Version 2.0.0 of the specification makes the rejection a MUST, and the vectors that hold a verifier to it state `expected.requestBinding: "require"`.

#### L3.30 - Parent Commitment

A re-delegation MAY state `parentCredentialDigest`, the SPEC §7.8 digest of its parent credential (SPEC §6.2).

A verifier MUST:
- Check the digest of every credential that states one against its parent credential, as received, and reject the chain when they differ
- Reject a chain whose root, which has no parent, states one
- Read a member that is present as stated, whatever its value, so `null` is a digest that is not the parent's

#### L3.31 - Response Proof Names Its Call

A response proof may name the request proof its call carried, as `requestProofDigest` (SPEC §7.8).
Two calls of one tool with the same arguments have one `requestHash`, so only this claim ties a response proof to one call.
Emitting it is OPTIONAL in 1.x: a verifier that predates it rejects a proof that carries it, so a producer opts in.

An implementation that emits it MUST:
- Compute it as SPEC §7.8 defines, over the request proof's signed form, for the session form and the Entity Card form, and reproduce the Appendix C.6 vector
- On a proof about an allowed call, name only a request proof it verified as the call's own
- On any other outcome, name the request proof the call carried, as evidence of what it was shown
- Name no request proof that has no signed form

A verifier that holds the request proof its caller sent MUST:
- Recompute the digest of that request proof and reject a proof whose `requestProofDigest` differs, or that carries none
- Reject every proof held to a request proof with no signed form
- Accept a proof that names the request proof it answers and no session, and reject one that names neither

The reference implementation's server signs the claim only under `bindResponseProofs: true`, on the session middleware and on the Entity Card response proof signer (`createResponseProofSigner`), with `delegationRef` and `delegationChainDigest` beside it where the call presented a delegation; the default becomes `true` at 2.0.0.

---

## Running Conformance Tests

### Prerequisites

```bash
# Install dependencies
pnpm install

# Or with npm
npm install
```

### Running All Tests

```bash
# Run all tests
pnpm test

# Or with npx
npx vitest run
```

### Running Specific Test Files

```bash
# Level 1 - Core Crypto
npx vitest run src/delegation/__tests__/did-key-resolver.test.ts
npx vitest run src/utils/__tests__/did-helpers.test.ts
npx vitest run src/utils/__tests__/base58.test.ts

# Level 2 - Session
npx vitest run src/session/__tests__/session-manager.test.ts
npx vitest run src/proof/__tests__/proof-generator.test.ts

# Level 3 - Delegation
npx vitest run src/delegation/__tests__/vc-issuer.test.ts
npx vitest run src/delegation/__tests__/vc-verifier.test.ts
npx vitest run src/delegation/__tests__/delegation-graph.test.ts
npx vitest run src/delegation/__tests__/cascading-revocation.test.ts
npx vitest run src/delegation/__tests__/statuslist-manager.test.ts
npx vitest run src/delegation/__tests__/bitstring.test.ts
npx vitest run src/delegation/__tests__/outbound-proof.test.ts
npx vitest run src/delegation/__tests__/audience-validator.test.ts
```

### Test Coverage

```bash
# Run tests with coverage
pnpm test:coverage

# Or
npx vitest run --coverage
```

---

## Submitting Conformance Results

To submit conformance results for your implementation:

1. Fork the `kya-os-mcp` repository
2. Run the test suite against your implementation
3. Capture test output and coverage report
4. Open a GitHub issue at https://github.com/decentralized-identity/kya-os-mcp/issues with:
   - Implementation name and version
   - Target conformance level (1, 2, or 3)
   - Test results (pass/fail counts)
   - Coverage report
   - Platform/runtime information
   - Any deviations or extensions

### Issue Template

```markdown
## KYA-OS Conformance Submission

**Implementation**: [Name] v[Version]
**Conformance Level**: [1 | 2 | 3]
**Platform**: [Node.js 20.x | Cloudflare Workers | etc.]

### Test Results

- Total Tests: X
- Passed: X
- Failed: X
- Skipped: X

### Coverage

[Attach or link coverage report]

### Deviations

[List any deviations from the specification]

### Extensions

[List any extensions beyond the specification]
```

---

## Conformance Badges

Implementations that pass conformance testing may display badges:

- **KYA-OS Level 1 Conformant** — Core cryptographic operations
- **KYA-OS Level 2 Conformant** — Session management and proofs
- **KYA-OS Level 3 Conformant** — Full delegation support

Badge assets will be provided upon successful conformance submission.

---

## Independent Conformance Harness

The `conformance/` directory contains an **implementation-agnostic** test harness:
a set of versioned, pre-signed test vectors plus a runner that asserts a verifier
ACCEPTS every positive vector and REJECTS every negative one. It exercises the
protocol's **public** verify primitives — it does not fork verification logic — so
the reference implementation and any third-party implementation are held to the
exact same evidence.

### What it covers

Each vector is a self-contained JSON object, `{ id, category, description, input, expected: "pass" | "fail", reason }`, to which an `entity-card` vector of suite 1.17.0 or later may add `expectedReport`, and which every `agent-deployment` and `workload-identity` vector of suite 1.18.0 or later adds.
These vectors are the normative suite; `conformance/reference/` holds a reference suite beside them, which is not normative (see [The normative suite and the reference suite](#the-normative-suite-and-the-reference-suite)).
It carries fully-formed signed artifacts, so it is reproducible against any implementation without re-signing.

| File | Category | Positive | Negative |
|------|----------|----------|----------|
| `vectors/signed-proof.json` | Detached proof verification | valid signature + in-window ts; envelope content binding (profile `org.kya-os/response-proof.envelope`); delegation chain binding on an allowed call, on a refusal held as a refusal, and against a re-serialized copy of the chain (`delegationChainDigest`); a credential whose id is too long to record, or holds a bidi override, a zero-width space or a code point that renders as nothing by default, or is the word `unknown`, named by its digest (`delegationRef`); a request with no `params`, bound by its method alone; a `requestHash` over either 1.x legacy shape of the call held; a refusal of a presented credential that does not verify, binding it alone | tampered signature, tampered meta, wrong key, timestamp skew exceeded; tampered `structuredContent` under envelope coverage, `prf` stripped (downgrade), unknown profile; chain with a re-issued hop, chain digest stripped, proof that binds no chain, a refusal held against its chain with no outcome stated, a chain whose VC-JWT signature is not base64url, a proof that names another credential of its chain; a JWS segment with a character outside base64url, white space or padding, or written in the base64 alphabet, a JWS of four segments, a claim of `meta` altered after signing, a proof held against another request, a header that names another algorithm or another key, a `kid` of another DID than `meta.did`; a legacy-shape `requestHash` of another tool; a proof that names its chain, held against another delegation of the same agent |
| `vectors/delegation-chain.json` | Delegation chain verification | single-hop, two-hop attenuated | broken issuer↔subject linkage, scope widening, a scope under a parent that states none, tampered signature, audience mismatch, a subject id holding a line feed, an `issuanceDate` far ahead of the clock |
| `vectors/delegation-chain-key-relationship.json` | Delegation chain verification: the issuer's key (SPEC.md §6.2) | signed with the key the issuer lists under `assertionMethod`; as a VC-JWT with no `kid`, signed with the key its first `assertionMethod` entry names | signed with a key it lists only under `authentication`, proof stating `proofPurpose: "authentication"`, issuer document whose `id` is another DID, signing key whose method names another DID as its `controller`, signing key whose method the document defines twice, signing key under another DID's id, signing key under no relationship, signing key whose method has no `type` or no `controller`; as a VC-JWT, a `kid` naming the `authentication` key, an empty `kid` |
| `vectors/status-list.json` | StatusList2021 and Bitstring Status List revocation | active (bit unset), issuer's list stating no `id`, Bitstring list declaring two purposes | revoked (bit set), list altered after signing, list signed by another issuer, list of another purpose, StatusList2021 list declaring its purposes in an array, list stating another URL as its `id`, list of a pinned root or a configured issuer stating no `id` |
| `vectors/status-list-key-relationship.json` | StatusList2021 revocation: the list issuer's key (SPEC.md §6.2) | list signed with the key the issuer lists under `assertionMethod` | list signed with a key it lists only under `authentication`, list proof stating `proofPurpose: "authentication"`, issuer document whose `id` is another DID, list signed with a key it lists under `assertionMethod` whose method names another DID as its `controller`, list signed with a key whose method the document defines twice |
| `vectors/status-list-authority.json` | Status list revocation: who may sign a credential's list, how the list is encoded and how many entries it holds (SPEC.md §6.6, §6.7) | pinned root's list at the URL its own credential names, list of a service the verifier binds the exact URL or its origin to, issuer's own list stating no `id` while also named as root, with or without the URL its credential names, index with leading zeros, entry stating a `statusSize` of 1; StatusList2021 list in padded base64 with no multibase prefix, index past 131,071 on a longer list, list of 16 entries | pinned root's list at a URL its credential does not name, service bound to no URL, to another URL or to a look-alike origin, issuer's own list at a URL bound to a service, pinned root's list at a URL the configuration binds to a service, pinned root's list stating no `id` for a delegate's credential, issuer's list stating no `id` at a pinned root's URL, index with a suffix, a fraction or a space, index given as a number, entry of two bits whose own bits are set, entry stating a `statusSize` of 0, index past the list's end |
| `vectors/status-list-validity.json` | Status list revocation: the window a list states (SPEC.md §6.6) | clear Bitstring Status List or StatusList2021 list inside its `validFrom` and `validUntil`, or `issuanceDate` and `expirationDate`, stated in UTC or at offsets from it; clear Bitstring Status List inside its window that states a `ttl`, or that states no `validUntil` and a `ttl` that ran out long ago | clear list past its `validUntil` whose `ttl` has not run out; clear list past its `validUntil` or `expirationDate`, before its `validFrom` or `issuanceDate`, with a `validUntil` that is not a date, a `validFrom` or `expirationDate` that states no time zone, or an HTTP-date `validUntil`, or with a past `validUntil` beside a future `expirationDate` |
| `vectors/did-key-resolution.json` | did:key resolution | valid Ed25519 | malformed multibase, wrong method |
| `vectors/did-web-resolution.json` | did:web resolution | well-formed id-matched document | document id mismatch, not found |
| `vectors/did-webvh-resolution.json` | did:webvh resolution from its log (SPEC-ENTITY-CARD.md §5.5) | log of two entries resolved live; a bare host's log under `/.well-known`; pre-rotation honoured by an entry that states its own `nextKeyHashes`; a rotated-out key for evidence signed before the rotation; a log that extends the version seen; a witness threshold met where witnesses are required; a deactivated DID for evidence signed before the deactivation | first entry that does not hash to the SCID, or a DID that names another SCID; an entry that breaks the hash chain, whose proof does not verify, or that is signed by a key not in force, rotated out or not committed to; an entry made before the one before it; a rotated-out key for a live request or evidence signed after; evidence signed before the DID existed; a log older than one seen, or rewritten at a version seen; a witness approval or witness file missing; no witnesses where the verifier requires them; a deactivated DID; a DID read through the did:web document of its location, or through its `alsoKnownAs`; a log with a blank line between two entries, or of more than 1,000 entries |
| `vectors/delegation-chain-webvh.json` | Delegation chain verification: a did:webvh issuer | delegation signed with the key the issuer's log lists now | signed with a key its log has rotated out; beside a log that fails a check; signed under the did:web DID of the issuer's location |
| `vectors/card-proof-webvh.json` | `org.kya-os/proof.v1` with a did:webvh `kid` | `kid` naming a key of the proof's did:webvh `did` | `kid` naming the same key under the did:web DID of the same location |
| `vectors/entity-card-webvh.json` | Entity Card with a did:webvh `id` | did:webvh agent card | did:webvh DID URL as `id` |
| `vectors/card-proof.json` | `org.kya-os/proof.v1` holder-of-key proof | valid signed proof, in-window, audience-bound; a call with no params held as it travels, with its proof over the method alone or, for the 1.x line, over `{ method, params: {} }` | tampered body, tampered signature, wrong audience, expired, kid⇄did forgery, no nonce seam; the `{ method, params: {} }` proof held against a call whose params hold a member; an `alg` that is not the key's; a line break or padding in the signature segment; a skew past 600 seconds |
| `vectors/entity-card.json` | Entity Card `parseCard` + `verifyCard` | golden card per `entityType`, accountable agent; its chain signed with a leaf that states the root's `parentCredentialDigest`, or states none | malformed (unknown field), broken accountability JOIN, revocation entry with nothing to check it; a hop past its `expirationDate` or its proof's `expires` with a later `validUntil`, a leaf whose `parentCredentialDigest` is another root's, a root that states one |
| `vectors/entity-card-attestation.json` | Entity Card attestations and capability credentials (SPEC-ENTITY-CARD.md §4.1.2, §9.2) | KYC and KYB credentials as objects and as JWTs, of VC Data Model 2.0 and 1.1, each meeting its requirement, and a 1.1 one as an object without the data integrity context; a credential about the Card's id spelled with an upper-case host, and one spelled with a percent-encoded `-`, each the same DID, which meets its requirement; a credential that breaks one rule of §4.1.2, under a requirement the Card need not meet, the Card accepted and the attestation and the requirement reported with the rule's code; the two status entries of Bitstring Status List v1.0 Example 1, both bits clear, and entries of the purposes `refresh` and `message`, which are not read; an entry of another type or of a purpose this version does not define, which the verifier has no checker for (`configuration_error`); a credential holding an integer beyond 2^53 - 1, which verifies; a JWT under the `alg` `Ed25519`, a JWT with no `kid` verified under its issuer's first `assertionMethod` key, a proof `created` at an offset other than `Z`, an entry whose `type` array lists `BitstringStatusListEntry`, and a credential nested exactly 64 levels deep, as an object and as a JWT, each of which verifies; a key listed only for authentication, a listed key that is not a usable Ed25519 key, and an issuer whose DID document is not served; an attestation no requirement asks for, reported not checked; an attestation of a kind this version does not define, the legacy `IdentityVerification` among them, reported unrecognized and not checked; a met requirement that speaks for the caller, and one that does not; the responsible party's credential while the Card binds it; a capability credential with the capability context, and one without it or with it appended after signing, from an untrusted issuer, about another Entity, of another capability or expired, none of which verifies | a required credential none could meet, a required credential whose first transient candidate decides its code, a required credential about another party than the Entity, whether or not it could be read to say so, a required credential revoked by its second status entry though its first could not be read, the credential of a responsible party the Card does not bind, or whose binding could not be decided, and a Card that takes a code that is not transient where any of its refusals has one (§11.1 step 6) |
| `vectors/signed-proof-key-relationship.json` | Detached proof key retrieval from the signer's `assertionMethod` (SPEC.md §7.2) | referenced or embedded assertion key; no `kid` with a usable first assertion entry | authentication-only or unlisted key, duplicate definition, foreign controller or document, foreign `kid`, unusable first assertion entry |
| `vectors/signed-proof-request-binding.json` | A holder's request proof and the delegation presented beside it (SPEC.md §7.8) | proof whose protected header states the digest of the credential presented, as an object or as a VC-JWT, or beside a copy that differs in nothing signed; proof that states `none` for a call that presents none | proof beside another delegation of its holder, one issued again under the same id, or the same one in another form; statement in upper case or in an array; statement changed, or removed, after signing; header that holds the parameter twice; signed `delegationRef` of another credential; for a verifier that requires naming, a proof that states `none` beside a credential, or states nothing |
| `vectors/delegation-chain-parent-commitment.json` | Delegation chain verification: a re-delegation's commitment to its parent (SPEC.md §6.2) | re-delegation that states the digest of its parent, or states none | the same re-delegation under a parent issued again under the same id, one that states `null`, a delegation with no parent that states one |
| `vectors/audit-integrity.json` | Audit JCS + domain-separated hashing + RFC 9162 | fixed Unicode event, leaf/root, inclusion and consistency paths | mutated event/proof relationships are exercised by the audit unit suites |
| `vectors/negotiation.json` | MCP extension admission gate (`org.kya-os/decentralized-authority`) | declared and malformed-degrades-to-core (optional server); empty-object and initialize-era declarations, `server/discover` exemption (required server) | absent against a required server (`-32021`), present-but-malformed against a required server (`-32602`, malformed_declaration) |
| `vectors/agent-deployment.json` | Agent deployment credentials (SPEC-WORKLOAD.md §4 to §6) | from the Responsible Party named, from a deployment issuer, from an issuer accepted or believed where no party is named; members the schema does not name; a window that starts or ends at the clock, or ends at its proof's `expires` | each case of §6.1 rule 1, one at a time; each issuer §5.2 does not believe, and a configuration that does not answer; each failure of the proof, by its code; a window passed by 601 seconds or by half a millisecond, and a clock that fails; another agent or workload; credentials that break several rules |
| `vectors/workload-identity.json` | A workload's identity: JWT-SVIDs, WITs with their WPTs, and X.509-SVIDs (SPEC-WORKLOAD.md §3) | a JWT-SVID; a WIT with its WPT, under a transaction token, by an alias, issued ahead of the clock, at its origin with the host in capitals or the default port stated; an X.509-SVID chain given as data | no form and two; each spelling of a SPIFFE ID §3.2 rule 2 refuses; each cause of no authority vouching, and a bundle at fault; an algorithm no list names; each bound of validity; a WPT for another origin or port, or its path percent-encoded; each binding of a WPT to its request; a WPT presented twice, and a replay record that fails or does not answer; leaves that break X509-SVID §5.2; an unknown critical extension; an expired leaf and an expired anchor |

The first five categories exercise the **legacy** session-bound primitives; the
next two exercise the **Entity Card** layer (see the dedicated section below),
`audit-integrity` provides language-neutral bytes and hashes for the audit
protocol, and `negotiation` exercises the MCP extension admission gate
(`org.kya-os/decentralized-authority`, SPEC-MCP-EXTENSION.md §3-§5).
`agent-deployment` and `workload-identity` exercise the workload identity profile, SPEC-WORKLOAD.md, as [its own section](#workload-identity-profile-conformance) says.

A `fail` vector passes the suite only when the implementation correctly **rejects**
it. The runner exits non-zero on any mismatch.

**On the envelope-profile vectors (`signed-proof/envelope-*`, `prf-stripped-downgrade`, `unknown-profile`; suite ≥ 1.1.0).**
These exercise the `org.kya-os/response-proof.envelope` profile (SPEC.md §7.3): `responseHash` covers the full result envelope with the top-level `_meta` member removed, discriminated by a signature-covered `prf` claim.
Their inputs carry an OPTIONAL `expected` member (`{ request, response }`) — the content the verifier "received" — which a conformant verifier re-hashes under the proof's own `prf` profile and reconciles against the bound hashes.
Vectors without `expected` remain pure signature/skew checks.

**On `signed-proof/tampered-meta`.**
The proof's `meta` block mirrors the claims signed inside the JWS, but it is a convenience for consumers that read the proof without decoding the token, not an authoritative copy.
This vector leaves the JWS byte-identical to `valid-basic` and alters only the mirrored `meta.requestHash`, so the JWS signature still verifies.
A conformant verifier MUST reconcile every claim of `meta` that the payload signs against the decoded JWS payload and reject on any mismatch.
A member no signature covers is not reconciled: a 1.x verifier ignores it and never hands it back (SPEC.md §7.4).
Signature validity alone does not pass this vector: it is the `requestHash` counterpart of the `responseHash` recompute rule in L2.11.

**On the chain-binding vectors (`signed-proof/delegation-chain-*` and `signed-proof/delegation-ref-*`; suite 1.5.0 or later).**
These exercise `delegationChainDigest` and `delegationRef` (SPEC.md §7.8, L3.28): a proof binds the delegation chain its server evaluated, and `input.expected.delegationChain` is the chain the verifier holds, root first.
`input.expected.outcome`, where present, is the outcome the verifier expects; where absent, a verifier that is given a chain expects an allowed call.
Either of the two given as `null` is absent.
The chain is three §6.2 credentials, each signed by its issuer: two credential objects and a VC-JWT leaf, so both signed forms are covered.
`delegation-chain-reserialized` supplies another copy of the same credentials: proof metadata outside the signature is edited, and the three signatures are written with padding, with a line break, and with spare bits set.
It must pass: an implementation that hashes a credential's bytes as received, rather than its signed form, fails it, and so does one that reads a signature string otherwise than §7.8 says.
`delegation-chain-substituted` replaces the middle credential with one its issuer signed again under the same id, so every id and parent link still matches and only the digest tells the chains apart.
`delegation-chain-unbound` is an authentic proof that names its credential by `delegationRef` alone: a verifier that is given a chain must reject it, where one that only checks the signature accepts.
`delegation-chain-refused` and `delegation-chain-refused-outcome-unstated` are one denial proof, which binds the chain its server refused.
Held as a refusal (`expected.outcome: "denied"`) it must pass; held against the same chain with no outcome stated it must fail, since a refusal is no evidence that the chain was accepted, however well its digest matches.
`delegation-chain-no-signed-form` supplies the bound chain with the VC-JWT leaf's signature rewritten in the base64 alphabet (`+` and `/`): that string is not a JWS segment, the leaf has no signed form, and no proof binds such a chain.
An implementation that reads a VC-JWT's signature as loosely as a `proofValue` passes a chain it must reject.
`delegation-ref-substituted` is an authentic proof whose digest binds the chain and whose `delegationRef` names the chain's root: a verifier must hold the reference against the chain's last credential and reject it.
`delegation-ref-digest-form` binds a single credential whose id is longer than 256 UTF-16 code units, named on the proof by the SHA-256 of the id; a verifier that compares `delegationRef` with the id itself fails it.
`delegation-chain-nested-at-bound` and `delegation-chain-nested-past-bound` are single credential objects whose arrays and objects nest 64 and 65 levels deep, each signed by its issuer.
The first must pass: an implementation whose own limit is lower than the protocol's refuses a credential it must read.
The second carries the chain digest an implementation that counts no nesting takes of its credential, and must fail: a credential object nested past the bound has no signed form, so an implementation that does not apply the bound passes a chain it must reject.
`delegation-ref-jwt-nested-at-bound` and `delegation-ref-jwt-nested-past-bound` are single VC-JWTs whose payloads nest 64 and 65 levels deep.
The first is named by the id its payload shows.
The second is a denial proof that binds the VC-JWT, by its segments as received, and names no credential, held as a refusal.
It must pass: a payload nested past the bound is not read as JSON, so an implementation that parses it derives an id the proof does not carry, and rejects a proof it must accept.
`delegation-ref-jwt-long-number` is a denial proof that binds a single VC-JWT whose payload holds an integer of 4301 digits, held as a refusal.
It must pass, naming the credential by the id its payload shows: JSON sets no limit on a number's length, so an implementation whose parser refuses a long integer derives no id, and rejects a proof it must accept.
`delegation-ref-jwt-duplicate-id` is a denial proof that binds a single VC-JWT whose payload holds the credential's `id` twice, another id written ahead of the issuer's, held as a refusal.
It must pass, naming the credential by the id written last: of the members of one object that share a name the last is read, so an implementation whose parser keeps the first names another credential, one whose parser refuses the payload names none, and each rejects a proof it must accept.
`delegation-chain-number-read-as-binary64` binds a credential object that holds `9007199254740993.5`, which is no integer as written and reads as the IEEE 754 binary64 value 9007199254740994.
Its issuer signed it as a canonicalizer that holds numbers to no rule writes it, and the proof carries the chain digest that canonicalizer gives.
It must fail: read as binary64 the number is an integer of magnitude above 2^53 - 1, so the credential has no RFC 8785 form and no signed form, and an implementation that asks whether the number is an integer as written passes a chain it must reject.
`delegation-ref-control-at-bound` and `delegation-ref-control-past-bound` bind single credentials whose ids are U+001F alone, the last C0 control character, and U+0020 alone, the first character past the C0 controls.
The first is named by the SHA-256 of its id and the second by the id itself, so the edge of the control range is pinned from both sides.
`delegation-ref-digest-form-suffixed` binds a credential whose id is `sha256:` followed by 64 lowercase hexadecimal digits and one more character, named by the id itself: only an id that is exactly of the digest form is replaced by its own digest.
`delegation-ref-bidi-override` and `delegation-ref-zero-width` bind single credentials whose ids hold U+202E, a right-to-left override, and U+200B, a zero-width space, each named by the SHA-256 of its id.
Neither is a control character, and each prints as something other than the id holds, so an implementation that hashes only the ids with a control character names the credential by the id itself.
`delegation-ref-grapheme-joiner`, `delegation-ref-hangul-filler`, `delegation-ref-variation-selector` and `delegation-ref-variation-selector-supplement` bind single credentials whose ids hold U+034F, a combining grapheme joiner, U+3164, a Hangul filler, U+FE0F, a variation selector, and U+E0100, a variation selector outside the basic plane, each named by the SHA-256 of its id.
None is a control or format character, and each renders as nothing by default, so an implementation that hashes only the ids with a control or format character names the credential by the id itself.
`delegation-ref-unknown` binds a credential whose id is the word `unknown`, named by the SHA-256 of its id: an audit record names a credential that shows no id by that word, so no credential is named by it.
`delegation-chain-proto-member` binds a credential object whose issuer signed a member named `__proto__`.
It must pass: the member is part of the signed form, so an implementation that copies a credential by assignment, which makes `__proto__` the copy's prototype rather than a member of it, digests less than the issuer signed and rejects a proof it must accept.
An implementation that predates suite 1.5.0 fails these vectors, which is the conformant outcome for it: it rebuilds the signed payload without `delegationChainDigest`, so it rejects the proofs that must pass, and it accepts `delegation-chain-unbound`, whose expected chain it does not read.

**On the proof-as-received vectors (`signed-proof/delegation-proof-*`; suite 1.5.0 or later).**
These hold a verifier to the proof as it receives it (SPEC.md §7.3, §7.4, L1.4): each but the last alters one thing of the `delegation-chain-binding` proof, or of what its verifier holds, and must fail for that thing, however well the chain matches.
`delegation-proof-signature-stray-character` and `delegation-proof-signature-stray-characters` put characters outside base64url in the signature segment, `delegation-proof-signature-base64` writes that segment in the base64 alphabet, padded, and `delegation-proof-header-non-ascii` puts U+00E9, a letter outside ASCII, in the header segment.
`delegation-proof-signature-white-space` puts a line break in the signature segment, and `delegation-proof-signature-padded` pads it with `=` to complete its last group.
A decoder that passes over characters outside its alphabet, white space or padding, or reads both alphabets, reads the bound proof's bytes from each, but none of them is a JWS segment as SPEC.md §7.4 reads one, base64url as RFC 7515 §2 writes it, so none is a JWS.
`delegation-proof-fourth-segment` appends a fourth segment: a compact JWS is three, and a verifier that reads the first three of four verifies a JWS that is none.
`delegation-proof-request-hash-altered`, `delegation-proof-nonce-altered` and `delegation-proof-session-altered` keep the bound JWS and alter one claim of `meta` after signing: every claim is held to the payload the signature covers, rebuilt from `meta`, so a verifier that compares only the delegation claims with the payload passes the last two.
`delegation-proof-request-substituted` holds the bound proof against the chain it binds and another call than the one it proves.
`delegation-proof-header-algorithm` and `delegation-proof-header-key` are the bound claims signed again with the server's key under a header that names HS256, or another key of the server's DID, and `delegation-proof-signer-of-another-did` is signed again over a `meta` whose `did` is another DID than the one `meta.kid` names a key of.
Each of the three verifies as a signature under the key the vector gives, and none is the server's proof.
`delegation-proof-request-without-params` must pass: a request with no `params` is hashed as `JCS({method})`, so its proof binds the method alone.

**On `status-list/tampered-list` (suite ≥ 1.2.0).**
This vector carries the revoked credential and its signed list with the revoked bit cleared and the list's proof left as signed.
A verifier that reads the bits without verifying the list's proof reports the credential active and passes a vector it must reject (L3.11).
Suites before 1.2.0 shipped a list whose proof did not verify, so an implementation that checked it failed `status-list/active-credential`.

**On the key-relationship vectors (suite ≥ 1.3.0).**
Their issuer is a did:web whose DID document lists `#login-1` under `authentication` and `#assert-1` under `assertionMethod`.
Each file has one vector a verifier accepts, signed with `#assert-1`, and five that it rejects, each for one thing: the credential, or its status list, signed with `#login-1`; its proof stating `proofPurpose: "authentication"`; the document supplied for the issuer naming another DID as its `id`; that document naming another DID as the `controller` of the key that signs; or that document defining the method of the key that signs twice, in `verificationMethod` and again embedded in `assertionMethod`.
A verifier that takes any key the document publishes, accepts a proof that states `authentication`, reads a document without checking whose it is, takes a key whose method another DID controls, or takes the first of two definitions of a method, passes a vector it must reject (L3.9a).
In `status-list/issuer-document-id-mismatch` the list's issuer is the credential's, so one document serves both proofs, and a conformant verifier rejects the credential's proof before it reads a bit.
For the same reason, `status-list/assertion-key-other-controller-list` signs the list with `#login-1` and has its document also list that key under `assertionMethod`, with another DID as its controller, so that the credential's proof verifies and the list's does not.
`status-list/assertion-key-defined-twice-list` signs the list with `#login-1` too, and has its document embed a second definition of it in `assertionMethod`.
The delegation file also rejects a delegation whose key the document publishes under another DID's id, under no relationship, or with no `type` or no `controller`.
It also carries the delegation as a VC-JWT, as a string `leaf`.
With no `kid`, it verifies with `#assert-1`, the key the first `assertionMethod` entry names, though the document publishes `#login-1` first.
With a `kid` naming `#login-1`, or an empty `kid`, it is rejected; the empty-`kid` VC-JWT is signed with `#assert-1`, so a verifier that reads an empty `kid` as none accepts it.
The Entity Card's `eddsa-jcs-2022` proofs on status lists and delegation hops have no vector: no adapter method verifies such a proof, and the card vectors carry placeholder proofs.
`conformance/__tests__/key-relationship-vectors.test.ts` shows that the reference adapter rejects each negative for its one thing, and accepts it once that thing is undone.
`conformance/__tests__/credential-proof-construction.test.ts` checks every credential, status list and VC-JWT in the `delegation-chain` and `status-list` vectors against the SPEC.md §6.2 text, with `node:crypto` and an RFC 8785 library and none of the package's verifier code.
It checks the specification's construction against the bytes the suite ships; it is not an implementation, and no adapter runs it.

**On `status-list/foreign-issuer-list`, `purpose-mismatch-list`, `purpose-array-2021-list` and `id-mismatch-list` (suite ≥ 1.4.0).**
Each carries a revoked credential and, at its `statusListCredential` URL, a list with the credential's bit unset whose proof verifies against a DID document the vector supplies.
Each list is the credential issuer's list in all but one respect: another DID issued and signed it, its `statusPurpose` is `suspension`, its `statusPurpose` is the array `["suspension", "revocation"]`, or it states another URL as its `id`.
A verifier that checks only that the list's proof verifies reports the credential active and passes a vector it must reject (L3.11).
The list's `issuer` must be the keeper of the entry's URL (SPEC.md §6.6), its `statusPurpose` must include the entry's, and its `id` must be, byte for byte, the URL it was fetched from.
A `StatusList2021Credential` states its `statusPurpose` as one string (Verifiable Credentials Status List v2021 §2.2), so the list of `purpose-array-2021-list` is refused although its array includes the entry's `revocation`, while a verifier reads the same array on the Bitstring Status List of `purpose-array-list`.

**On `status-list/root-no-id-list` and `configured-issuer-no-id-list` (suite ≥ 1.4.0).**
Each carries a revoked credential and, at its `statusListCredential` URL, a list with the credential's bit unset whose proof verifies, signed by the issuer the vector has keep the credential's list URL, and re-issued without an `id`.
In `root-no-id-list` a delegate of the list's issuer issued the credential, and the vector's `trustedRootIssuer` pins the list's issuer as the root of the credential's chain, with the list's URL as `trustedRootStatusList`, the URL the root's own credential names.
In `configured-issuer-no-id-list` the vector's `statusListIssuers` binds the list's URL to the list's issuer, the DID that signs `foreign-issuer-list`.
Only the `id` binds a list to the URL it is served at, so a list from an issuer other than the credential's must state it (SPEC.md §6.6), and a verifier that reads either list reports the credential active and passes a vector it must reject (L3.11).
A verifier without the configuration a vector carries refuses the list for its issuer, which fails closed as well.

**On `status-list/no-id-list` and `purpose-array-list` (suite ≥ 1.4.0).**
Each carries an active credential and a list its issuer signed, in a form W3C Bitstring Status List v1.0 §2.2 allows.
In `no-id-list` the issuer's list is re-issued without an `id`, which a list the credential's own issuer signed may leave out where no other root is pinned and the configuration names no other issuer.
In `purpose-array-list` the credential's `credentialStatus` is a `BitstringStatusListEntry`, and its list a `BitstringStatusListCredential` whose `statusPurpose` is the array `["suspension", "revocation"]`.
The credential's bit is unset and the list's proof verifies, so a verifier that refuses either form denies an active credential and fails a vector it must pass (L3.11).

**On the validity-window vectors (`status-list/in-window-list`, `expired-list`, `not-yet-valid-list`, `undated-end-list`, `current-member-decides` and the `-2021` forms; suite ≥ 1.7.0).**
Each carries an active credential and, at its `statusListCredential` URL, its issuer's list, which states that URL as its `id`, has the credential's bit unset and verifies, so the window the list states decides alone.
A list is read only inside that window (SPEC.md §6.6): its `validFrom` and `validUntil`, or, where a list states neither, its `issuanceDate` and `expirationDate`, bounds included.
A list's proof does not tell its versions apart, so a verifier that reads a list past its end reads an earlier version as readily as the current one, and passes `expired-list` and `expired-list-2021`, which it must reject (L3.11).
A verifier that reads a list before its start, or one whose `validUntil` is not a date, passes `not-yet-valid-list`, `not-yet-valid-list-2021` or `undated-end-list`, which it must reject too.
`current-member-decides` states a past `validUntil` beside a future `expirationDate`, so a verifier that reads the VC 1.1 member where the VC 2.0 member is present passes it.
Every window is fixed, its past bounds in 2026 and its future ones in the year 2999, so each vector decides alike whenever it is run before then.

**On the `ttl` vectors (`status-list/ttl-list`, `ttl-past-end-list`, `ttl-run-out-list`; suite ≥ 1.13.0).**
A `BitstringStatusListCredential` may state `credentialSubject.ttl`, how long in milliseconds a reader keeps the list before it fetches it again, and Bitstring Status List v1.0 §2.2 says of it: "The value does not override or replace the validity period".
So a list's `ttl` is no part of its window (SPEC.md §6.6), and each of these lists is its issuer's, clear and verified, as the validity-window lists are, so that the window decides alone.
`ttl-list` states `validFrom`, `validUntil` and a `ttl` of five minutes, the members the reference issuer writes on a Bitstring Status List, and must pass.
`ttl-past-end-list` is past its `validUntil` and states a `ttl` of a century, so a verifier that reads a list for as long as its `ttl` runs passes a vector it must reject.
`ttl-run-out-list` states no `validUntil` and a `ttl` of one millisecond, so a verifier that ends a list its `ttl` after its `validFrom` refuses a vector it must pass: a `ttl` counts from when a reader fetched the list.

### The normative suite and the reference suite

`conformance/vectors/` is the normative suite, and `conformance/reference/` holds the reference suite, which is not normative.
The normative suite governs: an implementation conforms when it passes every vector of `conformance/vectors/`, and one that fails only vectors of the reference suite still conforms.
The reference suite is versioned with `@kya-os/mcp`, not with the specifications, which take precedence over it; `conformance/reference/README.md` says so beside its files.
Its files are not hashed into `SUITE-MANIFEST.json`, and the suite's vector count does not count them.

Of an Entity Card's attestations, the normative suite holds a verifier to the Card's outcome; to each attestation's `recognized`, `checked`, `verified` and `transient`, and to its code where its credential breaks one rule of SPEC-ENTITY-CARD.md §4.1.2; to each requirement's `met`, `forCaller`, code and `transient`, an unmet requirement transient where any of its candidates could not be decided; and to the facts of the Card the specification requires.
Where a credential breaks more than one rule, it holds the verifier to the code of one of them, so the vector gives the codes of all of them as a list, in code-point order.
A requirement's code and a refused Card's code are lists in the same way, where the candidates or the refusals they take their code from give more than one.
Beside a list whose codes are all transient, or all not, the vector gives `transient`; beside one that mixes them it gives none, and the report's `transient` must say whether the code it gives is transient.
The normative suite does not hold a verifier to the order in which it makes the checks, to which of several codes it gives, to how many DIDs it resolves or when, to which of several failed candidates a requirement reports, or to the reference's local limits.

The reference suite holds the reference implementation's answers to those questions, in two parts.
For each vector of the normative suite whose report the reference gives more exactly, `conformance/reference/entity-card-attestation.json` gives that report as `referenceReport`: each code as the reference gives it, and `didResolutions` where the reference resolves no DID for the Card.
It also holds whole, with the reference's report as `expectedReport`, the vectors that test no more than those answers, which the normative suite does not hold.
`pnpm run conformance` runs the normative suite, and `pnpm run conformance --reference` runs the reference suite too; an adapter's own harness runs it with `loadReferenceVectors()` in place of `loadVectors()` (`conformance/loader.ts`).
A vector that has a `referenceReport` passes only when the report matches both its `expectedReport` and its `referenceReport`, and the runner says which it did not match.
The Python check of the attestation codes, `attestation_codes.py`, holds each suite to its own reading of the text, as the [entity-card attestation vectors](#suite-versioning-and-immutability) section says.

The vectors of the workload identity profile are held the same way: each code, a list in code-point order where an input breaks more than one rule, and `transient` beside a list only where its codes agree.
`conformance/reference/agent-deployment.json` and `conformance/reference/workload-identity.json` give the reference's own code of each vector that lists several, and `didResolutions: 0` for each deployment credential the reference refuses before it resolves the issuer's DID, as SPEC-WORKLOAD.md §6.1 rule 2 recommends.
`conformance/reference/workload-identity.json` also holds four vectors whole, each of which tests only a choice the profile leaves to the implementation, as [What the reference suite adds](#what-the-reference-suite-adds) says.
`workload_codes.py` holds both suites to its own reading of SPEC-WORKLOAD.md.

### Running the reference implementation

```bash
pnpm install
pnpm run conformance               # run all vectors, exit non-zero on any mismatch
pnpm exec tsx conformance/bin.ts --category signed-proof   # one category
pnpm exec tsx conformance/bin.ts --json > report.json
pnpm run conformance --reference   # the normative suite and the reference suite, which is not normative
```

The reference CLI exits 0 only when every selected vector ran and matched. A mismatch or incomplete selection exits 1. An invalid filter exits 2.
Its JSON records the selection and the normative suite's manifest hashes. These identify the pinned suite, even for a filtered run. They do not certify which vectors ran.

| Report status | Meaning | `allMatched` | `allSelectedPassed` |
| --- | --- | --- | --- |
| `pass` | Every selected check ran and matched, at least one ran | true | true |
| `pass_with_skips` | All executed checks matched and optional categories were skipped | true | false |
| `no_checks_run` | The selection was empty or every check was skipped | false | false |
| `fail` | At least one mismatch or adapter error, regardless of skips | false | false |

For an adapter that implements only some profiles, report `executed`, `skipped` and `skippedCategories`. A filtered pass covers that selection alone.
Before claiming a tier, compare the executed IDs and expected outcomes against that exact pinned tier. Every required ID must appear once and pass. Reference-only results do not count toward a normative claim.
The Python verifier's `--tier` option filters cross-language checks, some of which aggregate several vectors. Its output is not a per-vector conformance report.

CI runs this on every push/PR (the **Protocol Conformance Harness** job).

### Regenerating the vectors

The committed JSON is produced from the reference primitives:

```bash
pnpm run conformance:generate
```

Re-running mints fresh keys but preserves every positive/negative relationship by
construction.
The key-relationship files have their own generator, `pnpm run conformance:generate:key-relationship`, which also mints fresh keys.
`status-list-authority.json` has its own generator too, `pnpm run conformance:generate:status-authority`, which also mints fresh keys and writes no other file.
`status-list-validity.json` has its own as well, `pnpm run conformance:generate:status-validity`, which mints fresh keys and writes no other file.
`signed-proof-request-binding.json` and `delegation-chain-parent-commitment.json` have one generator, `pnpm run conformance:generate:request-binding`, which signs with fixed test keys at a fixed time and so writes the same two files on every run, as `pnpm run conformance:generate:card` does for the card vectors.
`signed-proof-response-proof.json` has its own, `pnpm run conformance:generate:response-proof`, which also signs with fixed test keys at a fixed time and writes no other file.
The four did:webvh files have one generator too, `pnpm run conformance:generate:webvh`, which makes each log with `didwebvh-ts` from fixed test keys at fixed times and so writes the same four files on every run.
`entity-card-attestation.json` has its own, `pnpm run conformance:generate:card-attestation`, which signs each credential, JWT and status list itself, with `node:crypto` and `json-canonicalize` rather than the package's signers, from fixed test keys at a fixed time, and compresses each status list with a fixed encoder of its own, so it writes the same two files on every run, the vector file and the reference suite's `conformance/reference/entity-card-attestation.json`, and no other.
`agent-deployment.json` and `workload-identity.json` have one generator, `pnpm run conformance:generate:workload`, which signs each credential and token itself, with `node:crypto` and `json-canonicalize` rather than the package's signers, from fixed test keys, Ed25519 keys whose seeds are the SHA-256 of their labels and RSA keys whose primes a search seeded the same way finds, at fixed times, and so writes the same four files on every run, the two vector files and their overlays in `conformance/reference/`, and no other.
Its certificates are written by the package's test-only builder, `src/integrations/spiffe/testing-x509.ts`, which shares the extension OIDs and key usage bits with the X.509 verifier and nothing else.
`conformance/__tests__/workload-vectors.test.ts` runs it twice and holds the four committed files to what it writes.
Because fresh keys change the committed bytes, regenerated output MUST NOT be committed over an existing `suiteVersion` (see [Suite versioning and immutability](#suite-versioning-and-immutability)).

### Suite versioning and immutability

Suite 1.15.0 adds the twenty `signed-proof/response-proof-*` vectors of `signed-proof-response-proof.json`, for 231 vectors total (SPEC.md §7.8).
Each holds a server's response proof that names the request proof its call carried, by `requestProofDigest`, to the request proof the caller sent, as `expected.requestProof`.
`own`, `identical-call-own`, `not-held`, `delegation-chain`, `refused` and `card` must pass; `card` is an Entity Card response proof with no `sessionId`, held to the call as sent and its `org.kya-os/proof.v1`, and `not-held` holds no request proof, so the claim is compared with nothing.
`identical-call`, `identical-call-crossed` and `card-identical-call` hold a response proof to the request proof of a second call of the same tool with the same arguments, whose `requestHash` is the same, and must fail.
`delegation-chain-other-call` and `refused-other-call` hold a response proof that binds the right chain to another call's request proof, and must fail: the request proof is compared before the chain.
`unbound` is a response proof that names its session alone, `digest-swapped` has its `requestProofDigest` replaced after signing, and `card-names-neither` is signed with neither a `sessionId` nor a `requestProofDigest`; each must fail.
`detached`, `spare-bits` and `card-spare-bits` hold a response proof to its own request proof written another way, sent detached or with the spare bits of the signature's last character set, and must pass: the signed form rebuilds the payload and reads the signature to its bytes.
`padded`, `white-space` and `card-attached` hold a response proof to its own request proof with `==` after the signature, a space inside it, or a payload segment in a Card proof's detached JWS, and must fail: such a request proof has no signed form.
`signed-proof-response-proof.json` is generated deterministically; the other vector files change only their `version`.
The Python cross-language check holds every response proof vector to its verdict and reason, and reproduces the digest of SPEC.md Appendix C.6.
Suite 1.16.0 adds the did:webvh vectors, thirty-nine in four files, for 270 vectors total (SPEC-ENTITY-CARD.md §5.1, §5.5).
`did-webvh-resolution.json` is a new category, `did-webvh-resolution`, with an adapter method of its own, `resolveDidWebvh`.
Every adapter MUST implement it, an existing one written for suite 1.15.0 or earlier too: such an adapter does not type-check against `conformance/types.ts` until it does, and fails the suite's did:webvh vectors.
Its input gives the DID, the log served at its `did.jsonl` (absent, the log answers 404), the witness file and the did:web document of the same location where a vector serves them, the key the resolved document must list under `assertionMethod`, and, where a vector asks for them, the time the evidence was signed, a policy that requires witnesses, and a log the verifier read before, whose checks of the method hold whether or not the DID then resolved, so that a log whose last entry deactivates the DID is a version seen.
An adapter resolves each vector with a store of the versions seen of its own, so that no vector's previous log is a version another vector's resolution has seen, and holds the log to the version it has seen at a signing time too.
Its thirty-one vectors hold each check of SPEC-ENTITY-CARD.md §5.5 one at a time, a log with a blank line between two entries, and the bound on a log's entries of SPEC.md §4.4.2: every negative breaks one check and keeps the others, the entries after the one changed given the hash and proof they would have had.
`delegation-chain-webvh.json` adds an optional `didLogs` member to the `delegation-chain` input, the log of each did:webvh DID keyed by DID, from which a did:webvh issuer resolves, and never from `didDocuments`.
`card-proof-webvh.json` and `entity-card-webvh.json` hold a did:webvh `kid` and a did:webvh Card `id` as their did:web counterparts are held.
The four files are generated deterministically, from test-only keys whose seeds are the SHA-256 of their labels, at fixed times in 2026, by `pnpm run conformance:generate:webvh`, which writes no other file; the other vector files change only their `version`.
The Python cross-language check reads every `did-webvh-resolution` vector with `webvh_log.py`, holds each negative to the reason it was made for, holds a vector that serves the did:web document of the DID's location, which lists the key, to failing without that document being read, resolves the did:webvh issuers of `delegation-chain-webvh.json` from their logs and checks each delegation's signature under the key its issuer lists, and checks both `card-proof-webvh.json` proofs.
Suite 1.17.0 adds the 271 vectors of `entity-card-attestation.json`, for 541 vectors total (SPEC-ENTITY-CARD.md §4.1.2, §9.2), and the reference suite holds twenty more of the same cases (see [The normative suite and the reference suite](#the-normative-suite-and-the-reference-suite)).
They are `entity-card` vectors, so the suite adds no adapter method: the `entity-card` input gains six optional members, `requireAttestations`, `statusLists`, `didDocuments`, `nowMs`, `callerProof` and `accountabilityUnanswered`, a vector gains an optional `expectedReport` beside its `expected` outcome, and `AdapterResult` gains an optional `report`, which [the `entity-card` section](#entity-card--the-typed-card-parsecard--verifycard) describes.
The runner hands the adapter a seventh member, `resolveDid`, in place of `didDocuments`, and counts each call.
A vector may also give `card` as the Card's JSON text, which the adapter parses as SPEC-ENTITY-CARD.md §4.1.2 reads one, keeping, of the members of one object that share a name, the lexically last; `card-text-subject-twice` does.
Every vector of the file states `expectedReport`, and the runner passes one only when the adapter's outcome is the vector's `expected` and its `report` of the Card matches `expectedReport`, a refused Card's `code` included.
Where a credential breaks more than one rule, or a Card is refused for more than one reason, `expectedReport` gives the code as a list of the codes a verifier may give, and the runner passes any code the list holds.
`expectedReport` gives no `didResolutions`, which only the reference suite gives.
An adapter written for suite 1.16.0 or earlier still type-checks against `conformance/types.ts`, and fails every vector of the file, since it returns no `report`; so does an adapter that accepts every Card, and one that refuses a Card with another code than the vector's fails that vector.
The paragraphs that follow describe the cases of both suites, and give each code the reference gives, in the order in which the reference makes its checks.
Seventeen of the file's vectors give a list of codes: `issuer-not-a-did`, which breaks rules 1 and 4 (`attestation_malformed` or `untrusted_issuer`); `subject-not-a-did`, which breaks rules 1, 3 and 4 (`attestation_malformed`, `attestation_subject_mismatch` or `untrusted_issuer`); `status-no-type`, `status-type-empty` and `status-no-purpose`, which break rule 1 and state an entry no checker reads (`attestation_malformed` or `configuration_error`); `context-true-signed-as-one`, which breaks rule 1 and whose proof does not verify (`attestation_malformed` or `invalid_proof`); `subject-copied`, `subject-colon-encoded`, `subject-host-kelvin-sign`, `subject-not-utf8` and `subject-webvh-no-location`, each about no party of the Card, for which no issuer is trusted, so it breaks rules 3 and 4 (`attestation_subject_mismatch` or `untrusted_issuer`); `jwt-duplicate-issuer-last-read`, which breaks rules 4 and 5 (`untrusted_issuer` or `key_not_authorized`); `required-unread-other-party` and `required-read-other-party`, which break rule 1 or rule 2, and rules 3 and 4; and `responsible-party-unbound`, `responsible-party-card-revoked` and `responsible-party-card-index-past-end`, whose Card is refused both for its unmet requirement (`attestation_required`) and for the responsible party it does not bind (`claim_unverified`, `delegation_revoked` and `delegation_malformed`).
Twenty cases are in the reference suite alone, since each tests no more than the order in which the reference makes its checks, which of several codes it gives, or which failed candidate a requirement reports: `forged-expired`; the rule 5 vectors `proof-purpose-and-value-before-resolution` and `proof-previous-and-purpose-before-resolution`; the proof sets `proof-set-first-check-decides`, `proof-set-first-check-decides-reversed`, `proof-set-key-before-signature` and `proof-set-key-before-signature-reversed`; the rule 7 vectors `revoked-then-suspended`, `suspended-then-revoked`, `status-unreadable-codes-in-order`, `status-unreadable-codes-in-order-reversed`, `status-index-too-large-then-revoked`, `status-index-too-large-then-other-type`, `status-malformed-then-revoked` and `status-revoked-then-other-type`; the Card codes `card-code-accountability-before-requirement`, `card-code-unreadable-entry-before-requirement`, `card-code-entry-size-before-requirement` and `card-code-entry-index-too-large-before-requirement`; and `optional-read-candidate-first`.
Two hundred and thirty-seven hold the seven rules of **Checks** one case at a time.
Two hundred and fifteen carry a credential that does not verify, under a requirement the Card need not meet, so the Card is accepted and the attestation and the requirement are each held to their code, and twenty-two carry one that verifies and meets its requirement, each named below with its rule.
Rule 1 has thirty-six: `base-context-not-first`; `type-no-verifiable-credential`, a `type` that does not list `VerifiableCredential`; `issuer-not-a-did` and `subject-not-a-did`, an issuer and a subject named by a URL that is not a DID, and `subject-array-of-two`, a `credentialSubject` that is an array of two subjects; `jwt-payload-v1-credential`, a VC Data Model 1.1 credential as a JWT's payload; `jwt-signature-padded` and `jwt-signature-spare-bits`, a JWT whose signature is written with padding or with its spare bits set, whose bytes verify; `jwt-iss-not-issuer`, a JWT whose `iss` is not the credential's `issuer`, and `jwt-sub-not-subject`, one whose `sub` is not its `credentialSubject.id`; `jwt-v2-iss-no-issuer`, a VC Data Model 2.0 credential as a JWT's payload that states its issuer only as the JWT's `iss`, and no `issuer`, though its signature verifies under the key of the issuer `iss` names; `v2-expiration-date`, a VC Data Model 2.0 credential that also states the 1.1 member `expirationDate`, and `v1-no-issuance-date`, a 1.1 credential as an object that states no `issuanceDate`; `no-proof`, a credential as an object that states no `proof`; `v2-valid-until-no-offset` and `v1-expiration-date-no-offset`, a 2.0 `validUntil` and a 1.1 `expirationDate` with no offset from UTC, which a 1.1 date may leave out but which then names no one instant; `proof-expires-date-only` and `proof-expires-number`, a proof whose `expires` is `2099-01-01`, a date with no time, and the number 4070908800, which rule 1 holds, not rule 5, since a proof's `expires` bounds the window; `jwt-exp-not-numeric-date` and `jwt-nbf-not-numeric-date`, a VC-JWT whose `exp`, and one whose `nbf`, is a string, not a NumericDate; `jwt-exp-null` and `jwt-nbf-null`, a VC-JWT whose `exp`, and one whose `nbf`, is `null`, which states the member and is no NumericDate; `string-lone-surrogate`, a credential with no RFC 8785 form, since its subject holds a lone surrogate, though its proof was made over the form a canonicalizer that escapes it writes; `status-not-objects`, a `credentialStatus` that is a string; `status-null`, one that is `null`; `status-no-type`, `status-type-empty` and `status-no-purpose`, an entry that states no `type`, one whose `type` is `[]`, an array that lists none, and a `BitstringStatusListEntry` that states no `statusPurpose`; `v2-valid-until-unicode-digits`, a `validUntil` whose year is written in ARABIC-INDIC DIGITs, which the ASCII `DIGIT` of RFC 3339 excludes; `jwt-kid-number-before-resolution`, a JWT whose header's `kid` is the number 1, which RFC 7515 §4.1.4 makes a string; `nesting-65-before-resolution` and `jwt-nesting-65-before-resolution`, a credential as an object and as a JWT whose arrays and objects nest 65 levels deep, one past the protocol's bound, and `nesting-64`, the same credential nested exactly 64 levels deep, as an object and as a JWT, which both verify; `context-appended-v2` and `context-appended-v1`, a KYC and a VC Data Model 1.1 KYB credential its issuer signed without the attestation context, which was appended after signing, so that its proof's `@context` is not the credential's, though the proof verifies over what was signed; and `context-true-signed-as-one`, a KYB credential whose `@context` ends with `{"@protected": true}` where its issuer signed `{"@protected": 1}`, two JSON values that a comparison taking `true` for `1` would read as one, so that its proof's `@context` is not the credential's either.
Twenty-two of them, `type-no-verifiable-credential`, `issuer-not-a-did`, `subject-not-a-did`, `subject-array-of-two`, `v2-valid-until-no-offset`, `v1-expiration-date-no-offset`, `proof-expires-date-only`, `proof-expires-number`, `jwt-exp-not-numeric-date`, `jwt-nbf-not-numeric-date`, `string-lone-surrogate`, `status-no-type`, `status-type-empty`, `status-no-purpose`, `v2-valid-until-unicode-digits`, `jwt-kid-number-before-resolution`, `nesting-65-before-resolution`, `jwt-nesting-65-before-resolution`, `no-proof`, `status-null`, `jwt-exp-null` and `jwt-nbf-null`, are under a requirement that names a did:web issuer no vector serves, and each but `issuer-not-a-did`, whose issuer is a URL, is from that issuer.
Each is refused with the code of a rule it breaks and never with the code of a resolution that failed, which the same credential, well formed, takes (`did_unavailable`), as the test file checks; the reference refuses each before any list is read and before it would resolve the issuer.
Rule 2 has six: `type-other-kind`, `type-two-kinds`, `context-not-second`, a context listed between the base context and the attestation context, `kyc-level-not-a-level`, `provider-not-a-string`, a `provider` that is the number 42, and `provider-empty`, a `provider` that is the empty string, from the did:web issuer no vector serves, refused before that issuer would be resolved, as every rule before rule 5 refuses a credential.
Rules 3 and 4 have fifteen.
Rule 3 has `subject-copied`, a credential about another Entity, `kyc-about-agent`, whose requirement step 3 refuses as `attestation_required`, and `subject-colon-encoded`, a credential about `did:web:example.com:agents%3Aacme-pay` on the Card of `did:web:example.com:agents:acme-pay`: a did:web DID is split into segments at each `:` before any is decoded, so `agents%3Aacme-pay` is one segment, and the subject is another DID (`attestation_subject_mismatch`).
Rule 3 also has `subject-host-upper-case`, a credential about `did:web:Example.com` on the Card of `did:web:example.com`, and `subject-percent-encoded`, one about `did:web:example.com:agents:acme%2Dpay` on the Card of `did:web:example.com:agents:acme-pay`: rule 3 compares each two as one DID, a did:web DID's host with its ASCII letters in either case and each segment decoded and written again in normal form, so each verifies and meets a requirement the Card must meet.
Rule 3 also has `card-text-subject-twice`, a Card given as its JSON text whose KYB credential states `credentialSubject` twice, first about another Entity, then about the agent, the subject its issuer signed: the text is read keeping the lexically last of the members that share a name, so the credential verifies and meets its requirement, where a verifier that kept the first would find it about another party and one that refused the text would refuse the Card.
Rule 3 also has `kyb-about-human`, a KYB credential about the person on a human Entity's Card, whose requirement step 3 refuses as `attestation_required`, since no KYB credential can be about a human; `subject-host-kelvin-sign`, a credential about `did:web:%E2%84%AAyb.example` on the Card of `did:web:kyb.example`, its host opening with U+212A KELVIN SIGN, which Unicode case mapping writes as `k` and no DNS rule does, so the subject is another DID; and `subject-not-utf8`, a credential about `did:web:example.com:agents:acme%FFpay` on the Card whose `id` is that same string, whose last segment decodes to a byte that is not UTF-8, so it has no normal form and is the same DID as none, its own spelling included; and `subject-webvh-no-location`, a credential about a did:webvh DID with no location after its SCID on the Card whose `id` is that same string, which has no normal form either (each `attestation_subject_mismatch`).
Rule 4 has `issuer-other-party`, an issuer the relying party trusts only for the responsible party's credential; `issuer-not-normal-form` and `issuer-webvh-not-normal-form`, a did:web and a did:webvh issuer spelled with an upper-case host; `issuer-percent-encoded`, the did:web issuer spelled `did:web:%6byb.example`, its host in lower case but its `k` percent-encoded, which normal form writes as it is; and `issuer-webvh-no-location`, a did:webvh issuer with no location after its SCID, which its requirement names spelled the same way and whose DID document the vector serves, listing the key that signed the credential: it has no normal form, so it is the same DID as none, and is `untrusted_issuer`, where a verifier that resolved it would find it verified.
The reference refuses the last four before it would resolve the issuer.
Rule 5 has one hundred and twenty.
It has `forged`, a credential naming a did:web issuer the requirement names and whose DID document the vector does not serve, signed under another party's key (`key_not_authorized`); `altered`, changed after signing (`invalid_proof`); `forged-expired`, the same forged credential with its window ended, which a verifier refuses for its proof and never as `attestation_expired`; `proof-no-purpose`, a credential from that issuer whose proof is made for no purpose, and `proof-other-purpose`, a proof its issuer made for `authentication` (`key_not_authorized`); `proof-null`, a credential from that issuer whose `proof` is `null`, which states a proof that is none (`invalid_proof`); `jwt-alg-not-eddsa`, a JWT whose header states the `alg` `ES256` over the Ed25519 signature an `EdDSA` JWT of the same key would carry (`invalid_proof`); `jwt-alg-before-resolution` and `jwt-kid-before-resolution`, a JWT from a did:web issuer whose DID document the vector does not serve, with the `alg` `ES256` (`invalid_proof`) and with a `kid` of another DID (`key_not_authorized`); `jwt-kid-bare-fragment-before-resolution`, `jwt-kid-query-before-resolution`, `jwt-kid-hash-alone-before-resolution` and `jwt-kid-host-case-before-resolution`, a JWT from the same issuer whose `kid` is `key-1`, a fragment with no `#`, the issuer's DID then `?versionId=1#key-1`, `#` with no fragment after it, and the issuer's DID with its host in upper case (`key_not_authorized`); `jwt-kid-empty-fragment-before-resolution`, `jwt-kid-fragment-space-before-resolution` and `jwt-kid-fragment-second-hash-before-resolution`, one whose `kid` is the issuer's DID then `#`, `#key 1`, and the issuer's DID then `#key-1#2`, none a fragment as RFC 3986 §3.5 writes one (`key_not_authorized`); `jwt-crit-b64-before-resolution` and `jwt-b64-before-resolution`, one whose header states `crit` `["b64"]` and `b64` `false`, and `b64` `false` with no `crit` (`invalid_proof`); `jwt-signature-short-before-resolution` and `jwt-signature-empty-before-resolution`, one whose signature is the first 32 bytes of its Ed25519 signature and one whose signature is empty, neither the 64 bytes of an Ed25519 signature (`invalid_proof`); and, from the same issuer, a credential as an object whose proof fails one of the checks rule 5 makes before resolving: `proof-cryptosuite-before-resolution`, the cryptosuite `ecdsa-rdfc-2019` (`invalid_proof`), `proof-purpose-before-resolution`, made for `authentication` (`key_not_authorized`), `proof-key-of-other-did-before-resolution`, a `verificationMethod` of another DID (`key_not_authorized`), `proof-value-before-resolution`, a `proofValue` that writes the signature as base64url multibase (`invalid_proof`), `proof-previous-proof-before-resolution`, a proof that states `previousProof` (`invalid_proof`), `proof-purpose-and-value-before-resolution`, a proof made for `authentication` whose `proofValue` is base64url multibase, which takes `key_not_authorized`, the code of rule 5(b), since the checks are made in order and (b) comes before (d), `proof-previous-and-purpose-before-resolution`, a proof that states `previousProof` and is made for `authentication`, which takes `invalid_proof`, the code of (a), `proof-key-query-before-resolution`, a `verificationMethod` that is the issuer's DID then `?versionId=1#key-1`, `proof-key-no-fragment-before-resolution`, one that is the issuer's DID alone, and `proof-key-empty-fragment-before-resolution`, `proof-key-fragment-space-before-resolution` and `proof-key-fragment-second-hash-before-resolution`, one that is the issuer's DID then `#`, `#key 1` and `#key-1#2` (`key_not_authorized`).
Each of `forged`, `forged-expired`, `proof-no-purpose`, `proof-null` and those twenty-five is refused with the code of a check it fails, never with the code of a resolution that failed, which the same credential, well formed, takes (`did_unavailable`), as the test file checks; the reference refuses each before it would resolve the issuer.
Rule 5 also has `jwt-alg-ed25519`, a JWT under the `alg` `Ed25519`, the name RFC 9864 registers for the same signature, which verifies; `proof-created-date-only`, a proof whose `created` is `2026-01-01`, on a credential from the did:web issuer no vector serves, refused before that issuer would be resolved, and `proof-created-no-offset`, one whose `created` is `2026-01-01T00:00:00` (`invalid_proof`); `proof-created-before-resolution`, the same `created` as `proof-created-no-offset` on a credential from the did:web issuer no vector serves, refused before that issuer would be resolved (`invalid_proof`); `proof-created-offset`, one whose `created` is `2026-01-01T09:00:00+09:00`, which verifies; `proof-created-lower-case`, one whose `created` is `2026-01-01t00:00:00z`, its `T` and `Z` in lower case, which an `xsd:dateTimeStamp` never writes (`invalid_proof`); and `proof-context-unstated`, a credential whose proof its issuer made with the credential's `@context` in the configuration it signed and which is carried without stating it, the shape SPEC.md §6.10 lets a verifier accept on a delegation or a status list during 1.x and rule 5(m) never accepts on a credential a Card carries (`invalid_proof`).
From `did:web:attestations.example`, whose DID document the vector serves in `didDocuments`, rule 5 has `jwt-no-kid`, a JWT whose header states no `kid`, verified under the first key the document lists under `assertionMethod`, which it lists second among its verification methods, and `jwt-no-kid-second-key`, the same JWT signed under the second (`invalid_proof`); `jwt-kid-fragment-alone`, the JWT signed under the second key with the `kid` `#key-2`, a fragment alone, which names that key, so it verifies; `key-authentication-only`, a proof under a key the document lists under `authentication` alone (`key_not_authorized`); `key-p256` and `key-small-order`, a listed key that is a P-256 key and one that is the Ed25519 identity point, under which the signature R = identity, S = 0 meets the verification equation for every message (`did_invalid`); `key-small-order-non-canonical`, the identity point in its non-canonical encoding, y = p + 1, of small order too (`did_invalid`); `key-no-point`, 32 bytes that encode no point of the curve, which pass rule 5(l) and under which no signature verifies (`invalid_proof`); and `jwt-key-p256`, `jwt-key-small-order`, `jwt-key-small-order-non-canonical` and `jwt-key-no-point`, the same four keys named by a JWT's `kid`, each with the same code.
`issuer-not-listed` is a credential from an issuer the `didDocuments` do not list (`did_unavailable`, transient).
Rule 5(l) reads a method's key from the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58` it states, in that order: `key-multikey`, a Multikey `publicKeyMultibase`, and `key-base58` and `jwt-key-base58`, a `publicKeyBase58`, each verify; `key-multibase-no-header` and `jwt-key-multibase-no-header`, a `publicKeyMultibase` that is `z` and the 32 bytes of the key alone with no Multikey header, give no key (`did_invalid`); `key-jwk-null-first`, a method that states `publicKeyJwk` as `null` before a Multikey `publicKeyMultibase`, gives none either, since the `null` is stated and is the member read (`did_invalid`); and `key-first-member-read`, a method whose `publicKeyMultibase` is another party's key and whose `publicKeyBase58` is the key that signed, gives the other party's key (`invalid_proof`).
`key-x-spare-bit`, `key-x-padded`, `key-x-standard-alphabet` and `key-x-space`, a `publicKeyJwk` whose `x` is the key's bytes with a bit set past the last byte, with its `=` padding, with the standard alphabet's `+` and `/` for `-` and `_`, and with a space inside it, and `jwt-key-x-spare-bit`, `jwt-key-x-padded`, `jwt-key-x-standard-alphabet` and `jwt-key-x-space`, the same keys named by a JWT's `kid`, each give no key (`did_invalid`), since rule 5(l) reads an `x` only as RFC 7515 §2 writes the key; `key-jwk-key-ops` and `jwt-key-jwk-key-ops`, a `publicKeyJwk` that also states `key_ops` `["sign"]`, which rule 5(l) does not read, each verify.
`status-list-signer-key-small-order`, `status-list-signer-multibase-no-header`, `status-list-signer-x-spare-bit`, `status-list-signer-x-padded`, `status-list-signer-x-standard-alphabet` and `status-list-signer-x-space` each carry a revocation entry at a clear bit of the issuer's own list, signed under a key its DID document states as the identity point or in one of those forms that give no key, and are each `did_invalid`, since a list's key is read as rule 5(l) reads a credential's; `status-list-signer-base58`, the list signed under a key stated as a `publicKeyBase58`, verifies.
`issuer-document-other-id` and `jwt-issuer-document-other-id`, a DID document whose `id` is `did:web:other.example`; `issuer-document-method-no-type`, one whose method `key-1` states no `type`; `issuer-document-controller-array`, one whose `key-1` states its `controller` as a list of the issuer's DID; `issuer-document-other-method-no-type` and `jwt-issuer-document-other-method-no-type`, one that also lists a method `key-2` with no `type`, which the proof does not name; `issuer-document-methods-not-a-list`, one whose `verificationMethod` is the method `key-1` itself and not a list; `issuer-document-assertion-method-string` and `jwt-no-kid-issuer-document-assertion-method-string`, one whose `assertionMethod` is the id of `key-1` as a string, the second a JWT whose header states no `kid`, so a verifier that read the string's characters as a list would find no first key; `issuer-document-assertion-method-one-object`, one that lists no `verificationMethod` and embeds `key-1` under `assertionMethod` as one object, not a list of it; and `issuer-document-key-agreement-not-a-list`, one whose `keyAgreement`, which the proof does not name, is a string, are each `did_invalid`, a document that is not one of the issuer's DID (Appendix D.6), whichever method the proof names and whichever resolver read it.
`issuer-did-key-p256`, `jwt-issuer-did-key-p256`, `issuer-did-key-x25519`, `issuer-did-key-ed25519-short`, `issuer-did-key-ed25519-long`, `issuer-did-key-not-base58`, `jwt-issuer-did-key-not-base58` and `issuer-did-key-not-base58btc` each name as their issuer, which their requirement names, a did:key that does not decode to an Ed25519 public key: a P-256 key, an X25519 key, the Ed25519 header with 31 bytes and with 33, a character base58btc does not use, and the multibase base64url (`u`) of an Ed25519 key; Appendix D.6 makes each `did_invalid` from the DID alone, before any resolver is asked, so none is ever `did_unavailable`.
`key-controller-other-did` and `jwt-key-controller-other-did`, a method `key-1` whose `controller` is `did:web:other.example`; `key-duplicate-id`, a document that lists `key-1` twice; `key-embedded-and-listed`, one that lists `key-1` and embeds it under `assertionMethod` too; `key-embedded-no-type`, one that embeds `key-1` under `assertionMethod` with no `type` and lists no `verificationMethod`; `key-other-relationship-embeds`, one that embeds `key-1` under `authentication` alone and lists `#key-1` under `assertionMethod` by reference; and `issuer-document-assertion-method-empty` and `jwt-no-kid-issuer-document-assertion-method-empty`, one whose `assertionMethod` is an empty list, which CID does not allow and which Appendix D.6 reads as a list that names no key, the second a JWT whose header states no `kid`, are each `key_not_authorized`, since rule 5(k) finds in none a conforming method of the issuer's that `assertionMethod` names.
`jwt-duplicate-kid-last-read`, a JWT whose header names `kid` twice, the issuer's key first and a key of `did:web:evil.example` last, is `key_not_authorized`, since a member named twice is read as the last; `jwt-duplicate-kid-escaped`, a header that names a key of `did:web:evil.example` as its `kid` first and the issuer's key last under the name written `k\u0069d`, verifies, since that name is `kid` once read; and `jwt-duplicate-issuer-last-read`, a payload that names `issuer` twice, the issuer first and `did:web:evil.example` last, is `untrusted_issuer`.
Rule 5 also has proof sets, a `proof` stated as an array of objects, of which rule 5(a) reads each `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite and no other: `proof-set-of-one` and `proof-set-two`, a set of one of the issuer's proofs and a set of two, which verify; `proof-set-other-suite`, a set whose first proof is of the cryptosuite `ecdsa-rdfc-2019`, under a key of another DID, made for `authentication`, its `created` not a date, its `expires` passed, its `@context` another and its `proofValue` no signature, then the issuer's proof, which verifies, since no rule reads a proof of a suite this version does not define, so an issuer may add one, such as a post-quantum suite's; `proof-set-only-other-suite`, `proof-set-empty` and `proof-set-member-not-object`, a set with no `eddsa-jcs-2022` proof, an empty one and one with a member that is not an object, each `invalid_proof` before the issuer would be resolved; `proof-set-before-resolution`, a set whose second proof's `created` is not a date, `invalid_proof` before resolution, since the checks that need no DID document are made for every proof read before the issuer is resolved; `proof-set-first-check-decides` and `proof-set-first-check-decides-reversed`, a proof whose `proofValue` is no 64-byte signature and one made for `authentication`, in each order, and `proof-set-key-before-signature` and `proof-set-key-before-signature-reversed`, a proof whose signature does not verify and one under a key the document does not list, in each order, each `key_not_authorized`, since the check rule 5 names first decides whatever the order of the set; `proof-set-one-fails`, a set whose second proof's signature does not verify (`invalid_proof`), since every proof read must verify; `proof-set-context-appended`, a set whose second proof states only the base context as its `@context` (`attestation_malformed`, rule 1(j)); and `proof-set-expires`, a set whose second proof's `expires` has passed (`attestation_expired`, rule 6).
Rule 6 has eleven: `expired-v2` and `not-yet-valid-v2`, a credential expired and one not yet valid by VC Data Model 2.0's `validUntil` and `validFrom`, and `expired-v1` and `not-yet-valid-v1`, by 1.1's `expirationDate` and `issuanceDate`, each bound four weeks or more from the clock; `expired-past-tolerance` and `not-yet-valid-past-tolerance`, a `validUntil` 601 seconds before the clock and a `validFrom` 601 seconds after it; `expired-past-tolerance-fraction` and `not-yet-valid-past-tolerance-fraction`, a `validUntil` 600 seconds and half a millisecond before the clock and a `validFrom` as far after it, which a verifier that holds the most tolerance and instants to the millisecond reads, the end down and the start up, a millisecond past the tolerance; `jwt-exp-passed`, a 1.1 credential as a VC-JWT whose `exp` has passed and whose `vc` claim states no `expirationDate`; `proof-expired`, a credential inside its window whose proof's `expires` has passed; and `window-ends-before-start`, a `validFrom` after the clock and a `validUntil` before it, which is `attestation_expired`, never `attestation_not_yet_valid`.
Rule 6 lets a verifier hold each bound with a clock tolerance of no more than 600 seconds, so every conformant verifier refuses a bound 601 seconds past, whatever tolerance it holds.
The tolerance itself is not pinned: any from 0 to 600 seconds is conformant, the reference's 120 among them, so a bound 119 or 121 seconds past is decided by the tolerance each verifier chose, and a vector there would hold every verifier to the reference's choice.
No other credential or list in the file states a bound within 600 seconds of the clock.
Rule 7 has forty-nine: `revoked` and `suspended`, a bit set in the issuer's revocation and suspension lists; `revoked-then-suspended` and `suspended-then-revoked`, a revocation and a suspension entry with both bits set, in each order, whose verdict is the first set bit in the order the credential states them; `status-unreadable-then-revoked` and `status-revoked-then-unreadable`, a revocation entry at a list the vector does not serve and one whose bit is set, in each order, each `attestation_revoked`, since the first set bit is the verdict though an entry before it could not be read; `status-unreadable-then-clear`, the entry at the list not served before one whose bit is clear, which is the transient `status_unavailable`, since a credential holds only when every entry was read with its bit clear; `status-unreadable-codes-in-order`, an entry at a list secured as a compact JWT before one at a list the vector does not serve, which takes the code of the first entry that could not be read, `status_signer_untrusted`, not the transient `status_unavailable` of the second; `status-unreadable-codes-in-order-reversed`, the same entries in the other order, which takes the transient `status_unavailable` of the first, not the `status_signer_untrusted` of the second; `status-index-past-end`, an entry whose index is the first past the end of its list, which names no bit, and no later read of the list changes that (`attestation_malformed`); `status-index-not-digits-unserved`, `status-url-relative` and `status-id-is-list-url`, an entry whose `statusListIndex` is `x` at a list the vector does not serve, one whose `statusListCredential` is a relative URL and one whose `id` is the URL of its list, which no list could answer, so each is `attestation_malformed`, read before its list and never the transient code of a list that could not be read; `status-size-two-revoked` and `status-size-two-clear`, an entry whose `statusSize` is 2 at an index whose bit is set and at one whose bit is clear, each `attestation_malformed` before its list is read, since a list of one-bit entries holds no bit it names; `status-index-not-digits-then-clear`, the first of them before an entry whose bit is clear, which takes its `attestation_malformed`; `status-index-not-digits-no-checker`, an entry whose `statusListIndex` is `x` on a vector that gives no `statusLists`, so the verifier has no checker for it, which is `configuration_error`, since whether there is a checker for an entry is decided before whether the checker can read it; `status-url-leading-space`, `status-url-not-ascii` and `status-url-bad-percent`, an entry whose `statusListCredential` is a served list's URL after a space, a URL whose path holds `ä`, and one whose `%` opens no two hexadecimal digits, none of them a URI (RFC 3986), so each is `attestation_malformed` before any list is read; `status-index-too-large-unserved`, an entry whose `statusListIndex` is 2^53 at a list the vector does not serve, past the largest index an entry may state, so `attestation_malformed` before its list is read, and `status-index-largest-unserved`, one at 2^53 - 1, which is read, and whose list cannot be (`status_unavailable`); `status-url-port-past-range`, one whose port is 99999, which RFC 3986 §3.2.3 lets a URI write as any digits, so the entry is read, and the list it names cannot be (`status_unavailable`); `status-unreadable-then-malformed`, an entry at a list the vector does not serve before one whose `statusListIndex` is `x`, and `status-malformed-then-revoked`, an entry whose `statusListIndex` is `x` before one whose bit is set, each `attestation_malformed`, since whether the checker can read each entry is decided before any list is read, so neither the transient code of the first nor the set bit of the second is reached; `status-unreadable-then-index-too-large`, `status-index-too-large-then-revoked` and `status-index-too-large-then-other-type`, an entry whose `statusListIndex` is 2^53 after one at a list the vector does not serve, before one whose bit is set, and before one whose `type` is `StatusList2021Entry`, each `attestation_malformed`, since the bound is part of whether the checker can read an entry, which is decided before any list is read and, for each entry, after whether there is a checker for it; `status-unreadable-then-size-two`, an entry whose `statusSize` is 2 after one at a list the vector does not serve, `attestation_malformed` for the same reason, where a verifier that held the size only once it read a list would give the transient code of the first; `status-index-leading-zeros`, an index written after three zeros, which names the bit of its value, set (`attestation_revoked`); `status-example-1`, the two entries of Bitstring Status List v1.0 Example 1, at its indices, both bits clear; `status-refresh` and `status-message`, an entry of each purpose at a list the vector does not serve, which a verifier does not read; and `suspension-no-checker`, a suspension entry on a vector that gives no `statusLists`, so the verifier has no checker to read it (`configuration_error`); `status-other-type` and `status-other-purpose`, an entry whose `type` is `StatusList2021Entry` and a `BitstringStatusListEntry` of the purpose `expiry`, which Bitstring Status List v1.0 §2.1 lets an issuer name, each at an index whose bit is clear, for which this version defines no reading, so the verifier has no checker and refuses it as `configuration_error` before any list is read; `status-type-array-clear` and `status-type-array-revoked`, an entry whose `type` is `["ExtraStatusEntry", "BitstringStatusListEntry"]`, read as a `BitstringStatusListEntry` because its `type` lists one, its bit clear and set (`attestation_revoked`); `status-other-type-array`, an entry whose `type` is `["StatusList2021Entry", "ExtraStatusEntry"]` (`configuration_error`); `status-other-type-refresh` and `status-other-type-no-purpose`, an entry whose `type` is `StatusList2021Entry` of the purpose `refresh`, and one of that type that states no purpose, neither left unread for its purpose, since what a purpose means is for the entry's type to define (`configuration_error`); `status-revoked-then-other-type`, an entry whose bit is set before an entry of another type, which takes `configuration_error`, since whether the verifier has a checker for each entry is decided before any list is read; `status-list-other-issuer` and `status-list-forged`, a revocation entry at a clear bit of a list that another party issued and signed, and of a list that names the credential's issuer but is signed under another party's key, neither of which may answer for the credential, the first since its issuer is not the keeper of its URL, the credential's issuer, and the second since its proof does not verify under a key of the issuer it names (`status_signer_untrusted`, SPEC-ENTITY-CARD.md Appendix D.6); `status-list-jwt`, a revocation entry at a clear bit of a list the credential's issuer keeps and secured as a compact JWT, signed under its own key, which a verifier reads only as a credential as an object with its proof embedded, so it is `status_signer_untrusted` too, which asking again will not change, and never the transient `status_unavailable`; `status-list-jwt-whitespace` and `status-list-jwt-json-string`, the same list served with JSON whitespace around it and as the JSON string whose value it is, each still a compact JWT (`status_signer_untrusted`), and `status-list-jwt-no-break-space`, the same list served after U+00A0, which is no JSON whitespace, so neither a compact JWT nor JSON (`status_unavailable`); and `status-list-http`, a revocation entry at a clear bit of a list its issuer signed and the vector serves at an `http` URL the verifier's configuration does not bind, which SPEC.md §6.6 forbids it to read, so it refuses the URL for its scheme before any request (`host_refused`).
Seven hold a capability credential to §9.2, which holds it to the rules of §4.1.2: `capability-credential-context` verifies; `capability-credential-no-context`, signed without the capability context, does not, though its Card is accepted with the capability self-declared; `capability-credential-context-appended`, signed without it and with it appended after signing, does not either, by rule 1; and neither do `capability-credential-untrusted-issuer`, from an issuer the verifier does not trust (§9.5), `capability-credential-other-entity`, about another Entity, `capability-credential-other-capability`, attesting `payments.refund` while listed for `payments.transfer`, and `capability-credential-expired`.
The verifier makes the only trust check of a capability credential, and the report carries no code for one, so the runner holds the last six only to the capability not being verified; the test file checks that each of the last four verifies once the one member it changes is put right.
Thirty-three hold **Deciding a requirement**: `required-none-could-meet` and `optional-none-could-meet`, a requirement the Card must meet, and one it need not, that none could meet, which is `attestation_required` and not the code of the attestation that could not meet it; `required-transient-first` and `optional-transient-first`, each with the candidates an expired credential and then one whose status cannot be read, which takes the transient `status_unavailable`; `required-status-unreadable-then-revoked`, one the Card must meet whose one candidate is revoked by its second status entry though its first could not be read, which takes `attestation_revoked`, never `status_unavailable`, and refuses the Card with it; `required-non-transient-first`, two the Card must meet, the first not met for the transient `did_unavailable` and the second `attestation_required`, which refuse the Card with `attestation_required`, the first code that is not transient; `optional-read-candidate-first`, one whose first candidate could not be read and whose second is expired, which takes `attestation_expired`; `optional-below-level` and `optional-below-level-expired`, a verified KYC credential below the requirement's level, and an expired one below it, which is no candidate, so the requirement is `attestation_required` and not `attestation_expired`; `not-asked-kind` and `not-asked-party`, an attestation of a kind no requirement names, and one about a party no requirement of its kind names, each reported not checked with no code; `for-caller`, `for-caller-host-case` and `not-for-caller`, a met requirement held with a caller's proof by the Card's own DID, which speaks for the caller, by that DID with its host in another case, which does too, and by another DID, which does not; `responsible-party-met`, `responsible-party-unbound`, `responsible-party-undecided` and `responsible-party-not-named`, the responsible party's credential, met while the Card binds the party, `attestation_subject_mismatch` and `attestation_required` once its accountability is refused, `status_unavailable` for both while the Card's revocation list cannot be read, and `attestation_required` where the Card names no responsible party; and the order in which a refused Card takes its code (§11.1 step 6): `card-code-requirement-before-transient-revocation`, a Card whose revocation list cannot be read under a required requirement it carries nothing to meet, which takes `attestation_required`, the first code that is not transient, though step 4 comes first, and `card-code-accountability-before-requirement`, a Card whose accountability is refused under the same requirement, which takes `claim_unverified`, since step 3 comes before each requirement and neither code is transient; and `card-code-unreadable-entry-before-requirement`, `card-code-entry-size-before-requirement` and `card-code-entry-index-too-large-before-requirement`, a Card whose own revocation entry names its list by the relative URL `/status/cards`, one whose entry states a `statusSize` of 2, and one whose entry states the index 2^53, under the same requirement, each `delegation_malformed`, since step 4 decides before its list is read that the checker cannot read the entry, and step 4 comes before each requirement.
Two of them carry, on a Card that must meet a KYB requirement of the Entity, one credential from the issuer it names about `did:web:someone-else.example`, no party of the Card.
In `required-unread-other-party` the credential breaks rule 1, so it could not be read to state its subject and is a candidate, and the requirement and the Card take its code, which the reference gives as `attestation_malformed`, and which may be `attestation_subject_mismatch` or `untrusted_issuer` too, since it is about no party of the Card.
In `required-read-other-party` it keeps rule 1 and breaks rule 2, so it was read to be about another party and is no candidate, and the requirement and the Card are `attestation_required`.
Three more serve the Card's own revocation list, signed under the key the Entity's DID document lists, while the accountability check binds the responsible party: in `responsible-party-card-revoked` the Card's bit is set, and in `responsible-party-card-index-past-end` its entry's index is past the end of the list, so its revocation check refused it, with `delegation_revoked` and `delegation_malformed`, which decides that the Card does not bind the party, and the credential about the party is `attestation_subject_mismatch`, the requirement `attestation_required` and the Card refused with the code of its revocation check, or, in the normative suite, with the requirement's; in `responsible-party-card-list-http` the entry names its list over http, which the verifier's own policy refuses as `host_refused`, a code that says it could not decide, so the credential, the requirement and the Card take `host_refused`, never `attestation_subject_mismatch`.
Two more hold the code of a credential about the `responsibleParty` when neither check of whether the Card binds it could decide, and one could not for want of configuration: `responsible-party-no-accountability-verifier`, whose vector gives no `accountability` while the Card's revocation list is not served, and `responsible-party-no-status-checker`, whose accountability check gets no answer while the vector gives no status lists.
In each, the credential, the requirement and the Card take `configuration_error`, the first of the two codes that is not transient, whichever check gave it.
Three more name the Card's own `id` as its responsible party: `responsible-party-is-id-bound`, a KYB credential about that DID, which meets the responsible party's requirement while the Card binds it; `responsible-party-is-id-kind`, a KYC credential about it, which is `attestation_subject_mismatch`, since the Entity is an agent, while the responsible party's requirement is `attestation_required`; and `responsible-party-is-id-unbound`, the binding refused, two KYB credentials about it, which both verify and meet the Entity's requirement, while the responsible party's is `attestation_required`.
Three hold **Not checked** for a kind this version does not define, each reported with `recognized` and `checked` false and no code, its Card accepted: `attestation-unknown-kind-alone`, an `ExampleMembershipCredential` and no requirement; `attestation-unknown-kind-beside-met`, the same beside a KYB credential that meets a requirement that also trusts the unknown kind's issuer; and `attestation-legacy-identity-verification`, the `IdentityVerification` kind of `identity/card/v1.2.0` with its deprecated `subject` and `issuer` labels, which meets no KYC requirement.
Each of their credentials is from a did:web issuer no vector serves, so a verifier that checked one, or resolved its issuer, would report a code.
Seventy-six state `didResolutions: 0` in the reference suite, the number of times the verifier may call the runner's `resolveDid` while it verifies the Card, which the runner counts itself: `unknown-kind-alone` and `legacy-identity-verification`, whose only credential is not checked; the twenty-two refused by rule 1 under a requirement that names a did:web issuer no vector serves; `provider-empty`, refused by rule 2; `issuer-not-normal-form`, `issuer-webvh-not-normal-form` and `issuer-percent-encoded`, issuers not in normal form, `issuer-webvh-no-location`, an issuer with none, and `jwt-duplicate-issuer-last-read`, whose `issuer` read is one its requirement does not name, refused by rule 4; `issuer-did-key-p256`, `jwt-issuer-did-key-p256`, `issuer-did-key-x25519`, `issuer-did-key-ed25519-short`, `issuer-did-key-ed25519-long`, `issuer-did-key-not-base58`, `jwt-issuer-did-key-not-base58` and `issuer-did-key-not-base58btc`, whose did:key issuer Appendix D.6 refuses from the DID alone, before any resolver is asked; and the proofs refused by a check rule 5 makes before it resolves the issuer, `forged`, `forged-expired`, `proof-no-purpose`, `proof-null`, `proof-created-date-only`, `jwt-duplicate-kid-last-read`, the proof sets `proof-set-only-other-suite`, `proof-set-empty`, `proof-set-member-not-object`, `proof-set-first-check-decides` and `proof-set-first-check-decides-reversed`, and the twenty-seven `-before-resolution` vectors of rule 5.
Each but `issuer-not-a-did`, `jwt-duplicate-kid-last-read`, `jwt-duplicate-issuer-last-read`, `issuer-webvh-no-location` and the eight did:key ones names a did:web or did:webvh issuer whose DID document or log no vector serves, so a verifier that resolved it first would report `did_unavailable`; `issuer-webvh-no-location` names one whose document the vector serves, so a verifier that resolved it would find the credential verified; a verifier that asked the runner's `resolveDid` for one of the did:key ones would count a resolution, and, finding no document, as the runner serves none for a did:key, report `did_unavailable`; `issuer-not-a-did` names a URL, which a verifier that did not hold it to rule 1 would refuse as `untrusted_issuer`, since its requirement names no URL; and `jwt-duplicate-kid-last-read` and `jwt-duplicate-issuer-last-read` name first `did:web:attestations.example`, whose DID document the vector serves, so a verifier that read the first of a member named twice would resolve it.
`proof-other-purpose`, `jwt-alg-not-eddsa`, `proof-created-no-offset` and `proof-created-lower-case`, whose issuer is a did:key that decodes to an Ed25519 key, state no number: such a did:key resolves from the DID itself and its resolution cannot fail, so a count there would hold a verifier to nothing, and `proof-purpose-before-resolution`, `jwt-alg-before-resolution` and `proof-created-before-resolution` hold the same checks from the did:web issuer.
No vector states another number, since how often a verifier that does resolve asks, once or again for a cached document, is not §4.1.2's to say.
The normative suite states no `didResolutions`, so a verifier that resolves an issuer before it makes the checks that need no DID document passes its vectors, and fails only the reference suite's.
No vector carries more than 16 attestation credentials of one kind, so a verifier that bounds how many it checks for one Card as a local resource limit, as the reference does at 16 (SPEC-ENTITY-CARD.md §12.12), reports each vector as one that checks every credential does.
Eleven are valid credentials that each meet their requirement.
Eight, `kyc-object-v2`, `kyc-object-v1`, `kyc-jwt-v2`, `kyc-jwt-v1`, `kyb-object-v2`, `kyb-object-v1`, `kyb-jwt-v2` and `kyb-jwt-v1`, are KYC and KYB credentials, as objects with an `eddsa-jcs-2022` proof and as JWTs, of VC Data Model 2.0 and 1.1, each 1.1 one as an object listing the data integrity context, `https://w3id.org/security/data-integrity/v2`, after the attestation context, as **Context** says it SHOULD and as `signCardCredential` writes it.
The ninth, `kyb-object-v1-no-data-integrity-context`, is a 1.1 credential as an object that lists no data integrity context, and verifies, since that SHOULD refuses nothing.
The tenth, `kyb-object-unsafe-integer`, is a credential whose subject holds a `headcount` of 2^53, the least integer that is not safe, signed over the RFC 8785 form that writes it digit for digit: RFC 8785 asks only that an issuer SHOULD avoid such an integer, so it verifies.
The eleventh, `kyb-object-unsafe-integer-in-context`, is a credential whose third `@context` entry is an embedded object holding a `revision` of 2^53, its proof stating the same `@context`, which verifies for the same reason, wherever the credential holds the integer.
Nineteen expect `fail`, `attestation-required-none-could-meet`, `attestation-required-transient-first`, `attestation-required-status-unreadable-then-revoked`, `attestation-required-non-transient-first`, `attestation-card-code-requirement-before-transient-revocation`, `attestation-card-code-accountability-before-requirement`, `attestation-card-code-unreadable-entry-before-requirement`, `attestation-card-code-entry-size-before-requirement`, `attestation-card-code-entry-index-too-large-before-requirement`, `attestation-required-unread-other-party`, `attestation-required-read-other-party`, `attestation-responsible-party-unbound`, `attestation-responsible-party-undecided`, `attestation-responsible-party-card-revoked`, `attestation-responsible-party-card-index-past-end`, `attestation-responsible-party-card-list-http`, `attestation-responsible-party-no-accountability-verifier`, `attestation-responsible-party-no-status-checker` and `attestation-responsible-party-is-id-unbound`, since their Card is refused, and the runner holds the refusal to the Card's `code` and to the rest of `expected`, as it holds every vector of the file.
`conformance/__tests__/card-attestation-vectors.test.ts` holds the reference to every vector of both suites, and the runner to failing every vector for an adapter that reports nothing of the Card, and a vector for an adapter that reports another code, another `recognized` or another `transient`, and, in the reference suite alone, another code a list allows or another number of DID resolutions, to passing every vector for an adapter that reports no `recognized`, and every vector that states one for an adapter that does not count them.
`deadline_exceeded` and `runtime_error`, the transient codes no other vector holds, are no vector's code: one needs a resolver or a checker that does not answer in time, and the other a check that throws.
`responsible-party-no-status-checker` has its accountability check get no answer, through `accountabilityUnanswered`, and holds only the code that leaves the credential, the requirement and the Card, `configuration_error`, never the check's own.
`src/card/__tests__/seam-deadlines.test.ts`, `src/card/__tests__/seam-verdicts.test.ts` and the case of `src/card/__tests__/credential-verifier.test.ts` that "refuses with the code of why the issuer DID document could not be read" hold them.
`host_refused`, which a Verifier reports when its own policy refuses a URL for its scheme, its host or a redirect before it makes the request (SPEC-ENTITY-CARD.md Appendix D.6), is data for a URL's scheme alone.
SPEC.md §6.6 forbids a verifier to read over http a list its own configuration does not bind, and no vector binds one, so the adapter's fetch refuses a URL whose scheme is not https before any request, as the reference's `SafeFetch` refuses it, and `status-list-http` holds that refusal.
Which hosts and redirects a verifier refuses is its own policy, and the adapter serves every DID document and status list of a vector through a resolver and a fetch of its own, so a vector that asked for `host_refused` for a host or a redirect would hold that wiring and not the verifier's policy, and the reference keeps its policy in the `SafeFetch` its host gives it, which the adapter replaces.
The case "a list on a host the reader refuses" of `src/card/__tests__/revocation-refusal-codes.test.ts`, a list at an `http` URL read through `createSafeFetch`, and the case of `src/card/__tests__/credential-verifier.test.ts` that "read why a resolution failed from the resolver given" hold it.
Every issuer is a did:key, resolved from the DID itself, `did:web:attestations.example`, whose DID document the vector serves in `didDocuments`, or a DID the vector does not serve, which a conformant verifier refuses, or never checks, before it would be resolved, or reports `did_unavailable`, but for the URL of `issuer-not-a-did`, which a conformant verifier refuses before it would resolve anything, and every status list is served from the vector, signed by the issuer that keeps it but for the two of `status-list-other-issuer` and `status-list-forged`, and with an embedded proof but for the compact JWT of `status-list-jwt` and `status-unreadable-codes-in-order` and the three `status-list-jwt-` vectors that serve it as other text, so no vector reads a network, the list `status-list-http` serves at an `http` URL included.
Ten vectors verify the Card of a human whose `id` is a did:key, and in four, `kyc-object-v2`, `kyc-object-v1`, `kyc-jwt-v2` and `kyc-jwt-v1`, its KYC credential verifies and meets the requirement: SPEC-ENTITY-CARD.md §5.1 asks a KYC-bearing Entity for a did:web or did:webvh DID, which binds the Entity in the DID it takes, so a Verifier neither refuses the Card nor leaves the credential uncounted for its DID method.
`entity-card-attestation.json` is generated deterministically, by `pnpm run conformance:generate:card-attestation`, which writes it and the reference suite's file of the same name and no other file; the other vector files change only their `version`.
The Python cross-language check (`attestation_proofs.py`) verifies the signature of every credential the file and the reference suite carry, its status lists included, under its issuer's key, a did:key from the DID and any other DID from the vector's `didDocuments`: each `eddsa-jcs-2022` proof of a credential as an object, over its RFC 8785 form with an integer beyond 2^53 - 1 written as RFC 8785 writes it, and each JWT under the `alg` `EdDSA` or `Ed25519`.
It fails on any credential that does not verify, but those made not to, which it names with why, and on any of those that does.
It computes RFC 8032's verification equation over the proof under the key of small order, and fails unless the equation holds, so only the refusal of a key of small order refuses that credential; the TypeScript test holds that proof's bytes alone, since whether a runtime's own Ed25519 verifies it differs between Node.js 22 and 24.

The second Python check (`attestation_codes.py`) derives, from SPEC-ENTITY-CARD.md and SPEC.md alone, what a verifier reports for each vector: each attestation's `recognized`, `checked`, `verified`, `code` and `transient`, each requirement's `met`, `forCaller`, `code` and `transient`, and the Card's outcome, `code` and verified capabilities.
It reads the text twice.
By default it derives, where a credential breaks more than one rule or a Card is refused for more than one reason, every code the rules allow, and holds each vector of the normative suite to it: a list must hold exactly the codes it derives, and a single code must be the only one it derives.
It also checks that each vector only the reference suite holds leaves a verifier more than one code somewhere, so the normative suite could not hold it.
With `--reference` it derives the one code the reference gives, by the first rule a credential breaks, and the Card's `didResolutions`, and holds each vector of the reference suite to them exactly.
It shares no code with the TypeScript reference or with the generator of the vectors, and fails on any field a vector expects otherwise, naming the vector, the field and both values.
Where the text leaves a choice to the verifier, such as the clock tolerance, the choice is a named constant, which `--tolerance` sets; where it stands in for a check the edge these vectors describe does not make, such as the hop proofs an accountability verifier checks, which the vectors' chains do not carry, the constant says so.
`verify.py` runs it both ways, and it runs alone:

```bash
python3 conformance/attestation_codes.py [--reference] [--tolerance SECONDS] [--vectors PATH] [--verbose]
```

The vectors hold each case one or two at a time, so a differential check holds the two readings to each other on Cards the vectors do not hold (`conformance/card-attestation-differential.ts`).
From a seed it draws three kinds of Card, one in three of each, from the vectors of both suites.
The first is a vector's Card and inputs with one to four attestations drawn from any vector, each served the DID documents and status lists of its own vector, under none to three requirements drawn from any vector.
The second is a KYB credential of the Entity, signed for the draw, that states one to three of the status entries the vectors' credentials state, in any order, each served its list.
The third is a KYB credential, signed for the draw as an object or a JWT, from an issuer DID and about a subject DID spelled in ways no vector holds together, on a Card whose `id` is drawn too, under a requirement that names the same spelling of the issuer or another: a did:key of the Ed25519, P-256, X25519 or secp256k1 multicodec header or of none, its key whole, a byte short or long, or empty, in base58btc, base64url or with a character base58btc does not use; and a did:web or did:webvh DID whose host, port and path segments are spelled in other cases and percent-encodings, malformed, empty or not UTF-8, or a did:webvh DID with no location; its issuer's DID document served, withheld, naming another DID, or listing another key.
The reference reports each Card as the runner serves it, and `attestation_codes.py --reference` must give the same report, field for field, as it does for the reference suite, and, where the reference resolved no DID, resolve none.
The runner's `resolveDid` says no why when it finds no document, so the check holds both readings to Appendix D.6's code for a resolver that says none.
A Card on which they differ is a place where the spec text and the reference read two ways, and the check names it and the vectors it was drawn from.
CI runs it on 2,000 Cards of seed 1, and its test on 600; another seed draws other Cards:

```bash
pnpm run conformance:differential [--seed N] [--count N] [--keep PATH]
```

Suite 1.19.0 adds four `card-proof` vectors, for 671 vectors total (SPEC-ENTITY-CARD.md §8.2, §8.4, §11.2).
Each is a proof of the golden proof's call with one thing wrong, and must fail.
`alg-key-mismatch` states `ES256`, in its claims and its JWS header, and names an Ed25519 key, under which its signature verifies, so only the type of the key refuses it.
`signature-white-space` is the golden proof with a line break in its signature segment, and `signature-padded` the golden proof with `==` after it.
`skew-past-limit` is the golden proof 601 seconds past its `expires`, for a verifier told to allow a clock skew of 3,600.
The second entry of the log of `did-webvh-resolution/prerotation-honoured`, and of `prerotation-broken`, now states its own `nextKeyHashes`, as did:webvh v1.0 requires of every entry while pre-rotation is active; in suite 1.18.0 it did not.
The other vector files change only their `version`.
The Python cross-language check holds every `card-proof` vector to its verdict, and an entry under pre-rotation to stating its own `nextKeyHashes`.

Suite 1.18.0 adds the 122 vectors of the workload identity profile, SPEC-WORKLOAD.md 1.0.0, 51 in `agent-deployment.json` and 71 in `workload-identity.json`, for 667 vectors total, and the reference suite holds four more (see [Workload Identity Profile Conformance](#workload-identity-profile-conformance)).
Each file is a category of its own, with an adapter method of its own, `verifyAgentDeployment` and `verifyWorkloadIdentity`, and both methods are optional, as the profile is.
An adapter written for suite 1.17.0 can omit these methods. The runner marks their categories skipped. If every other selected check passes, the result is `pass_with_skips`. If no check runs, the result is `no_checks_run`.
`AdapterResult` gains four optional members, `code`, `transient`, `deployment` and `identity`, and every vector of the two files states `expectedReport`, a `WorkloadExpectation`.
The two files and their overlays are generated deterministically by `pnpm run conformance:generate:workload`, which writes no other file; the other vector files change only their `version`.
The Python cross-language check reads every vector of both suites with `workload_codes.py`, but the eleven of an X.509-SVID.

Suite 1.14.0 adds three `card-proof` vectors, for 211 vectors total (SPEC-ENTITY-CARD.md §8.3).
Each holds a `tools/list` call as it travels, its `params` holding only the `_meta` that carries the proof.
`no-params` is a proof minted for the call with no params, over `{ method }`, and must pass: once `_meta` is removed nothing is left, so the covered request is the method alone.
`no-params-legacy-form` is a proof over `{ method, params: {} }`, the form a 1.x client may sign for a call given `params: {}`, as the reference does, and must pass for the 1.x line.
`legacy-form-with-params` holds that proof against a call whose `params` also hold a `cursor`, and must fail.
`card-proof.json` is generated deterministically, its earlier vectors unchanged; the other vector files change only their `version`.
The Python cross-language check recomputes the binding of all three.

Suite 1.13.0 adds thirty-seven vectors, for 208 vectors total.
Two are `delegation-chain` vectors, which must be refused: `subject-id-control-character`, a credential whose `credentialSubject.id` holds a line feed, and `issued-in-future`, a credential whose `issuanceDate` is a century ahead (SPEC.md §6.2).
Two are `signed-proof` vectors (SPEC.md §7.8): `delegation-chain-other-delegation`, a proof that names its chain held against another delegation of the same agent, which must fail, and `delegation-chain-refused-leaf-alone`, a refusal of a presented credential whose signature fails under ancestors that verify, which binds that credential alone and must pass held against it.
Nine are `entity-card` vectors that turn on a hop of the accountable agent's chain (SPEC.md §6.10).
`hop-expiration-date-past` and `hop-proof-expired` require refusing a hop past its `expirationDate`, or past its proof's `expires`, whatever its later `validUntil`.
`hop-issuance-date-future` requires refusing a hop before its `issuanceDate`, though it states no `validFrom`.
`hop-parent-digest`, `hop-parent-digest-reissued-root`, `root-states-parent-digest` and `hop-parent-digest-absent` sign the chain, and require accepting a leaf that states its root's `parentCredentialDigest`, refusing it under a root issued again under the same id, refusing a root that states one, and accepting a leaf that states none.
The root's `proofValue` is 89 characters of multibase base58btc, which SPEC.md §7.8 reads as base64 characters, so an implementation that decodes it as base58 digests other bytes and refuses `hop-parent-digest`.
`root-states-parent-digest-null` and `hop-parent-digest-null` sign a root, and a leaf, that state `parentCredentialDigest` as `null`, and require refusing both: a member stated as `null` is stated, so an implementation that reads `null` as no digest accepts them.
Sixteen are the `signed-proof/request-binding-*` vectors of `signed-proof-request-binding.json` (SPEC.md §7.8): a holder's request proof, the credential its call presented as `expected.presentedDelegation` (`null` for none), and `expected.requestBinding: "require"` where the verdict is that of a verifier that requires a proof to name the credential presented.
`named`, `named-vc-jwt`, `reserialized` and `none` must pass, and `named` is the proof the reference generator makes from the arguments its call sends, with no other input.
`other-delegation`, `reissued-under-same-id` and `other-form` hold that same proof beside another credential, and must fail: the statement is a digest of the credential in the form sent, so neither another delegation of the holder, nor one issued again under the same id, nor the VC-JWT of the delegation the proof names as an object, is the credential named.
`statement-not-lowercase` and `statement-not-a-string` are signed statements that are neither a credential digest nor `none`, `statement-altered` and `statement-stripped` rewrite the header after signing, `statement-duplicated` signs a header that holds the parameter twice with the presented credential first, and `payload-names-another` also signs the `delegationRef` of another credential; each must fail.
`none-beside-delegation`, `unnamed-beside-delegation` and `unnamed` must fail for a verifier that requires naming, which SPEC.md §7.8 says a verifier SHOULD and version 2.0.0 makes a MUST; no vector requires accepting a proof that names no credential.
Every other vector of the file has the same verdict whether or not the verifier requires naming.
Five are the `delegation-chain/parent-digest-*` vectors of `delegation-chain-parent-commitment.json` (SPEC.md §6.2): `committed` and `absent` must pass, and `reissued-parent`, `null` and `on-root` must fail, as their `entity-card` counterparts do for a hop of that profile.
Both files are signed with fixed test keys at a fixed time, so their generator writes the same bytes on every run.
Three are the `status-list/ttl-*` vectors of `status-list-validity.json` (SPEC.md §6.6), described above: `ttl-list` and `ttl-run-out-list` must pass, and `ttl-past-end-list` must fail.
`status-list-validity.json`, `delegation-chain.json` and `signed-proof.json` are each generated whole by one run, their earlier vectors signed again under that run's keys with the same cases and expected outcomes; `entity-card.json` is generated deterministically, its earlier vectors unchanged; `card-proof.json` is generated deterministically too, its proofs signed again, with the same cases and expected outcomes, because a card proof now states its delegation in its protected header (SPEC-ENTITY-CARD.md §8.4), `none` for these requests, and `card-proof/tampered-signature` now changes the first character of the signature, every bit of which is significant; the other vector files change only their `version`.
The Python cross-language check holds the two new `signed-proof` vectors as it holds the others, and reads each parent commitment of the six signed chains.

Suite 1.12.0 adds four `status-list-authority.json` vectors, for 171 vectors total (SPEC.md §6.6 and §6.7).
`legacy-encoding-2021` requires reading a StatusList2021 list whose `encodedList` is written in the base64 alphabet, padded and with no multibase prefix, as a 1.x reader must.
`index-past-minimum` requires reading entry 131,072 of a list of 262,144 entries, which is clear while bit 0 is set, and `index-past-end` requires refusing the same index on a list of 131,072 entries, past its end.
`short-list` requires reading a list of 16 entries, which a 1.x reader must not refuse for its length.
`status-list-authority.json` is generated whole by one run, its earlier vectors signed again under that run's keys with the same cases and expected outcomes; the other vector files change only their `version`.
The Python cross-language check reads an `encodedList` in exactly the forms SPEC.md §6.6 has a reader accept.

Suite 1.11.0 adds three `signed-proof` vectors, for 167 vectors total: proofs whose `requestHash` is over the 1.x legacy shape of a `tools/call` request that carries `_kyaos_delegation`, with the arguments as received or with the control arguments removed, which must pass, and over the legacy shape of a call to another tool, which must fail (SPEC.md §7.3).
`signed-proof.json` is generated whole by one run, its earlier vectors signed again under that run's keys with the same cases and expected outcomes; the other vector files change only their `version`.

Suite 1.10.0 adds four `status-list-validity.json` vectors, for 164 vectors total: a list whose `validFrom` states no time zone, a StatusList2021 list whose `expirationDate` states none, and a list whose `validUntil` is an HTTP date, each of which must be refused, and a list whose bounds are stated at offsets from UTC, one with nine digits of a second, which must be read.
A bound is an RFC 3339 date-time with its time zone (SPEC.md §6.6); one with no zone names no single instant, so a verifier that read it in its own zone would answer by where it runs.
Every bound is months or more from when the suite runs, so a vector decides alike with or without the clock tolerance SPEC.md §6.6 permits.
`status-list-validity.json` is generated whole by one run, its earlier vectors signed again under that run's keys with the same cases and expected outcomes; the other vector files change only their `version`.
The Python cross-language check reads a bound as RFC 3339 writes it, and refuses one with no zone.

Suite 1.9.0 adds ten `signed-proof` key-retrieval vectors, for 160 vectors total, in `signed-proof-key-relationship.json`.
Their input supplies `didDocuments` instead of `publicKeyJwk`; the adapter MUST resolve the signer's document and select its `assertionMethod` key before verifying the proof and its bound content.
`keyId` supplies the retrieval argument, normally `proof.meta.kid`; its absence tests first-entry selection without removing the signed proof's required `meta.kid`.
The cases cover referenced and embedded methods, authentication-only and unlisted keys, duplicate definitions, foreign controllers and documents, a foreign `kid`, and usable or unusable first entries.
The key-relationship generator writes this file and regenerates the delegation and status-list relationship files with fresh keys; their cases and expected outcomes are unchanged.
The Python cross-language check independently retrieves each key and verifies the proof.

Suite 1.8.0 adds one `entity-card` vector, `entity-card/revocation-unchecked`, for 150 vectors total.
In `agent-accountable` and `accountability-join-broken` the agent card no longer declares a `revocation` entry, with the same ids, cases and expected outcomes; the other vector files change only their `version`.

Suite 1.7.0 adds eight status-list vectors, for 149 vectors total, in a new file, `status-list-validity.json`: the validity-window vectors described above.
The other 141 vector objects of suite 1.6.0 are unchanged, and their files change only their `version`.

Suite 1.6.0 adds one `delegation-chain` vector, for 141 vectors total: `delegation-chain/scopeless-parent-widening`, a re-delegation that states a scope under a parent that states none, which must be refused, since a parent with no scopes grants none (SPEC.md §6.4).
`delegation-chain.json` is regenerated in one run, so its six earlier vectors are signed again with the same ids, cases and expected outcomes; the other 134 vector objects of suite 1.5.0 are unchanged.
`delegation-chain/tampered-signature` now changes the first character of the signature, where it changed the last, which in a 64-byte Ed25519 signature carries bits a decoder ignores.

Suite 1.5.0 adds 43 `signed-proof` vectors, for 140 vectors total: the `signed-proof/delegation-*` vectors described above.
`signed-proof.json` is regenerated in one run, so its nine earlier vectors are signed again with the same ids, cases and expected outcomes; the other 88 vector objects of suite 1.4.0 are unchanged.

Suite 1.4.0 adds 29 status-list vectors, for 97 vectors total: eight in `status-list.json` and 21 in a new file, `status-list-authority.json`.
`status-list.json` is regenerated in one run, so its three earlier vectors are signed again with the same ids, cases and expected outcomes; the other 65 vector objects of suite 1.3.0 are unchanged.
Nine of the 21 hold the keeper rule, over one credential, one list URL and a clear list that states its `id`, so only the list's signer and the configuration differ.
`pinned-root-list` requires reading the pinned root's list at the URL `trustedRootStatusList` says the root's own credential names, and `root-list-at-issuer-url` requires refusing the same list when the root's credential names another URL, since the URL is then the credential issuer's.
`configured-service-list` and `configured-origin-list` require reading the list of a service `statusListIssuers` binds the exact URL, or its `https:` origin, to.
`lookalike-origin-list` requires refusing it when the bound origin is only a prefix of the URL's host, an origin being matched on the bytes as written and continued only by `/`, `?` or `#`.
`unconfigured-service-list` and `service-list-at-unbound-url` require refusing it when `statusListIssuers` binds nothing, or another URL, to the service.
`issuer-list-at-bound-url` requires refusing the credential's own issuer's list at a URL bound to the service, and `configured-over-root-list` the pinned root's list at a URL that its credential names and the configuration binds to the service: the configuration decides first.
`owner-root-alias-no-id` requires reading a list that the credential's own issuer signed without an `id`, even when the verifier also pins that issuer as the root.
`pinned-root-own-no-id` requires reading it as well when the vector names the list's URL as the one that root's own credential names, and `pinned-root-no-id-for-delegate` requires refusing the same list for a delegate's credential whose entry names that URL, since the root is not that credential's issuer.
`owner-no-id-at-pinned-root-url` requires refusing such a list when the verifier pins another root whose credential names the list's URL, which that root then keeps.
`index-suffix`, `index-fraction`, `index-space` and `index-number` require refusing a signed entry whose `statusListIndex` is not a non-negative decimal string.
`index-leading-zeros` requires reading an index that opens with 4,300 zeros as the bit its value names.
`status-size-two-bits` requires refusing a signed entry that states a `statusSize` of 2: its value is set at bits 14 and 15 of its list and the bit at its index, 7, is clear, so an implementation that reads one bit at the index passes it.
`status-size-zero` requires refusing an entry whose `statusSize` is not an integer greater than zero, over a clear list.
`status-size-one` requires reading an entry that states a `statusSize` of 1, the size of an entry that states none, from the bit at its index.
Regenerating `status-list-authority.json` (see [Regenerating the vectors](#regenerating-the-vectors)) changes keys and bytes and still requires the version/manifest process below.

For these status-list vectors, `trustedRootIssuer` and `trustedRootStatusList` are already-authorized context for the supplied credential, not a chain or a root claim to authenticate: an implementation takes the second as the URL a root credential it has verified names.
The loader refuses a status-list vector whose `trustedRootIssuer` or `trustedRootStatusList` is present and not a non-empty string, or whose `statusListIssuers` is present and not an object that maps non-empty keys to arrays of strings starting with `https://` or `http://`, none of them under two keys, and `status_list.py` refuses the same inputs.
The category does not test chain admission, or how a verifier finds each hop's issuer and root.
Passing this category alone does not establish that an implementation authenticates chains.

The committed vector set is immutable at a given `suiteVersion`: the vector bytes may only change together with a `suiteVersion` bump.
`conformance/SUITE-MANIFEST.json` pins the current set (`suiteVersion`, `vectorSetHash`, `vectorCount`, per-file hashes) and is the anchor CI verifies against.
The hash recipe: SHA-256 each vector file's raw committed bytes, sort the `[filename, hex]` pairs by filename, canonicalize the array with RFC 8785 (JCS), SHA-256 that, prefix with `sha256:`.
CI enforces the invariant twice: a vitest guard (`conformance/__tests__/suite-immutability.test.ts`) and a dedicated step running `node conformance/suite-hash.mjs --check`.
To change vectors intentionally, bump `suiteVersion` (including the in-file `version` fields), and regenerate the manifest with `node conformance/suite-hash.mjs --json`.
`pinnedAt` names the release that ships the manifest: `npm run changie -- merge` sets it with the package version, and a test holds the two equal.
A new suite version may add vectors that an implementation of an earlier one fails: suite 1.5.0 adds the `signed-proof/delegation-chain-*` and `signed-proof/delegation-ref-*` vectors, which a verifier built against suite 1.4.0 or earlier fails until it implements L3.28, and the `signed-proof/delegation-proof-*` vectors, which a verifier that reads a JWS more loosely than SPEC.md §7.4 fails, so a result is always reported with the suite version it was run against.
Suite 1.6.0 adds `delegation-chain/scopeless-parent-widening`, which a verifier that reads a parent with no scopes as unrestricted fails.
Suite 1.7.0 adds the `status-list-validity.json` vectors, which a verifier that reads a status list outside the window it states fails.
Suite 1.8.0 adds `entity-card/revocation-unchecked`, which a verifier that passes a card whose `revocation` entry it does not check fails.
Suite 1.9.0 adds `signed-proof-key-relationship.json`, which a verifier that accepts a detached proof key outside the signer's own `assertionMethod` fails.
Suite 1.10.0 adds `status-list/zoneless-start-list`, `status-list/zoneless-end-list-2021` and `status-list/http-date-end-list`, which a verifier that reads a list's bounds with `Date.parse`, or another reader that takes a time with no zone, fails.
Suite 1.11.0 adds `signed-proof/legacy-request-shape` and `signed-proof/legacy-request-shape-without-control-args`, which a verifier that recomputes `requestHash` only over the covered request fails.
Suite 1.12.0 adds `status-list/legacy-encoding-2021`, which a verifier that reads an `encodedList` only in the form a publisher writes fails, `status-list/short-list`, which a verifier that refuses a list of fewer than 131,072 entries fails, `status-list/index-past-minimum`, which a verifier that bounds an index by 131,071, or wraps it, fails, and `status-list/index-past-end`, which a verifier that reads a bit past a list's end as clear fails.
Suite 1.13.0 adds `entity-card/hop-parent-digest`, which a verifier that decodes a `proofValue` as base58 before digesting it fails, and `entity-card/hop-parent-digest-reissued-root`, which a verifier that checks no `parentCredentialDigest` fails.
It also adds `signed-proof-request-binding.json`, which a verifier that does not hold a request proof to the delegation statement of its protected header fails, and `delegation-chain/parent-digest-reissued-parent`, which a verifier that checks no `parentCredentialDigest` in a §6.2 credential fails.
Suite 1.14.0 adds `card-proof/no-params`, which a verifier that hashes the empty `params` a call is left with once `_meta` is removed fails, and `card-proof/no-params-legacy-form`, which a verifier that accepts only the covered request fails.
Suite 1.15.0 adds `signed-proof-response-proof.json`, which a verifier that does not hold a response proof to the request proof its caller sent fails, and which a verifier that predates it fails too: it rejects the response proofs that name a request proof, and those that name no session.
Suite 1.16.0 adds `did-webvh-resolution.json`, which a verifier that resolves no did:webvh DID fails, and its `bad-scid`, `broken-hash-chain`, `bad-entry-proof`, `update-key-not-in-force` and `rollback` vectors, which a verifier that reads a did:webvh log's last entry without checking the log, or without remembering the versions it has seen, fails.
Suite 1.17.0 adds `entity-card-attestation.json`, which a verifier that reports an attestation's code, decides a requirement or refuses a Card otherwise than SPEC-ENTITY-CARD.md §4.1.2 says, or verifies a capability credential that lacks the capability context, fails, and which an adapter written for an earlier suite fails too, since it returns no `report` of the Card for the runner to hold to each vector's `expected`.
It also adds the reference suite of `conformance/reference/`, which is not normative, so a verifier that fails only its vectors still conforms.
Suite 1.18.0 adds `agent-deployment.json` and `workload-identity.json`, which a verifier of the workload identity profile fails where it believes a deployment credential, or accepts a workload's identity, otherwise than SPEC-WORKLOAD.md §3, §5.2 and §6 say, or refuses one with a code they do not give; an adapter that has neither `verifyAgentDeployment` nor `verifyWorkloadIdentity` skips them.
Suite 1.19.0 adds `card-proof/alg-key-mismatch`, which a verifier that does not hold the `alg` of a proof to the type of its key fails, `card-proof/signature-white-space` and `card-proof/signature-padded`, which a verifier that leaves the reading of a signature segment to a lenient decoder fails, and `card-proof/skew-past-limit`, which a verifier that takes any clock skew it is given fails.
Its `did-webvh-resolution/prerotation-honoured` passes a did:webvh resolver that refused the one of suite 1.18.0, whose second entry left out the `nextKeyHashes` that did:webvh v1.0 requires of it.
The SIGNED public suite manifest published by the Conformance Attestation Program is a separate artifact built on this committed one.

### Running the harness against YOUR implementation

The harness is decoupled from `@kya-os/mcp` through a single documented port,
`ConformanceAdapter` (`conformance/types.ts`). Implement its methods over your own
verifier and feed it the same vectors:

```ts
import { loadVectors } from "./conformance/loader.js";
import { runConformance, formatReport } from "./conformance/runner.js";
import type { ConformanceAdapter } from "./conformance/types.js";

const myAdapter: ConformanceAdapter = {
  name: "my-implementation",
  async verifySignedProof(input)      { /* return { outcome: "pass" | "fail" } */ },
  async verifyDelegationChain(input)  { /* a string leaf is a VC-JWT */ },
  async verifyStatusList(input)       { /* ... */ },
  async resolveDidKey(input)          { /* ... */ },
  async resolveDidWeb(input)          { /* ... */ },
  async resolveDidWebvh(input)        { /* did:webvh from its log, SPEC-ENTITY-CARD.md §5.5 */ },
  async verifyCardProof(input)        { /* org.kya-os/proof.v1 holder-of-key proof */ },
  async verifyEntityCard(input)       { /* parseCard + verifyCard; from suite 1.17.0, also its report of the Card */ },
  async verifyAuditIntegrity(input)   { /* JCS event digest + RFC 9162 proofs */ },
  async evaluateNegotiation(input)    { /* MCP extension negotiation */ },
  async verifyAgentDeployment(input)  { /* optional, suite 1.18.0: SPEC-WORKLOAD.md §5.2 and §6 */ },
  async verifyWorkloadIdentity(input) { /* optional, suite 1.18.0: SPEC-WORKLOAD.md §3 */ },
};

const report = await runConformance(myAdapter, loadVectors());
console.log(formatReport(report));
process.exitCode = report.allMatched ? 0 : 1; // use allSelectedPassed to require zero skips
```

**Adapter contract.** Every method takes a vector's `input` and returns
`{ outcome: "pass" | "fail", detail? }`, where `pass` means your implementation
ACCEPTED the artifact and `fail` means it REJECTED it. From suite 1.17.0,
`verifyEntityCard` also returns `report`, what your implementation reports of the
Card, on either outcome (see the `entity-card` section). From suite 1.18.0,
`verifyAgentDeployment` and `verifyWorkloadIdentity` return `code` and
`transient` on `fail`, and `deployment` or `identity` on `pass`; an adapter
leaves out a method its implementation has no role for, and the runner skips
that method's vectors, each with the reason. An adapter that states `roles`,
such as `["deployment-verifier"]`, has each category of a role it states run,
and a vector of such a category whose method is missing fails rather than being
skipped; so does one under a `roles` that is not a list of role names. Methods MUST be
**fail-closed**: any error, malformed input, or unmet security property maps to
`{ outcome: "fail" }` — never throw. The runner records a thrown error as a
harness failure, not a rejection. The reference adapter
(`conformance/reference-adapter.ts`) is the worked example wiring these methods to
the public `@kya-os/mcp` primitives.

### Audit Assurance Profile conformance

An AAP claim is broader than a single vector result. An implementation MUST pass
all lower profiles and MUST truthfully advertise only mechanics its configured
providers can supply:

| Profile | Required executable evidence |
|---------|------------------------------|
| AAP-0 | No auditability claim. |
| AAP-1 Recorded | Strict event schemas and typed lifecycle capture for the declared instrumentation surface. |
| AAP-2 Chained | AAP-1 plus durable non-best-effort delivery and the journal provider contract, including atomic stale-head rejection, global idempotency, and ordered snapshot reads. |
| AAP-3 Transparent | AAP-2 plus durable source reconciliation, checkpoint signing, RFC 9162 inclusion/consistency vectors, epoch continuity, and historical verification. |
| AAP-4 Observed | AAP-3 plus the observer provider contract, independent administration, checkpoint view comparison/fork detection, and authenticated supporting-anchor verification where claimed. |

Reference adapter authors can run the framework-neutral suites exported by
`@kya-os/mcp/audit/testing`. Passing the in-memory reference suite demonstrates
the contract; it is not evidence that a production datastore, KMS, or observer
deployment satisfies its operational durability or independence claims.

---

## Entity Card Conformance

The Entity Card is a **distinct, newer layer** on top of the Level 1–3 ladder above:
a typed, DID-anchored card plus a stateless, sender-constrained per-request proof.
It is orthogonal to the legacy session-bound proof — the two coexist, each under
its OWN distinct `_meta` key (`_meta["org.kya-os/response-proof"]` for the legacy
session-bound proof, historically `org.kya-os/proof`; `_meta["org.kya-os/request-proof"]`
for the stateless card proof, whose object carries `prf: "org.kya-os/proof.v1"`),
and each verifier reads its own key and ignores the other. Its
conformance vectors live in the SAME harness under two categories, wired to the two
adapter methods `verifyCardProof` and `verifyEntityCard`.

### `card-proof` — the `org.kya-os/proof.v1` holder-of-key proof

`vectors/card-proof.json` carries fully-formed, pre-signed proofs. Each vector's
`input` is self-contained: the proof object, the `request` it binds, the DID-keyed
`jwks` the signing key resolves from, the verifier's `expectedAudience`, and a
pinned `nowMs`/`skewSeconds` window. A conformant `verifyCardProof` MUST recompute
**every** binding and fail closed on the first that does not hold:

| Vector | Expected | Property under test |
|--------|----------|---------------------|
| `card-proof/valid` | pass | signature + `requestHash` + `audience` + nonce + window + `kid`⇄`did` all hold |
| `card-proof/tampered-body` | fail | `requestHash` no longer recomputes to the signed value |
| `card-proof/tampered-signature` | fail | mutated detached-JWS signature fails EdDSA verification |
| `card-proof/wrong-audience` | fail | `audience` ≠ the verifier (anti-relay / confused-deputy) |
| `card-proof/expired` | fail | evaluated outside `created`/`expires` (±skew) — replay guard |
| `card-proof/kid-did-forgery` | fail | `kid.split('#')[0] !== did` — the forgeable-principal gap |
| `card-proof/alg-key-mismatch` | fail | `alg` is `ES256` and the key it names an Ed25519 key, whose signature verifies |
| `card-proof/signature-white-space` | fail | a line break in the signature segment, which some decoders pass over |
| `card-proof/signature-padded` | fail | `==` after the signature segment, which some decoders take |
| `card-proof/skew-past-limit` | fail | 601 seconds past `expires`, for a verifier told to allow a skew of 3,600; one that refuses the setting and one that stops at 600 both fail the proof |

From suite 1.13.0 each proof's detached JWS states, in its protected header, the delegation its request carries (SPEC-ENTITY-CARD.md §8.4): `none`, since these requests carry no chain.
The header is part of the signing input, so a verifier checks the signature over the header as the vector gives it, and one that does not know the parameter ignores it.

### `entity-card` — the typed card (`parseCard` + `verifyCard`)

`vectors/entity-card.json` ships the golden `parseCard`-valid card for each
`entityType` (`mcp` \| `agent` \| `client` \| `verifier` \| `human`), the accountable
agent card (whose `responsibleParty === issuer(rootVC)` and leaf-invoker === proof
`did` recompute over an embedded multi-hop VC 2.0 + ZCAP-LD chain), and negatives:
a malformed card (unknown top-level property → the strict schema rejects), a
broken accountability JOIN (leaf-invoker ≠ the asserted proof `did`), and, from suite
1.8.0, `entity-card/revocation-unchecked`, the accountable agent card declaring a
`revocation` entry with no status list supplied to check it. A conformant
`verifyEntityCard` MUST reject a malformed card, MUST reject a card that declares
`revocation` when it has nothing to check that entry with (SPEC-ENTITY-CARD.md §10.3),
and MUST NOT trust the card's self-declared `conformanceLevel`: it recomputes it.
The accountable agent card of `agent-accountable` and `accountability-join-broken`
declares no `revocation` entry, so each holds the JOIN alone.
From suite 1.13.0, nine vectors hold that card to one hop of its chain (SPEC.md §6.10): the accountability edge MUST refuse a hop past any end it states, its `expirationDate` and its proof's `expires` as well as its `validUntil`, MUST refuse a hop before its `issuanceDate` as before its `validFrom`, MUST refuse a hop whose `parentCredentialDigest` is not the SPEC.md §7.8 digest of the hop before it, and MUST refuse a root that states one, `null` included in both.
The edge reads no hop proof and no status list: the golden chain carries placeholder proofs, and the reference adapter checks the chain's rules and each parent commitment, which need no key and no fetch.
From suite 1.17.0, `vectors/entity-card-attestation.json` holds the attestations of SPEC-ENTITY-CARD.md §4.1.2 and the capability credentials of §9.2, through seven optional members of the input.
`requireAttestations` gives the relying party's requirements, each `{ type, subject, issuers, minLevel?, required? }` as **Required kinds** states one; absent, no attestation is checked.
`trustedIssuers` stays the issuers trusted for capability credentials (§9.5), never for an attestation.
`statusLists` gives the status-list credentials the verifier reads, keyed by the URL each is served at, each signed by the issuer that keeps it but where a vector holds a list signed by another party to `status_signer_untrusted`; a URL it does not give answers 404, so its status cannot be read (`status_unavailable`).
A list given as a string, such as one secured as a compact JWT, is served as that text, and any other as its JSON.
Without `statusLists` the verifier has no status-list checker, so a credential or a Card that states an entry of the purpose `revocation` or `suspension` is `configuration_error`, as `entity-card/revocation-unchecked` requires.
`accountability`, as earlier suites give it, is the delegation chain the verifier's accountability check recomputes for a Card that names a `responsibleParty`; without it the verifier has no means to check that party, and refuses it as `configuration_error`.
`accountabilityUnanswered`, when `true`, has the verifier's accountability check get no answer, as when what it reads the Card's delegation chain from does not answer in time, so the check cannot decide for now and refuses the `responsibleParty` with a transient code, whatever `accountability` gives; the reference's accountability verifier then never answers, under a deadline of 50 milliseconds, and the check is `deadline_exceeded`.
`didDocuments` gives the DID documents the vector serves, keyed by DID; a did:key resolves from the DID itself, and any other DID it does not list resolves to nothing (`did_unavailable`).
The runner never hands `didDocuments` to the adapter: it hands it `resolveDid`, which answers a copy of the document the vector serves for a DID, or `null`, and counts each call, so the adapter's verifier resolves every DID but a did:key through it, a status list's signer included.
`nowMs` is the verifier's clock, in epoch milliseconds, which each credential's window and each list's are read against.
`callerProof` is the caller's `org.kya-os/proof.v1` proof, given as a `card-proof` vector's input gives one, and a met requirement speaks for the caller only when it verifies and its DID is the Card's `id`, a did:web DID's host compared in any case.
`expectedReport`, a member of the vector beside `expected` and not of its `input`, states what the verifier reports: `attestations`, one `{ recognized, checked, verified, code?, transient? }` for each attestation in the Card's order, `recognized` false for one of a kind this version does not define, which a report may leave out, since §4.1.2 lets a verifier report a kind it does not recognise as unrecognised and does not require it, and `checked` false for one no requirement asks for, neither of which has a code, and `transient`, with each code, whether that code says the verifier could not decide (`did_unavailable`, `status_unavailable`, `deadline_exceeded`, `runtime_error`, the transient codes §4.1.2 lists); `requiredAttestations`, one `{ met: true, forCaller }` or `{ met: false, code, transient }` for each requirement in its order; `verifiedCapabilities`, where a vector checks them; and `code` and `transient`, the code a refused Card carries and whether it is transient.
A `code` is a string, or, where a verifier may give any of several, a list of them in code-point order, beside which `transient` is absent where the codes listed differ in it.
Only the reference suite gives `didResolutions`, given only as `0`, where the reference refuses or skips every credential the Card carries before it would resolve the issuer, and `referenceReport`, the reference's report of a vector of the normative suite, in the same shape.
The runner reads a member a report gives as `null` as one it leaves out, so `code: null` is no code.
A vector whose `expectedReport` states no `code` expects `pass`, and one whose `expectedReport` states a `code` expects `fail`.
The adapter is given the vector's `input` alone, so the report a vector expects is never among what it reads, and the loader refuses an `entity-card` vector whose `input` states an `expected` member.
`verifyEntityCard` returns, on either outcome, `report`, what its implementation reports of the Card as an `EntityCardReport` (`conformance/types.ts`): `attestations`; `requiredAttestations`, when it was given requirements; `verifiedCapabilities`; and `code` and `transient`, when it refuses the Card; each entry in the shape `expectedReport` gives it.
The runner, not the adapter, compares the two: it passes a vector that states `expectedReport` only when the outcome is the vector's `expected` and `report` matches `expectedReport` in `attestations`, each attestation's `checked`, `verified` and `code` among them, a code a list gives matched by any code it lists, and its `recognized` where the report states it, and in `code`, an absent `code` meaning none, and in `requiredAttestations`, absent meaning the report lists none, since the vector gave the verifier none, and in each `transient` and `verifiedCapabilities`, each name in its place, where `expectedReport` gives them, a refused Card's included; and, where `expectedReport` gives `didResolutions`, it holds the adapter to the number of times it counted `resolveDid` called, which the adapter does not report; and, where the vector has a `referenceReport`, it holds `report` to that too.
An adapter that returns no `report` fails each such vector, as does one that accepts the Card with another code for one attestation, refuses it with another code, reports a kind it does not recognise as recognized, or says a code is transient that is not; one that reports no `recognized` passes each vector it otherwise matches.
An adapter wires its attestation and capability verifiers to a resolver that resolves a did:key from the DID itself, its status-list checkers to the vector's lists, each list held to its proof, its accountability check to the vector's `accountability`, or to no answer where `accountabilityUnanswered` is `true`, and its clock to `nowMs`, and returns what its verifier reports; the reference adapter's `verifyEntityCard` does so through `createAttestationVerifier`, `createCapabilityVerifier` and `createRevocationChecker`, and builds its `report` with `entityCardReportOf`.

### Card conformance ↔ the L1/L2/L3 ladder

The card's conformance level is **recomputed**, never trusted from the card. It maps
onto the same ladder:

- **L1** — the card parses (`parseCard`) and its DID + key are well-formed; capabilities
  are self-declared (bare strings). The CIMD on-ramp (`client_id` ⇄ `did:web`) sits here.
- **L2** — every declared capability is attested (a verified `CapabilityAttestation`),
  and, for a card carrying `responsibleParty`, the delegation/accountability edge verifies
  offline (`responsibleParty === issuer(rootVC)`).
- **L3** — L2 **plus** a valid live holder-of-key proof (a passing `card-proof` vector)
  bound to the request, fused with the token's RFC 9449 `cnf.jkt` (`L3`) or standalone
  (`L3-minus`), and a fresh (live) revocation status. Any missing/expired/revoked artifact
  demotes L3 → L2 → L1, fail-closed.

### Cross-language reference (`conformance/verify.py`)

`conformance/verify.py` is the **second-language complement** to the adapter contract:
a pure-Python-stdlib re-implementation that shares no code with the TypeScript
reference. It verifies the positive `org.kya-os/proof.v1` vector, holds every
`card-proof` vector to the verdict it expects by the steps of SPEC-ENTITY-CARD.md
§11.2 (`attestation_codes.py`), and independently
re-derives the audit event's RFC 8785 bytes, domain-separated digest, RFC 9162
root, inclusion path, and consistency path. Ed25519 uses the RFC 8032 reference
without `pip install`.
It also checks every positive and negative status-list vector via `status_list.py`, independently deriving signer authority, exact id/purpose binding, both credential and list signatures, bounded gzip decoding, and the indexed bit.
This reader is restricted to the vectors' Ed25519Signature2020/JCS, one-bit profile; it is not a general VC engine and does not authenticate a chain from `trustedRootIssuer`.
The raw-chain differential test, `conformance/__tests__/status-list-independent.test.ts`, compares 13,608 cases against that Python authority predicate, including root-pin mismatch, role collisions, mapping direction, malformed values and exact URL binding.
This finite partition complements the 56,700-case decision table; neither is an exhaustive proof.
That test, `status-list-configuration.test.ts`, `status-list-window-dates.test.ts`, and `crosslang-verifier.test.ts`, which runs this script in isolated mode (`-I`), use the first of `python3`, `python` and `py -3` that runs Python 3.9 or later.
CI runs this script and those tests on Python 3.9 and on the newest Python, so the floor stays tested.
Without one, they fail when the `CI` environment variable is set, and are skipped with the reason otherwise.
The published runtime gains no dependency.
It also runs the `signed-proof/delegation-*` vectors, and holds every `signed-proof` vector to the verdict it expects.
It holds each response proof as the TypeScript verifier holds it: to its form, its signer, its time and its signature, each segment of its JWS and the key's `x` read as SPEC.md §7.4 reads them, the signature checked over the payload rebuilt from `meta`, and a key of small order refused; then to the request and the response it binds.
It recomputes the delegation chain digest and the delegation reference of SPEC.md §7.8 from the credentials, and holds them and the proof's outcome against what the proof signs, for the positive vectors and for each negative one's intended reason.
It reads a `null` as the TypeScript verifier does: a chain or an outcome the verifier gives as `null` is none, and a claim the proof's `meta` gives as `null`, or out of the form `schemas/detached-proof.json` gives it, makes no proof.
It reads the parent commitment of each signed chain of the `entity-card/hop-parent-digest*` and `entity-card/root-states-parent-digest` vectors: the digest a hop states must be the SPEC.md §7.8 digest of the hop before it, and the root states none.
It reads the same commitment in the `delegation-chain/parent-digest-*` vectors, where a §6.2 credential states it in its `delegation` object.
It holds every `signed-proof/request-binding-*` vector to the verdict it expects, and each negative one to its intended reason (`request_binding.py`): the proof is held as a response proof is, its signer to the did:key of the key the vector gives, and then the statement of the protected header its signature covers, and the `delegationRef` it signs, to the credential presented.
It holds every `signed-proof/response-proof-*` vector to the verdict it expects, and each negative one to its intended reason (`request_proof.py`, `chain_binding.py`): the proof is held as any response proof is, and then the `requestProofDigest` it signs to the digest of the request proof the caller sent, of the session form or the Entity Card form; it also reproduces the digest of SPEC.md Appendix C.6.
It holds its reading of a signed form, and of a credential's id and reference, to the cases the TypeScript tests hold theirs to (`src/delegation/__tests__/chain-digest.test.ts`, `src/delegation/__tests__/delegation-ref.test.ts`): the values §7.8 gives no signed form are refused, and the others come to the same digests and references.
It reads every `did-webvh-resolution` vector with `webvh_log.py` (SPEC-ENTITY-CARD.md §5.5): it derives the SCID from the first entry, rebuilds each entry's hash from the one before it, verifies each entry's `eddsa-jcs-2022` proof under the update keys then in force and each pre-rotation commitment, which an entry under pre-rotation must make anew or end, holds the version times, the witness threshold and the deactivation, and reads the entry in force at the evidence's signing time or the last, holding each negative to the reason it was made for.
It does not compare the location each entry's `state.id` names with the first entry's, which the method's `portable` parameter governs, since no vector moves a DID, and it reads only the members the vectors use of a log's parameters.
Of the bounds SPEC.md §4.4.2 puts on the work of a resolution it holds only the 1,000 entries of a log: it takes any proof of a witness that verifies rather than choosing one of each, and it neither bounds the witness proof checks nor the signatures checked nor holds a deadline, so a log or witness file that only those bounds refuse resolves under it; no vector is one.
It resolves the did:webvh issuers of `delegation-chain-webvh.json` from their logs and checks each delegation's Ed25519 signature under the key its issuer's document lists, without the chain's other rules, in which those vectors do not differ.
It holds its reading of a response proof to the cases the TypeScript reference is held to under the same names (`conformance/__tests__/proof-path-cases.test.ts`): the verifier's clock, skew and key, the JWS as received, the request, the response and the chain it holds, and each claim signed again with the test key of RFC 8032 §7.1.
The cases sign the payload §7.4 lists, written out apart from the code that rebuilds it, with a signer first held to the public key and the signature RFC 8032 gives for that key.
`verify.py` is the driver: it reads the vector files, makes each check, and reports it under its name.
What it checks with is in the modules beside it in `conformance/`, one job to each, which its docstring lists: `ed25519.py`, `strict_json.py`, `base64url.py`, `digests.py`, `card_proof.py`, `audit_merkle.py`, `status_list.py` for the status-list vectors, `response_proof.py` for §7.3 and §7.4, and for §7.8 `signed_form.py`, `delegation_ref.py`, `chain_binding.py`, `request_binding.py`, `request_proof.py` and `delegation_cases.py`, which holds the cases above, with `proof_cases.py` holding those of a response proof, `webvh_log.py` for a did:webvh log, `attestation_proofs.py` and `attestation_codes.py` for the attestation vectors, and `workload_codes.py` for the vectors of the workload identity profile.

```bash
python3 conformance/verify.py       # npm run conformance:verify:crosslang
npm run conformance:generate:card   # deterministically regenerate the card vectors
npm run conformance:generate:request-binding   # deterministically regenerate the request-binding and parent-commitment vectors
npm run conformance:generate:response-proof   # deterministically regenerate the response proof vectors
npm run conformance:generate:webvh   # deterministically regenerate the did:webvh vectors
```

Expected output:

```
KYA-OS cross-language verifier (Python 3.x, stdlib-only)
  proof: org.kya-os/proof.v1  did: did:web:example.com:agents:acme-pay
  [PASS] requestHash JCS+SHA-256 recompute
  [PASS] requestHash of a call with no params, from the call as it travels
  [PASS] 1.x legacy requestHash over { method, params: {} } binds a call with no params
  [PASS] 1.x legacy requestHash does not bind a call whose params hold a member
  [PASS] detached EdDSA JWS over JCS(coveredClaims)
  [PASS] RFC 9421 httpSig over the signature base
  [PASS] RFC 7638 cnf.jkt thumbprint fusion
  [PASS] every card-proof vector has the verdict it expects
  [PASS] audit event JCS canonical bytes
  [PASS] full JCS value space (fractions, exponents, non-BMP keys)
  [PASS] domain-separated audit event digest
  [PASS] RFC 9162 audit Merkle root
  [PASS] RFC 9162 audit inclusion proof
  [PASS] RFC 9162 audit consistency proof
  [PASS] every audit-integrity vector has the verdict it expects
  [PASS] status-list/pinned-root-list
  [PASS] status-list/root-list-at-issuer-url
  ... one result for every status-list vector ...
  [PASS] delegation chain digest signed by an allowed call's proof
  [PASS] same digest for a copy of the chain that differs in nothing signed
  [PASS] delegation chain digest signed by a refusal's proof, held as a refusal
  [PASS] refusal's proof held against its chain with no outcome stated is no acceptance
  [PASS] re-issued hop under the same id changes the chain digest
  [PASS] chain digest stripped from meta no longer matches the signed payload
  [PASS] proof that only names a credential binds no chain
  [PASS] chain whose VC-JWT signature is not base64url has no digest to bind
  [PASS] proof that binds a chain and names another of its credentials
  [PASS] proof that names its chain is no binding for another delegation of the same agent
  [PASS] refusal of a presented credential that does not verify binds that credential alone
  [PASS] credential id too long to record is named by its SHA-256
  [PASS] credential nested 64 levels deep, as deep as one may be, is bound
  [PASS] credential nested 65 levels deep has no signed form, so no digest to bind
  [PASS] VC-JWT whose payload nests 64 levels deep is named by the id it shows
  [PASS] VC-JWT whose payload nests 65 levels deep shows no id, and is still digested
  [PASS] VC-JWT whose payload holds an integer of 4301 digits is read, and named by its id
  [PASS] VC-JWT whose payload holds the credential id twice is named by the last
  [PASS] credential holding 9007199254740993.5, an integer above 2^53 - 1 once read, has no signed form
  [PASS] credential id U+001F, the last C0 control character, is named by its SHA-256
  [PASS] credential id U+0020, the first character past the C0 controls, is named as it is
  [PASS] credential id that reads as a digest and has one more character is named as it is
  [PASS] credential id holding a bidi override or a zero-width space is named by its SHA-256
  [PASS] credential id holding a code point that renders as nothing by default is named by its SHA-256
  [PASS] credential id that is the word unknown is named by its SHA-256
  [PASS] credential object whose issuer signed a __proto__ member is digested with it
  [PASS] JWS segment with characters outside base64url, or in the base64 alphabet, is none
  [PASS] JWS segment holding white space, or padded, is none
  [PASS] JWS of four segments is no JWS
  [PASS] claim of meta altered after signing breaks the signature, whichever claim it is
  [PASS] proof held against another request than the one it binds
  [PASS] JWS header that names another algorithm than EdDSA makes no proof
  [PASS] JWS header that names another key than meta.kid makes no proof
  [PASS] kid that names a key of another DID than meta.did makes no proof
  [PASS] request with no params is bound by its method alone
  [PASS] every signed-proof vector has the verdict it expects
  [PASS] hop's parent digest is the 7.8 digest of a root whose 89-character proofValue is read as base64
  [PASS] hop under a root issued again under the same id states another root's digest
  [PASS] root that states a parent digest
  [PASS] hop that states no parent digest is held to none
  [PASS] root that states a parent digest as null states one
  [PASS] hop that states a parent digest as null states one that is not its parent's
  [PASS] base profile re-delegation's parent digest is the 7.8 digest of its parent
  [PASS] base profile re-delegation under a parent issued again under the same id states another parent's digest
  [PASS] base profile re-delegation that states no parent digest is held to none
  [PASS] base profile re-delegation that states a parent digest as null states one that is not its parent's
  [PASS] base profile delegation with no parent that states a parent digest
  [PASS] request proof that states the digest of the credential its call presents, an object or a VC-JWT
  [PASS] request proof beside a copy of the credential it names that differs in nothing signed
  [PASS] request proof beside another delegation of its holder, one issued again under the same id, or the same one in another form
  [PASS] request proof that states none, for a call that presents no delegation
  [PASS] request proof that names no credential is refused by a verifier that requires one, and bound by one that does not
  [PASS] statement that is neither a credential digest nor none is malformed
  [PASS] statement changed or removed after signing breaks the signature
  [PASS] of statements that share the parameter's name the last is read
  [PASS] request proof that also signs the delegationRef of another credential
  [PASS] every request-binding vector has the verdict it expects, and one that names no policy has it under both
  [PASS] response proof that names the request proof its call carried, held to it
  [PASS] response proof held to the request proof of another call with the same tool and arguments
  [PASS] response proof that names no request proof, held to one
  [PASS] response proof whose request proof digest was swapped after signing
  [PASS] response proof that names its request proof and the chain, allowed or refused
  [PASS] Entity Card response proof with no session names its request proof, and one that names neither is none
  [PASS] request proof sent detached, or with the spare bits of its signature set, has one digest
  [PASS] request proof padded, with white space, or a Card proof with a payload segment, has no signed form
  [PASS] SPEC.md Appendix C.6: the digest of the first request proof of Appendix C.5
  [PASS] every response proof vector has the verdict it expects
  [PASS] every detached proof key-relationship vector has the verdict it expects
  [PASS] verifier that ran out of stack reports a fault, which is no verdict
  [PASS] empty delegationRef in meta names no credential, as leaving it out does
  [PASS] outcome asked for as an empty string is asked for, and no proof states it
  [PASS] chain given as null is no chain, and asks no outcome of the proof
  [PASS] claim in meta given as null, or out of its form, makes no proof
  [PASS] claims in meta are held to the forms the proof schema gives them
  [PASS] signer of the proof cases gives the keys and signatures RFC 8032 gives
  [PASS] forgeries of the proof cases satisfy the verification equation under their keys
  [PASS] response proofs are held to what the TypeScript reference holds them to
  [PASS] NaN and Infinity are not JSON, in a vector file or in what a proof signs
  [PASS] of members that share a name the last is read, as SPEC.md 7.8 reads them
  [PASS] values that have no signed form are refused a digest
  [PASS] credential ids are read, and referred to, as 7.8 has them
  [PASS] did:webvh log held whole: SCID, hash chain, each proof under the update keys in force
  [PASS] did:webvh log whose first entry does not hash to the SCID the DID names
  [PASS] did:webvh entry that does not hash to its versionId, or whose proof does not verify
  [PASS] did:webvh entry signed by a key not in force, rotated out, or not committed to
  [PASS] did:webvh entry made no later than the one before it
  [PASS] did:webvh key rotated out verifies only evidence signed while it was in force
  [PASS] did:webvh log older than one seen, or rewritten at a version seen
  [PASS] did:webvh deactivation once seen is never rolled back
  [PASS] did:webvh log cut back is refused at a signing time too
  [PASS] did:webvh log of more than 1,000 entries is refused
  [PASS] did:webvh log with a blank line is refused
  [PASS] did:webvh witness threshold met, and witnesses a verifier requires
  [PASS] did:webvh DID deactivated verifies only evidence signed before
  [PASS] did:webvh DID never resolves through the did:web DID of its location
  [PASS] every did-webvh-resolution vector has the verdict it expects
  [PASS] delegation of a did:webvh issuer verified with the key its log lists now, and no other
  [PASS] card proof whose kid is a did:webvh DID URL, and not one of the did:web DID of its location
  [PASS] entity-card attestation credentials: every eddsa-jcs-2022 proof and JWT signature verifies, but those made not to
  [PASS] entity-card attestation codes: each vector's verdicts, requirements and the codes the normative suite allows, by a second reading of the specification
  [PASS] entity-card attestation codes, reference suite: each code the reference gives, by the same reading
  [PASS] agent-deployment codes: each credential's eddsa-jcs-2022 proof, verdict, verified deployment and the codes the normative suite allows, by a second reading of SPEC-WORKLOAD.md 4 to 6
  [PASS] agent-deployment codes, reference suite: each code the reference gives, and no DID document read for a credential it refuses on its face
  [PASS] workload-identity codes: each JWT-SVID, and WIT with its WPT, its RSA or Ed25519 signature, verdict, identity and the codes the normative suite allows, by a second reading of SPEC-WORKLOAD.md 3
  [PASS] workload-identity codes, reference suite: each code the reference gives, by the same reading
RESULT: PASS — cross-language JCS + Ed25519 parity confirmed
```

## Workload Identity Profile Conformance

[SPEC-WORKLOAD.md](./SPEC-WORKLOAD.md) 1.0.0 is an optional profile, and an implementation conforms to it in one or more of four roles.
Suite 1.18.0 holds two of them, each in a category of its own with an optional adapter method:

| File | Category | Adapter method | Vectors | Role |
|------|----------|----------------|---------|------|
| `vectors/agent-deployment.json` | `agent-deployment` | `verifyAgentDeployment` | 51 | A deployment verifier (§4 to §6) |
| `vectors/workload-identity.json` | `workload-identity` | `verifyWorkloadIdentity` | 71 | A workload verifier (§3) |

An implementation conforms as a deployment verifier or a workload verifier when it passes every vector of that role's category.
An adapter for an implementation that has neither role leaves both methods out. The runner skips those vectors. A selection containing only skipped categories reports `no_checks_run` and cannot support a conformance claim.
An adapter states the roles it claims in `roles` (`deployment-verifier`, `workload-verifier`). The runner cannot otherwise tell an implementation with no role from one whose method did not reach the adapter, such as a class method of another name or a bridge that did not set it: both have no method. A vector of a stated role whose method is missing is reported as `actual: "error"` and fails the run. Each skipped vector's `detail` says it had no method and no stated role, `formatReport` prints that once per category, and the report lists `declaredRoles`.
The runner checks `roles` when it runs. A `roles` that is not a list of those two names, such as one with a misspelled entry or a string, is reported in `rolesError`, and a vector of either category whose method is missing then fails: the runner cannot tell which roles such an adapter claims, so it skips nothing for it. The methods that are there still run. The runner reads `roles` and each optional method once, and one that throws when read is reported as an adapter error for its vectors and does not end the run.
No vector holds an issuer (§5.1) or an enforcement point (§8).

### What a vector of the profile states

Every vector of both files states `expectedReport`.
A vector expected to `fail` gives the refusal `code` of SPEC-WORKLOAD.md Appendix A, and the adapter's result must carry it, with `transient` saying whether that code is transient.
Where the vector's input breaks one rule, it gives that rule's code.
Where it breaks more than one, it gives the codes of all of them as a list, in code-point order, and the runner passes any code the list holds: which one an implementation reports is its own choice (SPEC-WORKLOAD.md, Conformance).
Beside a list whose codes are all transient, or all not, the vector gives `transient`; beside one that mixes them it gives none, and the runner holds the result's `transient` to the code the result gives.
A vector expected to `pass` gives no code, and gives what the verified credential states, which the runner compares member for member.
For a deployment (§6.3) that is `deployment`: the credential's `id` and `issuer`, the agent, the workload and its trust domain, the end of the deployment in epoch milliseconds where it has one, the Responsible Party only where the relying party named it, the `credentialStatus` entries, and the registration entries only where §5.2 lets them be read.
For a workload (§3.6) that is `identity`: its SPIFFE ID, when the credential that attests it ends, in epoch milliseconds, its form, and the confirmation of the key the caller proved it holds, `x5t#S256` or `jkt`, which a JWT-SVID has none of.

### `agent-deployment`: a deployment credential (§4 to §6)

The input gives the `credential` as received; `accepted`, the Responsible Parties the relying party accepts for each trust domain; `deploymentIssuers`, the deployment issuers it believes for each, where it names any; `expect`, the agent, the workload and the Responsible Party it expects, each optional; and the clock as `nowMs`.
Where a vector asks for them it also gives `issuersUnanswered`, a configuration of the issuers that fails to answer, and `clockFails`, a clock that gives no time.
The runner hands the adapter `resolveDid` in place of the vector's `didDocuments`, as it does for an `entity-card` vector, and counts each call.
A did:key resolves from the DID itself, and a DID the vector serves no document for resolves to nothing.
The parties are `did:web:rp.example`, the Responsible Party, `did:web:platform.example`, a deployment issuer, and `did:web:other-rp.example`, another party, each with one Ed25519 key, and the agent is a did:key.
The workload is `spiffe://prod.example/ns/agents/sa/planner`, and the clock reads 2026-12-02T00:00:00Z.

Eight vectors pass.
`from-responsible-party` is issued by the Responsible Party the relying party names and accepts (§5.2 case 1), and `from-deployment-issuer` by a deployment issuer, for that party (case 2).
Each states registration entries, and only the first reports them, since an agent's lifecycle is its Responsible Party's to say.
`no-party-named-accepted-issuer` and `no-party-named-deployment-issuer` name no party, and report none.
`member-not-named` states members the schema does not name, which a verifier reads none of (§6.1 rule 1).
`starts-now` and `ends-now` hold a window whose bound is the clock, inclusive, and `ends-at-proof-expires` one whose proof's `expires` comes before its `validUntil`, and reports that end.

Thirty-five break one rule each, and give its code.
Ten break rule 1 (`deployment_malformed`), one case at a time: `missing-id`, `missing-type`, `missing-context`, `missing-valid-from`, `missing-subject-id`, `type-not-deployment`, `context-in-another-order`, `workload-names-trust-domain`, a SPIFFE ID with no path, `proof-expires-not-a-date`, a date with no time, and `status-message-count`, a status entry of 2 bits that gives two messages where it must give four.
Seven break rule 2: `party-not-accepted`, `deployment-issuer-party-not-accepted`, `accepted-issuer-not-the-party`, `deployment-issuer-of-another-trust-domain`, `no-party-named-issuer-not-believed` and `issuer-accepted-for-another-trust-domain` (`untrusted_issuer`), and `issuers-unanswered` (`runtime_error`).
Ten break rule 3, each failure of the proof with its own code: `signature-does-not-verify`, `proof-value-not-a-signature` and `proof-context-not-stated`, a proof whose configuration signed the credential's `@context` and which states none (`invalid_proof`); `proof-for-authentication`, `key-of-another-did` and `key-listed-for-authentication-only` (`key_not_authorized`); `document-of-another-did`, `listed-key-not-usable` and `did-key-not-ed25519` (`did_invalid`); and `did-not-served` (`did_unavailable`).
Six break rule 4: `not-yet-valid` and `expired`, each 601 seconds past its bound, `proof-expired`, `starts-past-tolerance-by-a-fraction` and `ends-past-tolerance-by-a-fraction`, and `clock-fails` (`runtime_error`).
The two fraction vectors state a bound half a millisecond past the most tolerance, with a fraction finer than a millisecond, so a verifier that holds instants to the millisecond and reads a start at or before it, or an end at or after it, admits a clock outside the window (§6.1 rule 4).
Two break rule 5: `other-agent` and `other-workload` (`deployment_mismatch`).

Eight break more than one rule, and give their codes as a list: `no-proof` (rules 1 and 3), `no-issuer` (rules 1, 2 and 3), `no-subject` (rules 1 and 2), `untrusted-and-expired`, `expired-and-other-agent` and `untrusted-and-signature-does-not-verify`.
`issuers-unanswered-and-expired` (`deployment_expired` or `runtime_error`) and `clock-fails-and-signature-does-not-verify` (`invalid_proof` or `runtime_error`) mix a transient code with one that is not, and give no `transient`.

### `workload-identity`: a workload's identity (§3)

The input gives `presented`, what one presentation holds, each form under its own member: `svid`, a JWT-SVID's compact text; `x509Svid`, the chain the mutual TLS handshake authenticated, leaf first, each certificate its DER in standard base64; or `wit`, `proof` and `request` together.
These are a WIT, its WPT, and the request they came with, `{ method, path }`, and its `transactionToken` and the `otherTokens` the relying party reads from it, keyed by name, where it carries them.
It gives `bundles`, the trust bundles the relying party holds, keyed by trust domain, each a list of JWKs with their `use`; `audience`, the relying party a JWT-SVID must name; `workloadProofs`, the `targets` and `aliases` of §3.5 rule 3, absent for a relying party not set up to accept WITs; and the clock as `nowMs`.
Where a vector asks for them it also gives `unreadableBundles` and `unansweredBundles`, the trust domains whose bundle could not be read or was not read in time; `replayRecord`, a record of `jti`s that `fails` or is `unanswered`; `clockFails`; and `earlier`, presentations the same relying party verified before this one.
The adapter verifies each earlier presentation first, with the verifier and the replay record it then verifies `presented` with, and reports only `presented`, so one vector presents a WPT twice.
The bundle of `prod.example` holds one authority of each kind: an RSA JWT authority, `jwt-1`, an RSA WIT authority, `wit-1`, and an Ed25519 X.509 root.

Each positive token is signed with RS256, which both lists name, and is valid for a short time: a JWT-SVID for 5 minutes, SPIRE's default, a WIT for an hour, and a WPT for a minute.
A verifier that refuses RS256 as an algorithm it does not implement, which §3.2 rule 8 allows, or accepts shorter lifetimes than those, which §3.2 rule 7 allows, refuses the positive vectors.
Every time bound is held 601 seconds past, so each vector decides alike under any clock tolerance from 0 to 600 seconds (§3.2 rule 6).

Two vectors hold §3.2 rule 1: `no-form` and `two-forms` (`workload_malformed`).

Twenty-seven hold a JWT-SVID (§3.4).
`jwt-svid/valid` passes.
Seven state a subject in a spelling §3.2 rule 2 refuses (`workload_malformed`): `subject-names-trust-domain`, `subject-trailing-slash`, `subject-dot-segment`, `subject-percent-encoded`, `subject-scheme-upper-case`, `subject-query` and `subject-other-scheme`.
No authority vouches for `trust-domain-unknown`, `authority-of-another-kind`, which names the `kid` of the WIT authority, or `signature-forged` (`key_not_authorized`).
`no-kid-authority-unusable` names no `kid`, under a JWT authority whose key does not import, and `bundle-unreadable` comes from a trust domain whose bundle could not be read (`bundle_unavailable`); `bundle-unanswered` from one whose bundle was not read in time (`deadline_exceeded`).
`algorithm-not-listed` is signed with EdDSA, which no list names, by an Ed25519 JWT authority that verifies it (`invalid_proof`).
`audience-other` names another audience (`audience_mismatch`).
`expired`, `not-before-ahead` and `issued-ahead` are outside the token's validity, its `iat` ahead of the clock included (`workload_expired`, `workload_not_yet_valid`).
`not-a-jws` and `no-exp` are no JWT-SVID (`workload_malformed`), and `clock-fails` meets a clock that gives no time (`runtime_error`).
Five more break more than one rule, below.

Eleven hold a WIT (§3.5 rule 1).
`wit/valid`, `valid-under-transaction-token`, whose WPT binds the request's transaction token, `valid-by-alias`, whose WPT names an alias, and `issued-ahead`, whose `iat` is ahead of the clock and limits nothing, pass.
`no-proof` comes with no WPT (`workload_malformed`), and `not-accepted` comes to a relying party not set up to accept WITs (`configuration_error`).
`subject-names-trust-domain` (`workload_malformed`), `authority-of-another-kind` (`key_not_authorized`), `algorithm-not-listed` (`invalid_proof`), `expired` and `not-before-ahead` are refused as their JWT-SVID counterparts are.

Twenty hold the WPT a WIT comes with (§3.5 rules 2 to 5).
`wpt/audience-host-case` and `audience-default-port` pass: each names the request's path at the configured origin, its host in capitals or its default port, 443, stated, and the scheme and authority are compared as origins.
`wpt/algorithm-not-the-keys` and `signed-by-another-key` are not signed with the key the WIT confirms (`invalid_proof`).
`audience-other-origin` names another origin, `audience-other-port` the configured host on another port, 8443, which is another origin, and `audience-path-encoded` the request's path with a character of it percent-encoded, which the path, compared as written, does not match (`audience_mismatch`).
`request-dot-segment` comes with a request whose path holds a `..` segment (`workload_malformed`).
`replayed` presents a WPT the same relying party accepted before (`workload_replayed`), and `replay-record-fails` and `replay-record-unanswered` meet a record that fails (`runtime_error`) or does not answer (`deadline_exceeded`).
Seven are not bound to the request they came with (`workload_proof_unbound`): `identity-token-hash-other`, `transaction-token-other`, `transaction-token-not-bound`, a request with a transaction token and a WPT with no `tth`, `transaction-token-absent`, a `tth` for a request with none, `other-token-absent`, an `oth` for a token the request does not carry, `other-token-left-out`, a request with a token the relying party reads and a WPT with no `oth`, and `method-other`.
`expired` is past its `exp` (`workload_expired`), and one more breaks two rules, below.

Eleven hold an X.509-SVID's leaf and its URI SAN (§3.3 rule 3), its chain given as data.
`x509-svid/valid` passes, and its identity states the certificate's `x5t#S256`.
`two-uri-sans`, `no-uri-san`, `uri-names-trust-domain`, `leaf-is-a-ca` and `leaf-signs-certificates` are refused as `workload_malformed`.
`authority-of-another-kind`, whose root the bundle publishes for JWT-SVIDs alone, and `signature-does-not-verify` reach no X.509 authority (`key_not_authorized`).
`unknown-critical-extension` reaches the root, its signature verified, through a leaf with a critical extension no verifier processes (`workload_chain_invalid`).
`leaf-expired` and `anchor-expired` are outside the validity of a certificate on the path, the trust anchor included (`workload_expired`).

Six break more than one rule, and give their codes as a list: `jwt-svid/expired-and-audience-other`; `jwt-svid/no-audience`, whose missing `aud` JWT-SVID §3 requires and which so names no audience; `jwt-svid/trust-domain-upper-case`, a spelling §3.2 rule 2 refuses of a trust domain no bundle is kept for; `jwt-svid/algorithm-not-listed-trust-domain-unknown`; and `wpt/audience-other-and-method-other`.
`jwt-svid/bundle-unreadable-and-expired` (`bundle_unavailable` or `workload_expired`) mixes a transient code with one that is not, and gives no `transient`.

### The X.509-SVID vectors and path validation

An `x509-svid` vector gives its chain as data, and stands for the chain the relying party's TLS stack read from the handshake (§3.3 rule 1), which the adapter is set up to trust as such.
So no vector holds §3.3 rule 1 or rule 2, a chain taken without a handshake the relying party trusts or a resumed session without its chain (`configuration_error`): those rules concern where a chain comes from, which a chain given as data cannot show.
The vectors hold what §3.3 rule 3 says of the leaf and its URI SAN, an authority of the right kind, one signature that does not verify, one unknown critical extension, and the validity of each certificate on the path.
General path validation, RFC 5280 §6 as X509-SVID §5 cites it, is left to a run of C2SP's [x509-limbo](https://github.com/C2SP/x509-limbo), which this suite does not include.
The reference implementation runs it with `npm run test:x509-limbo`, as `src/integrations/spiffe/README.md` says, and another implementation runs it against its own path validator.
Passing these vectors does not show that an implementation builds or validates a certification path correctly.

### What the reference suite adds

`conformance/reference/agent-deployment.json` gives the reference's report of thirty-five vectors: the one code it gives of each of the eight that list several, and `didResolutions: 0` for each of the thirty-four it refuses before it resolves the issuer's DID, as §6.1 rule 2 recommends (SHOULD).
Those are every vector that breaks rule 1, 2 or 5, or rule 4 with a clock that gives a time, and those of rule 3 the reference decides without the issuer's DID document: `proof-value-not-a-signature`, `proof-for-authentication` and `key-of-another-did`.
`conformance/reference/workload-identity.json` gives the reference's one code of each of the six vectors that list several, and holds four vectors whole, each of which tests only a choice the profile leaves to the implementation:

- `wpt/jti-recorded-once-accepted` presents a WPT that is refused for its `htm`, then the same WPT bound to its request, which passes, since the reference records a `jti` only once every other check has held, as §3.5 rule 4 recommends (SHOULD); a relying party that records it earlier, as the rule allows, refuses the second as `workload_replayed`.
- `jwt-svid/lifetime-two-hours`, `wit/lifetime-two-days` and `wpt/lifetime-ten-minutes` are each valid for longer than the reference accepts by default, an hour, a day and 5 minutes, and are refused as `workload_malformed`: §3.2 rule 7 lets a relying party refuse such a credential (MAY), and does not require it.

The reference holds every time bound with a tolerance of 300 seconds.

### The second reading in Python

`conformance/verify.py` runs `conformance/workload_codes.py`, a second reading of the profile in the Python standard library, which shares no code with the TypeScript reference or with the generator.
It reads every `agent-deployment` vector: it holds the credential to §4.1 and §4.2, believes its issuer only as §5.2 says, verifies its `eddsa-jcs-2022` proof against the issuer's DID document as SPEC-ENTITY-CARD.md Appendix D.6 reads one, with `attestation_codes.py`, holds its window with exact arithmetic, and derives the verified deployment.
It reads every `workload-identity` vector of a JWT-SVID, or of a WIT with its WPT: it verifies each RSASSA-PKCS1-v1_5 signature, computed with `pow`, and each Ed25519 signature, with `ed25519.py`, holds each claim, bundle, audience, binding and `jti` to §3, and derives the verified identity, its `jkt` included.
For each vector it derives every rule the input breaks, and requires a single code to be the only code they give, and a list to hold exactly the codes they give.
It requires the verdict, the report and the codes to come out the same under a tolerance of 0 and of 600 seconds, and, for a WPT, whether a relying party records its `jti` once every other check has held or as soon as the WPT's signature verifies.
With `--reference` it derives the one code the reference gives, by the order REFERENCE-IMPLEMENTATION.md states, and requires `didResolutions: 0` of every deployment credential the reference refuses before it resolves the issuer's DID.
By default it also checks that each vector the reference suite holds whole decides otherwise under some choice the profile leaves the implementation, so that the normative suite could not hold it.

Only the TypeScript reference checks the eleven X.509-SVID vectors, since the Python standard library parses no certificate.
Nor does the Python reading compute an ECDSA, RSASSA-PSS or ML-DSA signature, which no vector holds, or apply the limits REFERENCE-IMPLEMENTATION.md sets on what the reference reads, which no vector reaches.

```bash
python3 conformance/workload_codes.py [--reference] [--verbose]
```

### What no vector holds

- §3.3 rules 1 and 2, and general X.509 path validation, as above.
- §3.5 rule 3's ban on an audience built from the request's `Host` or forwarding header fields: a vector's request carries no header fields, and its targets are configuration.
- An `aud` that §3.5 rule 3 says names no target URI for its userinfo, query, fragment, or a character a URL parser rewrites, and a request path whose dot segment is percent-encoded: the reference's own tests hold each, and no vector does yet.
- A DID document not read in time (`deadline_exceeded`), or from a host the verifier's policy refuses (`host_refused`), under §6.1 rule 3: the runner's `resolveDid` answers at once, and a vector states no host policy.
- The limits a verifier MAY set on what it reads (§6.1 rule 1), which are its own.
- A deployment's status (§6.4), the enforcement point (§8), and what a relying party records of a verified identity (§3.6): none is a verifier's verdict on one presentation or one credential.

---

*End of Conformance Requirements*
