# KYA-OS Audit Read & Replay - Profile Specification

**Operator-facing read, proof, and replay contract over an authoritative audit ledger**

Version: 1.0 (Audit Read profile)
Reference implementation: `@kya-os/mcp` (subpath `@kya-os/mcp/audit`), described in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md)
Status: **Draft / reference implementation**
Editors: Dylan Hobbs ([@H0BB5](https://github.com/H0BB5)), KYA-OS Working Group
Repository: https://github.com/decentralized-identity/kya-os-mcp
Profiles: the KYA-OS Auditability Protocol (the `@kya-os/mcp/audit` recorder, checkpoint, and verifier types)

This profile is for implementers of an audit read service, and of the command-line tools and dashboards that read from one.
Read [AUDITABILITY.md](./AUDITABILITY.md) before it, which describes the recorder, ledger and checkpoints this profile reads.

---

## Abstract

The KYA-OS Auditability Protocol defines how a producer emits signed, hash-chained audit entries and how a recorder seals them into an append-only, RFC 9162 Merkle-checkpointed ledger.
This profile specifies the complementary **read** surface: the operations by which an operator, a command-line tool, or a dashboard retrieves those signed artifacts for browsing, proof, and independent verification.
It is the counterpart to the producer-facing ingest contract.
Every response embeds the recorder's own signed objects, so a reader validates the transport envelope and then re-verifies the artifacts themselves; the read service is never a trusted intermediary.

---

## Conformance Keywords

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119].

---

## 1. Model

A **ledger** is identified by an `AuditLedgerRef` (`ledgerId` + `ledgerEpochId`).
Entries within a ledger epoch carry a strictly increasing decimal `sequence` and chain by `previousEntryDigest`.
A **checkpoint** is a signed RFC 9162 tree head over a prefix of the ledger; inclusion and consistency proofs are stated relative to a checkpoint.

The read surface is transport-agnostic.
An implementation MAY expose it over HTTP, an RPC channel, or in-process; the operation semantics and wire envelopes below are normative regardless of transport.

The read surface carries no privileged authority of its own.
A conforming reader MUST treat every returned artifact as untrusted until it has re-verified it against a trust policy with an `AuditArtifactVerifier` (or an equivalent independent verifier).

---

## 2. Operations

### 2.1 getHead

Returns the current chain head of a ledger, or `null` when the ledger has no entries.
The head binds the highest `sequence` to its `entryDigest`, letting a reader detect whether it holds the complete ledger.

### 2.2 listEntries

Returns a forward, `sequence`-ordered page of signed entries.
The request MAY carry `afterSequence` (an exclusive lower bound) and `limit`.
An implementation MUST clamp `limit` to an implementation-defined maximum and MUST NOT return more than `limit` entries.
The response echoes the ledger head at read time and a `nextAfterSequence` cursor.
A returned entry MUST NOT have a `sequence` greater than the echoed head's, so appends that race the read never make the head and the cursor disagree.
`nextAfterSequence` is `null` if and only if the page reached the head; otherwise it is the `sequence` of the last returned entry and MUST be usable as the next request's `afterSequence`.
Stepping the cursor from the start MUST reconstruct the ledger exactly, with no gaps or duplicates.

### 2.3 getInclusionProof

Returns a Merkle inclusion proof binding one entry's digest to the latest checkpoint's signed root.
The request names the entry by `sequence`.
The response is an `AuditBundleInclusionProofV1` carrying the ledger ref, the entry's `sequence` and `entryDigest`, the `checkpointDigest`, and the raw Merkle proof.
It carries the entry's digest, not the entry, and a client verifies the entry before it relies on the proof (Section 4).
A client fetches the entry with `listEntries`, giving `afterSequence` one below the proof's `sequence`, or no `afterSequence` for sequence `0`, and `limit` 1, and takes the one entry returned only if its `sequence` is the proof's.
An implementation MUST reject the request when no checkpoint exists for the ledger, or when the sequence is not covered by the latest checkpoint.

### 2.4 getConsistencyProof

Returns a Merkle consistency proof that the ledger at an earlier checkpoint's `oldTreeSize` is an append-only prefix of the latest checkpoint.
The response is an `AuditBundleConsistencyProofV1` binding both checkpoint digests and the raw consistency proof.
An implementation MUST reject the request when no checkpoint exists at `oldTreeSize`.

---

## 3. Wire Envelopes

Each request and response is a schema-tagged envelope, mirroring the producer event and recorder receipt.
A transport MUST validate an inbound envelope against its schema before acting on it.

| Operation | Request schema | Response schema |
|---|---|---|
| getHead | `.../audit/head-request/v1.0.0` | `.../audit/head-response/v1.0.0` |
| listEntries | `.../audit/list-entries-request/v1.0.0` | `.../audit/list-entries-response/v1.0.0` |
| getInclusionProof | `.../audit/inclusion-proof-request/v1.0.0` | `.../audit/inclusion-proof-response/v1.0.0` |
| getConsistencyProof | `.../audit/consistency-proof-request/v1.0.0` | `.../audit/consistency-proof-response/v1.0.0` |

Schema identifiers are rooted at `https://schema.kya-os.org/v1/protocol/`.
All envelopes are `strict`: unknown fields MUST be rejected.

---

## 4. Verification

This profile assumes the "verify twice" model.
A serving implementation MAY assert its own verification result to a client, but a conforming client MUST be able to independently re-verify.

A client re-verifies a `listEntries` response by validating the response envelope, then verifying the embedded entries against a trust policy: signatures, digests, and chain continuity.
A client re-verifies an inclusion proof by verifying the entry the proof names as it verifies an entry of a `listEntries` response, its digests and its recorder receipt signature against the trust policy, and confirming that its `entryDigest` is the one the proof names; then by checking that the proof's Merkle path closes to the `rootDigest` of the named, signature-verified checkpoint.
A client MUST NOT accept an entry on the inclusion proof alone.
A checkpoint commits to the leaves its journal held when it was signed, so the proof shows that a digest is in a signed tree, not that the recorder made the entry behind it.
A client re-verifies a consistency proof by checking that the proof closes between the two named, signature-verified checkpoints.

Once the trust policy no longer lists the recorder key that signed an entry as valid, the time the entry states is only that key's holder's word.
A client MUST then treat the entry as undecided unless evidence its signer does not control dates it before the key's end, as the Auditability Protocol's verifier does (`AUDIT_KEY_ENDED_UNDATED`).
After a rotation, that evidence is the successor epoch's genesis, read by `listEntries` of the successor epoch from sequence `0`, which commits to the predecessor's terminal checkpoint, together with that checkpoint and the entries it holds.

Verification MUST succeed after transport serialization; a JSON round trip MUST NOT alter any digest or signature.

---

## 5. Reference Implementation

`@kya-os/mcp/audit` implements this profile; [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#spec-audit-readmd-5-reference-implementation) lists what it provides.
Where this profile and the reference recorder, the read service or the conformance tests in `@kya-os/mcp` disagree, this profile governs, and the difference is a bug in the implementation.
