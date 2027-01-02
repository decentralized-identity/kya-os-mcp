# KYA-OS Entity Card - Profile Specification

**Typed, DID-anchored, per-request holder-of-key identity for the agent ecosystem**

Version: 1.1 (Entity Card profile)
Reference implementation: `@kya-os/mcp` (subpath `@kya-os/mcp/card`), described in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md)
Status: **Ratified DIF standard (DIF TAAWG), part of KYA-OS v1 / reference implementation**
Editors: Dylan Hobbs ([@H0BB5](https://github.com/H0BB5)), KYA-OS Working Group
Repository: https://github.com/decentralized-identity/kya-os-mcp
Profiles: the KYA-OS Protocol Specification ([SPEC.md](./SPEC.md))

This profile is for implementers who publish or verify Entity Cards and the per-request proofs that go with them.
Read [SPEC.md](./SPEC.md) before it, and the [Entity Card Conformance](./CONFORMANCE.md#entity-card-conformance) section of CONFORMANCE.md for the Card levels.

---

## Abstract

The **KYA-OS Entity Card** is one canonical, typed, DID-anchored identity object, projected onto
the discovery rails the agent ecosystem already indexes: the MCP `server.json` / `catalog.json`
`_meta`, the A2A `AgentExtension`, and the NANDA `AgentFacts` document. Each projection points
back to the same card, anchored by a `KyaOsEntityCard` service entry on the entity's `did:web`
or `did:webvh` DID document. On top of that discovery layer rides a per-request, sender-constrained
holder-of-key proof (`org.kya-os/proof.v1`) carried under its own `_meta["org.kya-os/request-proof"]`
key: discover like everyone, prove like no one. An unaware peer safely ignores the KYA-OS layer;
a KYA-OS-aware peer can verify the caller cryptographically on every request.

This profile claims two properties as uniquely filled seams, and only these two. First, **typed
entities**: nothing in A2A, NANDA, CIMD, MCP `server.json`, or the AIP capability-token work
types the principal (`mcp | agent | client | verifier | human`). Second, **per-request proven
accountability**: other card and document schemes prove card- or document-integrity, not that the
live caller currently holds the key bound to a typed entity that is accountable up a verifiable
delegation chain. KYA-OS does not claim novelty for using DIDs or VCs (it profiles them).

---

## Conformance Keywords

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in
BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

Two sub-primitives in this specification are marked **[TAAWG-NORMATIVE]**: the entity **type
axis** (§3) and the per-request holder-of-key **binding** `client_id → did:web or did:webvh → mandate-VC`
(§7–§8). These are the two primitives ratified by the DIF Trusted AI Agents Working Group (TAAWG)
as part of KYA-OS v1; every other normative requirement in this document is shipped
as the reference implementation (§15.6).

[REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md) and the reference conformance suite, `conformance/reference/`, are informative: they describe what the reference implementation does where this specification leaves the choice to an implementation.
Where they differ from this specification, this specification governs.

---

## Status of This Document

This profile is part of **KYA-OS v1, ratified as a DIF standard by the DIF Trusted AI Agents
Working Group (TAAWG)**, with a conformant **reference implementation** in
`@kya-os/mcp`, whose choices [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md) describes. The Entity Card profile is additive over, and
non-breaking with respect to, the KYA-OS 1.x protocol. The `org.kya-os/proof.v1` profile defined
here coexists with the legacy session-bound proof, and each rides its own `_meta` key:
`org.kya-os/request-proof` for this profile, `org.kya-os/response-proof` for the response proof (§8.1, §15.5). The
card proof additionally names its profile in a `prf` field. The wire shapes in §3–§8 and
Appendix A are stable for the 1.x line; a breaking change requires a major version bump, unless it
fixes a security weakness, as SPEC.md's Status says.

Several referents are **moving targets**; each normative reference to one is pinned with a
**verified-at** date (§15). Implementers MUST re-verify a moving target at use-time before relying
on a version-specific claim.

---

## 1. Introduction & Scope

### 1.1 The problem: a discoverable-but-unproven ecosystem

Agent discovery has converged on a stack of unauthenticated, cacheable document fetches. That
stack answers "*can I find and connect to this entity?*" It does not answer the question that
actually gates an action: "*is the entity in front of me, right now, the accountable keyholder for
THIS exact request?*" The discovery layers, from lowest to highest:

| Layer | Rail | What it establishes | What it does NOT establish |
|-------|------|---------------------|----------------------------|
| **D1** | MCP `server.json` (MCP Registry) | Distribution + reverse-DNS/GitHub namespace trust | No cryptographic identity |
| **D2** | Server Card / `catalog.json` index (SEP-2127) | A discoverable index of server cards; identity fields **advisory, not authoritative** | No per-request proof; untyped principal |
| **D3** | CIMD (`client_id` metadata document, SEP-991 / draft-ietf-oauth-client-id-metadata-document) | OAuth key possession **once, at the token endpoint** | No DID anchor; no per-request proof-of-possession |
| **D4** | **KYA-OS Entity Card (this document)** | Typed DID-anchored identity + **per-request** holder-of-key proof | - (the layer this document adds) |

D1–D3 are shipped and widely deployed. D4 is the seam KYA-OS fills, and it fills it *by projecting
onto* D1–D3 rather than by introducing a competing rail (§6, §7).

### 1.2 Scope

This document specifies, normatively:

- the **entity model** and its `type` axis (§3);
- the **Card object** - fields, claim-minimalism, JSON Schema (§4, Appendix A);
- **anchoring** on `did:web` / `did:webvh` / `did:key` and the `KyaOsEntityCard` DID-document service (§5);
- the four **discovery projections** and their graceful-degradation contract (§6);
- the **CIMD on-ramp** binding `client_id ⇄ did:web`, `jwks_uri ⇄ DID keys` (§7);
- the **per-request holder-of-key proof** `org.kya-os/proof.v1`, its dual carrier, and the
  `cnf.jkt` sender-constraint fusion (§8);
- the **conformance ladder** L1/L2/L3 and its recompute-on-verify algorithm (§9);
- the **accountability joins and revocation binding** Card verification consumes (§10); the
  delegation profile itself lives in the core protocol specification (SPEC.md §6, §6.10);
- the exact, fail-closed **verification algorithm** (§11);
- **security** (§12), **privacy** (§13), **IANA/registry** considerations (§14), and **interop**
  (§15).

Out of scope: the wire framing of MCP itself; key custody hardware; the authorization server's
internal token issuance (§7.5 specifies only the `cnf` binding KYA-OS consumes); and business-layer
KYC/KYB adjudication (§10.4 points at the credential shape that carries its *result*).

### 1.3 The two claims

KYA-OS claims exactly two uniquely-filled seams: **typed entities** (§3) and **per-request proven
accountability** (§8–§11). For comparison: A2A signs the card (card-integrity); NANDA signs
`AgentFacts`, which names the agent's `provider` (document-integrity plus a static claim); CIMD
proves key possession once, at the token endpoint (session-integrity). None of
them type the principal, and none prove the live caller per request. The `cnf.jkt` fusion (§8.6)
connects the two claims, from the L1 token to the L3 per-request proof, through one DID key.

### 1.4 Delegation key model

A delegation names a **key**, not a long-lived identity that has to be maintained. The RECOMMENDED
delegate subject is a fresh, single-purpose `did:key` minted per delegation: the identifier *is* the
public key, so there is nothing to rotate, and no question of whether a delegation was signed before
or after a rotation. Possession of that key is proven on every request: the leaf delegate a Verifier
recomputes from the chain must equal the request-proof key (`leafInvoker === proof.did`, §8, §11), so
a captured credential is inert to anyone who does not hold the key. Delegations are short-lived and
attenuating (the delegation profile in SPEC.md; §10), which keeps the key's exposure window small.

An Entity that needs a durable, resolvable name across devices MAY instead use a `did:web` or `did:webvh` subject.
There, key rotation is a DID-document update with superseded keys retained for historical proof
verification, and delegations are reissued bound to a specific `kid` (§12.5); that likewise removes
any before-or-after-rotation ambiguity.
A `did:webvh` subject rotates in its log instead, where evidence signed before a rotation verifies against the entry then in force, with no superseded key kept in its document (§5.5).
The per-request holder-of-key check for `did:web` and `did:webvh` subjects is
the `cnf.jkt` sender-constraint fusion (§8.6), and is OPTIONAL relative to the RECOMMENDED one-off-key
model. See also the per-delegation-keys note (§13).

---

## 2. Terminology & Roles

### 2.1 Roles

| Role | Definition |
|------|------------|
| **Holder** | An entity that controls a DID key and MINTS an Entity Card and per-request proofs under it. |
| **Verifier** | An entity that RESOLVES another entity's Card and RECOMPUTES its claims and per-request proofs (§9, §11). A Verifier is itself a typed entity (`entityType: "verifier"`). |
| **Issuer** | An entity that signs a Verifiable Credential (a delegation, a capability credential, or a KYC or KYB credential) about a subject (§4.1.2, §10). The default trusted issuer is `did:web:example.com` (§9.5). |

### 2.2 Terms

| Term | Definition |
|------|------------|
| **Entity** | A first-class, DID-identified principal of exactly one `entityType` (§3). Each Entity has its own DID and its own Card. |
| **Entity Card** (Card) | The typed, DID-anchored identity object of §4. It ASSERTS identity + type + declared capabilities; everything trust-bearing is PROVEN by referenced credentials (claim-minimalism, §4.2). |
| **Responsible Party** | The entity **ultimately accountable** for an Entity's actions: the **root issuer** of its delegation chain (`issuer` of the root `DelegationCredential`). Carried on the Card as `responsibleParty`; verified as `responsibleParty === issuer(rootVC)`, never self-asserted (§10.2). |
| **Principal** | The **immediate** delegator, when it differs from the Responsible Party: any party whose DID issued the delegation the Entity holds, such as a person, an organization, a service account or another agent. A workload identity, such as a SPIFFE ID, is not one: it names where the software runs, not who delegated. Carried as `principal`. |
| **Delegation Chain** | An ordered sequence of `DelegationCredential`s from the root delegator to the current Entity, each hop's delegate being the next hop's issuer (§10.1). |
| **Capability** (Card field) | A declared operation NAME: what an Entity says it can do, a function it offers. Declaring one conveys no authority - authority is conveyed only by a delegation chain (§10), where the ZCAP-LD capability (the signed credential) is the authority object. A bare string is L1 (self-declared); an object `{ name, attestations }` is L2 (attested by a Verifiable Credential) (§4.1, §9). The schema fixes the field's name; where this document means a grant of authority, it says delegation, never capability alone. |
| **Holder-of-Key Proof** | The per-request, sender-constrained `org.kya-os/proof.v1` object (§8) that proves the caller currently controls the DID key bound to the Card. |
| **Audience** | The intended recipient of a proof - the recipient Entity's DID, read from its Card. Binds a proof to THIS recipient (anti-relay / anti-confused-deputy, §8.4). |
| **`cnf.jkt`** | An RFC 7638 [RFC7638] JWK thumbprint used as an RFC 9449 [RFC9449] confirmation-key sender-constraint. The fusion anchor of §8.6. |
| **CIMD** | Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document / SEP-991): the OAuth `client_id` is an HTTPS URL that serves the client's metadata. The KYA-OS L1 on-ramp (§7). |
| **Conformance Level** | A DERIVED, verifier-recomputable floor (`L1`/`L2`/`L3`, §9) summarizing an Entity's assurance. The Card's self-declared `conformanceLevel` is NEVER trusted. |

### 2.3 Forbidden accountability synonyms

For the accountability edge, the ONLY normative terms are **Responsible Party** (root) and
**Principal** (immediate delegator). An implementation MUST NOT introduce `owner`, `operator`, or
`controller` as accountability-role synonyms on the Card. (Note: ZCAP-LD's
`credentialSubject.controller` - SPEC.md §6.10 - names the *delegate* of a capability, a distinct concept
that is retained under its ZCAP meaning.)

---

## 3. Entity Model (NORMATIVE) [TAAWG-NORMATIVE]

The entity **type axis** is the first of the two primitives KYA-OS seeks to standardize. It is the
one axis empirically confirmed absent from every surveyed rail (§15).

### 3.1 Entity types

```
entityType ∈ { mcp, agent, client, verifier, human }
```

An Entity Card MUST declare exactly one `entityType` from this closed set:

| `entityType` | The principal it types |
|--------------|------------------------|
| `mcp` | An MCP server. |
| `agent` | An autonomous agent (the only principal the A2A projection applies to, §6.2). |
| `client` | An OAuth/MCP client; the natural product of the CIMD on-ramp (§7). |
| `verifier` | An entity that verifies others' Cards and proofs. |
| `human` | A person acting as a delegating principal; typically `did:key` (§5.1). |

Each type is a first-class principal with its own DID and its own Card.

An organization is not an `entityType`.
It takes part as the Responsible Party of the Entities it is accountable for (§2.2): its `did:web` or `did:webvh` DID signs the root of their delegation chains (§10.2), and a KYB attestation shows that it was checked (§10.4).
A person who acts for an organization is the Principal under it, as SPEC.md §6.4 sets out: the organization is the chain's root, and the person its immediate delegator.
A Card of an organization's own is an open item (§15.7).

### 3.2 Sub-resources are not entities

`tool` and `skill` are **sub-resources**, functions *of* an `mcp` or `agent`, and MUST appear
inside `capabilities` (§4.1), never as a standalone `entityType`. There is no standalone `tool`
card and no standalone `skill` card.

### 3.3 Field naming

The type field MUST be named **`entityType`**, not `type`. The `entityType` value space is closed
(§3.1); it MUST NOT be extended without a version bump.

---

## 4. Card Object (NORMATIVE)

The Card's JSON Schema is published as `schemas/kya-os-card.schema.json` (`$id`
`https://schema.kya-os.org/v1/protocol/identity/card/v1.3.0`, Appendix A). The JSON Schema declares
`additionalProperties: false` on the Card object; a conformant Card MUST NOT carry unknown
top-level properties.

### 4.1 Fields

| Field | Type | Req. | Meaning |
|-------|------|------|---------|
| `id` | DID (§4.1.1) | **MUST** | The Entity's DID and anchor (§5). |
| `entityType` | enum (§3.1) | **MUST** | The typed principal. |
| `name` | string (≥1) | **MUST** | Human-readable display name. |
| `kid` | string | MAY | Key identifier; matches a DID-document verification method and the JWS header `kid` of the Entity's proofs. |
| `publicKeyJwk` | Ed25519 OKP JWK `{kty:"OKP",crv:"Ed25519",x,kid?,use?}` | MAY | Inline public key. If present it MUST match the key published in the DID document. |
| `createdAt` | string (date-time) | MAY | Creation timestamp. |
| `capabilities` | array of (string \| `{name, attestations[≥1]}`) | MAY | Declared capabilities. A bare string is **L1**; an object with `attestations` is **L2** (§9). |
| `conformanceLevel` | enum `L1`\|`L2`\|`L3` | MAY | **DERIVED** summary. A Verifier MUST ignore this on input and RECOMPUTE it (§9, §11). |
| `responsibleParty` | DID | MAY | Root-accountable Entity (§2.2, §10.2). SHOULD be `did:web` or `did:webvh`. |
| `principal` | DID | MAY | Immediate delegator, when distinct from `responsibleParty`: any party whose DID issued the Entity's delegation, such as a person, an organization, a service account or another agent (§2.2). |
| `delegationRef` | string | MAY | Locator for the signed delegation chain backing `responsibleParty`/`principal` (e.g. `vc_root>del_123`, hops joined by `>`); resolved, not inlined on the Card. A request may carry the chain itself instead (§10.5). |
| `attestations` | array of `{type, vc}` | MAY | Signed credentials about the Entity or its verified `responsibleParty`, such as KYC or KYB. `type` is the type the credential states for itself (§4.1.2). An attestation's `subject` and `issuer` are deprecated and not read. |
| `didDocument` | string | MAY | URL of the DID document (for `did:web`, otherwise derivable, §5.3), or of a `did:webvh`'s log (§5.4). |
| `proofProfile` | literal `"org.kya-os/proof.v1"` | MAY | Names the per-request proof profile the Entity's requests carry (§8). The proof itself is NEVER on the Card. |
| `cimd` | `{clientId, jwksUri}` | MAY | CIMD on-ramp coordinates (§7). |
| `revocation` | `{statusListCredential, statusListIndex}` | MAY | W3C Bitstring Status List v1.0 entry for the Card's backing credential, on a list the Entity signs, or the issuer the Verifier's configuration binds the list's URL to (§10.3). |

**Capability names.** A capability's name SHOULD be the name the Entity's own interface gives the function it declares: for an `mcp` Entity, the name of a tool as its `tools/list` result gives it, and for an `agent`, the `id` of a skill its A2A AgentCard lists (§6.2).
A Verifier, or a person, can then match a declared capability to a call the Entity accepts by comparing two strings, rather than by reading free text.
An Entity whose interface names no such function MAY name a capability as it chooses, and a Verifier MUST NOT refuse a Card for a name it cannot match.
A capability credential names the capability as the Card does (§9.2), so an L2 attestation is of the same name.

### 4.1.1 DID members

Each DID member of a Card, `id`, `responsibleParty`, `principal`, and an attestation's deprecated `subject` and `issuer`, MUST be a DID as [DID-CORE] §3.1 writes one, of a method §5.1 lists.
A DID URL, which adds a path, a query or a fragment to a DID, is not one: a key id such as `did:web:example.com#key-1` names a verification method, not an Entity.
The schema checks DID syntax alone; whether a DID is a usable one of its method, such as a `did:web` DID that names a host, or a `did:webvh` DID whose SCID its log's first entry hashes to, is for the method's resolver to check.

### 4.1.2 Attestations

An attestation is `{ type, vc }`: a signed credential, `vc`, and its kind, `type`.
`type` MUST be one of the types the credential states for itself in its own `type` member, so the label on the Card is checked against what the issuer signed.
The credential is an object secured by an embedded proof, or a compact JWT, and names its own issuer and exactly one subject, whose `id` is a DID.
A Verifier reads the issuer and the subject from the credential, never from the Card.
Schema `identity/card/v1.2.0` had an attestation also state `subject` and `issuer` as labels; they are deprecated, a Verifier does not read them, and they are removed at 2.0.0.

This version defines two kinds:

| `type` | About | `credentialSubject` |
|--------|-------|---------------------|
| `KYCCredential` | a person | `{ id, verificationLevel, provider? }`, where `verificationLevel` is the identity assurance level of the check, one of `IAL1`, `IAL2` and `IAL3` [NIST-SP-800-63A] |
| `KYBCredential` | an organisation | `{ id, provider? }` |

In either kind `provider`, when stated, is a non-empty string naming who ran the check, and the subject MAY state other members, which a Verifier does not read.

**Context.** A credential of either kind MUST list in its `@context` a base context first, `https://www.w3.org/ns/credentials/v2` or `https://www.w3.org/2018/credentials/v1` (rule 1), and `https://kya-os.org/ns/attestation/v1` second, right after it; that context defines each kind and each member of the table as a full IRI (§14.3). A VC Data Model 1.1 credential as an object, whose base context maps neither the terms of its `DataIntegrityProof` nor those of a status entry, SHOULD list after the attestation context, in either order, `https://www.w3.org/ns/credentials/status/v1` [BITSTRING-STATUS-LIST] §5.2 when it states a `BitstringStatusListEntry`, and `https://w3id.org/security/data-integrity/v2`, as VC Data Integrity [VC-DATA-INTEGRITY] §2.4.2 asks of a document whose contexts do not map the proof's terms; a VC Data Model 2.0 base context maps both. The only terms both define, `id` and `type`, they define alike, as `@id` and `@type`, so their order changes no term's meaning.
The names the issuer signed then mean what this section says to any processor that reads the credential as JSON-LD: no context listed after it can give one of them another meaning, since its terms are protected, and none is listed between the two, where one could.
A credential's own `type` MUST list one kind this version defines, not two: one credential states one check, and a credential that listed both could meet a requirement of each.

**About.** A `KYCCredential` is about a person and a `KYBCredential` about an organisation, so a credential about the Entity counts only where its kind can be about an Entity of the Card's `entityType`: a `KYCCredential` only where the `entityType` is `human`, and a `KYBCredential` only where it is not.
The Card does not state what its `responsibleParty` is, so a credential of either kind may be about it, unless the Card names its own `id` as its `responsibleParty`: a credential about that DID is held to the rule of its kind for the Entity, whichever party it is counted for.

A later version or a profile may define more, and the schema admits any non-empty `type` so that a Card carrying a new kind is not refused whole by a Verifier that predates it.

**Subject.** A credential counts for the Card only when it is about a party the Card is bound to: the Entity, the Card's `id`, or the Card's `responsibleParty` once the accountability check (§11.1 step 3) has verified it and while the Card's own credential is not revoked (§11.1 step 4).
The `principal` is never such a party, since nothing on the Card verifies it.
A credential about any other party, such as one copied from another Card, MUST NOT count.
A check that refused with a code that is not transient, `configuration_error` or `host_refused` decided that the Card does not bind its `responsibleParty`, as an accountability verifier that answered no (`claim_unverified`) and a revocation check that found the Card's bit set (`delegation_revoked`) do, and settles it: a credential about the party is `attestation_subject_mismatch`.
A Card whose status list could not be read is read as revoked for `ok` and for its level (§10.3), but whether its check decided the binding is by its code alone, so one refused with `status_unavailable` decided nothing of it.
When no check decided so and one could not decide, its code transient, `configuration_error` or `host_refused`, a credential about the `responsibleParty` is refused with that check's code, since asking again may bind the party. When both could not decide, it is refused with the code of one of them, and with one that is not transient where either is not: the party is bound only once both checks decide, and asking again does not decide a check that could not for want of configuration or by the Verifier's own policy.

**Not checked.** A Verifier checks an attestation only where its relying party asks for it.
It MUST NOT check, and MUST report as not checked, with no code and nothing resolved for it, an attestation of a kind it does not recognise, one of a kind no requirement names (**Required kinds**), and one whose credential, once it keeps rules 1 and 2 below, is about the Card's `id` or its `responsibleParty` where no requirement of its kind names that party.
A relying party that wants an attestation checked where a Card carries one, without refusing a Card that carries none, states a requirement that the Card need not meet.

**Checks.** A Verifier holds any other attestation to the rules below, and refuses a credential that breaks one with the code the rule, or the lettered check of it the credential breaks, names.

> **Implementer Quick Reference (Non-Normative Summary of Rules 1–7):**
>
> | Stage | Requires DID Resolution? | What Is Verified | Refusal Code(s) |
> |---|---|---|---|
> | **Pre-check (Not Checked)** | No | Unknown kind, unrequested kind, or unrequested party (`id` / `responsibleParty`) | *(Skip — no resolution, no code)* |
> | **Rule 1 · Well-Formed** | No | VC 1.1 or 2.0 shape, 1 issuer DID & 1 subject DID, strict base64url JWT parts, RFC 3339 UTC dates, RFC 8785 representability | `attestation_malformed` |
> | **Rule 2 · Kind & Context** | No | `type` matches credential's own type (exactly one known kind); `@context` has base context `[0]` + attestation context `[1]`; `verificationLevel` ∈ `IAL1..IAL3` for KYC | `attestation_malformed` |
> | **Rule 3 · Subject Binding** | No | Subject DID equals Entity `id` (matching `human` vs org kind) or verified, unrevoked `responsibleParty` (never `principal`) | `attestation_subject_mismatch` (or pending check's transient/policy code) |
> | **Rule 4 · Validity Window** | No | Current time within `[validFrom/issuanceDate, validUntil/expirationDate]` (and JWT `nbf`/`exp`) | `attestation_expired` / `attestation_not_yet_valid` |
> | **Rule 5 · Issuer & Proof** | **Yes** | Resolve issuer DID once (shared across Card); verify `eddsa-jcs-2022` or EdDSA JWT under issuer's `assertionMethod` key | `did_unavailable` / `invalid_proof` |
> | **Rule 6 · Proof Window** | No | Embedded proof `expires`, when stated, is not past | `attestation_expired` |
> | **Rule 7 · Status / Revocation** | **Yes** (if declared) | Check each `credentialStatus` entry via issuer-of-record Bitstring Status List | `delegation_revoked` / `status_unavailable` / `configuration_error` |

Where a credential breaks more than one, the Verifier reports the code of one it breaks, except where a rule below says which.
Which checks it makes first, and which code it reports where several apply, are otherwise its own choice; [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#spec-entity-cardmd-412-attestations) gives the reference implementation's.
A credential, its proof, each status entry it states, a JWT's header and payload, and each verification method of its issuer's DID document state a member when they hold its name, whatever its value, `null` included, so each check holds a member stated as `null` to what it asks of a member stated, and never reads it as one left out.
A Verifier reads the JSON text of a Card, and of each DID document and status list it reads for it, as SPEC.md §7.8 reads a JSON text: of the members of one object that share a name once their escapes are decoded, the lexically last, and a Verifier whose parser keeps another of them, or refuses the text, MUST still read it so.
Two Verifiers that kept different members could otherwise read one credential as two, about two parties, or refuse a Card another accepts.
Rules 1 to 4 need no DID document of the credential's issuer:

1. It is well formed (`attestation_malformed`):
   - (a) It is a credential of one of the two forms that names one issuer DID and one subject DID: its `credentialSubject` is one object, or an array that holds one object.
     A credential as an object is one that states a `proof`, whatever its value, which rule 5(a) holds to one proof: an object that states none is of neither form, while one whose `proof` is `null`, a string or an array is of the object form, and rule 5(a) refuses it (`invalid_proof`).
   - (b) It is a Verifiable Credential of one data model: its `type` lists `VerifiableCredential`, and its `@context` lists the model's base context first, `https://www.w3.org/ns/credentials/v2` for VC Data Model 2.0 [VC-DATA-MODEL-2] or `https://www.w3.org/2018/credentials/v1` for 1.1 [VC-DATA-MODEL-1.1].
   - (c) As a JWT, it is a 1.1 credential in a VC-JWT's `vc` claim, or a 2.0 credential that is the payload, secured with JOSE [VC-JOSE-COSE].
     The JWT's `iss`, when it states one, is the same string as the credential's `issuer`, when that states one, and its `sub` is so the same as the credential's `credentialSubject.id`.
     Either alone names the subject, and either alone the issuer of a 1.1 credential, while a 2.0 credential states its `issuer`, which [VC-DATA-MODEL-2] §4.7 requires of every credential, so a JWT's `iss` alone does not name it.
     Its header's `kid`, when it states one, is a string, as RFC 7515 [RFC7515] §4.1.4 requires, so a `kid` of another type is malformed here and never a key id rule 5(h) reads.
     Its header and payload are read as SPEC.md §7.8 reads a VC-JWT's: of the members of one object that share a name once their escapes are decoded, the lexically last, as RFC 7515 §4 and RFC 7519 [RFC7519] §4 let a JWS or JWT parser read them, and a Verifier whose parser keeps another of them, or refuses the text, MUST still read it so, since two Verifiers that kept different members could read one JWT as two credentials.
   - (d) Each of a JWT's three parts is base64url as RFC 7515 [RFC7515] §2 writes it, with no set bits past its last byte, as RFC 4648 [RFC4648] §3.5 has an encoder write them, so each JWT has one spelling.
   - (e) It states its window with its model's members only, `validFrom` and `validUntil` in 2.0, and in 1.1 `expirationDate` and `issuanceDate`, which 1.1 requires and a VC-JWT may state as its `nbf`.
   - (f) Each date of its window, these members and the `expires` of each proof rule 5(a) reads (rule 6), is an RFC 3339 date-time with its offset from UTC (SPEC.md §6.6), in 1.1 as in 2.0, although a 1.1 date, an XML Schema `dateTime`, may leave its offset out, since such a date names no one instant to hold a window to.
     A JWT's `exp` and `nbf` are each a finite NumericDate.
     Its proof's `created`, which bounds no window, is held by rule 5.
   - (g) Its `credentialStatus`, when it states one, is an object or an array of objects, each stating its `type` as a string or a non-empty array of strings, as [VC-DATA-MODEL-2] §4.10 and [VC-DATA-MODEL-1.1] §4.9 require, and each `BitstringStatusListEntry` stating its `statusPurpose` as a string, as Bitstring Status List v1.0 [BITSTRING-STATUS-LIST] §2.1 requires.
   - (h) A credential as an object has an RFC 8785 [RFC8785] form, the JSON its proof signs, so it holds no number that is not finite and no string that is not well-formed Unicode.
     RFC 8785 §3.2.2.3 writes every finite number as ECMA-262 does, an integer beyond 2^53 among them, and asks only that an issuer SHOULD avoid such an integer (its Appendix B), so a Verifier MUST NOT refuse a credential for holding one.
     A credential without that form can carry no proof that verifies, so it is refused as malformed, never with the code of a check that could not decide.
   - (i) Its arrays and objects nest no more than 64 levels deep, the protocol's nesting bound, counted as SPEC.md §7.8 counts a credential's: a credential as an object is level 1, its `proof` included, and a JWT's header and payload are each counted from their outermost array or object.
     A Verifier MUST accept a credential nested exactly 64 levels deep, and counts the levels before it parses, copies or canonicalizes what it counts, so whether it reads a credential never turns on how deep a value its runtime can walk.
   - (j) A credential as an object states the same `@context` as each proof rule 5(a) reads that states one.
     An `eddsa-jcs-2022` proof that states an `@context` is checked with it in place of the credential's own, which need only start with it ([VC-DI-EDDSA] §3.3.2), so a context the credential lists past it is not signed, and anyone could append the attestation context to a credential its issuer signed without it.

   A credential that breaks any of them is `attestation_malformed`, never the code of a check that could not decide, even where its issuer's DID document could not be read: what makes it malformed is in the credential, and asking again does not change it.
2. Its own `type` lists the attestation's `type` and no other kind this version defines, its `@context` is as **Context** says, and its subject's `verificationLevel` and `provider` are as the table above says for its kind (`attestation_malformed`, never the code of a check that could not decide, as for rule 1).
3. It is about a party the Card is bound to, and one its kind can be about (`attestation_subject_mismatch`, or the code of the check that could not decide whether the Card binds its `responsibleParty`).
   Its subject is that party when the two are one DID, compared as rule 4 compares an issuer with a trusted one, however the credential spells it: a spelling decides no resolution, so no form is asked of it.
4. Its issuer is one the Verifier trusts for it, and the credential spells it in normal form (`untrusted_issuer`). For an attestation, the issuers trusted are those the relying party's requirements of its kind name for the party its credential is about (**Required kinds**), and for both parties where the Card names its own `id` as its `responsibleParty` and the credential is about that DID, whether or not the Card binds the `responsibleParty`, since the credential is about the Entity either way; for a capability credential, they are the Verifier's trusted issuers (§9.5). The credential's issuer is compared with each as one DID, a `did:web` DID's host with its ASCII letters in either case and each segment in one percent-encoding, and a `did:webvh` DID's location after its SCID as a `did:web` DID's, and is trusted only in normal form: a `did:web` DID with its host's ASCII letters in lower case, its other characters as they are, and each segment decoded and written again with ASCII letters, digits, `.`, `-` and `_` as they are and every other character as `%` and two upper-case hexadecimal digits per UTF-8 byte, which is always a DID; a `did:webvh` DID with its SCID as written and its location after it written so; and any other DID as written. A `did:webvh` DID with no location after its SCID, which did:webvh v1.0 does not allow (§5.5), has no normal form, and nor has a `did:web` DID, or a `did:webvh` DID's location, with a segment whose percent-encoding is malformed, or decodes to bytes that are not UTF-8; a DID with no normal form is the same DID as none, its own spelling included. Only ASCII letters are folded, since a DNS name is case-insensitive in those alone (RFC 4343 [RFC4343] §2): a host that Unicode case mapping would fold into another, such as one holding `K` (U+212A KELVIN SIGN), names another DID. A resolver reads each spelling of a DID as a DID of its own, so a Verifier that trusted every spelling could be made to resolve one trusted issuer once per spelling (§12.12). An issuer MUST therefore spell its DID in normal form wherever a credential it issues names it, as its `issuer`, a JWT's `iss`, and the DID of the key that signs it, and its DID document MUST give that key's `id` with its DID in the same form, since rule 5 holds the key to the issuer as the credential spells it; a credential spelled otherwise never verifies.
5. Its proof verifies under a key its issuer's DID document lists under `assertionMethod`.
   The checks (a) to (e), for each proof of a credential as an object it reads, and (f) to (i), for a credential as a JWT, need no DID document:
   - (a) A credential as an object carries at least one `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite, as its `proof` or as a member of a proof set, a `proof` stated as an array of objects ([VC-DATA-INTEGRITY] §2.1) (`invalid_proof`).
     A Verifier reads each such proof and no other, as [VC-DATA-INTEGRITY] §4.5 lets a verifier verify a subset of a proof set: a proof of another type or cryptosuite is held to no rule, so an issuer may add one, such as a proof of a post-quantum suite a later version defines, beside its `eddsa-jcs-2022` proof, and a Verifier of this version still reads the credential.
     Each proof it reads is held to (b) to (e) and (k) to (m), and the credential's proof verifies only when each does; a `proof` that is neither an object nor an array of objects, an empty array and an array that holds no `eddsa-jcs-2022` proof are `invalid_proof`.
     A proof it reads that states `previousProof` is a member of a proof chain, not one proof, whose verification [VC-DATA-INTEGRITY] raises an error for when the proof it names is not there (`invalid_proof`).
     Where more than one proof it reads fails a check, the Verifier reports the code of one of them; [VC-DATA-INTEGRITY] §2.1 reads a proof set as unordered.
   - (b) The proof is made for `assertionMethod` (`key_not_authorized` for a proof made for another or no purpose).
   - (c) Its `verificationMethod` is the credential's issuer as the same string, then `#` and a fragment of at least one character, written as RFC 3986 [RFC3986] §3.5 writes a `fragment`, as [DID-CORE] §3.2 writes a DID URL's, so a DID URL with no path and no query (`key_not_authorized`): a space, a second `#`, a character outside ASCII or a `%` that opens no two hexadecimal digits makes it none.
   - (d) Its `proofValue` is a base58btc multibase Ed25519 signature (`invalid_proof`).
   - (e) Its `created`, when it states one, is a date as SPEC.md §6.6 defines one, an RFC 3339 date-time with its offset from UTC, written with its `T` and any `Z` in upper case as an `xsd:dateTimeStamp` writes them, as [VC-DATA-INTEGRITY] §2.1 requires and as verifying an `eddsa-jcs-2022` proof checks ([VC-DI-EDDSA] §3.3.2 step 6, §3.3.5 step 3) (`invalid_proof`).
   - (f) A credential as a JWT is signed with the `alg` `EdDSA`, or `Ed25519`, the name [RFC9864] registers for the same signature (`invalid_proof`).
   - (g) Its header states neither `crit` nor `b64`, since RFC 7797 [RFC7797] §7 forbids a JWT `b64` and this version defines no extension `crit` could name (`invalid_proof`).
   - (h) Its header's `kid`, when it states one, is written as an object's `verificationMethod` is, or as `#` and such a fragment alone (`key_not_authorized`).
   - (i) Its signature is 64 bytes, the length of the Ed25519 signature both `alg`s name (`invalid_proof`).

   The checks (j) to (m) read the issuer's DID document:
   - (j) Its issuer's DID document is read (the code Appendix D.6 gives for why it could not be read).
   - (k) The key is one that document lists under `assertionMethod`: the key a credential as an object's `verificationMethod` names; the key a JWT's `kid` names, or, when its header states no `kid`, the first key the document lists under `assertionMethod` (`key_not_authorized`).
     The document lists it there by reference or embedded ([CID] §3.3), and it is looked for only among the methods in `verificationMethod` and those `assertionMethod` embeds, never among those another relationship embeds.
     It is a conforming verification method, whose `id`, `type` and `controller` are non-empty strings ([CID] §3.3 step 8), and its `controller` is the issuer's DID (step 10), so a document cannot list as the issuer's a key another DID controls.
     An id that more than one of those methods has, written as an absolute DID URL of the issuer or a `#fragment`, names no method, whether or not each of them conforms or names the issuer as its `controller`, so it names no key; these are the rules SPEC.md §6.2 holds a delegation's key to.
   - (l) That key is a usable Ed25519 key (`did_invalid`): a 32-byte Ed25519 public key (RFC 8032 [RFC8032] §5.1.5) that is no encoding of a point of small order, of order 1, 2, 4 or 8, its sign bit set or clear and its encoding canonical or not.
     The key is the one the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58` the verification method states gives, taken in that order and not in the order the document writes them: a `publicKeyJwk` whose `kty` is `OKP` and `crv` is `Ed25519` gives it as its `x`; a `publicKeyMultibase` is a Multikey ([CID] §2.2.2), the multibase prefix `z` and then, in base58btc, the header `0xed 0x01` and the 32 bytes of the key; and a `publicKeyBase58` is the 32 bytes of the key alone in base58btc.
     A JWK's `x` is the key's 32 bytes in base64url as RFC 7515 §2 writes it, 43 characters with no padding and no white space, the bits of its last character past the last byte zero as RFC 4648 §3.5 has an encoder write them, as rule 1(d) holds a JWT's segments, so an `x` written any other way gives no key.
     No member of the JWK but `kty`, `crv` and `x` is read, so one that also states `use` or `key_ops` gives the same key, whichever form the credential takes.
     A method that states more than one of them, which [CID] §2.2.1 asks a method not to do, gives the key the first of them in that order gives, whatever the others state, so every Verifier reads one key from it.
     Under a key of small order the signature whose R is the identity point and whose S is 0 verifies for every message, since RFC 8032 §5.1.7 checks no order, so anyone could sign as the issuer.
     Thirty-two bytes that encode no point of the curve pass this check, and no signature verifies under them (m), since RFC 8032 §5.1.7 decodes the key before it checks anything.
   - (m) The signature verifies under that key (`invalid_proof`), as [VC-DI-EDDSA] §3.3.2 verifies an `eddsa-jcs-2022` proof: one that states no `@context` is checked with none in the configuration it signed.
     The allowance SPEC.md §6.10 makes during 1.x, for a proof on a delegation or a status list whose configuration signed the credential's `@context` without stating it, is for the shape issuers wrote for those, and does not apply to a credential a Card carries.
     RFC 8032 §5.1.7 lets a verifier check the cofactored equation or the cofactorless one, and asks no check of the order of a signature's R, so two Verifiers may differ on a signature only the holder of the issuer's key can make, such as one whose R is the identity point; this version does not settle it, and no conformance vector holds one, since such a signature binds the issuer to nothing it did not sign.
6. The Verifier's clock is inside its window: at or after the latest start it states, of `validFrom`, `issuanceDate` and a JWT's `nbf`, and at or before the earliest end, of `validUntil`, `expirationDate`, the `expires` of each proof rule 5(a) reads and a JWT's `exp` (`attestation_not_yet_valid`, `attestation_expired`). A Verifier that holds instants to a coarser precision than a bound is written to, such as the millisecond, reads a start as the first instant of that precision at or after it and an end as the last at or before it, so it never admits a clock outside the window. A Verifier MAY hold each bound with a clock tolerance of no more than 600 seconds.
7. Its status holds: each status entry it states [BITSTRING-STATUS-LIST], but those (a) leaves unread, is read, and its bit is clear.
   - (a) A `BitstringStatusListEntry` of the purpose `refresh` or `message` says nothing of whether the credential holds, so it is not read.
     An entry of another type is never left unread for the purpose it states, or for stating none, since what a purpose means is for the entry's type to define, so (b) holds each such entry.
     An entry whose `type` is an array is a `BitstringStatusListEntry` when the array lists that type, wherever it lists it, since an array states each type it lists.
   - (b) The Verifier has a checker to read each entry it reads (`configuration_error` when it has none for an entry of its type or purpose, since it then cannot show the credential is not revoked or suspended, and the credential is not at fault).
     An entry of another type than `BitstringStatusListEntry`, such as a `StatusList2021Entry`, or of a purpose other than the four Bitstring Status List v1.0 §2.1 defines, which §2.1 lets an issuer name, is one this version defines no reading of, so the Verifier has no checker for it.
   - (c) The checker can read the entry (`attestation_malformed` for an entry it cannot read): its `statusListIndex` is a string of the ASCII digits 0 to 9, which may open with zeros, naming the bit of its value (Bitstring Status List v1.0 §2.1), a value of at most 2^53 - 1, as SPEC.md §6.6 bounds it; its `statusListCredential` is a string that is an absolute URL, a `URI` as RFC 3986 [RFC3986] §3 defines one, as SPEC.md §6.6 reads it; its `statusSize`, when it states one, is 1; and its `id`, when it states one, is not the URL of its list (SPEC.md §6.6).
     So an entry no list could answer makes the credential `attestation_malformed`, never the code of a list that could not be read, whether or not any list can be read: what makes the entry unreadable is in the entry, and no read of a list changes it.
   - (d) The entry's list is read from a list whose keeper (SPEC.md §6.6) is the credential's issuer or the issuer the Verifier's configuration binds the list's URL to (the code Appendix D.6 gives for why the list, or its signer's DID document, could not be read).
     A list is read as a credential as an object with its proof embedded, as SPEC.md §6.6 reads one, so a list secured otherwise, such as one served as a compact JWT as [VC-JOSE-COSE] secures it, is one whose proof does not verify (`status_signer_untrusted`, Appendix D.6), which asking again will not change.
     A list is served as a compact JWT when what is served, with the JSON whitespace around it (RFC 8259 [RFC8259] §2: space, horizontal tab, line feed and carriage return) removed, or the JSON string it is, is base64url characters in three parts joined by `.`, the first part not empty.
   - (e) The entry's bit is clear (`attestation_revoked` for a revocation entry, `attestation_suspended` for a suspension entry).
     An index at or past the end of the list names no bit (SPEC.md §6.6), and no later read of the list changes that (`attestation_malformed`).

   A credential an entry of which was read with its bit set is refused with the code of such an entry, never the code of an entry that could not be read: a list that answers for the credential has then shown it revoked or suspended, and asking again cannot change that.
   When no entry's bit is set, a credential an entry of which could not be read is refused with the code of such an entry, and it holds only when every entry was read with its bit clear.
   A suspension, unlike a revocation, may be lifted: a credential refused as `attestation_suspended` verifies again once its issuer clears the bit.

**Refusing the Card.** An attestation supports a claim about the Entity or its responsible party, and gates the Card only where the relying party requires its kind.
A Verifier MUST NOT change a Card's level for an attestation, and MUST NOT refuse a Card for one no requirement of its relying party needs: one not checked, or one that does not verify where no requirement it could meet gates the Card.
It reports each attestation it checked with whether it verified and, when not, the code of why, and each it did not check as not checked, and MAY report one of a kind it does not recognise as unrecognised.
How a display shows these reports, and how a system that scores Entities counts them, is advice, not a rule of this profile (§12.13).

**Required kinds.** A relying party that requires a verified KYC or KYB credential states the requirement to its Verifier.
A requirement names a kind this version defines, as `type`; whose credential it requires, as `subject`: `entity` for the Entity's, or `responsibleParty` for the Card's responsible party's; the DIDs of the issuers the relying party trusts for it, as `issuers`, at least one; for a `KYCCredential` only, the lowest `verificationLevel` it takes, as `minLevel`, in the order `IAL1`, `IAL2`, `IAL3`; and, as `required`, whether the Card must meet it, `true` when left out.
An issuer one requirement names is trusted only for its kind and its party, and meets no other requirement, so a relying party that trusts one issuer for the Entity and another for its responsible party states two requirements.
A Verifier MUST NOT take a requirement it could not hold a Card to: of a kind it does not recognise, with a `subject` that is not one of the two, with no issuer or one that is not a DID, with a level on a kind that states none, with a `required` that is not a boolean, or with another member, which may be a misspelt one.
It MUST NOT take a requirement without the means to check the attestations it requires.

**Deciding a requirement.** Once it has checked the Card's attestations, a Verifier decides each requirement by the first of these steps that applies:

1. **No party.** Its `subject` is `responsibleParty`, and the Card names none, or a check decided that the Card does not bind it (**Subject**): it is not met, with `attestation_required`.
2. **Binding not decided.** Its `subject` is `responsibleParty`, and the checks of whether the Card binds it could not decide: it is not met, with the code **Subject** gives.
3. **No possible kind.** The party it names is the Entity, or a `responsibleParty` that is the Card's own `id`, and its kind cannot be about an Entity of the Card's `entityType` (**About**): it is not met, with `attestation_required`.
4. **Met.** An attestation of its kind on the Card verified, about its party, from one of its issuers spelled in normal form (rule 4), at its `minLevel` or above where it names one: it is met.
5. **Not met.** Otherwise it is not met. A candidate is an attestation of its kind that was checked, did not verify, and could have met it: as far as its credential could be read, it is about the requirement's party, from one of its issuers spelled in normal form (rule 4), so that an issuer refused for its spelling is no candidate, and, where the requirement names a `minLevel`, at that level or above, a credential that could not be read to state its subject, its issuer or such a level being one that could have. A credential that breaks rule 1 could not be read to state any of them; one that keeps rule 1 was read to state its subject and its issuer, and its level where its subject's `verificationLevel` is a level the table names, whichever later rule it broke. The requirement's code is that of a candidate whose code is transient where there is one, since asking again may meet the requirement; otherwise that of a candidate; and `attestation_required` when there is none.

Steps 1 and 2 hold a requirement of the `responsibleParty` to the binding even where the Card names its own `id` as its `responsibleParty`, and an attestation about that DID counts for the Entity whether or not the Card binds it.
A Verifier MUST refuse a Card that does not meet a requirement whose `required` is not `false`, with the code step 1, 2, 3 or 5 gives it (§11.1 step 6).
A requirement whose `required` is `false` is decided and reported as any other, and refuses nothing.

A relying party decides a requirement from the Verifier's answer to that requirement, never from an entry of the report alone: an entry reported verified is from an issuer some requirement of its kind names for the party it is about, which need not be an issuer this requirement names, nor at its level.
A met requirement says that the Card's Entity, or its responsible party, passed the check its issuer made.
A Card is public, and any caller can present one, so a met requirement speaks for the caller only when the caller's per-request proof (§8) verified and its DID is the Card's `id`, compared as §11.1 step 2 compares them.
A Verifier MUST report with each met requirement whether it speaks for the caller so.
A relying party that grants a caller anything for a met requirement MUST hold the caller to that proof.
A code that says the Verifier could not decide, one that is transient, that its own configuration is incomplete, `configuration_error`, or that its own policy refused a host, `host_refused`, says nothing about the Entity.
The transient codes are `did_unavailable`, `status_unavailable`, `deadline_exceeded` and `runtime_error`, the code of a check that throws (§11.3), since each says something the Verifier depends on failed and asking again may decide otherwise; no other code is transient (Appendix D.6).

Ignoring a kind loses nothing, because an attestation only supports a claim: one a Verifier cannot check supports nothing at that Verifier, which then treats the claim as unproven.
A kind whose absence a Verifier must notice, such as a restriction or a suspension, MUST NOT be defined as an attestation; it belongs in revocation status (§10.3), which a Verifier reads whatever kinds it knows.

### 4.2 Claim-minimalism

A Card ASSERTS only identity + type + declared capabilities + accountability *locators*. Everything
trust-bearing - accountability (`responsibleParty` verified via `delegationRef`), attested
capabilities (L2), KYC/KYB (`attestations`) - MUST be PROVEN by referenced, signed credentials that
a Verifier resolves and checks, and MUST NOT be treated as true merely because the Card asserts it.
This holds at L1 too, where the Card proves only that its DID's key is held (§9.1): a capability declared as a bare string is the Entity's word alone, which a Verifier MAY show and MUST NOT treat as attested.
A Card builder MUST NOT set `conformanceLevel` on emit.

### 4.3 The proof is never on the Card

The per-request holder-of-key proof (§8) MUST NOT appear on any static Card or any discovery
projection (§6). It rides per-request `_meta` only. `proofProfile` merely NAMES the profile a
Verifier should expect; a stripped `proofProfile` MUST NOT be treated as a failure.

---

## 5. Anchoring (NORMATIVE)

### 5.1 DID methods

- **`did:web` or `did:webvh` is REQUIRED** for any Entity that is accountable or KYC/KYB-bearing.
  This binds the Entity, in the DID it takes for the Card it presents: a Verifier does not refuse a Card, or leave an attestation on it unchecked or uncounted, for its Entity's DID method.
  A `did:web` Entity is domain-anchored: its DID document is served from its own origin, and the Card gains
  the holder-of-key + Verifiable-Credential layer **on top of** DNS+TLS namespace trust.
- **`did:webvh`** (did:webvh v1.0 [DID-WEBVH]) is domain-anchored as `did:web` is, its log served from its own location, and adds a verifiable history.
  Its DID names the hash of its log's first entry, each later entry is signed by an update key that the entries before it authorize (§5.5 rule 3), and its DID document is the `state` of an entry of a log a Verifier checks whole (§5.5).
  It takes every place this profile gives `did:web`: an Entity's `id`, `responsibleParty` and `principal`, a proof's `kid` (§8.2), and the issuer of a delegation credential or of a status list (§10).
- **`did:key` is permitted** for development / ephemeral Entities and for `human` principals. A
  `did:key` Card is self-asserted (identity + type + L1 capabilities + holder-of-key-on-use only);
  it has no domain anchor and therefore MUST NOT be resolved by discovery (it must be supplied
  directly, §6.5). An Entity MAY be `did:key` while its `responsibleParty` is `did:web` (an
  ephemeral agent accountable to a registered org), or `did:webvh`.

### 5.2 did:web ADDS on top of DNS (explicit)

`did:web` does not replace DNS namespace trust; it **adds** two things DNS alone cannot give: (a) a
resolvable set of verification keys enabling holder-of-key proofs, and (b) Verifiable Credentials
that are offline-verifiable independent of a live fetch. The anchor's *resolution* still trusts
DNS+TLS and a domain takeover still compromises the anchor; §12.8 gives the residual risk and
hardening guidance.
A `did:webvh` adds a third: a log whose entries are bound to the DID and signed by keys the log holds in force, so the document it gives is checked against the DID itself, not only against the host that serves it (§5.5, §12.8).

### 5.3 The `KyaOsEntityCard` DID-document service

The Card's **canonical home** is a `service` entry on the Entity's DID document, a `did:web`'s `did.json` or the document a `did:webvh`'s log resolves to (§5.5):

```json
{ "id": "#kya-os-card", "type": "KyaOsEntityCard",
  "serviceEndpoint": "https://host/{path}/card.json" }
```

KYA-OS owns exactly one registered string: the service **type** `KyaOsEntityCard` (§14.4). W3C
deliberately decentralizes DID service types, so no central registration is required. The service
entry is the **canonical** card home. A bare `did:web:host` org root has no path segment to derive a
`card.json` from, so it additionally publishes at the well-known path
`/.well-known/kya-os-card.json` (§5.4) - origin-authenticated on the entity's own host, mirroring
did:web's own `/.well-known/did.json`.
For a `did:webvh` the service entry is the only home: a Verifier finds its Card through the `KyaOsEntityCard` service of the document its verified log resolves to, and through nothing else.

### 5.4 URL derivation

For a path-form `did:web`, with percent-decoded segments `host:seg1:…:segN`:

- **DID document:** `did:web:host:a:b → https://host/a/b/did.json`; a bare `did:web:host →
  https://host/.well-known/did.json`.
- **Card:** `did:web:host:a:b → https://host/a/b/card.json`. A bare `did:web:host` has no path
  segment, so it derives the well-known card path `https://host/.well-known/kya-os-card.json`,
  mirroring the bare-host `.well-known/did.json` rule above. This is origin-authenticated (same host
  as the DID document, https-only) and lets org roots - including the default trusted issuer -
  publish via the shipped helpers. The `KyaOsEntityCard` service entry remains the canonical pointer
  and the two-step `did.json → service entry` resolve stays gated on it; the well-known path is the
  direct-derivation fallback, not a bypass of the service entry. A non-`did:web` DID (e.g.
  `did:key`) has no web home, so a direct card-URL derivation for it MUST fail closed.

For a `did:webvh`, whose location is written as a `did:web`'s after its SCID:

- **DID log:** `did:webvh:{SCID}:host:a:b -> https://host/a/b/did.jsonl`; a bare `did:webvh:{SCID}:host -> https://host/.well-known/did.jsonl`.
  The witness file, `did-witness.json`, is beside the log.
- **Card:** none is derived.
  A `did:webvh` names its Card only through its document's `KyaOsEntityCard` service (§5.3), so a direct card-URL derivation for it MUST fail closed, as for a `did:key`.
- **Never `did.json`:** a Verifier MUST NOT read `https://host/a/b/did.json`, the document of the `did:web` of the same location, for a `did:webvh` (§5.5).

### 5.5 did:webvh resolution

A `did:webvh` DID is one of did:webvh v1.0 [DID-WEBVH], `did:webvh:{SCID}:{location}`.
Its DID document is not served on its own: it is the `state` of an entry of the DID's log, `did.jsonl`, which a Verifier MUST verify whole before it uses any entry.
This section states what a Verifier of this profile does; the log's formats and hashes are those [DID-WEBVH] defines.

**Reading.** A Verifier reads the log at the URL §5.4 derives, and the witness file beside it when the log names witnesses, as it reads a `did:web` document: through the SSRF-hardened fetch of §6.6, under the limits a DID document read has (SPEC.md §4.4.2).
It reads those two URLs and no other, both derived from the DID alone: a URL beside them that the method would have it read, on another host or path or with a query, is refused before it is read.
A log it cannot read resolves nothing.
Each line of the log is one entry, as JSON Lines writes it, so a log with a blank line between two entries is refused.

A Verifier SHOULD bound the work a log can ask of it: the entries it holds, the signatures it checks, entry proofs and witness proofs together, and the time the whole resolution takes.
That work comes before the signature the DID names a key for is checked, and a `did:webvh` DID costs nothing to mint, so whoever can send a Verifier a DID, in a `kid` or a Card `id`, can ask it for that work.
A deadline bounds that work only where the Verifier's clock advances while it computes; on a runtime whose clock advances only at I/O, such as Cloudflare Workers, a deadline bounds the reads and other waits, and the bound on signatures checked is the bound on the CPU spent.
A bound refuses a log for what it costs the Verifier, not for a fault in it, so a sound log can outgrow one: a DID whose keys rotate daily writes some 365 entries a year.
A Verifier that checks only the entries added since it last verified the log (**Caching and rollback**, below) spends on each read the work of those entries, whatever the log's length.

A Verifier SHOULD also bound how many logs it checks at once, so that a flood of new DIDs waits, or is refused as unavailable, rather than spending its CPU without limit.

**Verifying.** A Verifier MUST refuse the DID unless all of these hold:

1. the first entry names the method version `did:webvh:1.0`, and hashes to the SCID the DID names;
2. each entry's `versionId` is its place in the log and the hash of the entry with the `versionId` of the entry before it (for the first entry, the SCID), so that no entry can be changed, dropped or moved without breaking every hash after it;
3. each entry carries a Data Integrity proof (`eddsa-jcs-2022`) that verifies under an update key in force for it: one the entry before it left in `updateKeys`, or, where that entry committed to `nextKeyHashes` (pre-rotation), one of the keys the entry itself names, each of which hashes to one of those commitments;
4. each `versionTime` is later than the one before it, and none is later than the Verifier's clock plus its skew;
5. no entry follows one that deactivates the DID;
6. an entry under a witness threshold, the one in force before it or the one it is first to set, has approvals of it or of a later entry from at least that many of the witnesses named, in the witness file; and
7. the document of the entry used names the DID as its `id`.

A log that fails any check refuses the DID, the entries before the one that fails included.

**Which entry.** A live request (§11.2) is verified against the log's last entry, as it is against a `did:web` document read now.
Evidence verified after it was signed, such as an audit record or a receipt, MAY be verified against the entry in force when it was signed: the last entry whose `versionTime` is at or before that time, the whole log still verified.
That time MUST be one the Verifier has from outside the evidence's own signature, such as when it recorded the evidence, since whoever holds a key rotated out of the log can sign any time they like.
A key rotated out of the log therefore verifies nothing signed after it was rotated out, and no live request.
Evidence signed before the log's first entry resolves nothing, and neither does a DID whose entry in force deactivates it.

**Witnesses.** Witnesses are OPTIONAL: a Verifier holds a log that names witnesses to the threshold it names, and accepts a log that names none.
A Verifier MAY require witnesses by policy, and then refuses a DID whose entry in force names none.
An approval of an entry approves every entry before it, so a Verifier needs, of each witness, one approval that verifies, the latest it can find.

**Caching and rollback.** A Verifier MAY cache a resolved document as it caches a `did:web` document, by the DID and the signing time it was resolved at, none for a live request, with the version of the log it came from.
It MUST NOT serve a cached document of a version older than the last version of the DID's log it has seen since.
It MAY cache a log it has verified the same way, by the DID alone, and resolve the DID at another signing time from it without reading or checking the log again, under the same rule: a cached log older than the last version seen is not used.
Evidence signed at many times then costs one verification of each DID's log, not one for each signing time.
A Verifier that holds a log it has verified MAY check a later read of the same DID's log from the first entry after the last one it verified, where the later read holds, at that last entry's place, the same `versionId`.
Check 2 makes that `versionId` fix every entry before it, so checks 1 to 6 still hold of them and need not be run again for the log to be verified whole: the Verifier runs checks 2 to 6 on the new entries alone, taking the last entry it verified as the entry before the first of them, and check 7 on the entry it uses.
A bound on the work of one read then bounds the entries added since the last, not the log.
did:webvh v1.0 has no way to shorten a log, replacing entries no Verifier needs to read with a proof that they verified; that is for the method to define (§15.7).

It MUST keep the last version it has seen of each DID's log, its number, its `versionId` and whether it deactivates the DID, once the log passes checks 1 to 6 above, whatever it then decides of the DID, so that a log whose last entry deactivates the DID, whose document check 7 refuses, or that its policy refuses, is still a version seen.
It MUST refuse a log that ends before that version, holds another entry at it, or does not end in a deactivation it has seen, for a live request and at any signing time alike.

A server that serves an older copy of the log, from before a key was rotated out or the DID deactivated, or a rewritten one, then gets the DID refused, never resolved to that older entry, and a DID once seen deactivated never resolves for a live request again.
A Verifier SHOULD hold every resolution it makes, by any of its parts, to one record of these versions, and a Verifier that runs as several processes, or restarts, SHOULD keep that record where it outlives each process.
A Verifier that forgets a DID's last version loses rollback protection for it (§12.8).

**The `did:web` of the same location.** A `did:webvh` controller MAY also publish a `did:web` document at the same location.
They are two DIDs: a Card names one of them, and a Verifier MUST NOT resolve one in place of the other, nor take a key, a service or a Card found under one as the other's.
`alsoKnownAs` does not join them, in either document: a `did:web` document read in place of a `did:webvh` would skip every check above.

---

## 6. Discovery Projections (NORMATIVE)

One canonical Card is PROJECTED onto four rails. Each projection is a pure, deterministic function
of one Card (no I/O, no crypto) and references the SAME canonical `card.json` endpoint (§5.3), so a
Verifier always lands back on one source of truth.

**Graceful-degradation contract (applies to every projection):** an unaware peer MUST be able to
ignore the KYA-OS projection without rejecting the underlying rail's document, and a *stripped*
KYA-OS projection MUST degrade to a fetch of the canonical `card.json` (or to "no KYA-OS layer"),
never to a hard failure.

### 6.1 MCP `server.json` / `catalog.json` `_meta["org.kya-os/card"]`

The value under the reverse-DNS key `org.kya-os/card` is EITHER an inline **claim-minimal summary**:

```json
{ "org.kya-os/card": { "id": "did:web:…", "entityType": "agent", "name": "…",
  "capabilities": ["…"], "responsibleParty": "did:web:…", "proofProfile": "org.kya-os/proof.v1" } }
```

OR a lazy-fetch reference `{ "org.kya-os/card": { "org.kya-os/cardRef": "<https card.json>" } }`.
A Verifier that finds an inline summary MUST be able to parse it with no fetch; a `cardRef` is
fetched (via §6.6 SafeFetch). The `org.kya-os` reverse-DNS label sits outside the reserved
`modelcontextprotocol/mcp` `_meta` namespace (§14.1); if a registry strips it, the projection
degrades to a fetch of the canonical card, not a failure.

### 6.2 A2A `AgentExtension`

Projected only for `entityType: "agent"` (the sole A2A principal); projecting any other type MUST
fail closed. The entry occupies `AgentCard.capabilities.extensions[]`:

```json
{ "uri": "https://kya-os.org/a2a/ext/entity-card/v1",
  "description": "KYA-OS typed DID-anchored holder-of-key identity",
  "required": false,
  "params": { "id": "did:web:…", "entityType": "agent",
    "cardUrl": "https://host/{path}/card.json", "proofProfile": "org.kya-os/proof.v1" } }
```

The extension version is pinned **in the URI**. `required: false` (the default) IS the
graceful-degradation contract: an unaware A2A peer ignores the extension rather than rejecting the
AgentCard. The extension is activated by the `A2A-Extensions` request/response header.

### 6.3 NANDA `AgentFacts`

The uniquely-KYA-OS axes live under a `kya:` JSON-LD `@context`:

```json
{ "@context": { "kya": "https://kya-os.org/ns/agentfacts/v1#" },
  "id": "did:web:…", "agent_name": "…", "kya:entityType": "agent",
  "capabilities": ["…"],
  "kya:conformanceLevel": "L2", "kya:proofProfile": "org.kya-os/proof.v1",
  "kya:delegationRef": "vc_root>del_123" }
```

Optional fields are omitted when absent (claim-minimalism; deterministic output). Unknown JSON-LD
keys MUST be preserved by conforming NANDA consumers, which is the graceful-degradation contract on
this rail.

The projection names the delegation chain (`kya:delegationRef`) and not the Responsible Party.
A consumer that needs the Responsible Party resolves the Card and verifies that chain (§10, §11).

### 6.4 MCP `catalog.json` index entry

A catalog index row is always **by-ref** (the index stays cheap; the card lazy-fetches):

```json
{ "name": "…", "_meta": { "org.kya-os/card": { "org.kya-os/cardRef": "<https card.json>" } } }
```

### 6.5 Resolution

A Verifier resolves a Card from any of: a bare `did:web` or `did:webvh`, or `{ did }` (two-step: `did.json` ->
`KyaOsEntityCard` service -> `card.json`); `{ cardUrl }`; `{ serverMeta }` (inline summary parses
with no fetch, a `cardRef` is fetched); `{ a2a }` (follow `params.cardUrl`); or `{ agentFacts }`
(two-step from the AgentFacts `id`). Every outbound fetch MUST go through the SafeFetch seam
(§6.6). A `did:key` Card MUST NOT be resolved (no anchor); it is supplied directly.
A `did:webvh` takes the same two steps from the document its verified log gives (§5.5): `did.jsonl -> KyaOsEntityCard service -> card.json`.

### 6.6 SafeFetch (SSRF hardening, MANDATORY)

Because resolution follows attacker-influenced URLs across four surfaces, every outbound fetch
(card, DID document, DID log and witness file, JWKS, status list) MUST be routed through an SSRF-hardened fetch that enforces,
fail-closed: **https-only**; **public-unicast only** - RFC1918, loopback (`127/8`, `::1`),
link-local (`169.254/16` incl. the `169.254.169.254` cloud-metadata endpoint, `fe80::/10`), CGNAT
`100.64/10`, IPv6 ULA `fc00::/7` (incl. `fd00::/8`), multicast, and other non-public ranges are
denied; **resolve-once-and-pin** the connection IP (closing the DNS-rebinding TOCTOU window);
**no cross-origin redirects** (same-origin only, bounded count); and a **response-size cap** and
**timeout**.

A status list the Verifier's own configuration names is the exception, since no attacker chose it, and so is the list a root the Verifier pins names in its own credential once that credential's proof has verified, where that list is at the root's own did:web origin (SPEC.md §4.4.2, §6.6).
A responsible party is such a root only when the Verifier's configuration pins it, not on an accountability verdict alone, since a Verifier that accepts any root lets the presenter be one.
A Verifier MAY read such a list on any host, still pinned: one at a URL or https origin its `statusListIssuers` binds, or the pinned root's own at that root's own did:web origin.
It reads http only at an exact http URL its `statusListIssuers` binds, since over http an on-path party can replay an older signed list from before a revocation, and a redirect from any of them is held to every rule above.
A redirect from such a URL is held to every rule above.

---

## 7. CIMD On-Ramp (NORMATIVE) [TAAWG-NORMATIVE]

CIMD (draft-ietf-oauth-client-id-metadata-document; MCP default since the 2025-11-25 spec;
**verified-at 2026-06-30**) is the L1 on-ramp with zero new infrastructure: the OAuth `client_id`
IS the Entity's `did:web` in HTTPS form, and the `jwks_uri` the authorization server (AS) validates
`private_key_jwt` against IS a mechanical projection of the DID document's keys. OAuth
client-authentication therefore *is* a DID-key proof. This binding - `client_id → did:web or did:webvh →
mandate-VC` - is the second of the two TAAWG-normative primitives.
For a `did:webvh` Entity the `client_id` is its location's HTTPS URL, bound one way (§7.1).

### 7.1 `client_id ⇄ did:web` bijection

```
did:web:host:a:b      ⇄  https://host/a/b
did:web:host%3A3000:a ⇄  https://host:3000/a       (authority colon percent-encoded for ports)
did:web:host          ⇄  https://host
```

`bindClientId(did)` and `didFromClientId(clientId)` are inverse functions; `didFromClientId` is
https-only and fails closed on a non-https or malformed `client_id`.

A `did:webvh` binds one way: `bindClientId` maps `did:webvh:{SCID}:host:a:b` to `https://host/a/b`, its location's URL, and `didFromClientId` never yields a `did:webvh`, since a URL names no SCID.
It yields the `did:web` of that location, which is another DID (§5.5).
A `did:webvh` client therefore declares its DID in `_meta["org.kya-os/did"]` (§7.3) on the `client_id`'s origin, and the bind of §7.4 is checked against the document its verified log resolves to.

### 7.2 `jwks_uri ⇄ DID keys`

`jwks_uri` MUST serve a JWKS that is a mechanical projection of the DID document's
methods listed under `authentication`, by reference or embedded (W3C Controlled Identifiers v1.0 [CID] §3.3).
Each method MUST be defined exactly once among `verificationMethod` and embedded `authentication` entries, have a non-empty `id`, `type` and `controller`, have an id under the document's DID, and name that DID as its `controller`.
Each qualifying Ed25519 (`OKP`) method becomes an `OKP` public JWK with its `kid` preserved (the JWK's own `kid`, else the verification-method `id`) and any private `d` stripped.
Non-Ed25519 methods and methods not authorized under `authentication` are skipped; repeated references project a method only once.
Because the AS validates `private_key_jwt` against this JWKS, validating the client assertion verifies a **DID-key signature authorized for client authentication**.

### 7.3 The CIMD document

The document served at the `client_id` URL is projected from the Card:

```json
{ "client_id": "https://host/{path}",
  "client_name": "<card.name>",
  "token_endpoint_auth_method": "private_key_jwt",
  "jwks_uri": "https://host/{path}/jwks.json",
  "_meta": { "org.kya-os/did": "did:web:…" } }
```

A pure-CIMD client with no declared DID still onboards: its `did:web` is minted from `client_id`
(`cardFromClientMetadata` yields an L1 `entityType: "client"` Card). A `did:key` client is L1-only -
it cannot bind a `did:web` origin and never reaches L2.

### 7.4 Anti-substitution bind (fail-closed)

Before trusting a CIMD binding, a Verifier MUST enforce, fail-closed (`verifyCimdBind`):

1. **origin-equality** - `did:web` or `did:webvh` host origin === `client_id` origin === `jwks_uri` origin (a
   hostile CIMD pointing `jwks_uri` at another origin's keys fails here); and
2. a **reciprocal `alsoKnownAs` bind** - the DID document's `alsoKnownAs` MUST list the `client_id`
   URL, so a CIMD cannot unilaterally claim a DID it does not control.

### 7.5 `cnf.jkt` sender-constraint

The AS SHOULD mint the access token sender-constrained per RFC 9449 [RFC9449], with `cnf.jkt` set to
the RFC 7638 thumbprint of the key that authenticated the `private_key_jwt`. That thumbprint is the
exact sender-constraint the per-request proof carries (§8.6), closing L1 → L3. Where the AS does not
emit `cnf`, verification degrades to **L3-minus** (§8.6, §9.4) rather than failing.

---

## 8. Per-Request Holder-of-Key Proof (NORMATIVE) [TAAWG-NORMATIVE]

`org.kya-os/proof.v1` is a **self-contained**, **sender-constrained**, fail-closed proof that rides
its own `_meta["org.kya-os/request-proof"]` key. There is no session establishment and no handshake;
every request carries its own proof.

A note on the word "stateless", which earlier drafts used for this profile: the proof *object* is
stateless (it references no session and no prior request, and the minter keeps nothing between
requests), but the verification *protocol* is not. Replay prevention requires the Verifier to keep
a nonce store (§11.2 step 11, §12.2), and a Verifier without one MUST fail closed
(`nonce_seam_missing`) rather than skip the check. Where this document says "stateless" it means
stateless proof construction, never stateless verification.

### 8.1 Two proof eras, one key each (coexistence)

Two orthogonal proof profiles may appear on one server, each under its OWN `_meta` key: the
**legacy session-bound** `ProofMeta` (carrying `sessionId` + a handshake nonce; retained untouched
for 1.x backward compatibility) under `_meta["org.kya-os/response-proof"]` (previously `org.kya-os/proof`,
read-accepted for one major version per SPEC.md §7.6), and the **self-contained** `org.kya-os/proof.v1`
specified here under `_meta["org.kya-os/request-proof"]` - the carrier key names the slot by role,
pairing with the response proof's `org.kya-os/response-proof`, and the profile VERSION lives inside
the object, in its `prf` field. Keys carry no versions and no `@` (which MCP's `_meta` key grammar
forbids in a name segment anyway).

Distinct keys let both regimes coexist without either guard seeing -
or rejecting - the other's proof (a shared key made them mutually exclusive: a legacy proof failed
the card schema and a card proof failed the legacy structure check). A Verifier reads the key for
the profile it implements; the object still carries `prf` as a self-describing discriminator. This
document specifies only `org.kya-os/proof.v1`.

**Backward compatibility (carrier key and profile id).** The earlier draft used one string,
`org.kya-os/proof@1`, as both the carrier key and the `prf` profile id. For one major version,
Verifiers MUST accept a proof under that legacy key and MUST accept that legacy `prf` value (the
covered claims are recomputed from the received object, so legacy-profile signatures verify
unchanged); producers emit the canonical `org.kya-os/request-proof` key and `org.kya-os/proof.v1`
profile id, and MAY additionally mirror the proof under the legacy key when targeting verifiers
older than this revision (the same one-major-version allowance as SPEC.md §7.6). When both keys
are present, the canonical key wins.

### 8.2 The proof object

```jsonc
{
  "prf": "org.kya-os/proof.v1",           // profile discriminator (literal)
  "alg": "EdDSA",                         // "EdDSA" (Ed25519) | "ES256" (P-256) - allow-list, no negotiation
  "did": "did:web:…",                     // caller DID (the accountable principal)
  "kid": "did:web:…#key-1",               // signing key id; kid.split('#')[0] MUST == did
  "audience": "did:web:…",                // recipient DID (from its Card) - anti-relay
  "nonce": "<128-bit, client-random or server-issued>",
  "created": 1782820800,                  // epoch seconds
  "expires": 1782820860,                  // epoch seconds; expires-created ≤ 60
  "requestHash": "sha-256=:<b64>:",       // §8.3
  "cnf": { "jkt": "<RFC 7638 thumbprint>" },  // OPTIONAL - §8.6
  "jws": "<detached JWS (EdDSA|ES256): protected..signature>",  // §8.4
  "httpSig": "<raw sig base64url (ed25519 | ecdsa-p256-sha256)>" // OPTIONAL - §8.5 dual carrier
}
```

The proof does not carry the request it signs.
It rides inside that request, in `params._meta`, and `requestHash` is the digest of the request with `_meta` removed (§8.3), which the Verifier recomputes from the request it received.

Lifetime: `expires > created`, and `expires - created` MUST NOT exceed **60 seconds**
(`MAX_TTL_SEC`; default 60). Freshness is checked with a default clock skew of **±5 seconds**
(`DEFAULT_SKEW_SEC`).
A Verifier MAY use another skew, which MUST NOT exceed **600 seconds** (`MAX_SKEW_SEC`), the largest skew of SPEC.md §10.1.
The window is short because a Verifier keeps each nonce it accepts for as long as a proof carrying it could still be fresh (§11.2 step 11, §12.2).
A longer window, or a larger skew, makes that store larger, and leaves a captured proof usable for longer wherever a nonce store is not shared, such as at another instance of the same Verifier.
A proof is minted for one request and sent at once, so a minute leaves room for clock skew and network delay.

### 8.3 Request binding (`requestHash`, RFC 8785 + RFC 9421)

`requestHash` binds the proof to THIS request body.

**Pre-signing transformation (exact).** The covered request is derived from the JSON-RPC call, and
the minter and the Verifier MUST apply the same derivation:

1. Start from the call's `{ method, params }`.
2. Remove the `_meta` member of `params`, if present. `_meta` is the transport-metadata carrier:
   it carries this proof itself (§8.2), and hosts may add their own members to it (MCP's
   `progressToken`, for example), so it can never be part of the signed material. Nothing else is
   removed, and values nested below the other `params` members are not touched.
3. When `params` is then absent, `null`, or an object with no members, the covered request is
   `{ method }` (the `params` key is omitted, not set to `null` or `{}`).
   An array `params` is kept as it is.

The hash is then computed over the covered request:

```
requestHash = "sha-256=:" || base64( SHA-256( JCS(coveredRequest) ) ) || ":"
```

where `JCS` is RFC 8785 [RFC8785] JSON Canonicalization. The result is emitted in the RFC 9421
[RFC9421] Content-Digest structured-field form `sha-256=:<base64>:` so the HTTP Message Signature
sibling (§8.5) can carry it verbatim.

Step 2 is what makes the definition non-circular: the proof rides `params._meta`, so a Verifier
that hashed the received `params` verbatim would be hashing a structure that contains the proof,
and the result could never equal the hash the minter signed (the minter signs before the proof
exists). A Verifier recomputes this exact derivation over the request it received (§11.2 step 6).
The same canonicalizer and request shape are used by the legacy hasher, so a proof minted here
recomputes stably cross-implementation (proven by Appendix C).

Step 3 is what makes the definition depend on the wire form alone.
A call made with no `params` reaches the Verifier as `params: { "_meta": { … } }`, because the proof rides there, and step 2 leaves an empty object.
A Verifier cannot tell that call from one whose caller sent `params: {}`, so the two are one covered request, `{ method }`, and so is a call whose `params` is `null`.
A Verifier handed the call with `_meta`, or empty `params`, already taken out reaches the same covered request.

**Legacy form in 1.x.** For the 1.x line, when the covered request is `{ method }`, a Verifier MUST also accept a `requestHash` computed over `{ method, params: {} }`.
For the 1.x line a Minter MAY sign that form for a call it is given with `params` that hold no member but `_meta`.
Otherwise a Minter signs the covered request.
2.0.0 removes the legacy form: a Minter signs the covered request alone, and a Verifier accepts only it.

### 8.4 Detached JWS carrier (canonical)

The **covered claims** are every proof field EXCEPT the two signatures (`jws`, `httpSig`), i.e.
`{prf, alg, did, kid, audience, nonce, created, expires, requestHash}` plus `cnf` when present. The
detached JWS signs the RFC 8785 (JCS) canonical bytes of the covered claims with the proof's
algorithm, serialized detached: `<protected>..<signature>` (empty payload segment).

The signing algorithm is an ALLOW-LIST of exactly two - `EdDSA` (Ed25519) and `ES256` (ECDSA
P-256, FIPS-eligible) - never negotiated. On verification: the (schema-validated, itself
covered/signed) `alg` MUST be one of the two; the resolved key type MUST match it (an `ES256` proof
MUST carry a P-256 key, an `EdDSA` proof an Ed25519 key, else `alg_key_mismatch`); the JWS protected
header's `alg` MUST equal the proof `alg` and its `kid` the proof `kid`; and verification is PINNED to
that single `alg`. The payload is RECOMPUTED from the covered claims (JCS), so any tampered covered
field (including `alg`) yields a different signing input and fails.

A Verifier MUST read the header and signature segments of the `jws` as SPEC.md §7.4 step 1 reads a segment of a proof's JWS, of the base64url alphabet alone, with no white space and no `=`, else `invalid_signature`.
Some JWS libraries pass over white space or accept padding, and a Verifier that left the reading to one would accept a proof that another Verifier refuses.

A post-quantum companion signature, as the draft profile [SPEC-PQ.md](./SPEC-PQ.md) §3.1 defines it, rides its own `_meta` key, `org.kya-os/request-proof-pq`, and is no member of the proof object.
It leaves this allow-list unchanged.

**The delegation statement.**
The delegation chain a request carries rides `params._meta` (§10.5), outside `requestHash`, so the covered claims say nothing of it, and a proof would be good beside any chain whose leaf names its DID.
A minter therefore MUST state, as the protected header parameter `org.kya-os/delegation`, the delegation its request carries: the credential digest SPEC.md §7.8 gives the last credential of the carried chain, written as `sha256:` and 64 lowercase hex digits, or the string `none` for a request that carries no chain.
The protected header is part of the JWS signing input, so the signature covers the statement, and a Verifier that does not know the parameter ignores it (RFC 7515 §4) and verifies the proof as before.
It is no covered claim and no member of the proof object: a Verifier reads it from the protected header, and only once the signature over that header has verified (§11.2 step 9).
The leaf's digest covers the `parentCredentialDigest` it states (SPEC.md §6.10), so a chain each of whose hops states its parent is fixed by the statement alone.
The rules for a holder and a Verifier are those of SPEC.md §7.8, and §11.4 step 3 applies them to the chain.

### 8.5 RFC 9421 HTTP Message Signature sibling (dual carrier)

The proof MAY additionally carry `httpSig`: a **RAW EdDSA or ES256 signature** (base64url, NOT
JWS-framed, matching `alg`) made by the SAME DID key over the RFC 9421 signature base. Because a JWS signature also covers its
protected header, its bytes can never satisfy a stock RFC 9421 verifier reconstructing a bare
signature base - the two carriers therefore require two signatures over one semantic set. The
signature base is deterministic and self-contained from the proof:

```
"content-digest": sha-256=:<b64>:
"kya-audience": <audience>
"kya-nonce": <nonce>
"kya-cnf": <cnf.jkt>                       ← only when cnf is present
"@signature-params": ("content-digest" "kya-audience" "kya-nonce" ["kya-cnf"]);created=…;expires=…;keyid="<kid>";alg="ed25519"
```

where `alg` follows RFC 9421 naming for the proof's `alg`: `ed25519` for an EdDSA proof,
`ecdsa-p256-sha256` for an ES256 proof. Projected under the label `kyaos`. A stock RFC 9421 verifier (SEP-1960, Cloudflare Web Bot Auth)
reconstructs this base and verifies `httpSig` against the resolved DID key with zero new code. A
signer without a raw-signature seam mints a JWS-only proof and the sibling simply degrades away
(never a failure).

The signature base carries no delegation statement (§8.4): a JWS protected header has no counterpart in it.
A party that verifies `httpSig` alone therefore holds a carried chain to the leaf join only (§12.11), and a Verifier that authorizes by delegation MUST verify the detached JWS.

The draft post-quantum profile (SPEC-PQ.md §4) carries no post-quantum signature in an HTTP header field, so this sibling stays classical under it.

### 8.6 `cnf.jkt` fusion (RFC 9449 + RFC 7638) - the spine

`cnf.jkt`, when present, MUST equal the RFC 7638 thumbprint of the signing key. When the AS supplies
a token `cnf.jkt` (§7.5), the three MUST fuse:

```
token.cnf.jkt  ===  proof.cnf.jkt  ===  thumbprint( resolve(kid) )
```

for **L3**. If the AS supplies no token `cnf`, verification degrades to **L3-minus** (still bound by
request + audience + nonce + key). If the AS supplies a token `cnf` but the proof carries none, that
is a downgrade attempt and MUST fail closed (`cnf_required_by_token`, §11.2, §12.7). One DID key thus
threads L1 token possession (§7) to L3 per-request proof-of-possession: **a stolen bearer token
authorizes nothing unless its holder also holds the DID's private key**, since every request must
carry a proof that key signs, and the token names that key's thumbprint.

Where a proof DOES carry a `cnf` but the verifier is given no token `cnf.jkt` to fuse it against, the
degradation to L3-minus is legitimate but easy to cause by misconfiguration (a verifier that simply
never extracted the token's `cnf`). A verifier SHOULD therefore emit a **non-fatal** diagnostic -
`cnf_present_but_token_unfused` - in that case. It does not affect validity (the proof is a sound
L3-minus proof) and is distinct from the fail-closed `reasons`; its only purpose is to let an
integrator who intended L3 observe the downgrade rather than have it pass silently.

### 8.7 Bindings summary

| Binding | Defends against |
|---------|-----------------|
| `requestHash` → THIS body (JCS) | request tampering |
| `audience` → THIS recipient | relay / confused-deputy (§12.3) |
| `nonce` + `created`/`expires` → NOW | replay (§12.2) |
| `kid` → a DID verification method (and `kid.split('#')[0] === did`) | forged principal (§11.2, §12.1) |
| `cnf.jkt` fusion | session-carry / stolen bearer token (§12.4) |

These bind the request to its caller.
The server's answer is bound to this request proof by its response proof (§8.9).

### 8.8 Relationship to RFC 9449 (DPoP)

`org.kya-os/proof.v1` is a per-request proof-of-possession mechanism and it deliberately overlaps with
DPoP [RFC9449]: both bind a fresh, short-lived proof to every request, both carry a nonce and a
validity window, and both express the sender-constraint as an RFC 7638 [RFC7638] `cnf.jkt` thumbprint.
This profile does **not** aim to replace DPoP. Where an authorization server issues DPoP-sender-
constrained tokens, the two **compose** (see *Composition* below). This section records the specific
points where the binding differs, and why, so that the mechanisms are not conflated.

- **Request binding.** DPoP binds the HTTP method and target URI (`htm`/`htu`). An MCP tool call is a
  JSON-RPC message, and under the Streamable HTTP transport such calls are typically `POST`ed to a
  single `/mcp` endpoint - so `htm`/`htu` are identical across every call and distinguish no
  operation; under the stdio transport there is no HTTP envelope to bind at all. The profile therefore
  binds the JSON-RPC operation directly - `requestHash` over the JCS of the covered request
  (§8.3) - which is the invariant that actually identifies the request across both transports.
- **Carrier.** DPoP travels as an HTTP header. This proof travels in the request's `_meta` (§8.2),
  in-band with the JSON-RPC message, so it is transport-agnostic - the same proof verifies over stdio
  and over Streamable HTTP. For deployments that terminate at an HTTP edge, §8.5 defines an OPTIONAL
  RFC 9421 [RFC9421] HTTP Message Signature sibling over the same covered claims, so a
  message-signature-aware intermediary can additionally check the proof at that layer.
- **Key-to-principal anchoring.** A DPoP proof carries its public key inline (the JWT header `jwk`),
  and the sender-constraint is that the token was issued bound to that key. This proof additionally
  requires the signing key to be a verification method published by the caller's DID document
  (`kid.split('#')[0] === did` plus RFC 7638 thumbprint membership, §8.4, §11.2), so possession is
  bound not only to a token but to a discoverable, accountable **principal** (the Entity's Card DID) -
  the identity axis DPoP does not itself address.
- **Audience.** The proof binds a recipient `audience` DID (§8.4) - the intended recipient Entity -
  closing relay / confused-deputy at the level of a principal's identity, which DPoP's `htu` (a URI)
  does not express.
- **Composition (§7.5, §8.6).** Where the authorization server does issue a DPoP-sender-constrained
  access token, its `cnf.jkt` is fused with the proof's `cnf.jkt` and the resolved DID key to reach
  **L3**: one key threads token possession and per-request possession. DPoP then operates at the token
  layer and this proof at the per-request JSON-RPC layer - complementary, not competing. Absent an AS
  `cnf`, the proof degrades to L3-minus (§8.6); it never requires DPoP and never conflicts with it.

For a conventional HTTP resource server, DPoP remains the appropriate mechanism. This profile targets
the MCP/JSON-RPC transport and the DID-anchored, typed-identity model, and reuses DPoP's
sender-constraint semantics wherever they are present.

### 8.9 The server's response proof

This profile has no session.
A response proof of the session profile names its session (SPEC.md §7.2), so a server of this profile signs one that names this request proof instead.
That response proof carries `requestProofDigest` (SPEC.md §7.8) and no `sessionId`.
`requestProofDigest` is the digest of the request proof's signed form: the detached JWS signing input over the covered claims of §8.4, and the signature.
The response proof's `audience` is the server's own DID, which this proof names as its `audience` (§8.4), and its `requestHash` covers the call as SPEC.md §7.3 covers one, with `params._meta` removed.
It rides the result's `_meta["org.kya-os/response-proof"]`.

Two calls with the same `method` and `params` have one `requestHash`, and two request proofs, each with a nonce of its own.
So the request proof is what tells the response proof for one call from the response proof for the other.
A caller that holds the request proof it sent, and is to take the response proof as evidence of its call, MUST compute the digest of that request proof and reject a response proof that names another request proof, or none (SPEC.md §7.8).

The response proof for a call the server allowed, with no `outcome` or with `outcome: "allowed"`, MUST name only a request proof the server verified for that call by §11.2 (SPEC.md §7.8).
A request proof read from a call and not verified may have been copied from another caller's call, and that caller would take the response proof as its own.

A server signs a response proof for a call it refused too, with its `outcome`.
There, `requestProofDigest` names the request proof the call carried as evidence of what the server was shown, and never says that the proof verified (SPEC.md §7.8).

An ES256 signature has a second valid form that anyone can write without the key, which gives a request proof relayed so another digest.
The response proof then names the request proof as it arrived, and its caller rejects it: the caller is denied a response proof for its call, and is never given the response proof for another call (SPEC.md §7.8).

---

## 9. Capabilities & Conformance Ladder (NORMATIVE)

Each rung is a named standard a Verifier independently RECOMPUTES; the Card's self-declared
`conformanceLevel` is NEVER trusted (recompute-on-verify). `L3 ⊇ L2 ⊇ L1`.

### 9.1 L1 - key possession

Evidence: a resolvable CIMD document whose `client_id` is the Card's `did:web` HTTPS form or `did:webvh` location (§7.1), a
`jwks_uri` resolving to DID keys, and a validated `private_key_jwt` (§7) - or a `did:key`
self-asserted Card. Capabilities are bare strings.

### 9.2 L2 - DID + VC, offline-verifiable

Evidence: a `did:web` or `did:webvh` anchor with a `KyaOsEntityCard` service on the DID document, and every declared
capability backed by a trusted-issuer `CapabilityAttestationCredential`: its `type` lists that type,
its `@context` lists the capability context `https://kya-os.org/ns/capability/v1` (§14.3) right after its
base context, so no context between them can give the type or `capability` another meaning, and a
VC Data Model 1.1 one SHOULD list after it the contexts **Context** in §4.1.2 names,
`credentialSubject.id` is the same DID as `card.id`, compared in the normal form of §4.1.2 rule 4,
`credentialSubject.capability` is the capability's name, its proof verifies under a key its
issuer lists under `assertionMethod`, the Verifier's clock is inside its window, and it is neither revoked nor suspended per a cached Bitstring Status List (§10.3), each as §4.1.2
rules 1 and 4 to 7 read them.
A KYC or KYB attestation (§4.1.2, §10.4) MAY accompany the Card and is not level evidence.

Delegation-chain resolution (the attenuation invariants, `responsibleParty === issuer(rootVC)`, §10.2) is
NOT level evidence. When the Card carries a `responsibleParty`, chain resolution is a fail-closed
GATE on the `ok` verdict (§11.1 step 6): an unresolved chain sets `ok: false` and the Card is
rejected outright, but the derived level is computed by the §9.4 algorithm from the capability
floor, proof floor, and revocation freshness alone - never from accountability. A conforming
implementation MUST derive the level per §9.4 / §11.1 step 7, not from this prose.

### 9.3 L3 - live per-request proof-of-possession

Evidence: L2 **plus** a valid sender-constrained `org.kya-os/proof.v1` (§8) signed by the Card's own
DID (`proof.did` is `card.id`, §11.1 step 2) - `audience` === self,
nonce fresh, `requestHash` recomputes, and the `cnf.jkt` fusion when the AS supplies a token `cnf`
(this is the proof floor that lifts the level to L3) - **plus** a LIVE Bitstring Status List
freshness check on the leaf delegation/capability credentials. The leaf-invoker === `proof.did`
join (§10.2), like delegation-chain resolution in §9.2, is a fail-closed GATE on `ok` (§11.1 step
6), not level evidence; the level is derived per §9.4 / §11.1 step 7.

### 9.4 Derivation algorithm

`deriveConformanceLevel(check, proofFloor, revocationFresh)` returns the monotone floor:

```
allAttested = check.verified.length > 0  AND  check.unverified.length === 0
if not allAttested:                 return L1
if proofFloor.ok AND revocationFresh: return L3
                                     return L2
```

`revocationFresh` defaults to `true` (so an unchecked card is not spuriously demoted). Fail-closed
demotion is the invariant: a missing/expired/revoked
artifact DEMOTES the level (L3→L2→L1) and never errors open; a status verdict not read live, such
as a cached one, demotes L3→L2, while an unreachable status list, or one outside the validity window
it states (SPEC.md §6.6), reads as revoked; a *revoked* Card credential collapses every attested capability to unverified so the
floor becomes L1 (§11.3). L3-minus (§8.6) satisfies the proof floor for the L3 rung; a caller policy
decides whether L3-minus vs L3 gates a given action.

`verifyCard` passes as `revocationFresh` the freshness of every status the level relies on: the Card's own revocation check, the accountability verdict's `fresh` and the capability verifier's `fresh` (§11.1 step 7).
An omitted `fresh` is unknown and demotes nothing.
A capability `fresh: false` demotes L3 to L2, and so does an accountability `fresh` that is present and not the literal `true` (§10.3).

### 9.5 Trusted issuers

The trusted-issuer allowlist is the Verifier's configuration. A capability credential whose issuer is not on the allowlist, or is spelled
other than in the normal form of §4.1.2 rule 4, is treated as unverified (`untrusted_issuer`).
The allowlist does not govern attestations.
An attestation's issuer is trusted only when a requirement of its kind names it for the party the attestation is about (§4.1.2), and a Verifier MUST NOT fall back to the allowlist, or to any default, for an attestation.

---

## 10. Delegation & Accountability (NORMATIVE)

The Card asserts none of this; it carries locators (`responsibleParty`, `principal`,
`delegationRef`, `revocation`) that a Verifier resolves and recomputes, and a request may carry
the chain itself (§10.5). The delegation profile
itself - the `DelegationCredential` shape (a W3C VC 2.0 whose `credentialSubject` is an attenuated
ZCAP-LD capability), the delegate rules, and the attenuation invariants every hop must
satisfy - is specified in the core protocol's delegation chapter (SPEC.md §6.10, alongside the
legacy shape it succeeds). The rest of that chapter and the core delegation rules, including the
per-hop `audience` constraint on re-delegation (SPEC.md §11.6), apply unchanged. This section
keeps only what Card verification consumes directly.

### 10.1 The delegation profile, by reference

One `DelegationCredential` per delegation hop; a chain runs `root → … → leaf`, each hop's delegate
being the next hop's issuer, under the `https://kya-os.org/ns/delegation/v1` JSON-LD context. A
chain is valid only if every hop attenuates its parent (actions, caveats, validity) and preserves
continuity and a constant `invocationTarget`; any broadening hop invalidates the whole chain.
A hop's delegate MAY be the hop's own issuer, as when a delegator grants itself a narrower delegation for one invocation (SPEC.md §6.4).
Shape, fields, worked example, and the full invariant list: SPEC.md §6.10.

### 10.2 The join - recomputed, asserted nowhere

Two equalities gate accountability and are RECOMPUTED (never trusted on the Card):

```
responsibleParty  ===  issuer( rootVC )         // the ultimately-accountable root
leafInvoker       ===  proof.did                // you can only invoke what was delegated to YOUR key
```

The `leafInvoker === proof.did` join ties the delegation chain (§10) to the live per-request proof
(§8): the accountability verifier is threaded the verified `proof.did` and asserts it equals the
leaf delegate.

### 10.3 Revocation

The Card's `revocation` field is a W3C Bitstring Status List v1.0 [BITSTRING-STATUS-LIST] entry
(`statusListCredential`, `statusListIndex`) for the Card's backing credential. Checks are
fail-closed (an unreachable or malformed list, or one outside the validity window it states, past its
`validUntil` or before its `validFrom` (SPEC.md §6.6), reads as revoked) and report freshness; L2
accepts a cached non-revoked verdict, L3 requires a live one (§9). The chain walk is cascading: a revoked
ancestor invalidates the subtree. Mechanics, the `RevocationChecker` seam, and the fail-closed
rules: SPEC.md §6.10.

Each bound of the list's window MUST be a date as SPEC.md §6.6 defines one, an RFC 3339 date-time with its offset from UTC.
A bound with no offset names no single instant, so a list that states one reads as revoked, with the code `status_unavailable`, on every Verifier alike, whatever time zone it runs in.
A Verifier MAY hold each bound with a clock tolerance of no more than 600 seconds (SPEC.md §6.6), so that a list issued a moment ago by an issuer whose clock runs ahead of the Verifier's is read.

A Card that declares `revocation` is verified only with a checker to read it: a Verifier with none cannot show the Card is not revoked, so it MUST refuse the Card (§11.1 step 4).
A Card that declares no `revocation` is not checked.
A checker that verifies the list's proof reads the Card's list only when the list's `issuer` is the one keeper of the URL the Card's `revocation` entry names (SPEC.md §6.6), which is the first of these that applies:

- the issuer the checker's configuration binds that URL, or its `https:` origin, to;
- the Entity, the Card's `id`.

The Card's `responsibleParty`, once the accountability check (§11.1 step 3) has verified it as the root issuer of the Card's delegation chain, `responsibleParty === issuer(rootVC)` (§10.2), can revoke the root credential and with it the Entity's chain.
A Verifier names it to the checker as that root.
It keeps the URL that the status entry of the chain's root credential names, when the accountability check reports that URL beside its verdict, and the URLs the checker's configuration binds to it.
Its list counts for the Card only at such a URL, and a list it signs is rejected at a URL the Entity keeps.
A responsible party reported without a URL keeps only what the configuration binds to it.
An accountability verifier that reports the URL MUST read it from the root credential whose proof it verified, and a Verifier MUST ignore a URL reported beside a verdict that is not a literal `{ verified: true }`, or one that is not a non-empty string.
Where the configuration binds the URL to another issuer, the configuration decides.
With no `responsibleParty`, or one that did not verify, the same two rules apply and no root is named.

The Entity's list may state no `id` only when the Entity keeps the URL by the second rule, no responsible party is verified and the configuration names no other issuer, and any other list MUST state the `statusListCredential` URL, byte for byte, as its `id`.
Card verification runs the accountability check before the revocation check, so a Verifier names the responsible party to the checker only once verified, never as the Card states it.

The injected `accountabilityVerifier` is a trusted authority boundary.
A literal `true` (or `{ verified: true }`) has the Card's `responsibleParty` named as that root, so that the list at the URL it reports and the lists the configuration binds to it count for the Card; a truthy value that is not `true` does not.

Before granting this authority the accountability verifier MUST verify every delegation hop's proof, check the chain's continuity, attenuation, expiry and required revocation status, bind the resolved chain to `delegationRef` and the Card's Entity, confirm the root equals `responsibleParty`, and perform the live leaf/proof join when `proofDid` is supplied.
It MUST also authorize that root for this Card under the Verifier's own policy; the Card's claim and a structurally valid chain alone do not establish this authority.
A root allowlist, a resource-owner pin or an authenticated Card-to-root registry can supply that decision inside the seam.
`trustedIssuers` governs capability credentials and does not automatically pin accountability roots.
Returning a root DID in place of a boolean would still require all these checks.

A bare boolean cannot communicate freshness; implementations SHOULD return `{ verified, fresh }`, and MUST NOT claim `fresh: true` unless every required chain status was read live under the Verifier's freshness policy.
A Verifier reads a `fresh` that is present and not a boolean as `false`, which demotes L3 to L2 as a stale chain does, and an omitted `fresh` as unknown, which demotes nothing.

A Verifier MAY also keep its own list of the delegations it refuses, and ask it about every credential of a chain, as SPEC.md §6.5.3 sets out.
A credential that list denies is revoked for that Verifier, with the code `delegation_revoked` (§11.4 step 7, Appendix D.5).
A Verifier that is itself the resource whose owner signs a chain's root needs only such a list to withdraw what it granted; the status lists of this section are for delegators it does not run, who cannot write to its state.

The checker holds each hop's list to the keeper of the URL the hop's entry names (SPEC.md §6.6): the issuer its configuration binds the URL or its origin to, else the chain's root issuer when the Verifier pins it (the resource owner, or a trusted root issuer as in §11.4) and the root hop's own entry names the same URL, else the hop's issuer; and every list MUST state its `id` unless the hop's own issuer signed it and keeps the URL as that issuer, not by a binding, no other root is pinned and the configuration names no other issuer.

### 10.4 KYC/KYB

KYC and KYB ride the Card's `attestations[]` (§4.1.2): a `KYCCredential` about a person, stating
the identity assurance level of the check, and a `KYBCredential` about an organisation, each about
the Entity or its verified `responsibleParty` and asserting the fact of the check, never raw PII.
Each lists the attestation context (§14.3), and a relying party trusts it only from an issuer its
requirement of that kind and party names (§4.1.2).
Shape: SPEC.md §6.10.

### 10.5 Carrying the chain with the request

A caller MAY carry its delegation chain in the request, as `_meta["org.kya-os/delegation-chain"]`: a JSON array of `DelegationCredential`s (SPEC.md §6.10), ordered root to leaf, each exactly as its issuer signed it.
A Verifier that reads a carried chain needs no registry or other out-of-band lookup to reconstruct the caller's authority.
Everything it checks is in the chain itself, the issuers' DID documents, and the issuers' status lists.
This is the cross-organizational case: a resource server can verify an agent acting for an organization whose delegation records it cannot query.

1. **Precedence.** When the member is present, the Verifier MUST verify the carried chain and MUST NOT fall back to by-reference resolution, including when the carried chain is malformed or fails verification.
   A request carries one chain or none.
2. **Shape and cost.** The member MUST be a non-empty array, of any length: SPEC.md §6.10 does not limit how many times a capability may be re-delegated.
   The caller controls its length, and each hop can cost a DID resolution and a status-list fetch, so a Verifier MUST hold what a chain can make it read, and for how long, by two rules.
   It MUST keep the order of §11.4: it resolves no hop's issuer before the chain's root is admitted and every hop above that hop has verified, reads no status list before every hop has verified, and stops at the first failure.
   Each DID it resolves is then one a verified hop delegated to, and of the hosts of other parties that a chain's hops name, one is read, not each.
   Where the Verifier pins the root, as the resource owner or among its trusted root issuers, a chain under any other root is refused by a local comparison before anything is read (§11.4 steps 2 and 4), whatever its length, so only a delegate of a root it pins can make it walk a long chain.
   A Verifier that pins no root accepts a chain that any party roots, and the time bound below is then what holds its cost.
   It MUST bound the time it spends on one chain, since hosts the chain's own signers serve can each answer slowly.
   A Verifier MAY also bound the length as local policy, as in SPEC.md §6.10, and one that does MUST apply the bound before it parses any entry.
   Every DID and status-list URL in a carried chain is caller-chosen, so each fetch it triggers goes through SafeFetch (§6.6).
3. **Hop signatures.** Every hop MUST carry a `DataIntegrityProof` with the `eddsa-jcs-2022` cryptosuite, made for the `assertionMethod` purpose by a verification method of that hop's own `issuer`.
   The issuer's DID document MUST list that method under `assertionMethod`, by reference or embedded (W3C Controlled Identifiers v1.0 [CID] §3.3); a key it lists only under another relationship, such as `authentication`, does not verify a hop.
   The method MUST also be a conforming verification method whose `controller` is the issuer's DID (CID §3.3 steps 8 and 10), as the cryptosuite's retrieval of the key requires.
   The method is looked for only among those in `verificationMethod` and those `assertionMethod` embeds, never among those another relationship embeds.
   If more than one of them has the method's id, written as an absolute DID URL of the issuer or a `#fragment`, the id names no method, whether or not each of them conforms or names the issuer as its `controller`, and a Verifier MUST NOT verify the hop with any of them.
   A Verifier MUST verify each hop's proof over the credential as received, since the signature covers members a schema does not name.
   An issuer MUST create the proof as [VC-DI-EDDSA] §3.3.1 does, setting `proof.@context` to the hop's `@context`, since a Verifier MUST verify it as §3.3.2 does, rebuilding the signed configuration from the proof alone.
   During 1.x a Verifier MUST also accept a proof without `proof.@context` whose configuration, as signed, includes the hop's `@context` (SPEC.md §6.10).
4. **Binding to the request.** The member sits inside `params._meta`, so `requestHash` does not cover it (§8.3).
   It is bound to the request by the leaf join of §10.2 instead: the leaf hop's delegate MUST equal the verified `proof.did`.
   A carried chain therefore authorizes nothing for a caller that does not hold the leaf key.
   It is bound to this request's proof by the delegation statement of §8.4: the proof names the chain's last credential by its digest, and a Verifier holds the chain to that statement (§11.4 step 3).
   §12.11 covers what an on-path party can and cannot do by replacing it.
5. **Revocation.** A carried chain is checked for revocation exactly as a resolved one: every hop's `credentialStatus` is read root to leaf, cascading and fail-closed (§10.3).
   Carrying a chain does not freeze it.

By reference remains valid: when a request carries no chain, a Verifier MAY resolve one for the proof's DID (for example from the Card's `delegationRef`).
Once the chain is obtained, verification is identical whichever way it arrived (§11.4).
Carrying a chain discloses each hop's issuer and delegate to the Verifier; the chain-disclosure guidance of SPEC-MCP-EXTENSION.md §11 applies.

### 10.6 Resources a call names

A call may name, among its arguments, a resource the invoked Entity is to act on for the caller: a file to read, an account to charge, an endpoint to send to.
The chain of §10.5 authorizes the call, the action at the invoked Entity, and nothing about a resource the call names.
An Entity that acts on such a resource with authority of its own, granted to it for other callers or for itself, can be made to act for a caller who holds no authority over that resource.
That is the confused deputy of §12.3, reached through an argument rather than through the delegation.

1. An Entity that acts on a resource a call names SHOULD do so only under a delegation of authority over that resource from the caller to the Entity: a chain under the rules of SPEC.md §6.10 whose `invocationTarget` is the resource and whose last hop is issued by the caller, the call's verified `proof.did`, to the Entity's DID.
   It SHOULD refuse the call when the caller presents none.
2. An Entity MAY act with its own authority on a resource it serves to every caller alike, such as a public one, and on the resource the call's own chain names as its `invocationTarget`.
3. An Entity that acts on its own authority for a resource a caller names takes the decision to do so on itself: this profile does not check it, and a Verifier of the Entity's own calls to the resource sees the Entity, not the caller, as the party that holds the authority.

How a call carries a delegation for a resource it names, beside the chain of §10.5, is not yet defined (§15.7).
Until it is, an Entity reads such a delegation by a means it documents, or acts on a resource a call names only as rule 2 allows.

---

## 11. Verification Algorithm (NORMATIVE, fail-closed)

A Verifier MUST recompute every binding below, never trusting one a Card or a request states, in the
order and with the answer each subsection gives: §11.2 and §11.4 reject on the first failure, and
§11.1 decides `ok` and its code from every step (step 6). Fail-closed
is the invariant throughout: a rejected/throwing seam DEMOTES the level (or fails the check) rather
than erroring open.

### 11.1 Card verification (`verifyCard`)

1. **Capabilities** - run the capability verifier over `card.capabilities` for `subjectDid =
   card.id`; with no verifier injected, all capabilities are floored to *unverified* (L1).
2. **Live proof** - if a proof + request + proof-verifier are supplied, RECOMPUTE the proof (§11.2);
   a throwing verifier yields `{ ok: false, reasons: ["proof_verifier_threw"] }` (a demotion, not an
   escape). Let `proofDid = proof.ok ? proof.did : undefined`.
   The proof floor of step 7 holds only when `proofDid` is the Card's own `id`, compared as Card
   resolution compares a fetched Card's `id` with the DID it was resolved for: a `did:web` DID's host
   with its ASCII letters in either case and each segment in one percent-encoding, any other DID as written.
   A `did:webvh` DID's location after its SCID is compared as a `did:web` DID's is, and its SCID as written; it never equals a `did:web` DID, the one of its own location included (§5.5).
   A valid proof by
   another DID proves possession of that DID's key, not the Card's, so it leaves the level at L2;
   step 3 still receives its `proofDid`.
3. **Accountability** - if `card.responsibleParty` is present, run the accountability verifier with
   `{ trustedIssuers, proofDid }` (threading `proofDid` for the §10.2 leaf-invoker join).
   A party that does not verify is refused with `configuration_error` when the Verifier has no accountability verifier, `deadline_exceeded` when the verifier does not answer within the deadline, `claim_unverified` when it answers that the party does not verify, and `runtime_error` when its answer is neither a boolean nor an object whose `verified` is a boolean, or cannot be read.
4. **Card revocation** - if the Card declares `revocation`, live-check it with the status-list
   checker; unreachable, or outside the validity window the list states ⇒ `{ revoked: true, fresh: false }`
   (fail-closed), and no checker supplied ⇒ `{ revoked: true, fresh: false }` with code
   `configuration_error` (§10.3).
   A Card whose bit is set is revoked with `delegation_revoked`; one whose list could not be read, with the code Appendix D.6 **Read failures** gives the list, `deadline_exceeded` when the checker does not answer within the deadline, and `status_unavailable` when its answer cannot be read; and one whose index is at or past the end of its list once the list is read, with `delegation_malformed`, as §4.1.2 rule 7(e) says of a credential's entry.
   A Card whose entry the checker cannot read, as §4.1.2 rule 7(c) says of a credential's entry, such as one whose `statusListCredential` is not an absolute URL, whose `statusSize` is not 1 or whose index is past 2^53 - 1, is `delegation_malformed` too, and that is decided from the entry before its list is read, so whether or not its list can be read.
5. **Attestations** - check each `card.attestations[]` of a kind the Verifier recognises as §4.1.2
   says, the `responsibleParty` counting as a party the Card is bound to only when step 3 verified
   it and step 4 did not find the Card revoked; a credential about
   the `responsibleParty` takes the code §4.1.2 **Subject** gives when step 3 or 4 could not decide
   and neither decided that the Card does not bind the party. Each kind is
   trusted only from the issuers the relying party's requirements of that kind name for the party
   the attestation is about. Report each with its code. One the relying party does not ask for,
   of a kind the Verifier does not recognise, of a kind no requirement names, or about a party no
   requirement of its kind names, is not checked, and is reported as not checked, with no code.
   No attestation affects the level, and one affects `ok` only through a requirement of the
   relying party (step 6, §4.1.2).
6. **`ok`** = `accountabilityOk AND NOT revocation.revoked AND requirementsMet`, where
   `accountabilityOk = (no responsibleParty) OR accountability.verified`, and `requirementsMet` is
   true when each requirement the relying party states whose `required` is not `false` is met
   (§4.1.2). An attestation no such requirement needs does not affect `ok`. A per-request proof affects the LEVEL,
   not `ok`; a revoked Card credential fails closed (`ok: false`).
   A Card that is not `ok` carries the code of one of its refusals, of step 3, step 4 and each
   requirement not met whose `required` is not `false`, and of one that is not transient where any
   is not; which one, among several, is the Verifier's choice.
7. **Level** = `deriveConformanceLevel(demoteOnRevocation(check, revoked), proofFloor, (!revocation.checked OR revocation.fresh) AND accountabilityFresh AND capabilityFresh)` (§9.4).
   `accountabilityFresh` is `true` when the Card has no `responsibleParty`, or the accountability verdict (step 3) is not an object or omits `fresh`; otherwise it is `true` only when that `fresh` is the literal `true`.
   `capabilityFresh` is the capability verifier's `fresh` (step 1), `true` when omitted.
   A revoked Card credential collapses `check` to all-unverified before derivation.

### 11.2 Proof verification (`verifyCardProof`), exact order

1. Schema-parse the proof; on failure return `["malformed_proof"]`.
2. `kid.split('#')[0] === did`, else `kid_did_mismatch`.
3. Resolve the signing key for `kid`; a throw records `key_unresolvable`.
4. **DID membership (secure by default)** - if a `resolveDidKeys` seam is present, the resolved key's
   RFC 7638 thumbprint MUST be among the DID document's published keys, else `kid_not_in_did_document`
   (a throw records `did_keys_unresolvable`). If the seam is ABSENT there is no independent membership
   proof, so a verifier MUST fail closed with `did_membership_unverifiable` UNLESS it explicitly attests
   its `resolveKey` is authoritative (`trustResolveKeyAuthority`), in which case binding rests on step 2
   plus that contract. A conformant production verifier SHOULD supply `resolveDidKeys`.
   For a `did:webvh` `did`, steps 3 and 4 read the document §5.5 resolves from its log at its last entry, since a request proof is verified live: a key the log has rotated out fails step 4, and the `did:web` document of the same location is never read in its place.
5. `audience === expectedAudience`, else `audience_mismatch`.
6. `requestHash` is the hash of the §8.3 covered request of the call received (`params._meta`
   removed, and `params` left out when nothing else is in it), or for the 1.x line its §8.3 legacy
   form, else `request_hash_mismatch`.
7. **Window** - `expires > created` (`invalid_window`); `expires - created ≤ 60` (`ttl_too_long`);
   `created ≤ now + skew` (`created_in_future`); `expires ≥ now - skew` (`expired`).
8. **Key type** - the key step 3 resolved is an Ed25519 key for an `EdDSA` proof and a P-256 key for an
   `ES256` proof (§8.4), else `alg_key_mismatch`.
9. Detached JWS verifies over the recomputed covered claims (§8.4), else `invalid_signature`.
   The delegation statement of the protected header that verified (§8.4) is then read: one that is neither a credential digest nor `none` ⇒ `delegation_statement_malformed`.
10. **`cnf` fusion** (§8.6) → level: a present `cnf.jkt ≠` key thumbprint ⇒ `cnf_key_mismatch`; no
    token `cnf` ⇒ `L3-minus`; token `cnf` but no proof `cnf` ⇒ `cnf_required_by_token`; `cnf.jkt ≠
    token cnf` ⇒ `cnf_token_mismatch`; all fuse ⇒ `L3`.
11. **Replay** - `nonce` unseen for `did`, else `nonce_replayed`. If the `consumeNonceIfFresh` seam
    is ABSENT there is no replay defense to run, so a verifier MUST fail closed with
    `nonce_seam_missing` rather than skip the check (mirrors step 4's seam-absent posture).

Steps 2, 5, 6 and 7 need no key, and a Verifier decides them before the others.
A proof with a reason from any of them is answered with those reasons alone: a Verifier MUST NOT resolve a key for it (steps 3 and 4).
A proof names its key before anything has verified it, and resolving that key may be a network read of a document the caller chose.

Step 11 comes last: a Verifier MUST NOT consume the nonce of a proof that any other step refuses.
The nonce travels in the clear, so a Verifier that consumed it before the signature verified would let anyone who saw a request spend its nonce with a forged copy, and would then refuse the request itself as a replay.

`ok` is true iff there are no reasons; on success the result carries the derived assurance
(`L3` / `L3-minus`), the accountable `did`, and what the proof states of its delegation (§8.4): a
credential digest, `none`, or nothing.

### 11.3 Fail-closed demotion matrix

| Condition | Effect |
|-----------|--------|
| No capability verifier / any unverified capability | floor L1 |
| All capabilities attested, no valid live proof | L2 |
| All attested + valid live proof + fresh revocation | L3 (or L3-minus without AS `cnf`) |
| All attested + valid live proof whose `did` is not the Card's `id` | L2 |
| Non-revoked verdict not read live (a caching checker's) | L3 → L2 (`revocationFresh = false`; `revoked: false`, so `ok` unaffected) |
| Unreachable / non-2xx / malformed / wrong-purpose / out-of-range status list | `{ revoked: true, fresh: false }` (fail-closed) ⇒ collapse to L1, `ok: false` |
| Status list outside its validity window (past `validUntil` or before `validFrom` by more than the clock tolerance, or a bound that is not an RFC 3339 date-time with its offset) | `{ revoked: true, fresh: false }`, code `status_unavailable` (fail-closed) ⇒ collapse to L1, `ok: false` |
| Card declares `revocation`, no status-list checker supplied | `{ revoked: true, fresh: false }`, code `configuration_error` (fail-closed) ⇒ collapse to L1, `ok: false` |
| Revoked Card / delegation credential | collapse to L1, `ok: false` |
| Proof verifier throws | proof floor `{ ok: false }` (demotion) |
| Attestation that does not verify, or whose check throws | reported with its code (`runtime_error` for a check that throws); `ok` and level unaffected unless a requirement needs it (§4.1.2) |
| Attestation the relying party does not ask for: of a kind no requirement names, about a party no requirement of its kind names, or of a kind the Verifier does not recognise | not checked, and reported as not checked, with no code, or as unrecognised; nothing resolved, `ok` and level unaffected (§4.1.2) |
| A requirement of the relying party not met (§4.1.2) | `ok: false`, with the code of an attestation that would have met it had it verified, a transient one first, or `attestation_required`, unless its `required` is `false`; level unaffected |

### 11.4 Request delegation verification (`verifyRequestDelegation`), exact order

A Verifier that authorizes a call by delegation runs these steps after §11.2 succeeds, with the verified `proof.did` and the invoked action, and rejects on the first failure.

1. **Obtain the chain.** If `_meta["org.kya-os/delegation-chain"]` is present, read it under §10.5 rules 1-2: a member that is not a non-empty array, exceeds a length bound the Verifier sets, or holds an entry that is not a `DelegationCredential` ⇒ `delegation_invalid`.
   If the member is absent, resolve by reference: no resolver, or a resolver that finds nothing ⇒ `delegation_missing`; a resolver that fails ⇒ `delegation_unresolvable`.
   A resolved chain is schema-checked like a carried one.
2. **Chain rules.** The chain satisfies SPEC.md §6.10 against the Verifier's own identity as the expected resource (and the resource owner, when one is configured), else `delegation_invalid`.
3. **Leaf join.** The leaf delegate equals `proof.did` (§10.2), else `delegation_invalid`.
   The chain is then held to the delegation statement of the verified proof (§8.4, SPEC.md §7.8).
   A proof that states the digest of a credential authorizes only a chain whose last credential has that digest, carried or resolved, else `delegation_invalid`.
   A proof that names no credential, stating nothing or stating `none` beside a carried chain, SHOULD be refused as `delegation_invalid`; during the transition a Verifier MAY accept it, and one that does MUST NOT report the chain as named by the caller.
   A proof that states `none` holds beside a chain the Verifier resolved by reference, since the request carried none.
   Version 2.0.0 of this specification makes the refusal a MUST.
4. **Trusted roots.** When the Verifier configures trusted root issuers, `issuer(rootVC)` is one of them, else `delegation_invalid`.
5. **Hop signatures.** Root to leaf, each hop's proof verifies (§10.5 rule 3); a failing or throwing check ⇒ `delegation_invalid`.
6. **Action.** The invoked action is in the leaf's `allowedAction`, else `action_not_delegated`.
7. **Revocation.** Root to leaf, cascading and fail-closed (§10.3), else `delegation_revoked`.
   A Verifier that keeps its own list of the delegations it refuses (SPEC.md §6.5.3) asks it here too, after the issuers' lists, and a denial, or a list that does not answer, is `delegation_revoked`.

Steps 2-4 are local; step 5 may resolve DIDs; step 7 reads the issuers' status lists, and the Verifier's own list where it keeps one, which may be in its own state.
The order keeps a Verifier from spending network work on a chain a local check already rejects.
It is also what holds a chain of any length (§10.5 rule 2): step 5 resolves a hop's issuer only once the hops above it have verified, step 7 reads a status list only once every hop has, and the first failure ends each.
A Verifier out of the time it gives one chain rejects it as it rejects a check that did not answer: `delegation_unresolvable` at step 1, `delegation_invalid` at step 5, `delegation_revoked` at step 7.
On success the Verifier holds the recomputed `responsibleParty`, the leaf invoker, the leaf's granted actions, the chain depth, whether every status read was live, and the caveats every call under the chain must be held to (SPEC.md §6.10).
It also holds whether the proof named the chain's last credential, and whether every hop but the root states its parent's digest, which together say whether the caller's signature fixes the whole chain.
A rejection with `delegation_missing` is 401-shaped, so a server MAY answer it with a consent step-up (SPEC.md §9); every other code is 403-shaped (Appendix D.5).

---

## 12. Security Considerations

### 12.0 Trust model

Verification work is distributed across boundaries. **The Entity process** holds its own Ed25519
secret key; compromise there compromises every chain it can sign under (mitigations are platform
key-custody choices: software, proxy-managed, or TEE-bound).

**The Verifier** is in the trusted
computing base for any resource it gates when it verifies at the edge (L1); moving verification into
the resource boundary (L2+) shrinks that TCB.

**The resource owner** decides accepted scopes and
trusted issuers; the cryptographic checks (delegation, proof) are load-bearing while the registry is
a friction signal. Services SHOULD be addressable by a DID and mutually authenticated before
sensitive payloads flow.

### 12.1 Impersonation (forged principal)

A process claims to be an Entity it is not. Mitigation: the per-request proof's `kid` MUST resolve to
a verification method of `proof.did` (`kid.split('#')[0] === did` PLUS, with `resolveDidKeys`, RFC
7638 thumbprint membership in the DID document, §11.2 steps 2/4). This closes the "claim a victim
`did` while `kid` points elsewhere" gap. Residual: compromise of the Entity's secret key, or of an
L1 edge Verifier.

### 12.2 Replay

Capturing a valid signed request and re-sending it. Mitigation: `nonce` freshness scoped to `did`,
`created`/`expires` bounded to ≤60 s with ±5 s skew (§8.2, §11.2 steps 7 and 11). A server-issued
single-use nonce is the strong policy; a client-random nonce with a short window is the default.
Under either policy the Verifier keeps a nonce store and consumes from it atomically - replay
prevention is stateful even though the proof is self-contained (§8). Residual: a race inside
the nonce window; distributed deployments MUST use atomic check-and-set on the nonce cache.

### 12.3 Confused deputy / relay

A proof or delegation is repurposed against a recipient the delegator did not intend. Mitigations:
`audience` binds a proof to THIS recipient DID (§8.4); the designation/continuity invariants
bind a delegation to a specific resource and delegate, and the verifying resource asserts
itself as the expected `invocationTarget` (SPEC.md §6.10); the `leafInvoker === proof.did` join
(§10.2) prevents a delegation to key A being exercised by key B. For re-delegated credentials, the
core protocol's per-hop `audience` constraint (SPEC.md §11.6) applies unchanged alongside this
profile.
These bind the authority a call carries to the Entity it invokes.
A resource the call names as an argument, on which the Entity then acts, is covered by §10.6.

### 12.4 Session-carry / stolen bearer token

A bearer token captured in transit or from a log is replayed by an attacker. Mitigation: the
`cnf.jkt` fusion (§8.6) sender-constrains the token to the DID key; a Verifier asserts `token.cnf.jkt
=== proof.cnf.jkt === thumbprint(resolve(kid))`, so a stolen token **authorizes nothing unless its
holder also holds the DID's private key**. Residual where the AS does not emit RFC 9449 `cnf`: L3-minus (still request-,
audience-, nonce-, and key-bound).

### 12.5 Key compromise

An Entity's secret key is exfiltrated. Mitigations: short-lived proofs and delegations; explicit
revocation (§10.3); key rotation via DID-document update (old keys SHOULD remain for historical proof
verification; reissue delegations bound to specific `kid`s). Residual: the window between compromise
and detection/revocation.
A `did:webvh` Entity rotates its keys in its log and need not keep a superseded key in its document: evidence signed before the rotation verifies against the entry then in force, and the superseded key verifies nothing signed after (§5.5).
The Entity keeps the URL its own Card's status entry names unless the Verifier's configuration binds that URL to another issuer (§10.3), so whoever holds its key and controls what the list's URL returns can serve a list with the Card's bit clear.
Against a compromised Entity key the responsible party therefore revokes the root delegation credential, which the accountability check (§11.1 step 3) reads, so the Card fails that check whatever its own list says.

### 12.6 Revocation freshness

An invocation arrives while a revocation propagates (a Lamport-concurrent race). Mitigations: L3
requires a LIVE, in-window status check (§10.3), and a list outside its window is refused at every
level (SPEC.md §6.6); status-list cache TTL SHOULD be short (≤60 s) for
high-privilege scopes; cascading revocation is atomic over the subtree; expiry is the primary
revocation mechanism. Residual: the unavoidable race window operators bound but cannot eliminate.

**`did:key` revocation limitation.** A `did:key` Entity has no domain-anchored authoritative Card to
dereference, so an inline `_meta` discovery summary is parsed as presented (a `did:web` summary, by
contrast, is always dereferenced from its origin-served `card.json`, §6.5). A discovery intermediary
that strips the `revocation` pointer from an *unsigned* `did:key` summary can therefore make a
revoked-but-key-holding `did:key` Entity verify `ok:true`. This is inherent to the self-asserted
`did:key` tier: **`did:web` is REQUIRED (§5) for any Entity that MUST be revocable or accountable** -
its `card.json` cannot be tampered without controlling the origin. `did:key` remains dev/ephemeral and
self-asserted; operators needing revocable ephemeral identities SHOULD integrity-bind the `did:key`
discovery channel (a signed summary) or use `did:web`. In the embedded model (an Entity serves its own
`_meta`) this is identical to omitting `revocation` from a `did:web` `card.json`.

### 12.7 Downgrade

A client strips the KYA-OS layer, or an intermediary strips the proof `cnf` while keeping a token
`cnf`. Mitigations: **fail-closed** servers requiring identity MUST reject unproven calls; a token
`cnf` with no proof `cnf` MUST fail (`cnf_required_by_token`, §8.6); discovery projections advertise
`proofProfile` so a Verifier knows a proof is expected. Residual: a non-compliant client the operator
has not configured to require identity.

### 12.8 did:web DNS trust, and what a did:webvh log adds

`did:web` resolution trusts DNS+TLS; a domain takeover can silently forge the anchor (§5.2).
Mitigations/guidance: operators SHOULD deploy DNSSEC and CAA; a registry MAY publish an offline
key-pin (a "tier 1.5" out-of-band anchor) so a takeover does not silently re-key; the reciprocal
CIMD `alsoKnownAs` bind (§7.4) raises the bar on substitution. Residual: without an out-of-band pin,
anchor authenticity is bounded by DNS+TLS.

A `did:webvh` log is read over the same DNS+TLS, but what it says is checked against the DID itself (§5.5).
The SCID binds the DID to its first entry and that entry's update keys, and every later entry must be signed by a key then in force, so a domain takeover cannot forge an entry or re-key the DID without an update key.
Under pre-rotation a stolen current update key is not enough either, since an entry is signed by a key whose hash the entry before it committed to.
What a takeover can still do is withhold the log, which refuses the DID, or serve an older copy of it, which verifies, to a Verifier that has not seen a later version; a Verifier that has refuses it (§5.5).
Residual: a Verifier that meets a `did:webvh` for the first time, or after it has forgotten it, trusts DNS+TLS for how current the log it reads is, though not for what its entries say.

That protection lasts only as long as the Verifier's record of the versions it has seen (§5.5).
A Verifier that forgets a DID's last version, at a restart with a record in memory or when a bounded record evicts it, loses rollback protection for that DID until it reads a later log again.
An attacker who controls many DIDs can push others out of a bounded record by having the Verifier resolve its own; forgetting the DIDs seen at version 1 alone first makes that cost a log of two entries for each DID it adds, but does not prevent it.
A record that keeps the roots the operator pins, and the DIDs it has seen deactivated, apart from the rest makes only a deactivation push out a deactivation: to have a deactivated DID resolve again from its log before the deactivation, an attacker must have the Verifier see more deactivated DIDs than the record keeps, deactivating each of its own.
Residual: a bounded record still forgets a deactivation under that many deactivations, and any other DID under enough DIDs of its kind; only a record that keeps every DID it has seen closes this.
A Verifier with no history of a DID cannot tell a log cut back from a log that is short, since the older copy verifies.
Witnesses are what answer this: a Verifier that requires witnesses (§5.5), and learns the latest version they approved from other than the log's own host, such as from the witnesses themselves or a watcher [DID-WEBVH], learns how current the log is; this profile reads the witness file at the log's location alone, which a takeover serves too.

### 12.9 SSRF via attacker-influenced resolution

Resolution follows URLs from four discovery surfaces plus JWKS and status lists. Mitigation:
**MANDATORY** SafeFetch (§6.6) - https-only, public-unicast-only with the cloud-metadata endpoint
`169.254.169.254` explicitly denied, resolve-once-and-pin against DNS rebinding, no cross-origin
redirects, size/time caps. Residual: standard transport-layer DoS is out of scope.

### 12.10 Threat model summary

| Threat | Mitigation (§) | Residual |
|--------|----------------|----------|
| Impersonation | `kid`↔`did` binding + DID membership (§12.1) | key/edge-Verifier compromise |
| Replay | nonce + bounded window (§12.2) | nonce-window race |
| Confused deputy / relay | `audience` + attenuation invariants + leaf-invoker join (§12.3) | check-implementation bugs |
| Session-carry | `cnf.jkt` fusion (§12.4) | L3-minus where AS omits `cnf` |
| Key compromise | short TTL + revocation + rotation (§12.5) | compromise→detection window |
| Revocation race | live status + short TTL + cascading (§12.6) | Lamport-concurrent race |
| Downgrade | fail-closed + `cnf_required_by_token` (§12.7) | unconfigured non-compliant client |
| did:web DNS | DNSSEC/CAA + key-pin + `alsoKnownAs` (§12.8) | DNS+TLS trust floor |
| did:webvh log forged or re-keyed | SCID + hash chain + entry proofs under the update keys in force + pre-rotation (§5.5, §12.8) | update-key compromise |
| did:webvh log rolled back or rewritten | last version seen of each log (§5.5) | a Verifier that has not seen the later version |
| did:web read in place of did:webvh | two DIDs, never resolved one for the other; `alsoKnownAs` joins nothing (§5.5) | none |
| SSRF | mandatory SafeFetch (§12.9) | transport-layer DoS |
| did:key revocation via unauthenticated discovery | `did:web` REQUIRED for revocable Entities (§12.6) | `did:key` is self-asserted, non-revocable through unauthenticated discovery |
| Carried-chain substitution | the proof's delegation statement (§8.4) + leaf join + a distinct key per delegation (§12.11) | a proof that names no credential, where a Verifier still accepts one: attribution swap where one key leads several chains |
| Credential fan-out | issuer trust, in one spelling, before the proof + one resolution per issuer for the credentials checked at once and one check per distinct credential per Card (§12.12) | one signature check per distinct credential and one status read per status entry it states, bounded by the Card's size |

### 12.11 Carried-chain substitution

A carried chain (§10.5) is outside `requestHash` (§8.3), so an on-path party can replace it.
The proof's delegation statement (§8.4) is what refuses the replacement: the proof names the last credential of the chain the caller chose by its digest, the replacement's last credential has another, and a Verifier that holds the chain to the statement rejects it (§11.4 step 3).
Where every hop states `parentCredentialDigest` (SPEC.md §6.10), the same statement fixes the hops above the leaf, so no ancestor can be replaced either.
A proof that names no credential leaves the leaf join as the only limit, and a Verifier MAY still accept one during the transition (§11.4).
The leaf join limits what a replacement can do: it must be a valid chain whose leaf is the caller's own key, so it can grant only authority the caller already holds.
Where one key is the leaf of more than one chain, for example delegations from two organizations, a replacement can change which Responsible Party a call is attributed to.
Callers SHOULD hold a distinct key per delegation (SPEC.md §6.9), which leaves one chain per key and nothing to substitute.
By-reference resolution has the same ambiguity, with the Verifier rather than an intermediary choosing among the chains.

### 12.12 Credential fan-out

A Card may carry any number of capability and attestation credentials, and a credential names its issuer before anything has verified it.
A Card filled with forged credentials that name a trusted issuer would cost the Verifier a resolution of that issuer's DID document for each.
A Verifier SHOULD hold a credential to §4.1.2 rule 4 before it resolves the credential's issuer, so that it resolves only issuers it trusts.
A Verifier SHOULD read a credential's status only once its proof has verified, so that it reads no status list named by a credential its issuer did not sign.
One `did:web` DID has many spellings, its host's ASCII letters in either case and its segments in more than one percent-encoding, and a resolver reads each as a DID of its own.
A Verifier that trusted each spelling of a trusted issuer could therefore be made to resolve it once per spelling, so a Verifier MUST trust a credential's issuer only in the normal form of §4.1.2 rule 4.
A Verifier that shares one resolution of an issuer among the credentials of a Card it checks at once spends at most one resolution of each issuer it trusts on them.
A Card can also carry many copies of one genuine credential, and each copy would cost a signature check and a read of its status, and a proof set can likewise hold one proof many times.
A Verifier that checks a credential once however many times one Card carries it, and each proof of a credential once, copies being the same JSON value, member order aside, as RFC 8785 [RFC8785] writes it, spends on copies what it spends on one.
A JWT is a string, and rule 1 gives each JWT one spelling, so copies of a JWT are the same string; a proof's every member but its `proofValue` is signed, so no one but the holder of the key can make two proofs that differ and verify.
An attestation no requirement asks for costs nothing past parsing the Card, since a Verifier does not check it (§4.1.2).
[REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#credential-fan-out) says which of these the reference implementation does, and what a Card costs it.

This version sets no maximum count of credentials.

> **Note (informative).** A deadline bounds the time a check waits on reads, and not the CPU its signature checks spend, since those run without waiting.
> A Verifier may therefore bound how many credentials it checks for one Card as a local resource limit, as SPEC.md §6.4 lets a verifier bound the credentials of a delegation chain.
> Such a bound is the Verifier's policy, not a protocol rule: a requirement it leaves unmet is unmet for that Verifier alone, and a Verifier that checks every credential meets it.

### 12.13 Showing and scoring attestations

A Verifier's report says which attestations it checked, whether each verified, and why not; what a person or a system does with that report is outside this profile, and the advice below changes no verdict.
A display that shows as verified only an attestation reported verified, and never one of a kind it does not recognise, cannot be made to show as proven a claim no Verifier checked, though anyone can put any claim on a Card.
An attestation not checked says nothing about the Entity either way, since a Verifier checks only what its relying party asks for (§4.1.2), so a system that scores Entities gains nothing by counting it, for or against the Entity.
A code that says the Verifier could not decide, one that is transient, `configuration_error` or `host_refused`, describes the Verifier, its dependencies and its own policy, not the Entity, so counting it against the Entity would mark an Entity down for the state of whoever checked it.

---

## 13. Privacy Considerations

- **Claim-minimalism (§4.2).** The Card asserts only identity + type + declared capabilities +
  accountability locators. Trust-bearing claims are referenced credentials, resolved on demand,
  except the attestations a Card carries by value (§4.1.2), below.
- **PII off-card.** KYC is asserted as a fact + identity assurance level (`IAL1 | IAL2 | IAL3`), and KYB as a fact, never raw PII;
  DUNS/legal-name/etc. stay in the registry, off the Card and off every projection (§10.4).
- **Attestations are public.** A Card is public, and an attestation on it is a signed statement,
  readable by anyone, that a DID passed a check of an issuer, at a level, until a date, often with
  a status-list index. It can link the Entity, or its responsible party, across every relying
  party that reads the Card, and tells each which issuer checked it. An Entity SHOULD carry only
  the attestations the relying parties it deals with require, an issuer SHOULD state no member
  beyond those of §4.1.2's table, and a person who is an Entity, or a responsible party, SHOULD be
  told before a credential about them is put on a public Card.
- **Status reads.** A Verifier that reads an attestation's status list fetches it from the
  issuer's host, or the host its configuration binds the list to (§4.1.2 rule 7), which learns
  that some Verifier is checking a credential on that list. A Bitstring Status List holds many
  credentials' entries in one list, so a read does not name the credential, as long as an issuer
  fills each list with the entries of many credentials, as the Privacy Considerations of
  [BITSTRING-STATUS-LIST] describe. A Verifier MAY keep a list it read, within the staleness its
  revocation policy allows, rather than read it for each request, which also tells the host less.
- **Selective disclosure (forward seam).** The delegation/attestation rail is VC 2.0, so
  selective-disclosure / BBS unlinkable proofs are a forward-compatible upgrade path; a Verifier
  that receives an SD credential MUST NOT require full disclosure where a predicate proof suffices.
- **DID correlation.** A persistent `did:web`/`did:webvh`/`did:key` is a pseudonym; reuse across recipients
  enables cross-recipient correlation. Privacy-sensitive Entities SHOULD consider per-recipient DID
  rotation.
  A `did:webvh` log is public and kept whole: every key, service and document an Entity has published under the DID stays readable in it.
- **Per-delegation keys.** A delegate MAY present a fresh single-purpose key per delegation it
  receives (the delegator issues the ZCAP to that one-off key), keeping activity unlinkable across
  delegations.
- **Proof retention.** Proofs are audit records containing DIDs; operators retaining proof logs
  SHOULD apply data-protection retention policies (e.g. GDPR Art. 17, CCPA) and avoid co-logging
  DIDs with PII.

---

## 14. IANA & Registry Considerations

### 14.1 Reverse-DNS `_meta` keys (`org.kya-os/*`)

| Key | Carries | Section |
|-----|---------|---------|
| `org.kya-os/card` | inline Card summary or a `cardRef` on MCP `server.json`/`catalog.json` | §6.1 |
| `org.kya-os/cardRef` | a lazy-fetch `card.json` URL (inside `org.kya-os/card`) | §6.1 |
| `org.kya-os/request-proof` | the self-contained per-request holder-of-key proof (§8), carrying the `org.kya-os/proof.v1` profile (the legacy key and `prf` value `org.kya-os/proof@1` are accepted for one major version) | §8 |
| `org.kya-os/response-proof` | the detached response proof (`ProofMeta`, SPEC.md §7), including the legacy session-bound era; previously `org.kya-os/proof`, read-accepted for one major version | §8.1 |
| `org.kya-os/did` | the Entity's DID inside a CIMD document | §7.3 |
| `org.kya-os/delegation-chain` | the caller's `DelegationCredential` chain, root to leaf, carried with a request | §10.5 |
| `org.kya-os/session` | the KYA-OS session a call of the SPEC.md session profile names | SPEC.md §14 |
| `org.kya-os/delegation-credential` | the SPEC.md §6.2 `DelegationCredential` a call of the session profile presents | SPEC.md §14 |
| `org.kya-os/holder-proof` | the holder-of-key request proof of a session-profile call | SPEC.md §14 |
| `org.kya-os/approvals` | the approval grants of a step-up resume | SPEC.md §14 |
| `org.kya-os/deployment` | an agent deployment credential, which pairs the agent with the workload it runs as, carried with a request | SPEC-WORKLOAD.md §7.1 |

The `org.kya-os` reverse-DNS label is outside the reserved `modelcontextprotocol/mcp` `_meta`
namespace; the graceful-degradation contract (§6) covers a registry that strips unknown `_meta`
(degrades to a fetch, not a reject). Registry acceptance of unknown `_meta` MUST be re-verified at
use-time (§15.7).

### 14.2 A2A extension URI

`https://kya-os.org/a2a/ext/entity-card/v1` - version pinned in the URI (§6.2). Registration venue
(DIF vs an A2A extension registry) is an open coordination item (§15.7).

### 14.3 JSON-LD `@context`s

- AgentFacts axes: `https://kya-os.org/ns/agentfacts/v1#` (prefix `kya:`, §6.3).
- Delegation namespace: `https://kya-os.org/ns/delegation/v1` (§10.1), alongside
  `https://www.w3.org/ns/credentials/v2` and `https://w3id.org/security/zcap/v1`.
- Attestation namespace: `https://kya-os.org/ns/attestation/v1` (§4.1.2), listed second, right
  after a base context, `https://www.w3.org/ns/credentials/v2` or `https://www.w3.org/2018/credentials/v1`.
  Its document is the one below.

```json
{
  "@context": {
    "@version": 1.1,
    "@protected": true,
    "KYCCredential": "https://kya-os.org/ns/attestation/v1#KYCCredential",
    "KYBCredential": "https://kya-os.org/ns/attestation/v1#KYBCredential",
    "verificationLevel": "https://kya-os.org/ns/attestation/v1#verificationLevel",
    "provider": "https://kya-os.org/ns/attestation/v1#provider"
  }
}
```

- Capability namespace: `https://kya-os.org/ns/capability/v1` (§9.2), listed second by a
  `CapabilityAttestationCredential`, right after a base context, as the attestation namespace is.
  Its document is the one below.

```json
{
  "@context": {
    "@version": 1.1,
    "@protected": true,
    "CapabilityAttestationCredential": "https://kya-os.org/ns/capability/v1#CapabilityAttestationCredential",
    "capability": "https://kya-os.org/ns/capability/v1#capability"
  }
}
```

### 14.4 DID service type

`KyaOsEntityCard` - the single service-`type` string KYA-OS owns (§5.3). W3C decentralizes DID
service types; no central registration is required.
It names the Card the same way in a `did:webvh` document, in the `state` of its log's entries, and this profile registers nothing for did:webvh.

---

## 15. Interoperability & Related Work

Each moving target below is pinned **verified-at 2026-06-30**; re-verify at use-time.

### 15.1 MCP - server.json, SEP-2127, SEP-991 (CIMD)

`server.json` (MCP Registry) is distribution + namespace trust, no crypto. **SEP-2127** Server Card
is now an Extensions-Track charter (`io.modelcontextprotocol/server-card`); the canonical path has
drifted to `/.well-known/mcp/catalog.json` - an INDEX of cards - and its identity fields are
"advisory, not authoritative." KYA-OS co-locates under that rail's `_meta` (§6.1, §6.4). **SEP-991 /
CIMD** is the L1 on-ramp (§7); the IETF draft is
`draft-ietf-oauth-client-id-metadata-document-01` (2026-03-02, pre-WGLC).

### 15.2 A2A

A2A Agent Card v1.0 (Linux Foundation, Apache-2.0, `/.well-known/agent-card.json`, JWS-signed,
first-class `AgentExtension` + `A2A-Extensions` header) is the momentum leader but has **no type,
no DID/VC, and no per-request proof-of-possession**. KYA-OS projects an `AgentExtension` (§6.2)
scoped to `entityType: "agent"`.

### 15.3 NANDA

NANDA AgentFacts (MIT, arXiv:2507.14263) describes an agent, its `provider` among other fields,
maps many of those fields onto the A2A card, and proposes signing the document as a Verifiable
Credential. KYA-OS adds its unique axes under the `kya:` context (§6.3).

### 15.4 AIP - distinguished

The AIP "Agent Interaction Protocol" capability-token work (**arXiv:2603.24775**) is
**Invocation-Bound Capability Tokens** (Biscuit / Datalog attenuation) - capability tokens, **not**
typed entities and **not** DID-anchored discoverable cards. It is complementary, not overlapping:
it constrains *what a token may invoke*; KYA-OS types the *principal* and proves the *live caller*.
AIP defines neither typed entities nor DID-anchored discoverable cards, so it does not overlap
with either primitive this document ratifies.

### 15.5 ANP and legacy KYA-OS session profile

ANP (Agent Network Protocol) is an informative peer in the discovery-rail landscape. Within KYA-OS,
the **legacy session-bound proof** (`ProofMeta` with `sessionId` + handshake nonce) under
`_meta["org.kya-os/response-proof"]` coexists with `org.kya-os/proof.v1` under its own distinct
`_meta["org.kya-os/request-proof"]` key (§8.1); it is retained unchanged for the 1.x line and is expected
to be deprecated at 2.0 in favour of the self-contained profile.

### 15.6 Governance - standardize exactly two primitives

KYA-OS marks **[TAAWG-NORMATIVE]** exactly two sub-primitives - the entity **type axis** (§3) and the
per-request holder-of-key **binding** `client_id → did:web or did:webvh → mandate-VC` (§7–§8) - and nothing else.
These are the only two properties this survey (§15.1–§15.5) confirmed *unfilled*: nobody else types
the principal, and nobody else proves the live caller per request. Every other requirement in this
document is KYA-OS **profiling or projecting** standards it does not own, so it ships as
implementation, not as a ratified primitive.

**The ratified / shipped split.**

| Ratified (DIF TAAWG, KYA-OS v1) | Shipped (DIF reference implementation) |
|---|---|
| The `entityType` vocabulary and its closed value space (§3). | Discovery projections onto MCP `_meta`, A2A, NANDA, catalog (§6). |
| The `client_id → did:web or did:webvh → mandate-VC` binding and its `cnf.jkt` fusion (§7–§8, §8.6). | The CIMD document, proof wire-format, and RFC 9421 sibling mechanics (§7–§8). |
| The machine-checkable conformance vectors that pin both (Appendix C). | The L1/L2/L3 ladder (§9), ZCAP-LD delegation (§10), revocation (§10.3), verification order (§11), SafeFetch (§6.6). |

Ratifying the vectors alongside the two primitives was deliberate: a vocabulary and a binding are
only interoperable once a second implementation can reproduce them byte-for-byte (§8.3), so the
vectors *are* the ratified artifact.

**Timing.** NANDA's signed AgentFacts (§15.3) and A2A's `AgentExtension` momentum
(§15.2) are converging on the same identity seam; ratifying the two primitives (the type
vocabulary, the binding, and the vectors) in TAAWG fixed their definitions before a peer rail
shipped an equivalent.

### 15.7 Open coordination items

The A2A extension-URI registration venue (§14.2); MCP registry acceptance of unknown `_meta`
(§14.1); whether a deployed AS emits RFC 9449 `cnf.jkt` today (else L3-minus,
§8.6); status-list hosting + cascading-walk cost (§10.3); a registry-signed offline `did:web`
key-pin (§12.8); the per-route nonce policy (§12.2, §12.9); and whether the Card should carry a
field enumerating the access-control mechanisms an Entity supports (raised in review; today the
mechanisms are implied by `proofProfile`, `cimd`, and the delegation locators rather than named).
Raised in the same review: an `organization` `entityType`, for a Card of an organization's own, which extends the closed set of §3.1 and so needs the version bump §3.3 requires; and a way to shorten a `did:webvh` log's history, which did:webvh itself would define (§5.5); and how a call carries a delegation for a resource it names as an argument, beside the chain that authorizes the call (§10.6).

---

## Appendix A: JSON Schema

The normative Card schema is published at `schemas/kya-os-card.schema.json`
(`$id: https://schema.kya-os.org/v1/protocol/identity/card/v1.3.0`), `additionalProperties: false`,
`required: ["id", "entityType", "name"]`. It defines `$defs` for `Ed25519PublicJwk`, `Capability` (L1 string | L2 object),
`CapabilityAttestation`, `Attestation`, `CimdBinding`, and `BitstringStatusListEntry`. The
delegation credential shape is published at `schemas/card-delegation-credential.json` (the W3C
VC 2.0 + ZCAP-LD profile; the legacy VC 1.0 delegation shape stays at
`schemas/delegation-credential.json`); the legacy detached proof at `schemas/detached-proof.json`.

---

## Appendix B: Worked Examples (per `entityType`)

Golden, `parseCard`-valid Cards, one per type (full fixtures: the `entity-card` vectors in
`conformance/vectors/entity-card.json`).

**`mcp`**
```json
{ "id": "did:web:example.com:mcp:server", "entityType": "mcp", "name": "Acme MCP Server",
  "capabilities": ["tools/list", "tools/call"], "proofProfile": "org.kya-os/proof.v1" }
```

**`agent`** (L2 attested capability + accountability + revocation)
```json
{ "id": "did:web:example.com:agents:acme-pay", "entityType": "agent", "name": "Acme Pay Agent",
  "kid": "did:web:example.com:agents:acme-pay#key-1",
  "capabilities": ["handshake",
    { "name": "payments.transfer", "attestations": [ { "vc": "<VC-JWT>" } ] }],
  "responsibleParty": "did:web:api.example",
  "principal": "did:web:example.com:users:alice",
  "delegationRef": "urn:zcap:root>urn:zcap:del1",
  "proofProfile": "org.kya-os/proof.v1",
  "revocation": { "statusListCredential": "https://example.com/status/cards", "statusListIndex": "3" } }
```

The list at `https://example.com/status/cards` is signed by the responsible party `did:web:api.example`, to which the Verifier's configuration binds that URL, and states that URL as its `id` (§10.3).

**`client`** (CIMD on-ramp)
```json
{ "id": "did:web:app.example:clients:acme-cli", "entityType": "client", "name": "Acme CLI",
  "proofProfile": "org.kya-os/proof.v1",
  "cimd": { "clientId": "https://app.example/clients/acme-cli",
    "jwksUri": "https://app.example/clients/acme-cli/jwks.json" } }
```

**`verifier`**
```json
{ "id": "did:web:verifier.example", "entityType": "verifier", "name": "Acme Verifier",
  "capabilities": ["proof.verify"] }
```

**`human`** (`did:key`, delegating principal)
```json
{ "id": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
  "entityType": "human", "name": "Alice (delegating principal)" }
```

The Ed25519 verification key the proof resolves against is carried as the DID-keyed JWKS embedded
in each `conformance/vectors/card-proof.json` vector (`input.jwks`), so the vector is self-contained.

---

## Appendix C: Conformance Vectors

The Entity Card fixtures are integrated into the implementation-agnostic conformance harness under
`conformance/vectors/` (the `card-proof` and `entity-card` categories), so a **second implementation**
proves interoperability through the SAME `ConformanceAdapter` contract as every other category (see
`CONFORMANCE.md`), and so the RFC 8785 (JCS) canonicalization the per-request proof depends on is
verified **across languages** - closing the cross-language JCS drift risk for the polyglot CLI. The
card vectors are signed with FIXED test keys and a FIXED clock, so the files are byte-reproducible
(`npm run conformance:generate:card`). The keys are TEST-ONLY (their private `d` is committed); never
reuse them.

| Vector file | Contents |
|-------------|----------|
| `conformance/vectors/card-proof.json` | Signed `org.kya-os/proof.v1` proofs + their RFC 9421 siblings, each carrying its request, the DID-keyed JWKS (`input.jwks`), audience, and window. Three positive vectors (the golden proof; a call with no params held as it travels, with its proof over `{ method }`, and for the 1.x line over `{ method, params: {} }`) and eleven negatives (tampered body, tampered signature, wrong audience, expired, kid⇄did forgery, no nonce seam, the legacy-form proof held against a call with params, an `alg` that is not the key's, white space or padding in the signature segment, a skew past 600 seconds). |
| `conformance/vectors/entity-card.json` | Golden `parseCard`-valid Cards, one per `entityType`, plus the multi-hop VC 2.0 + ZCAP-LD delegation chain (attenuation invariants; leaf invoker === proof `did`) carried by the agent accountability vector. |
| `conformance/vectors/card-proof-webvh.json`, `conformance/vectors/entity-card-webvh.json` | A proof whose `kid` is a `did:webvh` key, and a `did:webvh` agent Card, each with a negative: the `kid` of the `did:web` of the same location, and a `did:webvh` DID URL as `id`. |
| `conformance/vectors/did-webvh-resolution.json`, `conformance/vectors/delegation-chain-webvh.json` | `did:webvh` logs held to each check of §5.5, one at a time, and a delegation chain whose issuer is a `did:webvh` (CONFORMANCE.md). |
| `conformance/vectors/entity-card-attestation.json` | Cards whose attestations each break a rule of §4.1.2, or meet it, under requirements, with the code a Verifier reports for each attestation, requirement and Card, or the codes it may choose among where a credential breaks more than one rule; each step of deciding a requirement; a capability credential with and without the capability context of §9.2; and issuers whose DID documents a vector serves, for the checks of rule 5 that read one, and issuers whose DID documents no vector serves (CONFORMANCE.md). |
| `conformance/reference/entity-card-attestation.json` | Informative: the exact report the reference implementation gives for those Cards where this specification leaves a Verifier a choice, with its DID resolutions, and the vectors that test only the order it checks in (REFERENCE-IMPLEMENTATION.md, CONFORMANCE.md). |
| `conformance/card-vectors.ts` | Deterministic regenerator (TypeScript). |
| `conformance/card-attestation-vectors.ts` | Deterministic regenerator of the attestation vectors (`npm run conformance:generate:card-attestation`). |
| `conformance/webvh-vectors.ts` | Deterministic regenerator of the `did:webvh` vectors (`npm run conformance:generate:webvh`). |
| `conformance/verify.py` | The INDEPENDENT cross-language verifier (pure Python stdlib). It also checks the signature of every credential `entity-card-attestation.json` carries, under its issuer's key, through `conformance/attestation_proofs.py`, and derives what a Verifier reports for each of that file's vectors from this specification and SPEC.md alone, through `conformance/attestation_codes.py`. |

**Two independent verifications:**

1. **TypeScript reference** - the framework runner drives every card vector through the reference
   adapter (`npm run conformance`), and `src/card/__tests__/vectors.test.ts` additionally round-trips
   the positive vector through the shipped engine at a finer grain (`buildCardProof` /
   `verifyCardProof` / `verifyHttpSignature` / `validateDelegationChain` / `parseCard`).
2. **Cross-language (Python stdlib-only)** - a second implementation sharing no code with the TS
   reference; it re-derives `JCS({method,params})`, recomputes the SHA-256 `requestHash`, and verifies
   BOTH the detached EdDSA JWS and the RFC 9421 `httpSig` against the vector's embedded JWKS (Ed25519
   via the RFC 8032 reference): `python3 conformance/verify.py`. Expected:

```
KYA-OS cross-language verifier (Python 3.x, stdlib-only)
  proof: org.kya-os/proof.v1  did: did:web:example.com:agents:acme-pay
  [PASS] requestHash JCS+SHA-256 recompute
  [PASS] detached EdDSA JWS over JCS(coveredClaims)
  [PASS] RFC 9421 httpSig over the signature base
  [PASS] RFC 7638 cnf.jkt thumbprint fusion
RESULT: PASS - cross-language JCS + Ed25519 parity confirmed
```

A green run of both proves cross-language canonicalization + Ed25519 signature parity.

---

## Appendix D: Error Codes

Codes are snake_case, aligned to the implementation.

### D.1 Per-request proof reasons (`verifyCardProof`, §11.2)

| Code | Meaning |
|------|---------|
| `malformed_proof` | The proof failed schema validation. |
| `kid_did_mismatch` | `kid.split('#')[0] !== did`. |
| `key_unresolvable` | The signing key for `kid` could not be resolved. |
| `did_membership_unverifiable` | No `resolveDidKeys` seam and no `trustResolveKeyAuthority` opt-out - membership cannot be proven, so fail closed. |
| `did_keys_unresolvable` | The DID document's keys could not be resolved. |
| `kid_not_in_did_document` | The signing key is not a published verification method of `did`. |
| `thumbprint_computation_failed` | A resolved JWK was structurally invalid, so its RFC 7638 thumbprint could not be computed - fail closed. |
| `audience_mismatch` | `audience !== expectedAudience`. |
| `request_hash_mismatch` | `requestHash` does not recompute over the request. |
| `invalid_window` | `expires <= created`. |
| `ttl_too_long` | `expires - created > 60`. |
| `created_in_future` | `created > now + skew`. |
| `expired` | `expires < now - skew`. |
| `nonce_replayed` | The nonce has been seen for this `did`. |
| `nonce_seam_missing` | No `consumeNonceIfFresh` seam supplied - replay freshness cannot be verified, so fail closed. |
| `alg_key_mismatch` | Proof `alg` (`EdDSA` \| `ES256`) does not match the resolved signing key type (Ed25519 / P-256). |
| `invalid_signature` | The detached JWS did not verify under the pinned `alg`. |
| `delegation_statement_malformed` | The protected header that verified states its delegation (§8.4) as neither a credential digest nor `none`. |
| `cnf_key_mismatch` | Proof `cnf.jkt` ≠ the signing key thumbprint. |
| `cnf_required_by_token` | Token supplied a `cnf` but the proof carries none (downgrade). |
| `cnf_token_mismatch` | Proof `cnf.jkt` ≠ the token `cnf.jkt`. |
| `proof_verifier_threw` | The injected proof verifier threw (fail-closed demotion). |

### D.2 Proof gate codes (`requireProof` middleware, §9, 401-shaped)

| Code | Meaning |
|------|---------|
| `proof_missing` | No `org.kya-os/request-proof` (or legacy `org.kya-os/proof@1`) in `_meta`. |
| `proof_invalid` | The holder-of-key proof did not verify. |
| `proof_level_insufficient` | The proof assurance is below the required `minLevel`. |

### D.3 Delegation, revocation & CIMD reasons

`validateDelegationChain` / `evaluateDelegationChain` emit human-readable reasons for: allowedAction
escalation, caveat broadening/dropping, `validUntil` broadening, broken continuity (parent invoker ≠
child issuer; child `parentCapability` ≠ parent id), `invocationTarget` drift, a chain longer than
the verifier's `maxChainLength` when it sets one, and root mismatches, a root that states a
`parentCredentialDigest` among them (SPEC.md §6.10). `evaluateDelegationChain` and
`verifyRequestDelegation` also emit one for a hop whose `parentCredentialDigest` is not the digest
of the hop before it. `evaluateRevocationChain` emits a fail-closed reason per revoked /
unresolvable hop (§10.3). `verifyCimdBind` emits origin-mismatch and missing-`alsoKnownAs` reasons
(§7.4).

### D.4 Legacy protocol error codes (1.x session profile)

Retained for the legacy session-bound path (§15.5): `handshake_failed`, `session_expired`,
`delegation_invalid`, `insufficient_scope`, `delegation_revoked`, `invalid_proof`, `did_not_found`.

### D.5 Request delegation gate codes (`requireDelegation`, §11.4)

| Code | Shape | Meaning |
|------|-------|---------|
| `delegation_missing` | 401 | The request carries no chain and none was resolved by reference. A server MAY answer with a consent step-up. |
| `delegation_unresolvable` | 403 | By-reference resolution failed: the registry was unreachable or refused. |
| `delegation_invalid` | 403 | The chain is malformed or over the length bound, breaks the SPEC.md §6.10 rules, names another leaf delegate, is not the one the request proof states (§8.4), has an untrusted root, or a hop's proof does not verify. |
| `action_not_delegated` | 403 | The leaf does not grant the invoked action. |
| `delegation_revoked` | 403 | A hop is revoked, by its issuer's status list or by the Verifier's own list (SPEC.md §6.5.3), or its status could not be proven (fail-closed). |

`delegation_invalid` and `delegation_revoked` keep the meaning they have in the legacy profile (D.4).

### D.6 Attestation codes (`verifyCard`, §4.1.2)

A Verifier reports each attestation it checks, and each requirement it decides, with one of these codes, under the rule of §4.1.2 the table names; a code marked `any` is given at whichever rule a check the Verifier depends on did not decide.
A transient code says the Verifier could not decide, and asking again may decide otherwise; no other code is transient.

| Code | Transient | Rule | Meaning |
|------|-----------|------|---------|
| `attestation_malformed` | no | 1, 2, 7 | The credential is not one of the kind its `type` names, or the status checker cannot read an entry it states, or an entry's index is at or past its list's end. |
| `attestation_subject_mismatch` | no | 3 | The credential is about a party the Card is not bound to, or one its kind cannot be about. |
| `untrusted_issuer` | no | 4 | The Verifier does not trust the credential's issuer for it, or the credential does not spell that issuer in normal form. |
| `invalid_proof` | no | 5 | The proof is not one the Verifier checks, its `created` is not a date, or its signature does not verify. |
| `key_not_authorized` | no | 5 | The proof names a key the issuer does not list under `assertionMethod`, or a key of another DID, or was made for another or no purpose. |
| `did_invalid` | no | 5, 7 | The DID document of the issuer, or of a status list's signer, is not one of the DID, or the key it lists is not a usable Ed25519 key. |
| `did_unavailable` | yes | 5, 7 | That DID document could not be read. |
| `host_refused` | no | 5, 7 | The Verifier's own policy refused the host of that DID document, or of a status list. Like `configuration_error`, it says the Verifier could not decide, so it never decides that a Card does not bind its `responsibleParty`, and says nothing about the Entity (§12.13). |
| `attestation_not_yet_valid` | no | 6 | The Verifier's clock is before the start of the credential's window. |
| `attestation_expired` | no | 6 | The Verifier's clock is past the end of the credential's window. |
| `attestation_revoked` | no | 7 | The bit of a `revocation` entry is set. |
| `attestation_suspended` | no | 7 | The bit of a `suspension` entry is set; its issuer may clear it. |
| `status_unavailable` | yes | 7 | A status list could not be read. |
| `status_signer_untrusted` | no | 7 | A status list was read that may not answer for the credential (SPEC.md §6.6). |
| `configuration_error` | no | any | The Verifier is not set up to decide: it has no checker for a status entry it must read, or a verifier it depends on is missing or answered no verdict. |
| `deadline_exceeded` | yes | any | A read, or a check the Verifier depends on, did not answer within its deadline. |
| `runtime_error` | yes | any | A check threw (§11.3), or its answer could not be read. |
| `attestation_required` | no | **Required kinds** | No attestation the Card carries could meet a requirement, verified or not. |

Rule 3 may also carry the code of the check that could not decide whether the Card binds its `responsibleParty`, as §4.1.2 says.

**A Card's code.** A Card that is not `ok` carries the code §11.1 step 6 chooses: a code of this table that a requirement gives, or the code of the Card's accountability check (§11.1 step 3) or revocation check (step 4).
Those two checks add three codes, none transient: `claim_unverified`, when the accountability verifier answered that the `responsibleParty` does not verify; `delegation_revoked`, when the Card's own bit is set; and `delegation_malformed`, when the checker cannot read the Card's own entry (§11.1 step 4), which is decided before its list is read, or the entry names an index at or past its list's end.

**Read failures.** When the DID document of a credential's issuer (rule 5), a status list (rule 7), or the DID document of a status list's signer (rule 7) cannot be read, a Verifier MUST refuse with the code this table gives for why:

| Why | DID document | Status list |
|-----|--------------|-------------|
| The read did not finish before the Verifier's deadline. | `deadline_exceeded` | `deadline_exceeded` |
| The Verifier's own policy refused the URL, or a redirect, for its host, its scheme or the redirect, before it made the request. | `host_refused` | `host_refused` |
| The DID is a `did:key` that does not decode to an Ed25519 public key, the multibase base58btc value (`z`) of the multicodec header `0xed 0x01` and 32 bytes [DID-KEY]. | `did_invalid` | n/a |
| What was read is not a document of the DID, as its `id` is not the DID, or its `verificationMethod`, where it states one, is not a list of conforming verification methods, each a map whose `id`, `type` and `controller` are non-empty strings ([CID] §2.2), or a verification relationship it states is not a list, as [CID] §2.3 makes each of `authentication`, `assertionMethod`, `keyAgreement`, `capabilityInvocation` and `capabilityDelegation` a set of one or more verification methods (an empty list, which [CID] does not allow, is read as a list that names no key, since it can make no proof verify), or it is over a limit the Verifier holds DID documents to. | `did_invalid` | n/a |
| What was read cannot be decoded as a status list, or the list is outside its window (SPEC.md §6.6). | n/a | `status_unavailable` |
| The list may not answer for the credential: its issuer is not the keeper of its URL, its proof does not verify, it is secured otherwise than with the embedded proof SPEC.md §6.6 reads, such as a compact JWT, or it states another URL as its `id` or a purpose that does not include the entry's (SPEC.md §6.6). | n/a | `status_signer_untrusted` |
| Any other: the host could not be reached or did not answer with a document or a list, the resolver found no document and says no why, or a reader or resolver the Verifier depends on threw. | `did_unavailable` | `status_unavailable` |

A status list whose signer's DID document cannot be read is refused with the code that document's failure gets in the first column.
A `did:key` names its key in itself, so one that does not decode to an Ed25519 public key has no document any resolver could find, and asking again cannot change that: a Verifier decides it from the DID alone, before it asks a resolver and whatever one would answer, and never reports it as `did_unavailable`.
A Verifier holds a document to the first column whatever resolver read it, so a document whose `id` is another DID, or whose `verificationMethod` is not such a list, is `did_invalid` even where it reached the Verifier through a resolver that does not check it; a method that `assertionMethod` embeds and that does not conform is not such a document's fault, and names no key (rule 5(k)).
A status list whose proof names a key its signer's DID document lists that is not a usable Ed25519 key, as rule 5(l) reads one, is refused as `did_invalid`, as the codes table says, and not as a list whose proof does not verify.
A Verifier that refuses a host for an address its name resolves to refuses it as a read that failed for any other reason, `did_unavailable` or `status_unavailable`, never as `host_refused`: a code that told the two apart would tell whoever chose the name which names the Verifier's resolver answers with a private address (SPEC.md §4.4.2).

---

## References

### Normative References

- **[RFC2119]** IETF. *Key words for use in RFCs to Indicate Requirement Levels*. https://datatracker.ietf.org/doc/html/rfc2119
- **[RFC8174]** IETF. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. https://datatracker.ietf.org/doc/html/rfc8174
- **[RFC3986]** IETF. *Uniform Resource Identifier (URI): Generic Syntax*. https://datatracker.ietf.org/doc/html/rfc3986
- **[RFC4343]** IETF. *Domain Name System (DNS) Case Insensitivity Clarification*. https://datatracker.ietf.org/doc/html/rfc4343
- **[RFC4648]** IETF. *The Base16, Base32, and Base64 Data Encodings*. https://datatracker.ietf.org/doc/html/rfc4648
- **[RFC7515]** IETF. *JSON Web Signature (JWS)*. https://datatracker.ietf.org/doc/html/rfc7515
- **[RFC7517]** IETF. *JSON Web Key (JWK)*. https://datatracker.ietf.org/doc/html/rfc7517
- **[RFC7519]** IETF. *JSON Web Token (JWT)*. https://datatracker.ietf.org/doc/html/rfc7519
- **[RFC7638]** IETF. *JSON Web Key (JWK) Thumbprint*. https://datatracker.ietf.org/doc/html/rfc7638
- **[RFC7797]** IETF. *JSON Web Signature (JWS) Unencoded Payload Option*. https://datatracker.ietf.org/doc/html/rfc7797
- **[RFC8032]** IETF. *Edwards-Curve Digital Signature Algorithm (EdDSA)*. https://datatracker.ietf.org/doc/html/rfc8032
- **[RFC8037]** IETF. *CFRG Elliptic Curve Signatures in JOSE*. https://datatracker.ietf.org/doc/html/rfc8037
- **[RFC8259]** IETF. *The JavaScript Object Notation (JSON) Data Interchange Format*. https://datatracker.ietf.org/doc/html/rfc8259
- **[RFC8785]** IETF. *JSON Canonicalization Scheme (JCS)*. https://datatracker.ietf.org/doc/html/rfc8785
- **[RFC9421]** IETF. *HTTP Message Signatures*. https://datatracker.ietf.org/doc/html/rfc9421
- **[RFC9449]** IETF. *OAuth 2.0 Demonstrating Proof of Possession (DPoP)*. https://datatracker.ietf.org/doc/html/rfc9449
- **[RFC9864]** IETF. *Fully-Specified Algorithms for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)*. https://datatracker.ietf.org/doc/html/rfc9864
- **[DID-CORE]** W3C. *Decentralized Identifiers (DIDs) v1.0*. https://www.w3.org/TR/did-core/
- **[CID]** W3C. *Controlled Identifiers v1.0*. https://www.w3.org/TR/cid-1.0/
- **[DID-WEB]** W3C CCG. *did:web Method Specification*. https://w3c-ccg.github.io/did-method-web/
- **[DID-WEBVH]** DIF. *The did:webvh DID Method v1.0*. https://identity.foundation/didwebvh/v1.0/
- **[DID-KEY]** W3C CCG. *did:key Method Specification*. https://w3c-ccg.github.io/did-method-key/
- **[VC-DATA-MODEL-2]** W3C. *Verifiable Credentials Data Model v2.0*. https://www.w3.org/TR/vc-data-model-2.0/
- **[VC-DATA-MODEL-1.1]** W3C. *Verifiable Credentials Data Model v1.1*. https://www.w3.org/TR/vc-data-model-1.1/
- **[VC-JOSE-COSE]** W3C. *Securing Verifiable Credentials using JOSE and COSE*. https://www.w3.org/TR/vc-jose-cose/
- **[VC-DI-EDDSA]** W3C. *Data Integrity EdDSA Cryptosuites v1.0*. https://www.w3.org/TR/vc-di-eddsa/
- **[VC-DATA-INTEGRITY]** W3C. *Verifiable Credential Data Integrity 1.0*. https://www.w3.org/TR/vc-data-integrity/
- **[ZCAP-LD]** W3C CCG. *Authorization Capabilities for Linked Data (ZCAP-LD)*. https://w3c-ccg.github.io/zcap-spec/
- **[BITSTRING-STATUS-LIST]** W3C. *Bitstring Status List v1.0*. https://www.w3.org/TR/vc-bitstring-status-list/
- **[NIST-SP-800-63A]** NIST. *Digital Identity Guidelines: Identity Proofing and Enrollment*, SP 800-63A-4. https://doi.org/10.6028/NIST.SP.800-63A-4
- **[CIMD]** IETF. *OAuth Client ID Metadata Document* (draft-ietf-oauth-client-id-metadata-document). https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/

### Informative References

- **[MCP]** Model Context Protocol Specification. https://modelcontextprotocol.io/
- **[SEP-2127]** MCP Server Card (Extensions-Track `io.modelcontextprotocol/server-card`).
- **[SEP-991]** MCP Client ID Metadata Document.
- **[A2A]** Agent2Agent Protocol (Linux Foundation). https://a2a-protocol.org/
- **[NANDA-AGENTFACTS]** *Beyond DNS: Unlocking the Internet of AI Agents via the NANDA Index and Verified AgentFacts*. arXiv:2507.14263. The AgentFacts schema: https://github.com/projnanda/agentfacts-format.
- **[AIP-IBCT]** *Invocation-Bound Capability Tokens*. arXiv:2603.24775.
- **[MULTIBASE]** Multiformats. *Multibase*. https://github.com/multiformats/multibase
</content>
