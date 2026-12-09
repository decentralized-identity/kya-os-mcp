# KYA-OS Post-Quantum Signature Profile

**Post-quantum companion signatures for KYA-OS proofs, delegations and audit records**

Version: 0.1 (draft)
Status: **Draft for DIF TAAWG review. Not part of the ratified KYA-OS v1 text. The reference implementation does not implement it yet.**
Editors: Dylan Hobbs ([@H0BB5](https://github.com/H0BB5)), KYA-OS Working Group
Repository: https://github.com/decentralized-identity/kya-os-mcp
Profiles: the KYA-OS Protocol Specification ([SPEC.md](./SPEC.md)), the Entity Card profile ([SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md)) and the auditability protocol ([AUDITABILITY.md](./AUDITABILITY.md))

This draft is for implementers who sign or verify KYA-OS proofs, credentials or audit records that must stay trustworthy once Ed25519 signatures can be forged, and for the TAAWG members reviewing it.
Read [SPEC.md](./SPEC.md) before it, then [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md) and [AUDITABILITY.md](./AUDITABILITY.md) for the request proofs and audit records it also covers.

---

## Abstract

Every signature KYA-OS defines today is an Ed25519 or ECDSA P-256 signature, and a cryptographically relevant quantum computer would let anyone who holds the public key forge them.
This profile adds a post-quantum companion signature beside that classical signature, without replacing it.
A signer that publishes a post-quantum key signs with both keys.
A verifier that implements this profile checks both signatures, and refuses a signature from that signer that comes without its companion.
A verifier that does not implement this profile ignores the companion and verifies the classical signature as it does today, so the profile breaks no 1.x implementation.
The profile uses ML-DSA (FIPS 204) and SLH-DSA-SHA2-128s (FIPS 205), with the identifiers RFC 9964, the IETF SLH-DSA draft for JOSE and COSE, and the W3C quantum-resistant Data Integrity cryptosuites assign.
Each signature names its suite inside what it signs, so a later version can add a suite without breaking the verifiers of an earlier one.

---

## Conformance Keywords

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119].

---

## Status of This Document

This is a draft proposal to the DIF Trusted AI Agents Working Group (TAAWG).
It is not ratified, and nothing in it binds a KYA-OS v1 implementation.
Section 10 lists the questions it puts to the working group, and its text will change with their answers.

Several of its references are still moving.
RFC 9964 is published.
The SLH-DSA draft for JOSE and COSE and the W3C quantum-resistant cryptosuites are drafts, and the W3C document says it is experimental and not for production use.
Each moving reference in §11 carries the date it was checked, and an implementer MUST check it again before relying on it.

---

## 1. Scope

This profile covers signatures: the proofs, credentials, status lists and audit records that KYA-OS signs.
It does not cover key agreement or encryption, such as TLS or the X25519 `keyAgreement` method a `did:key` document may carry (SPEC.md §4.3).
Those face a different threat, in which traffic recorded today is decrypted later, and their own specifications govern their migration.

A signature is exposed for as long as someone may need to trust it.
A request proof lives for 60 seconds (SPEC-ENTITY-CARD.md §8.2), while a delegation credential, a status list or an audit checkpoint may be relied on for years.
The profile therefore asks the most of the signatures that must hold longest.

The profile adds signatures and never removes one.
The Ed25519 signature stays REQUIRED (SPEC.md §4.2), so a verifier that knows nothing of this profile sees the same proof it sees today.
Dropping the Ed25519 signature is a matter for a future major version (§8).

---

## 2. Suites

| Suite | Algorithm | JOSE `alg` and key | Data Integrity cryptosuite | Multikey header | Public key | Signature |
|---|---|---|---|---|---|---|
| Ed25519 | EdDSA over Curve25519 [RFC8032] | `EdDSA`, `kty` `OKP`, `crv` `Ed25519` [RFC8037] | `eddsa-jcs-2022` [VC-DI-EDDSA] | `ed25519-pub` (0xed) | 32 bytes | 64 bytes |
| ML-DSA-44 | ML-DSA [FIPS204], security category 2 | `ML-DSA-44`, `kty` `AKP` [RFC9964] | `mldsa44-jcs-2024` [VC-DI-QR] | `mldsa-44-pub` (0x1210) | 1,312 bytes | 2,420 bytes |
| ML-DSA-65 | ML-DSA [FIPS204], security category 3 | `ML-DSA-65`, `kty` `AKP` [RFC9964] | none defined yet | `mldsa-65-pub` (0x1211) | 1,952 bytes | 3,309 bytes |
| ML-DSA-87 | ML-DSA [FIPS204], security category 5 | `ML-DSA-87`, `kty` `AKP` [RFC9964] | none defined yet | `mldsa-87-pub` (0x1212) | 2,592 bytes | 4,627 bytes |
| SLH-DSA-SHA2-128s | SLH-DSA [FIPS205], security category 1 | `SLH-DSA-SHA2-128s`, `kty` `AKP` [COSE-SLH-DSA] | `slhdsa128-jcs-2024` [VC-DI-QR] | `slhdsa-sha2-128s-pub` (0x1220) | 32 bytes | 7,856 bytes |

Ed25519 is the base suite, REQUIRED by SPEC.md §4.2.
The other four are the post-quantum suites of this profile.

### 2.1 Algorithm rules

A post-quantum signature MUST be made with the pure form of its algorithm, with an empty context string.
The pre-hash forms, HashML-DSA and HashSLH-DSA, MUST NOT be used, as RFC 9964 and [COSE-SLH-DSA] already require for these `alg` values.

A post-quantum public key is published in the signer's DID document in one of two forms.
As a `Multikey`, its `publicKeyMultibase` is the multicodec header of the table above followed by the raw key, encoded as [VC-DI-QR] §2.1.1 encodes it.
That draft defines the encoding for ML-DSA-44 and SLH-DSA-SHA2-128s only, so an ML-DSA-65 or ML-DSA-87 key is published as a `JsonWebKey`.
As a `JsonWebKey`, its `publicKeyJwk` is an `AKP` key with `alg` and `pub` and no `priv` [RFC9964].
The method MUST meet the rules SPEC.md §7.2 sets for any method a detached proof uses: defined once, an id under the signer's DID, and the signer's DID as its `controller`.

The RFC 7638 thumbprint of an `AKP` key is computed over `alg`, `kty` and `pub` (RFC 9964).
A `cnf.jkt` (SPEC-ENTITY-CARD.md §8.6) can therefore bind a post-quantum key by reference, in the same 43 characters it takes for an Ed25519 key.

An ML-DSA secret key is kept as its 32-byte seed (RFC 9964), and an SLH-DSA-SHA2-128s secret key is 64 bytes.
SPEC.md §4.5 and §11.11 apply to both as they apply to an Ed25519 key: the agent or its custodian generates the key, and no registry, verifier or provisioning service ever holds it.

### 2.2 Which suite signs what

| Signed object | Defined in | Companion suite |
|---|---|---|
| Entity Card request proof | SPEC-ENTITY-CARD.md §8 | ML-DSA-44 |
| Detached proof: response proof, `needs_authorization` challenge | SPEC.md §7 | ML-DSA-44 |
| Delegation credential, root or hop | SPEC.md §6.10 | ML-DSA-44, or SLH-DSA-SHA2-128s for a credential that is valid for more than one year or states no `validUntil` |
| Status list credential | SPEC.md §6.6, §6.10 | ML-DSA-44 |
| Recorder receipt | AUDITABILITY.md | ML-DSA-87 |
| Audit checkpoint, checkpoint attestation | AUDITABILITY.md, §7 | SLH-DSA-SHA2-128s |

A signer SHOULD use the suite this table names, and MAY use another post-quantum suite of §2 that the object's form can carry.
A JWS companion can carry any of them.
A Data Integrity companion can carry ML-DSA-44 or SLH-DSA-SHA2-128s until [VC-DI-QR] defines suites for the larger ML-DSA parameter sets.
A verifier of this profile MUST accept a companion of any post-quantum suite of §2 that the object's form can carry.

> **Note (non-normative).** ML-DSA rests on the hardness of problems over structured (module) lattices.
> SLH-DSA rests only on the security of its hash function, a smaller and older assumption, at the price of a larger signature and slow signing.
> The profile therefore keeps SLH-DSA for the signatures whose loss would hurt most and that are signed rarely.
> It names ML-DSA-87, the highest category, for recorder receipts, which are kept and checked again for years and are signed too often for SLH-DSA.
> It names ML-DSA-44 for proofs, which live for 60 seconds, and for credentials, since ML-DSA-44 is the only ML-DSA parameter set the W3C cryptosuites define.
> §10 asks TAAWG to confirm these defaults.

### 2.3 Adding and retiring suites

A verifier of this version of the profile implements every suite of §2.
Each signature names its suite inside what it signs: a JWS companion in its protected header's `alg`, and a Data Integrity proof in its `cryptosuite`.
A verifier checks a signature only under the suite of the key it retrieves (§3.1 step 4), so changing the name refuses the signature.
No suite is negotiated: a signer picks one under §2.2, and a verifier accepts any it implements.

A later version of this profile adds a suite by adding a row to §2, as it would for FN-DSA once FIPS 206 is final.
So that adding one breaks no verifier of an earlier version, a verifier treats a companion whose `alg` or `cryptosuite` names a suite it does not implement as absent, not as invalid.
Under §5 rule 1, a verifier counts only the methods of suites it implements.
A verifier of an earlier version therefore gets no post-quantum assurance from a suite it does not know, and refuses such a signature only where its policy requires a companion from every signer (§5 rule 2).

A verifier retires a suite by policy.
It MAY state, for any suite, a `notAfter` time from which a signature under that suite is not trusted on its own.
Ed25519 stays REQUIRED in every 1.x version, and only a major version can remove it (§8).

---

## 3. Companion signatures

A companion signature is a post-quantum signature, by the signer of a KYA-OS signature, over exactly what that signature covers.
It is made with a post-quantum key listed in the signer's DID document under the same verification relationship as the key that made the classical signature.

### 3.1 Beside a proof carried in `_meta`

A proof's companion is carried in `_meta`, under a key of its own beside the proof:

| Proof | Proof key | Companion key |
|---|---|---|
| Entity Card request proof (SPEC-ENTITY-CARD.md §8) | `org.kya-os/request-proof` | `org.kya-os/request-proof-pq` |
| Detached response proof (SPEC.md §7.5) | `org.kya-os/response-proof` | `org.kya-os/response-proof-pq` |

A proof under a legacy key (SPEC.md §7.6, SPEC-ENTITY-CARD.md §8.1) has no companion.

The companion is an object with a single member, `jws`: a JWS in compact serialization with a detached payload (`<protected>..<signature>`).

- Its protected header's `alg` names a post-quantum suite of §2.
- Its `kid` names a post-quantum method of the proof's signer, whose DID is the proof's `meta.did` (SPEC.md §7.2) or the request proof's `did` (SPEC-ENTITY-CARD.md §8.2).
- Every other parameter of the proof's protected header appears in the companion's protected header with the same value, and the companion's header carries no parameter the proof's lacks.
  This carries the delegation statement `org.kya-os/delegation` (SPEC.md §7.8, SPEC-ENTITY-CARD.md §8.4) under both signatures.
- Its payload is the payload the proof's own JWS signs: the payload SPEC.md §7.4 rebuilds from `meta`, or the JCS bytes of the covered claims of SPEC-ENTITY-CARD.md §8.4.

The companion is carried outside the proof object because `schemas/detached-proof.json` admits no member it does not name, and the reference reader of the Entity Card proof object (SPEC-ENTITY-CARD.md §8.2) refuses one too.
A verifier that does not implement this profile ignores the companion's key, as SPEC.md §7.6 requires for any `_meta` key it does not process.

A verifier of this profile verifies a proof that has a companion as follows, and refuses the proof if any step fails:

1. Verify the proof exactly as SPEC.md §7 or SPEC-ENTITY-CARD.md §11.2 requires.
2. Read the companion's JWS as steps 1 and 2 of "Reading a proof" in SPEC.md §7.4 read a proof's JWS, except that its `alg` names a post-quantum suite of §2 and its `kid` is the companion's own.
   This strict reading applies to a request proof's companion too, although SPEC-ENTITY-CARD.md §8.4 reads the request proof's own JWS.
   A companion whose `alg` names a suite the verifier does not implement is treated as absent (§2.3).
3. Confirm that the protected header's parameters other than `alg` and `kid` are those of the proof's protected header, with the same values.
4. Retrieve the key `kid` names from the signer's current DID document, the one §5 rule 1 reads, even where step 1 took the proof's own key from an earlier `did:webvh` entry (SPEC-ENTITY-CARD.md §5.5).
   Apply the rules that retrieved the proof's own key: SPEC.md §7.2 for a detached proof, where the DID of `kid` MUST be `meta.did`, and SPEC-ENTITY-CARD.md §11.2 steps 2 to 4 for a request proof.
   A companion whose `kid` names no method in that document is treated as absent, so that a signer can add companions before it lists their method (§8).
   The verifier decides that from a document it resolved: a resolution that fails or times out refuses the proof, and is never read as absence.
   A signer keeps a post-quantum method listed while what it signed under it is outstanding or retained, as SPEC.md §11.5 asks of any key.
   Confirm that the key's suite is the suite `alg` names.
5. Verify the signature over the protected header segment and the payload of step 1, written as base64url without padding.

A companion of a suite the verifier implements, under a method the signer's current DID document lists, refuses the proof if it does not verify, whether or not the verifier requires a companion (§5).
Accepting the proof on its classical signature alone would give one proof two verdicts among verifiers that hold the same DID document.

### 3.2 On a Data Integrity credential

A credential SPEC.md §6.6 or §6.10 signs with an `eddsa-jcs-2022` proof carries its companion in a proof set as [VC-DATA-INTEGRITY] defines one: its `proof` is an array of exactly two proofs.

- One is the `eddsa-jcs-2022` proof the credential carries today.
- The other is a `DataIntegrityProof` whose `cryptosuite` names a post-quantum suite of §2: in this version, `mldsa44-jcs-2024` or `slhdsa128-jcs-2024`.
- Both have the same `proofPurpose`, both name a `verificationMethod` of the credential's issuer, and neither has a `previousProof`.
- Each signs the credential without its `proof`, as its cryptosuite defines.

A verifier of this profile verifies each proof of the set as its cryptosuite defines, and refuses the credential if either fails.
A companion proof whose `cryptosuite` names a suite the verifier does not implement is treated as absent (§2.3), and so is one whose `verificationMethod` names no method in the issuer's current DID document, decided as step 4 of §3.1 decides it (§8).
A verifier MUST NOT accept a proof set of any other shape under this profile.

For a verifier of this profile, this section amends SPEC.md §7.8.
The digest §7.8 gives a credential reads the signature its `proof.proofValue` carries, and §7.8 gives a value without one no signed form.
For a credential whose `proof` is a proof set, a verifier of this profile reads the `proofValue` of the set's `eddsa-jcs-2022` proof.
A companion therefore changes no digest such a verifier computes: the credential keeps its `delegationRef`, its place in a `delegationChainDigest` and the `parentCredentialDigest` its children state, whether or not it carries a companion.
A verifier that does not implement this profile finds no signed form in a proof set and computes no digest for it.

A verifier that reads only one proof object refuses a proof set.
SPEC-ENTITY-CARD.md §4.1.2 rule 5(a) has a Card verifier read each `eddsa-jcs-2022` proof of a Card credential's proof set and no other, so it accepts a Card credential that carries a companion, without checking the companion.
The reference implementation, from 1.28.0, does so for Card credentials, and still reads a delegation credential or a status list as one proof object, refusing a proof set.
An issuer therefore cannot add a companion to a credential until the verifiers that read it accept a proof set (§8, and the proof set question of §10).

### 3.3 Signatures that have no companion yet

This draft defines no companion for:

- a credential in the VC-JWT form, or one signed as SPEC.md §6.2 defines;
- the outbound delegation proof JWT and the credential header of SPEC.md §8;
- the RFC 9421 signature `httpSig` of SPEC-ENTITY-CARD.md §8.5;
- a `did:webvh` log entry (SPEC-ENTITY-CARD.md §5.5).

Each of these stays a classical signature.
A verifier that requires a companion from a signer (§5) refuses a signature of the first three kinds from that signer.
A `did:webvh` log entry is part of resolving the signer's DID, not a signature §5 governs, and question 7 of §10 covers it.
§10 asks TAAWG whether to define companions for them or to steer post-quantum signers to the forms that have one.

---

## 4. Size and carriage

A post-quantum signature is 38 to 123 times the size of an Ed25519 signature: 2,420 bytes for ML-DSA-44, 4,627 for ML-DSA-87 and 7,856 for SLH-DSA-SHA2-128s.
Written as base64url, an ML-DSA-44 companion adds about 3.3 KB to a request or a response, an ML-DSA-87 companion about 6.2 KB and an SLH-DSA-SHA2-128s companion about 10.5 KB.
An implementation that bounds the length of a JWS MUST allow a companion of at least 16,384 characters.
That holds an SLH-DSA-SHA2-128s signature, 10,475 characters as base64url, and a protected header whose `kid` is as long as the 4,096-unit key identifier bound of the reference implementation allows ([REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#specmd-442-resource-limits)).

- A companion signature or a post-quantum public key MUST NOT be carried in an HTTP header field.
  Header limits of 8 KB are common in servers and proxies, and a gateway that routes on headers (SPEC.md §8.4) would fail on the request rather than on its signature.
  A companion travels in `_meta` (§3.1) or inside the credential it signs (§3.2), and so in the message body.
- A proof names a post-quantum key by `kid`, and a `cnf` binds one by thumbprint (§2.1).
  A verifier resolves the key from the signer's DID document, so no key travels with a proof.
- This profile defines no RFC 9421 algorithm name, and the RFC 9421 projection of SPEC-ENTITY-CARD.md §8.5 stays classical.

A delegation chain carried by value (SPEC-ENTITY-CARD.md §10.5) carries one companion per credential.
A three-credential chain under ML-DSA-44 grows by about 10 KB, or by about 30 KB if every credential is signed under SLH-DSA-SHA2-128s.

---

## 5. Requiring a companion

A companion stops protecting anyone once a verifier accepts the Ed25519 signature without it: an adversary who can forge Ed25519 signatures would strip the companion and present the rest.
This section is the rule that prevents that.

1. A verifier of this profile that finds, in the signer's current DID document and under the relationship a signature needs, a method of a post-quantum suite it implements MUST refuse a proof or credential from that signer that carries no companion that verifies under such a method.
   The current document decides even where the verifier takes the signing key from an earlier one, as SPEC-ENTITY-CARD.md §5.5 allows for evidence verified after it was signed.
   The current document of a `did:web` DID is the document its host serves now.
   That of a `did:webvh` DID is its log's last entry or, where that entry deactivates the DID, the entry before it.
   A deactivated DID still verifies no live request (SPEC-ENTITY-CARD.md §5.5), and the entry before its deactivation decides only for evidence verified after it was signed.
2. A verifier MAY require a companion from every signer by local policy, and SHOULD let its operator set a date from which it does.
3. A signer whose DID document lists a post-quantum method under a relationship MUST add a companion to every proof and credential it signs under that relationship.
   Rule 1 refuses from then on whatever it signed without a companion.
   A signer SHOULD therefore add companions well before it first lists a post-quantum method, and an issuer SHOULD reissue its outstanding credentials and status lists with companions before it does (§8).
   A recorder MUST attest its latest checkpoint when it lists the method (§7), so that its earlier entries keep verifying.
   A detached proof that a verifier kept for later verification (SPEC.md §12.4) cannot be reissued: one signed with a companion keeps verifying, and one signed without is refused.
4. For a DID method with no verifiable history, such as `did:web`, a verifier SHOULD remember, for each DID, that its document has listed a post-quantum method, for a period the verifier sets, and keep applying rule 1 for that period even when a later resolution lists none.
   A `did:webvh` verifier meets this rule with its versions-seen store (SPEC-ENTITY-CARD.md §5.5), and follows a later verified entry that removes the method.

Rule 1 needs the signer's DID document, so a verifier of this profile resolves it.
A request-proof verifier that trusts its key resolver in place of a document (`trustResolveKeyAuthority`, SPEC-ENTITY-CARD.md §11.2 step 4) holds no document, cannot tell an unlisted key from a failed resolution, and does not implement this profile.

Rule 1 holds only as far as the verifier sees the signer's current DID document.
An adversary who can serve an older document, one listing no post-quantum method, defeats rule 1 for a verifier that has not seen a newer one.
A `did:webvh` versions-seen store refuses a log that ends before, or forks from, the version it kept (SPEC-ENTITY-CARD.md §5.5), and rule 4 does the same for `did:web`.
Both protect only a verifier that has already seen the document that lists the post-quantum method.
A `did:web` DID's resolution also rests on the TLS server authentication of its host, which uses classical signatures unless the host's certificate is post-quantum.

A verifier reports a refusal under this section with one of two reasons:

| Reason | Meaning |
|---|---|
| `pq_companion_missing` | Rule 1 or rule 2 requires a companion and the proof or credential carries none |
| `pq_companion_invalid` | A companion of a suite the verifier implements, under a method the signer's current DID document lists, does not verify (§3.1, §3.2) |

---

## 6. Identifiers and keys

A `did:key` identifier is its key, so it can list no second key and can carry no companion.
A `did:key` over an ML-DSA-44 key would be about 1,800 characters long and would offer no Ed25519 key to a 1.x verifier, and one over an ML-DSA-65 or ML-DSA-87 key exceeds the 2,048-unit bound of the reference resolver ([REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#specmd-442-resource-limits)).

- A Responsible Party, a server, a credential or status list issuer and an audit recorder SHOULD NOT be identified by a `did:key`.
  Each SHOULD be a `did:webvh` or a `did:web`, and `did:webvh` is preferred for the rollback resistance of §5.
- A fresh per-delegation `did:key` subject (SPEC-ENTITY-CARD.md §1.4) stays RECOMMENDED.
  Its exposure ends when its delegation does, so a delegation to a `did:key` subject SHOULD have a `validUntil`, and §10 asks TAAWG for its upper bound.

To adopt this profile, a signer adds a post-quantum method to its DID document under each relationship that lists its Ed25519 key, and from then on signs every proof and credential under that relationship with both keys (§5 rule 3).
The Ed25519 method stays listed: 1.x verifiers need it, and SPEC.md §11.5 asks that it stay listed for as long as anything it signed is outstanding.

---

## 7. Audit records

A recorder receipt and a checkpoint can each carry a companion signature over their own signing input.
An audit verification policy, which accepts `EdDSA` and `ES256` today (`acceptedAlgorithms` in `src/audit/schemas.ts`), gains the post-quantum suites of §2.
This draft leaves the member that carries the companion to the audit wire formats, which gain it with the reference implementation.

An audit checkpoint's RFC 9162 root commits to every entry digest before it by SHA-256 alone.
A post-quantum signature over a checkpoint therefore keeps every entry of its tree provable after the classical signatures on those entries and on the checkpoint stop being trusted.
This is the renewal RFC 4998 Evidence Record Syntax describes for archive timestamps, applied to an audit ledger.

A **checkpoint attestation** is a JWS, signed by a recorder key under SLH-DSA-SHA2-128s, over the digest of the value below.
The digest input is the UTF-8 domain `org.kya-os.audit.checkpoint-attestation.v1`, a NUL byte and the JCS of the value, as AUDITABILITY.md writes every digest input.

```json
{
  "attestedAt": "2027-01-01T00:00:00Z",
  "checkpointDigest": "sha256:...",
  "ledgerEpoch": "...",
  "rootDigest": "sha256:...",
  "treeSize": 1024
}
```

- A recorder SHOULD attest every checkpoint.
  It MUST attest its latest checkpoint when it first lists a post-quantum method (§5 rule 3), and before it retires a classical recorder key.
- A recorder publishes an attestation to its observers and anchors as it publishes a checkpoint.
- An entry whose classical signature a verifier does not trust on its own, because its suite's `notAfter` has passed (§2.3) or because §5 rule 1 requires a companion it lacks, verifies only by an inclusion proof to a checkpoint that an attestation covers.
  Where a `notAfter` applies, the attestation's `attestedAt`, and the observations of it, MUST precede it.

The time evidence of an attestation is only as strong as what states it.
RFC 3161 time stamps and SCITT receipts are signed with classical algorithms today, and §10 asks TAAWG which time evidence counts once those signatures fall.

---

## 8. Deployment order (non-normative)

The profile can be adopted in three steps, each of which keeps every earlier implementation working.

1. **Verifiers.** Verifiers learn to read the companion keys of §3.1, proof sets of §3.2 and post-quantum methods in DID documents.
   No signer changes yet.
   Accepting a proof set is the step a 1.x verifier must take before any issuer can add a companion to a credential.
2. **Signers.** Signers publish post-quantum methods and sign with both keys.
   From that point, rule 1 of §5 makes every verifier of this profile require the companion from them.
   A signer adds companions first and lists their method afterwards.
   Until a verifier's copy of the signer's DID document lists the method, the verifier treats a companion under it as absent (§3.1, §3.2), so a reissued credential verifies whether or not that copy is current.
   Once the method is listed, rule 1 refuses whatever the signer has not reissued.
   A holder that has not yet received its reissued credential is refused until it does, so a signer lists the method only once its reissued credentials and status lists are in place.
3. **Major version.** A future major version decides whether a verifier requires a companion from every signer, and when an Ed25519-only signature stops being accepted.

---

## 9. Security considerations

- **Stripping.** §5 rule 1 refuses a proof whose companion was removed, once the verifier knows the signer has a post-quantum key.
- **Mixing.** A companion signs the same payload as its proof, nonce included, so a companion taken from another proof does not verify.
- **Digests.** A credential's digest leaves its companion out (§3.2), and swapping one valid companion for another changes nothing a digest names, since each signs the same credential.
- **Protected header.** The companion repeats every parameter of the proof's protected header (§3.1), so an adversary who forges the Ed25519 signature cannot change the delegation statement the companion signed.
- **Two verdicts.** A companion that fails refuses its proof even where none is required (§3.1), so verifiers of this profile that hold the same DID document and implement the same suites never disagree about one proof. One with a stale copy of the document can accept on Ed25519 alone what one with the current copy refuses, which is no worse than before the signer listed its post-quantum method.
- **Rollback of the DID document.** §5 depends on the verifier seeing the signer's current document; see §5 for the limits.
- **Signing cost.** SLH-DSA-SHA2-128s signs slowly, so §2.2 names it for no per-request proof.
- **Backdating.** A forger who can break Ed25519 could date a signature before the signer listed a post-quantum method. §5 rule 1 decides from the signer's current document, so such a signature is refused whatever date it states. A deactivated `did:webvh` log cannot be extended (SPEC-ENTITY-CARD.md §5.5 check 5), so the entry before its deactivation, and the post-quantum posture rule 1 reads from it, are fixed for good.
- **Seeds.** An ML-DSA seed is a complete secret key and is protected as one (SPEC.md §11.11).

---

## 10. Questions for TAAWG

1. **Shape of the hybrid.** This draft adds a separate companion signature.
   The IETF composite signature draft [JOSE-COMPOSITE] instead defines one algorithm, `ML-DSA-44-Ed25519`, whose single signature holds both.
   A composite resists stripping without §5, but 1.x verifiers cannot read it and the draft is not final.
   Should KYA-OS keep companions in 1.x and consider composites for 2.0?
2. **Parameter sets.** This draft names ML-DSA-44 for proofs and credentials, ML-DSA-87 for recorder receipts and SLH-DSA-SHA2-128s for checkpoints and long-lived credentials, and accepts every ML-DSA level a form can carry.
   Should proofs use ML-DSA-65, and should credentials move to a higher level once the W3C cryptosuites define one?
   CNSA 2.0 requires ML-DSA-87 for United States national security systems.
3. **Signal.** Should the presence of a post-quantum method in a DID document require a companion (§5 rule 1), or should a DID document state that requirement explicitly?
   An explicit date from which companions are required would let a signer list its method early and schedule the switchover that §8 now ties to the moment of listing.
4. **Proof sets in 1.x.** Should a 1.x minor release require every verifier to accept a proof set, so that issuers can add companions to credentials before a major version?
5. **`did:key` subjects.** What upper bound should apply to the `validUntil` of a delegation to a `did:key` subject (§6)?
6. **Forms without a companion.** For the signatures of §3.3, should KYA-OS define companions, or steer post-quantum signers to the forms that have one?
7. **DID resolution.** `did:web` resolution rests on classical TLS certificates, and `did:webvh` log entries are signed with `eddsa-jcs-2022` only, by Ed25519 update keys.
   With pre-rotation, each entry commits to the hashes of the next update keys, so a forger who can break Ed25519 can fork a log only at its newest entry, whose update key is revealed, and a versions-seen store refuses that fork for a verifier that has seen the entry.
   Should KYA-OS require a post-quantum DID resolution path for signers of this profile, and should that be raised with the `did:webvh` work item, since it needs a new `did:webvh` version?
8. **Audit time evidence.** Which time evidence should a checkpoint attestation rely on once classical RFC 3161 and SCITT signatures fall (§7)?
9. **Timeline.** Should KYA-OS name a date after which companions are RECOMMENDED for every signer, and a major version in which an Ed25519-only signature is refused?
10. **Moving references.** May a ratified profile cite the W3C cryptosuites and the SLH-DSA draft while they are drafts, or must it wait for them?
11. **Adding suites.** Is treating a companion of a suite the verifier does not implement as absent (§2.3) the right way to add suites such as FN-DSA, or should each new suite need a new profile version that every verifier must implement?

---

## 11. References

### Normative References

- **[RFC 2119]** IETF. *Key words for use in RFCs to Indicate Requirement Levels*. https://datatracker.ietf.org/doc/html/rfc2119
- **[RFC8032]** IETF. *Edwards-Curve Digital Signature Algorithm (EdDSA)*. https://datatracker.ietf.org/doc/html/rfc8032
- **[RFC8037]** IETF. *CFRG Elliptic Curve Diffie-Hellman (ECDH) and Signatures in JOSE*. https://datatracker.ietf.org/doc/html/rfc8037
- **[FIPS204]** NIST. *FIPS 204: Module-Lattice-Based Digital Signature Standard*. August 2024. https://csrc.nist.gov/pubs/fips/204/final
- **[FIPS205]** NIST. *FIPS 205: Stateless Hash-Based Digital Signature Standard*. August 2024. https://csrc.nist.gov/pubs/fips/205/final
- **[RFC9964]** IETF. *ML-DSA for JSON Object Signing and Encryption (JOSE) and CBOR Object Signing and Encryption (COSE)*. May 2026. Verified 2026-12-08. https://www.rfc-editor.org/rfc/rfc9964
- **[COSE-SLH-DSA]** IETF. *SLH-DSA for JOSE and COSE*. draft-ietf-cose-sphincs-plus-11, 19 November 2026, in IESG evaluation. Verified 2026-12-08. https://datatracker.ietf.org/doc/draft-ietf-cose-sphincs-plus/
- **[VC-DI-QR]** W3C. *Quantum-Resistant Cryptosuites v1.0*. First Public Working Draft, 16 June 2026. Verified 2026-12-08. https://www.w3.org/TR/vc-di-quantum-resistant-1.0/
- **[VC-DATA-INTEGRITY]** W3C. *Verifiable Credential Data Integrity 1.0*. https://www.w3.org/TR/vc-data-integrity/
- **[VC-DI-EDDSA]** W3C. *Data Integrity EdDSA Cryptosuites v1.0*. https://www.w3.org/TR/vc-di-eddsa/
- **[RFC7638]** IETF. *JSON Web Key (JWK) Thumbprint*. https://datatracker.ietf.org/doc/html/rfc7638
- **[RFC9162]** IETF. *Certificate Transparency Version 2.0*. https://datatracker.ietf.org/doc/html/rfc9162

### Informative References

- **[JOSE-COMPOSITE]** IETF. *draft-ietf-jose-pq-composite-sigs-07*, 23 November 2026, a JOSE working group draft. Verified 2026-12-08. https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/
- **[RFC4998]** IETF. *Evidence Record Syntax (ERS)*. https://datatracker.ietf.org/doc/html/rfc4998
- **[MULTICODEC]** Multiformats. *Multicodec Table*, rows `mldsa-44-pub` and `slhdsa-sha2-128s-pub` (status draft). Verified 2026-12-08. https://github.com/multiformats/multicodec
