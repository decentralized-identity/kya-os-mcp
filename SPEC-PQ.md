# KYA-OS Post-Quantum Signature Profile

**Post-quantum companion signatures for KYA-OS proofs, delegations and audit records**

Version: 0.1 (draft)
Status: **Draft for DIF TAAWG review. Not part of the ratified KYA-OS v1 text. The reference implementation does not implement it yet.**
Editors: Dylan Hobbs ([@H0BB5](https://github.com/H0BB5)), KYA-OS Working Group
Repository: https://github.com/decentralized-identity/kya-os-mcp
Profiles: the KYA-OS Protocol Specification ([SPEC.md](./SPEC.md)), the Entity Card profile ([SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md)) and the auditability protocol ([AUDITABILITY.md](./AUDITABILITY.md))

---

## Abstract

Every signature KYA-OS defines today is an Ed25519 or ECDSA P-256 signature, and a cryptographically relevant quantum computer would let anyone who holds the public key forge them.
This profile adds a post-quantum companion signature beside that classical signature, without replacing it.
A signer that publishes a post-quantum key signs with both keys.
A verifier that implements this profile checks both signatures, and refuses a signature from that signer that comes without its companion.
A verifier that does not implement this profile ignores the companion and verifies the classical signature as it does today, so the profile breaks no 1.x implementation.
The profile uses ML-DSA-44 (FIPS 204) for short-lived signatures and SLH-DSA-SHA2-128s (FIPS 205) for signatures that must hold for years, with the identifiers RFC 9964, the IETF SLH-DSA draft for JOSE and COSE, and the W3C quantum-resistant Data Integrity cryptosuites assign.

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

| Suite | Algorithm | JOSE `alg` and key | Data Integrity cryptosuite | Multikey header | Public key | Signature | Use |
|---|---|---|---|---|---|---|---|
| Ed25519 | EdDSA over Curve25519 [RFC8032] | `EdDSA`, `kty` `OKP`, `crv` `Ed25519` [RFC8037] | `eddsa-jcs-2022` [VC-DI-EDDSA] | `ed25519-pub` (0xed) | 32 bytes | 64 bytes | Base suite, REQUIRED by SPEC.md §4.2 |
| ML-DSA-44 | ML-DSA, parameter set ML-DSA-44 [FIPS204] | `ML-DSA-44`, `kty` `AKP` [RFC9964] | `mldsa44-jcs-2024` [VC-DI-QR] | `mldsa-44-pub` (0x1210) | 1,312 bytes | 2,420 bytes | Companion for short-lived signatures (§2.2) |
| SLH-DSA-SHA2-128s | SLH-DSA, parameter set SLH-DSA-SHA2-128s [FIPS205] | `SLH-DSA-SHA2-128s`, `kty` `AKP` [COSE-SLH-DSA] | `slhdsa128-jcs-2024` [VC-DI-QR] | `slhdsa-sha2-128s-pub` (0x1220) | 32 bytes | 7,856 bytes | Companion for long-lived signatures (§2.2) |

ML-DSA-44 and SLH-DSA-SHA2-128s are the post-quantum suites of this profile.

### 2.1 Algorithm rules

A post-quantum signature MUST be made with the pure form of its algorithm, with an empty context string.
The pre-hash forms, HashML-DSA and HashSLH-DSA, MUST NOT be used, as RFC 9964 and [COSE-SLH-DSA] already require for these `alg` values.

A post-quantum public key is published in the signer's DID document in one of two forms.
As a `Multikey`, its `publicKeyMultibase` is the multicodec header of the table above followed by the raw key, encoded as [VC-DI-QR] §2.1.1 encodes it.
As a `JsonWebKey`, its `publicKeyJwk` is an `AKP` key with `alg` and `pub` and no `priv` [RFC9964].
The method MUST meet the rules SPEC.md §7.2 sets for any method a detached proof uses: defined once, an id under the signer's DID, and the signer's DID as its `controller`.

The RFC 7638 thumbprint of an `AKP` key is computed over `alg`, `kty` and `pub` (RFC 9964).
A `cnf.jkt` (SPEC-ENTITY-CARD.md §8.6) can therefore bind a post-quantum key by reference, in the same 43 characters it takes for an Ed25519 key.

An ML-DSA-44 secret key is kept as its 32-byte seed (RFC 9964), and an SLH-DSA-SHA2-128s secret key is 64 bytes.
SPEC.md §4.5 and §11.11 apply to both as they apply to an Ed25519 key: the agent or its custodian generates the key, and no registry, verifier or provisioning service ever holds it.

### 2.2 Which suite signs what

| Signed object | Defined in | Companion suite |
|---|---|---|
| Entity Card request proof | SPEC-ENTITY-CARD.md §8 | ML-DSA-44 |
| Detached proof: response proof, `needs_authorization` challenge | SPEC.md §7 | ML-DSA-44 |
| Delegation credential, root or hop | SPEC.md §6.10 | ML-DSA-44, or SLH-DSA-SHA2-128s for a credential that is valid for more than one year or states no `validUntil` |
| Status list credential | SPEC.md §6.6, §6.10 | ML-DSA-44 |
| Recorder receipt | AUDITABILITY.md | ML-DSA-44 |
| Audit checkpoint, checkpoint attestation | AUDITABILITY.md, §7 | SLH-DSA-SHA2-128s |

A signer SHOULD use the companion suite this table names.
A verifier of this profile MUST accept a companion of either post-quantum suite on any of these objects, so that a signer may choose the stronger suite.

> **Note (non-normative).** ML-DSA rests on the hardness of problems over structured (module) lattices.
> SLH-DSA rests only on the security of its hash function, a smaller and older assumption, at the price of a larger signature and slow signing.
> The profile therefore keeps SLH-DSA for the signatures whose loss would hurt most and that are signed rarely.
> It pairs Ed25519 with ML-DSA-44 because ML-DSA-44 is the parameter set the W3C quantum-resistant cryptosuites define, and the one the IETF composite signature draft pairs with Ed25519 [JOSE-COMPOSITE].
> §10 asks TAAWG whether a larger parameter set is wanted.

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

- Its protected header's `alg` is `ML-DSA-44` or `SLH-DSA-SHA2-128s`.
- Its `kid` names a post-quantum method of the proof's signer, whose DID is the proof's `meta.did` (SPEC.md §7.2) or the request proof's `did` (SPEC-ENTITY-CARD.md §8.2).
- Every other parameter of the proof's protected header appears in the companion's protected header with the same value, and the companion's header carries no parameter the proof's lacks.
  This carries the delegation statement `org.kya-os/delegation` (SPEC.md §7.8, SPEC-ENTITY-CARD.md §8.4) under both signatures.
- Its payload is the payload the proof's own JWS signs: the payload SPEC.md §7.4 rebuilds from `meta`, or the JCS bytes of the covered claims of SPEC-ENTITY-CARD.md §8.4.

The companion is carried outside the proof object because `schemas/detached-proof.json` admits no member it does not name, and the reference reader of the Entity Card proof object (SPEC-ENTITY-CARD.md §8.2) refuses one too.
A verifier that does not implement this profile ignores the companion's key, as SPEC.md §7.6 requires for any `_meta` key it does not process.

A verifier of this profile verifies a proof that has a companion as follows, and refuses the proof if any step fails:

1. Verify the proof exactly as SPEC.md §7 or SPEC-ENTITY-CARD.md §11.2 requires.
2. Read the companion's JWS as steps 1 and 2 of "Reading a proof" in SPEC.md §7.4 read a proof's JWS, except that its `alg` is one of the two post-quantum suites and its `kid` is the companion's own.
3. Confirm that the protected header's parameters other than `alg` and `kid` are those of the proof's protected header, with the same values.
4. Retrieve the key `kid` names by the rules that retrieved the proof's own key (SPEC.md §7.2 for a detached proof, SPEC-ENTITY-CARD.md §11.2 steps 3 and 4 for a request proof), and confirm that the key's suite is the suite `alg` names.
5. Verify the signature over the protected header segment and the payload of step 1, written as base64url without padding.

A companion that is present and does not verify refuses the proof, whether or not the verifier requires a companion (§5).
Accepting the proof on its classical signature alone would give one proof two verdicts, depending on which verifier read it.

### 3.2 On a Data Integrity credential

A credential SPEC.md §6.6 or §6.10 signs with an `eddsa-jcs-2022` proof carries its companion in a proof set as [VC-DATA-INTEGRITY] defines one: its `proof` is an array of exactly two proofs.

- One is the `eddsa-jcs-2022` proof the credential carries today.
- The other is a `DataIntegrityProof` whose `cryptosuite` is `mldsa44-jcs-2024` or `slhdsa128-jcs-2024`.
- Both have the same `proofPurpose`, both name a `verificationMethod` of the credential's issuer, and neither has a `previousProof`.
- Each signs the credential without its `proof`, as its cryptosuite defines.

A verifier of this profile verifies each proof of the set as its cryptosuite defines, and refuses the credential if either fails.
A verifier MUST NOT accept a proof set of any other shape under this profile.

The digest SPEC.md §7.8 gives a credential reads the signature its `proof.proofValue` carries.
For a credential whose `proof` is a proof set, it reads the `proofValue` of the set's `eddsa-jcs-2022` proof, so a companion changes no digest.
A credential therefore keeps its `delegationRef`, its place in a `delegationChainDigest` and the `parentCredentialDigest` its children state, whether or not it carries a companion.

A verifier that reads only one proof object refuses a proof set, as the reference implementation does in 1.27.0 (`src/card/data-integrity.ts`).
An issuer therefore cannot add a companion to a credential until the verifiers that read it accept a proof set (§8, and the proof set question of §10).

### 3.3 Signatures that have no companion yet

This draft defines no companion for:

- a credential in the VC-JWT form, or one signed as SPEC.md §6.2 defines;
- the outbound delegation proof JWT and the credential header of SPEC.md §8;
- the RFC 9421 signature `httpSig` of SPEC-ENTITY-CARD.md §8.5;
- a `did:webvh` log entry (SPEC-ENTITY-CARD.md §5.5).

Each of these stays a classical signature.
A verifier that requires a companion from a signer (§5) refuses each of them from that signer.
§10 asks TAAWG whether to define companions for them or to steer post-quantum signers to the forms that have one.

---

## 4. Size and carriage

A post-quantum signature is about 38 times the size of an Ed25519 signature for ML-DSA-44, and about 123 times for SLH-DSA-SHA2-128s.
Written as base64url, an ML-DSA-44 companion adds about 3.3 KB to a request or a response, and an SLH-DSA-SHA2-128s companion about 10.5 KB.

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

1. A verifier of this profile that resolves a signer's DID document and finds, under the relationship a signature needs, a method of a post-quantum suite MUST refuse a proof or credential from that signer that carries no companion that verifies under such a method.
2. A verifier MAY require a companion from every signer by local policy, and SHOULD let its operator set a date from which it does.
3. A signer whose DID document lists a post-quantum method under a relationship MUST add a companion to every proof and credential it signs under that relationship.
4. A verifier SHOULD remember, for each DID, that its document has listed a post-quantum method, for a period the verifier sets, and keep applying rule 1 for that period even when a later resolution lists none.

Rule 1 holds only as far as the verifier sees the signer's current DID document.
An adversary who can serve an older document, one listing no post-quantum method, defeats rule 1, and rule 4 limits the damage to verifiers that never saw the newer one.
A `did:webvh` DID resists that rollback through its verifiable history and a versions-seen store (SPEC-ENTITY-CARD.md §5.5).
A `did:web` DID does not, and its resolution rests on the TLS server authentication of its host, which uses classical signatures unless the host's certificate is post-quantum.

A verifier reports a refusal under this section with one of two reasons:

| Reason | Meaning |
|---|---|
| `pq_companion_missing` | Rule 1 or rule 2 requires a companion and the proof or credential carries none |
| `pq_companion_invalid` | A companion is present and does not verify (§3.1, §3.2) |

---

## 6. Identifiers and keys

A `did:key` identifier is its key, so it can list no second key and can carry no companion.
A `did:key` over an ML-DSA-44 key would be about 1,800 characters long and would offer no Ed25519 key to a 1.x verifier.

- A Responsible Party, a server, a credential or status list issuer and an audit recorder SHOULD NOT be identified by a `did:key`.
  Each SHOULD be a `did:webvh` or a `did:web`, and `did:webvh` is preferred for the rollback resistance of §5.
- A fresh per-delegation `did:key` subject (SPEC-ENTITY-CARD.md §1.4) stays RECOMMENDED.
  Its exposure ends when its delegation does, so a delegation to a `did:key` subject SHOULD have a `validUntil`, and §10 asks TAAWG for its upper bound.

To adopt this profile, a signer adds a post-quantum method to its DID document under each relationship that lists its Ed25519 key, and from then on signs every proof and credential under that relationship with both keys (§5 rule 3).
The Ed25519 method stays listed: 1.x verifiers need it, and SPEC.md §11.5 asks that it stay listed for as long as anything it signed is outstanding.

---

## 7. Audit records

A recorder receipt and a checkpoint can each carry a companion signature over their own signing input, and an audit verification policy, which accepts `EdDSA` and `ES256` today (AUDITABILITY.md), gains `ML-DSA-44` and `SLH-DSA-SHA2-128s`.
This draft leaves the member that carries the companion to the audit wire formats, which gain it with the reference implementation.

An audit checkpoint's RFC 9162 root commits to every entry digest before it by SHA-256 alone.
A post-quantum signature over a checkpoint therefore keeps every entry of its tree provable after the classical signatures on those entries and on the checkpoint stop being trusted.
This is the renewal RFC 4998 Evidence Record Syntax describes for archive timestamps, applied to an audit ledger.

A **checkpoint attestation** is a JWS whose `alg` is `SLH-DSA-SHA2-128s`, made by a recorder key, over the digest of the domain `org.kya-os.audit.checkpoint-attestation.v1`, written as AUDITABILITY.md writes every digest input (`<domain> + NUL + JCS(value)`), of this value:

```json
{
  "attestedAt": "2027-01-01T00:00:00Z",
  "checkpointDigest": "sha256:...",
  "ledgerEpoch": "...",
  "rootDigest": "sha256:...",
  "treeSize": 1024
}
```

- A recorder SHOULD attest every checkpoint, and MUST attest its latest checkpoint before it retires a classical recorder key.
- A recorder publishes an attestation to its observers and anchors as it publishes a checkpoint.
- An audit verification policy MAY state, for a classical algorithm, a `notAfter` time from which a signature under it is not trusted on its own.
  An entry whose signatures are all under such an algorithm then verifies only by an inclusion proof to a checkpoint whose attestation has an `attestedAt`, and observations of it, before that `notAfter`.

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
3. **Major version.** A future major version decides whether a verifier requires a companion from every signer, and when an Ed25519-only signature stops being accepted.

---

## 9. Security considerations

- **Stripping.** §5 rule 1 refuses a proof whose companion was removed, once the verifier knows the signer has a post-quantum key.
- **Mixing.** A companion signs the same payload as its proof, nonce included, so a companion taken from another proof does not verify.
- **Digests.** A credential's digest leaves its companion out (§3.2), and swapping one valid companion for another changes nothing a digest names, since each signs the same credential.
- **Protected header.** The companion repeats every parameter of the proof's protected header (§3.1), so an adversary who forges the Ed25519 signature cannot change the delegation statement the companion signed.
- **Two verdicts.** A companion that fails refuses its proof even where none is required (§3.1), so no two verifiers of this profile disagree about one proof.
- **Rollback of the DID document.** §5 depends on the verifier seeing the signer's current document; see §5 for the limits.
- **Signing cost.** SLH-DSA-SHA2-128s signs slowly, which is why this profile never uses it for a per-request proof.
- **Seeds.** An ML-DSA-44 seed is a complete secret key and is protected as one (SPEC.md §11.11).

---

## 10. Questions for TAAWG

1. **Shape of the hybrid.** This draft adds a separate companion signature.
   The IETF composite signature draft [JOSE-COMPOSITE] instead defines one algorithm, `ML-DSA-44-Ed25519`, whose single signature holds both.
   A composite resists stripping without §5, but 1.x verifiers cannot read it and the draft is not final.
   Should KYA-OS keep companions in 1.x and consider composites for 2.0?
2. **Parameter set.** ML-DSA-44, as here, or ML-DSA-65 or ML-DSA-87 for more margin?
   CNSA 2.0 requires ML-DSA-87 for United States national security systems, and the W3C cryptosuites define only ML-DSA-44.
3. **Signal.** Should the presence of a post-quantum method in a DID document require a companion (§5 rule 1), or should a DID document state that requirement explicitly?
4. **Proof sets in 1.x.** Should a 1.x minor release require every verifier to accept a proof set, so that issuers can add companions to credentials before a major version?
5. **`did:key` subjects.** What upper bound should apply to the `validUntil` of a delegation to a `did:key` subject (§6)?
6. **Forms without a companion.** For the signatures of §3.3, should KYA-OS define companions, or steer post-quantum signers to the forms that have one?
7. **DID resolution.** `did:web` resolution rests on classical TLS certificates, and `did:webvh` log entries are signed with Ed25519.
   Should KYA-OS require a post-quantum DID resolution path for signers of this profile, and should that be raised with the `did:webvh` work item?
8. **Audit time evidence.** Which time evidence should a checkpoint attestation rely on once classical RFC 3161 and SCITT signatures fall (§7)?
9. **Timeline.** Should KYA-OS name a date after which companions are RECOMMENDED for every signer, and a major version in which an Ed25519-only signature is refused?
10. **Moving references.** May a ratified profile cite the W3C cryptosuites and the SLH-DSA draft while they are drafts, or must it wait for them?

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
