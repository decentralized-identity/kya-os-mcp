# KYA-OS Workload Identity - Profile Specification

**Agent deployment credentials, and the workload identity they rest on**

Version: 1.0.0
Status: **Stable, optional profile**
Editors: Dylan Hobbs ([@H0BB5](https://github.com/H0BB5)), KYA-OS Working Group
Repository: https://github.com/decentralized-identity/kya-os-mcp
Profiles: SPIFFE workload identity ([SPIFFE-ID], [X509-SVID], [JWT-SVID], [WIT-SVID]) and the WIMSE workload credentials ([WIMSE-CREDS], [WIMSE-WPT]), for the agents of the KYA-OS Protocol Specification ([SPEC.md](./SPEC.md)) and the Entity Card profile ([SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md))

This profile is for implementers of MCP servers, gateways and other relying parties that serve agents running on a workload platform, and of the parties that deploy those agents.
Read [SPEC.md](./SPEC.md) and [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md) before it, and the SPIFFE and WIMSE specifications it cites for each workload credential.

---

## Abstract

SPIFFE says which workload is calling.
KYA-OS says which agent is calling, who is accountable for it, and what it was delegated.
This profile joins the two.

It names the three forms in which a workload proves its SPIFFE ID to a relying party, an X.509-SVID over mutual TLS, a JWT-SVID, and a WIMSE workload identity token with its proof, and states what KYA-OS adds to the SPIFFE and WIMSE rules for each.
It defines the agent deployment credential, a W3C Verifiable Credential in which the party accountable for an agent states that the agent runs as a workload.
It says whose deployment credentials a relying party believes, how it verifies one, and how a request, a held copy or a directory carries one.
Last, it says what an enforcement point checks when the workload's proof, the agent's request proof and the deployment credential arrive together: that all three name the same agent and the same workload.

Nothing in this profile changes SPEC.md or SPEC-ENTITY-CARD.md.

---

## Conformance

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

[REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md) and the reference conformance suite, `conformance/reference/`, are informative: they describe what the reference implementation does where this specification leaves the choice to an implementation.
Where they differ from this specification, this specification governs.

An implementation conforms to this profile in one or more of four roles:

- An **issuer** conforms when every deployment credential it issues meets §4.1 and §5.1.
- A **workload verifier** conforms when it accepts a workload's identity only as §3 says, and refuses one with the code §3 names.
- A **deployment verifier** conforms when it believes a deployment credential only as §5.2 and §6 say, and refuses one with the code §6 names.
- An **enforcement point** conforms when it meets §8, and is a conforming workload verifier and deployment verifier.

Each rule of this profile names the refusal code of an input that breaks it, and those codes are normative.
Where an input breaks more than one rule, which code an implementation reports is its own choice, except whether the code is transient: an implementation that has found an input to break a rule whose code is not transient MUST NOT report a transient code for it.
An implementation MAY stop at the first rule it finds broken.
The transient codes are `did_unavailable`, `bundle_unavailable`, `status_unavailable`, `deadline_exceeded` and `runtime_error`: each says that something the implementation depends on failed, and asking again may decide otherwise.
No other code is transient (Appendix A).
REFERENCE-IMPLEMENTATION.md gives the order in which the reference implementation checks, and so which code it reports.

The conformance vectors of this profile are `conformance/vectors/agent-deployment.json`, for a deployment verifier, and `conformance/vectors/workload-identity.json`, for a workload verifier, and [CONFORMANCE.md](./CONFORMANCE.md) says what each holds.
A vector an implementation must refuse gives the code of the rule its input breaks, or, where the input breaks more than one, the codes of all of them, any of which the implementation may report.
`conformance/reference/agent-deployment.json` and `conformance/reference/workload-identity.json` are informative: they give the code the reference implementation reports where a vector allows several, that it resolves no DID for a deployment credential it refuses on its face, and the vectors that test only a choice this profile leaves to an implementation, which an implementation need not pass to conform.

---

## Status

**Stable 1.0.0.**
A maintainer approved this profile under [GOVERNANCE.md](./GOVERNANCE.md).
It is not part of the text the DIF Trusted AI Agents Working Group ratified as KYA-OS v1.

The profile is optional: a KYA-OS verifier that serves no workload identity need not implement it, and an implementation that does conforms to SPEC.md and SPEC-ENTITY-CARD.md as before.
The JSON-LD context and the JSON Schemas it names are published at version 1.0.0 and do not change at those addresses (§11).
A change to this profile that breaks compatibility with this version ships in a major version.

---

## 1. Scope

A workload is a running instance of software, such as a container or a process, that a platform identifies by a SPIFFE ID [SPIFFE-ID].
An agent is identified by a DID (SPEC.md §4) and acts under a delegation chain rooted at its Responsible Party (SPEC.md §6, SPEC-ENTITY-CARD.md §10).
An agent that runs on a workload platform has both identities, and neither says that the agent has the other.

This profile defines:

- how a relying party accepts a workload's proof of its SPIFFE ID, in each form a workload presents it (§3), as the SPIFFE and WIMSE specifications define each form, and what KYA-OS adds;
- the agent deployment credential, which pairs an agent's DID with the SPIFFE ID of the workload it runs as (§4);
- who issues one, and whose word a relying party believes (§5);
- how a relying party verifies one, and reads whether it still stands (§6);
- how a request, a held copy or a directory carries one (§7); and
- what an enforcement point checks when the three arrive together (§8).

It does not define how a workload obtains its credentials, which the SPIFFE Workload API [SPIFFE-WORKLOAD-API] does; how a relying party obtains a trust domain's bundle, which [WIMSE-CREDS] §3 leaves to a secure out-of-band mechanism; how an agent's delegation chain is built or verified (SPEC.md §6, SPEC-ENTITY-CARD.md §10, §11.4); or what an enforcement point lets a verified agent do.

---

## 2. Terms

| Term | Definition |
|------|------------|
| **Trust domain** | A SPIFFE trust domain [SPIFFE-ID] §2.1: the trust root of a system, named by the authority of its SPIFFE IDs. |
| **SPIFFE ID** | A SPIFFE identifier [SPIFFE-ID] §2. This profile reads only the SPIFFE ID of a workload, one with a path (§3.2 rule 2). |
| **SVID** | A SPIFFE Verifiable Identity Document [SPIFFE-ID] §3: a credential that carries a SPIFFE ID and the trust domain's signature over it. This profile reads three kinds: the X.509-SVID [X509-SVID], the JWT-SVID [JWT-SVID] and the WIT-SVID [WIT-SVID]. |
| **Trust bundle** | The authorities of one trust domain, as [SPIFFE-BUNDLE] defines them. Each authority's `use` ([SPIFFE-BUNDLE] §4.2.2) says which kind of SVID it signs: `x509-svid`, `jwt-svid` or `wit-svid`. |
| **Workload identity token (WIT)** | The token of [WIMSE-CREDS] §5.1 that binds a key to a workload's identity. SPIFFE issues it as a WIT-SVID [WIT-SVID]. |
| **Workload proof token (WPT)** | The proof of [WIMSE-WPT]: a JWT the workload signs, with the key its WIT confirms, over the request it sends. |
| **Form** | The way a workload presents its identity: `x509-svid`, `wit` or `jwt-svid` (§3.1). |
| **Agent** | An Entity of `entityType` `agent` (SPEC-ENTITY-CARD.md §3), identified by its DID. |
| **Responsible Party** | As SPEC-ENTITY-CARD.md §2.2 defines it: the entity ultimately accountable for an agent's actions, the root issuer of its delegation chain. |
| **Deployment** | The pairing of an agent with the workload it runs as. |
| **Agent deployment credential** | The credential of §4, in which an issuer states a deployment. |
| **Deployment issuer** | A party, other than an agent's Responsible Party, that a relying party believes for a trust domain when it states that an agent of an accepted Responsible Party runs as one of that domain's workloads, such as the party that runs the platform the workloads run on (§5.2). |
| **Relying party** | A party that verifies a workload's identity or a deployment credential, and acts on what it verified. |
| **Enforcement point** | A relying party that receives an agent's request and decides whether to serve it, such as an MCP server or a gateway in front of one: the place where the workload's proof, the agent's request proof and the deployment credential arrive together (§8). |

---

## 3. Proving the workload

A relying party learns a workload's SPIFFE ID only from a credential the workload presents, verified against the trust bundle of the workload's trust domain.
This section cites the SPIFFE and WIMSE specifications for each form, and states only what this profile adds to them or narrows in them.
Where it says nothing, the cited specification governs.

### 3.1 Forms

A workload presents its identity in one of three forms.
Each form has a name, which the workload credential form schema [KYA-OS-FORM] defines and a relying party uses to state the form of an identity it verified (§3.6):

| Name | Form | Proves a key | Confirmation |
|------|------|--------------|--------------|
| `x509-svid` | The X.509-SVID [X509-SVID] of the mutual TLS connection the request arrived on. | Yes: the TLS handshake proves that the caller holds the leaf certificate's key. | `x5t#S256`, the SHA-256 thumbprint of the leaf certificate ([RFC8705] §3.1). |
| `wit` | A WIT-SVID [WIT-SVID] with a WPT [WIMSE-WPT] bound to the request. | Yes: the WPT is signed with the key the WIT confirms. | `jkt`, the JWK SHA-256 thumbprint [RFC7638] of the key the WIT's `cnf` names. |
| `jwt-svid` | A JWT-SVID [JWT-SVID] that names the relying party as its audience. | No: it is a bearer token, and proves only that the caller holds the token. | None. |

A WIT with no WPT is not the `wit` form, and is no form.
This profile accepts a WIT only with a WPT: it does not define a WIT's use with HTTP Message Signatures [WIMSE-HTTPSIG], or any other proof of possession.

### 3.2 Every form

These rules hold for every form.

1. **One form.**
   A relying party reads exactly one form from one presentation.
   A presentation that holds none of the forms, or more than one, is refused as `workload_malformed`.
2. **One workload.**
   Each form names exactly one workload by one SPIFFE ID ([WIMSE-CREDS] §4): the URI SAN of an X.509-SVID ([X509-SVID] §2), and the `sub` of a JWT-SVID ([JWT-SVID] §3.1) or of a WIT ([WIT-SVID] §3.1).
   This profile reads only the SPIFFE ID of a workload: the scheme `spiffe`, a trust domain name, and a path of one segment or more, written as [SPIFFE-ID] §2.1 to §2.3 require, with the trust domain name in lower case, nothing percent-encoded, no empty, `.` or `..` segment, no trailing `/`, and no query or fragment.
   A SPIFFE ID with no path names a trust domain, not a workload, and an identifier of another scheme, such as a WIMSE identifier that is not a SPIFFE ID, is not one this profile reads.
   A credential that names anything else is refused as `workload_malformed`.
   A relying party MUST NOT rewrite a SPIFFE ID into that spelling, as [SPIFFE-ID] §2.4 would let it for the scheme and the trust domain name: it refuses one written otherwise, and compares SPIFFE IDs as strings, so that no two relying parties read one credential as naming two workloads.
3. **Its own trust domain, its own kind.**
   A relying party MUST check a credential only against the trust bundle of the trust domain its SPIFFE ID names, as [WIMSE-CREDS] §3 requires, and only against the authorities of the form's own kind in that bundle: those whose `use` is `x509-svid` for an X.509-SVID, `jwt-svid` for a JWT-SVID, and `wit-svid` for a WIT ([SPIFFE-BUNDLE] §4.2.2, [WIT-SVID] §6.2).
   An authority published for one kind of SVID never vouches for a credential of another.
4. **No authority vouches.**
   A credential that no authority of its kind in that bundle vouches for is refused as `key_not_authorized`, whatever the cause: the relying party has no bundle for the trust domain, the bundle holds no authority of the form's kind, or none with the `kid` the credential names, or no path to an authority, or signature by one, holds.
   Rule 5 gives the one exception.
   A relying party SHOULD tell the presenter only that code, and keep the cause for its own log, so that a presenter cannot learn from its refusals which trust domains the relying party knows, or which kinds of SVID each of them issues.
5. **A bundle at fault.**
   A credential whose trust domain's bundle could not be read is refused as `bundle_unavailable`, or as `deadline_exceeded` where the bundle was not read in time.
   A JWT-SVID that names no `kid`, which no authority it was checked against verified, where one of them can verify no signature, such as a key that does not import, is refused as `bundle_unavailable` too: the bundle, not the token, chose that authority, and is at fault.
   These codes are transient, and say nothing against the credential.
6. **Validity.**
   A relying party MUST refuse a credential its clock reads outside the credential's validity: past its end as `workload_expired`, and before its start as `workload_not_yet_valid`.
   The validity of an X.509-SVID is that of every certificate on its path, the trust anchor included.
   That of a JWT-SVID runs from its `nbf`, where it states one, to its `exp`, and a JWT-SVID whose `iat` is ahead of the clock is not yet valid.
   That of a WIT runs from its `nbf`, where it states one, to its `exp`, and its `iat` limits nothing ([WIT-SVID] §3.6).
   A relying party MAY hold each bound with a tolerance for the difference between its clock and the issuer's, of no more than 600 seconds, the largest skew of SPEC.md §10.1.
   A clock that gives no time refuses the credential as `runtime_error`, which is transient and says nothing against the credential.
7. **Lifetime.**
   A relying party MAY refuse a credential valid for longer than it accepts, as [WIT-SVID] §3.5 and [WIMSE-WPT] §2 allow, and refuses it as `workload_malformed`.
8. **Algorithms.**
   A JWT-SVID or a WIT whose `alg` is not one its specification lists ([JWT-SVID] §2.1, [WIT-SVID] §2.3) is refused as `invalid_proof`.
   A relying party MAY refuse, as `invalid_proof`, an algorithm of those lists that it does not implement.

### 3.3 X.509-SVID over mutual TLS

A relying party validates an X.509-SVID as [X509-SVID] §5 says: a path to an X.509 authority of the trust domain's bundle, under the path validation of [RFC5280] §6, and a leaf that is no CA and may not sign certificates or revocation lists ([X509-SVID] §5.2).
This profile adds:

1. **The handshake's own chain.**
   A relying party MUST read the chain from the mutual TLS handshake that authenticated the peer of the connection the request arrived on: from its own TLS stack, or from a TLS terminator it is configured to trust to pass on the chain its handshake authenticated.
   It MUST NOT take a chain a caller sent as data, such as in a header field or a body: a certificate chain is public, and only the handshake proves that the caller holds the leaf's key.
   An implementation handed a chain that it is not configured to trust a handshake for refuses it as `configuration_error`, since the fault is in how it was set up, and not in the chain.
2. **Resumed sessions.**
   A TLS session resumed without the peer's chain carries the leaf alone, from which no path can be built.
   A relying party refuses the identity of such a connection as `configuration_error`, and a TLS server whose peers a relying party identifies SHOULD NOT resume their sessions without their chains.
3. **Codes.**
   A leaf that does not hold exactly one URI SAN, whose SPIFFE ID breaks §3.2 rule 2, or that breaks [X509-SVID] §5.2, is refused as `workload_malformed`.
   A path that reaches no X.509 authority of the bundle is refused as `key_not_authorized` (§3.2 rule 4), whether no certificate on it names an issuer the bundle holds, a signature on it does not verify, or a certificate on it may not issue the next.
   A path that reaches one, each of its signatures verified, but breaks a path length or name constraint, or holds a critical extension, or a name constraint of a type, that the relying party does not process, is refused as `workload_chain_invalid`.

### 3.4 JWT-SVID

A relying party validates a JWT-SVID as [JWT-SVID] §2 to §4 say.
It refuses one whose `aud` does not name it ([JWT-SVID] §3.2) as `audience_mismatch`, and one that is not a compact JWS, or lacks a claim [JWT-SVID] §3 requires, as `workload_malformed`.

A JWT-SVID is a bearer token.
It proves that the caller holds the token, and not that the caller is the workload it names: anyone who learns it can present it to its audience until it expires ([JWT-SVID] §7.1).
An enforcement point decides whether a JWT-SVID is enough for a request by the form the verified identity states (§3.6), and MAY require a form that proves a key.

### 3.5 WIT with its WPT

A relying party validates a WIT as [WIMSE-CREDS] §5.1.3 and [WIT-SVID] §2 to §4 say, and the WPT that came with it as [WIMSE-WPT] §2 says, the WIT first.
This profile adds:

1. **The WPT is required.**
   A WIT is accepted only with a WPT, as [WIT-SVID] §4 requires a proof of possession.
   A WIT that arrives with no WPT is refused as `workload_malformed`.
   A relying party that is not set up to accept WITs refuses one as `configuration_error`.
2. **Its key and algorithm.**
   A WPT whose `alg` is not the `alg` of the key the WIT confirms, or whose signature does not verify under that key, is refused as `invalid_proof`.
3. **Its audience, from configuration.**
   A relying party MUST compare a WPT's `aud` only with target URIs and aliases its own configuration names, never with a URI built from the request's `Host` or forwarding header fields ([WIMSE-WPT] §3.1.7, [WIMSE-CREDS] §5.2).
   It compares the path of a target URI with the path of the request as the request wrote it, character for character, with no normalisation; a target URI with no path names `/` ([RFC3986] §6.2.3).
   It compares the scheme and authority of a target URI with each configured origin as origins, each serialised as [URL] serialises the origin of a URL it parses, so that the case of the scheme and host, and a stated default port, make no difference ([WIMSE-WPT] §2 allows "an acceptable alias or normalization thereof").
   An alias is a configured URI matched whole, character for character.
   A value of `aud` that holds userinfo, a query or a fragment names no target URI ([WIMSE-WPT] §2 leaves the query and fragment out of one).
   Nor does one that holds a C0 control character, a space, DEL or a backslash, which a URL parser drops, trims or rewrites before it reads a URI.
   A request whose path holds a `.` or `..` segment, each dot written out or percent-encoded ([RFC3986] §2.3), is one no WPT can be checked against, and is refused as `workload_malformed`.
   A WPT that names no target URI and no alias of the relying party is refused as `audience_mismatch`.
4. **Each proof once.**
   A relying party MUST accept a WPT's `jti` at most once from one sending workload while the WPT could be accepted, where [WIMSE-WPT] §2 and §3.1.4 only recommend it.
   A relying party that runs as several instances keeps one record of the `jti`s accepted, which each instance writes in one atomic step, a conditional insert with an expiry, so that two instances cannot both accept one proof.
   It SHOULD record a `jti` only once every other check of the presentation has held, so that a proof refused for another reason, a transient one included, is not used up.
   A `jti` accepted before is refused as `workload_replayed`.
   A record that could not be written is refused as `runtime_error`, or as `deadline_exceeded` where it was not written in time; both are transient.
   The WIT's own `jti` is no replay record, since one WIT may serve several instances of a workload ([WIT-SVID] §3.3).
5. **The request it is bound to.**
   A WPT is refused as `workload_proof_unbound` when its `wth` is not the hash of the WIT presented with it; when its `tth` is not the hash of the request's transaction token [TXN-TOKENS], or it states a `tth` for a request that carries none; when its `oth` names a token the request does not carry, or another hash, or leaves out a token the relying party reads from the request to decide it, which [WIMSE-WPT] §2 forbids it to rely on; or when it states an `htm` [RFC9449] that is not the request's method.

### 3.6 What a verified identity states

A workload identity a relying party verified states the workload's SPIFFE ID, when the credential that attests it ends, and its form (§3.1).
For the `x509-svid` and `wit` forms it also states the confirmation of the key the caller proved it holds, as §3.1 names it.
An enforcement point that records a verified workload identity SHOULD record its form, and, where the form proves a key, its confirmation, so that a reader of the record can tell whether the workload proved that it holds a key.

### 3.7 Codes

The codes §3.2 to §3.5 give, together:

| A workload credential is refused | Code | Transient |
|----------------------------------|------|-----------|
| For being no form, more than one, or not of its form; for naming no workload; for a leaf that breaks [X509-SVID] §5.2; for a lifetime longer than the relying party accepts; for a request a WPT cannot be checked against | `workload_malformed` | no |
| For an algorithm its form does not allow, or a WPT not signed with the key its WIT confirms | `invalid_proof` | no |
| Because no authority of its kind in its trust domain's bundle vouches for it | `key_not_authorized` | no |
| For a path that reaches an authority and breaks a constraint | `workload_chain_invalid` | no |
| For an audience that does not name the relying party | `audience_mismatch` | no |
| For being past its end | `workload_expired` | no |
| For being before its start | `workload_not_yet_valid` | no |
| For a WPT not bound to the request it came with | `workload_proof_unbound` | no |
| For a WPT presented before | `workload_replayed` | no |
| For a chain taken without a handshake the relying party trusts, a resumed session without its chain, or a WIT where none is accepted | `configuration_error` | no |
| Because its trust domain's bundle could not be read, or, for a JWT-SVID that names no `kid`, offered an authority that can verify no signature | `bundle_unavailable` | yes |
| Because a bundle, or the replay record, did not answer in time | `deadline_exceeded` | yes |
| Because the clock gave no time, or the replay record failed | `runtime_error` | yes |

---

## 4. The agent deployment credential

An agent deployment credential is a W3C Verifiable Credential [VC-DATA-MODEL-2.0] in which its issuer states that an agent runs as a workload.
It binds the three identifiers a deployment involves: its issuer, the agent's DID, and the workload's SPIFFE ID.
One proof covers all three, so each resolves to the other two from the credential alone, and nobody but its issuer can change the pairing it states.

### 4.1 Data model

A deployment credential is a JSON object that the agent deployment credential schema [KYA-OS-ADC] accepts:

| Member | Required | Value |
|--------|----------|-------|
| `@context` | yes | `["https://www.w3.org/ns/credentials/v2", "https://kya-os.org/ns/workload/v1"]`: these two, in this order, and no other. |
| `id` | yes | The credential's identifier, a string of one character or more, such as a `urn:uuid`. |
| `type` | yes | `["VerifiableCredential", "AgentDeploymentCredential"]`: these two, in this order, and no other. |
| `issuer` | yes | The DID of the party that signs, as a string: the agent's Responsible Party, or a deployment issuer (§5.2). |
| `validFrom` | yes | When the deployment starts. |
| `validUntil` | no | When the deployment ends, where it has an end. |
| `credentialSubject` | yes | One object, with the members below. |
| `credentialSubject.id` | yes | The agent's DID. |
| `credentialSubject.workload` | yes | An object whose `spiffeId` is the SPIFFE ID of the workload the agent runs as. |
| `credentialSubject.registration` | no | The agent's own lifecycle: an object whose `status` is a list of 1 to 8 status entries (§4.2). |
| `credentialStatus` | no | The deployment's lifecycle: a list of at most 8 status entries (§4.2). |
| `proof` | yes | A Data Integrity proof [VC-DATA-INTEGRITY] whose `type` is `DataIntegrityProof` and `cryptosuite` is `eddsa-jcs-2022` [VC-DI-EDDSA], which states `created`, `verificationMethod`, `proofPurpose` and `proofValue`, each a string, `created` a date-time (§5.1), and may state `expires`, the date-time after which the proof no longer holds ([VC-DATA-INTEGRITY] §2.1). |

A DID in `issuer` or `credentialSubject.id` is a `did:key`, `did:web` or `did:webvh` DID, of at most 1,048,576 characters, written as the schema's pattern says: the method name, then colon-separated parts of the characters `A` to `Z`, `a` to `z`, `0` to `9`, `.`, `_` and `-`, and percent-encoded octets, the last part not empty.
A date-time is an [RFC3339] §5.6 date-time with its offset from UTC given, as `Z` or as `+hh:mm` or `-hh:mm`; a 60th second is not one.
A SPIFFE ID is that of a workload as §3.2 rule 2 reads one, of at most 2,048 characters, as the schema's pattern says.

The schema allows members it does not name, at every level.
A verifier reads none of them but `proof.expires`, which the table above names (§6.1 rule 1), and an issuer SHOULD NOT state any other (§5.1).

### 4.2 Status entries

A status entry is a W3C Bitstring Status List v1.0 entry [BITSTRING-STATUS-LIST] §2.1, held to the purposes a deployment has:

| Member | Required | Value |
|--------|----------|-------|
| `id` | no | A string. |
| `type` | yes | `BitstringStatusListEntry`. |
| `statusPurpose` | yes | `revocation` or `suspension`. |
| `statusListCredential` | yes | The URL of the status list, a string of one character or more. |
| `statusListIndex` | yes | The entry's index in the list, written in the decimal digits `0` to `9` alone. |
| `statusSize` | no | The size of the entry's status in bits, an integer of 1 or more. |
| `statusMessage` | no | A list of objects, each with a `status` and a `message`, both strings. |

An entry that states a `statusSize` of 2 or more gives a message for each status its bits can hold, 2 to the power of its `statusSize`.
The schema states that count for an entry of one bit, two messages where it gives any, and the least count, four, for a larger one; a verifier checks the exact count (§6.1 rule 1).
SPEC.md §6.6 refuses an entry of either purpose that states a `statusSize` other than 1, so a deployment whose entry states one does not stand (§6.4).

### 4.3 The context

The context `https://kya-os.org/ns/workload/v1` defines the credential's type and the members of its subject as full IRIs.
Its document [KYA-OS-WORKLOAD-CONTEXT] is this one:

```json
{
  "@context": {
    "@version": 1.1,
    "@protected": true,
    "AgentDeploymentCredential": "https://kya-os.org/ns/workload/v1#AgentDeploymentCredential",
    "workload": "https://kya-os.org/ns/workload/v1#workload",
    "spiffeId": "https://kya-os.org/ns/workload/v1#spiffeId",
    "registration": "https://kya-os.org/ns/workload/v1#registration",
    "status": "https://kya-os.org/ns/workload/v1#status"
  }
}
```

A verifier need not process JSON-LD: the credential's proof is over its RFC 8785 form [RFC8785], and its `@context` is fixed (§4.1).

### 4.4 What it states, and what it does not

A deployment credential states that its issuer says the agent its subject names runs as the workload its subject names, from `validFrom` until `validUntil`, and where the two lifecycles of the deployment are recorded (§4.5).

It does not state:

- that the workload is running, or that the agent is;
- that whoever presents it is that workload or that agent: it is no bearer credential, and holding it proves nothing (§8);
- any authority: it grants nothing, delegates nothing, and leaves every delegation the agent holds as it was;
- whose agent the subject is: it names no Responsible Party, and its issuer may be a deployment issuer, so a verifier learns the agent's Responsible Party only from the relying party (§5.2); or
- whether the deployment still stands, which its status lists say (§6.4).

### 4.5 Two lifecycles

A deployment credential carries two lifecycles, each in status entries of its own:

- **The deployment's**, in `credentialStatus`, which the credential's issuer keeps.
  Suspending the deployment, by setting the bit of its `suspension` entry, stops this agent on this workload, and clearing the bit lets it run again.
  Revoking the deployment, by setting the bit of its `revocation` entry, ends the pairing for good.
- **The agent's own**, in `credentialSubject.registration.status`, which the agent's Responsible Party keeps: where that party records whether the agent is active, suspended or retired.
  A Responsible Party SHOULD give every deployment credential of one agent the same registration entries, so that one status stops the agent wherever it runs.
  A verifier reads them only from a credential the Responsible Party issued, and only where the relying party names that party (§5.2), so that nobody else chooses the list the agent's lifecycle is read from.

Neither lifecycle touches any delegation the agent holds, and no delegation's status touches either.
A relying party reads both as SPEC.md §6.6 reads a credential's status entries (§6.4).

### 4.6 Remapping an agent

A deployment credential names one agent and one workload.
An agent that runs as several workloads has a credential for each, and a workload that several agents run as has a credential for each agent.

An issuer moves an agent to another workload by revoking the credential that names the old workload and issuing one that names the new.
No other change is possible: the proof covers the pairing, so a credential cannot be amended, and a relying party that holds a copy of the old one learns of the change from its status (§6.4), or from its end.

### 4.7 Example

The credential below deploys the agent `did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH` as the workload `spiffe://prod.example/ns/agents/sa/planner`, and is signed by its Responsible Party, `did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX`, whose Ed25519 private key is the 32-byte seed of `0x01` bytes.
The agent's private key is the 32-byte seed of `0x02` bytes.

```json
{
  "@context": [
    "https://www.w3.org/ns/credentials/v2",
    "https://kya-os.org/ns/workload/v1"
  ],
  "id": "urn:uuid:6f1c2a8e-3b7d-4e1a-9c55-2d8f0b4e7a13",
  "type": [
    "VerifiableCredential",
    "AgentDeploymentCredential"
  ],
  "issuer": "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX",
  "validFrom": "2026-12-01T00:00:00.000Z",
  "validUntil": "2027-12-01T00:00:00.000Z",
  "credentialSubject": {
    "id": "did:key:z6Mko9hTggMwjSTEaJaPUfE6tqcy2xvU6BnNq3e3o8qVBiyH",
    "workload": {
      "spiffeId": "spiffe://prod.example/ns/agents/sa/planner"
    },
    "registration": {
      "status": [
        {
          "type": "BitstringStatusListEntry",
          "statusPurpose": "revocation",
          "statusListCredential": "https://status.example.com/agents/1",
          "statusListIndex": "93"
        },
        {
          "type": "BitstringStatusListEntry",
          "statusPurpose": "suspension",
          "statusListCredential": "https://status.example.com/agents/2",
          "statusListIndex": "93"
        }
      ]
    }
  },
  "credentialStatus": [
    {
      "type": "BitstringStatusListEntry",
      "statusPurpose": "revocation",
      "statusListCredential": "https://status.example.com/deployments/1",
      "statusListIndex": "4711"
    },
    {
      "type": "BitstringStatusListEntry",
      "statusPurpose": "suspension",
      "statusListCredential": "https://status.example.com/deployments/2",
      "statusListIndex": "4711"
    }
  ],
  "proof": {
    "type": "DataIntegrityProof",
    "cryptosuite": "eddsa-jcs-2022",
    "created": "2026-12-01T00:00:00.000Z",
    "verificationMethod": "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX#z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX",
    "proofPurpose": "assertionMethod",
    "proofValue": "z4Gs8VFSKX1zmhVx1euGWMpwVjvscoC6cRd3RXXdzDB89zMJtjWq6Rb8SaUnyGxetG5JVV1ApBsMMUTX2UNxxLXQG",
    "@context": [
      "https://www.w3.org/ns/credentials/v2",
      "https://kya-os.org/ns/workload/v1"
    ]
  }
}
```

---

## 5. Issuance and whose word is believed

### 5.1 Issuing

An issuer MUST issue a deployment credential as §4.1 and §4.2 describe it, and:

- MUST sign it with one `eddsa-jcs-2022` proof made as [VC-DI-EDDSA] §3.3.1 makes one, setting `proof.@context` to the credential's `@context`, for the `proofPurpose` `assertionMethod`, with a key its DID document lists under `assertionMethod` ([CID] §3.3), as SPEC.md §6.10 requires of a delegation's issuer;
- MUST state `proof.created` as a date-time of §4.1;
- MUST NOT state a `validUntil` before its `validFrom`;
- MUST write it as an I-JSON message [RFC7493], so that it has the RFC 8785 form its proof is made over; and
- SHOULD NOT state a member §4.1 and §4.2 do not name: the proof covers it, and no verifier reads it.

An issuer that may suspend or revoke a deployment states a `credentialStatus` entry of that purpose.
An issuer SHOULD state a `validUntil`, a `revocation` entry, or both: a credential with neither stands for as long as its issuer's key does.
A deployment issuer SHOULD NOT state registration entries, which no verifier reads from its credentials (§5.2).

### 5.2 Whose word is believed

Anyone can sign a statement that an agent runs as some workload.
A relying party believes one only from an issuer it names for the workload's trust domain, and the credential itself says nothing a verifier can check about whose agent it names.
So which agents an issuer may speak for is held only where the relying party names the agent's Responsible Party.

The trust domain of a credential is the trust domain of its `credentialSubject.workload.spiffeId`.
For each trust domain whose workloads it serves, a relying party names:

- the Responsible Parties it **accepts** for the trust domain, whose agents may run as its workloads; and, where it has any,
- the **deployment issuers** it believes for the trust domain.

It names each by its DID, and a verifier compares DIDs as strings.

**With the Responsible Party named.**
Where the relying party names the agent's Responsible Party, a verifier MUST believe a credential only when one of these holds:

1. its `issuer` is that Responsible Party, and that party is accepted for the trust domain; or
2. its `issuer` is not that Responsible Party, but a deployment issuer for the trust domain, and the Responsible Party is accepted for the trust domain.

The verified deployment then names that party as the agent's Responsible Party (§6.3).
A verifier reads the credential's registration entries only in case 1: an agent's lifecycle is its Responsible Party's to say.

**With no Responsible Party named.**
Where the relying party names none, a verifier MUST believe a credential only when its `issuer` is accepted for the trust domain, or is a deployment issuer for it.
Any such issuer is then believed about any agent of the trust domain: in a trust domain more than one Responsible Party shares, one of them is believed about another's agents.
The verified deployment names no Responsible Party, and a verifier reads none of the credential's registration entries.
A relying party whose trust domain more than one Responsible Party shares SHOULD name the agent's Responsible Party: the root issuer of the agent's delegation chain as it verified the chain (SPEC-ENTITY-CARD.md §10.2, §11.4).

**Codes.**
A credential no rule above lets a verifier believe is refused as `untrusted_issuer`.
A verifier that could not learn whom its relying party names for the trust domain, because the configuration that says so failed to answer, refuses the credential as `runtime_error`, unless another answer it had already lets it believe the issuer.

A deployment issuer is believed about the agents of every Responsible Party accepted for its trust domain.
A relying party names one only where it trusts that party, as it trusts the platform the party runs, to state truly which agents run as which workloads.
The deployment issuer keeps the lists its credentials' `credentialStatus` entries name (§6.4), and the agent's delegation chain stays rooted at its Responsible Party.

---

## 6. Verification

### 6.1 Rules

A deployment verifier MUST refuse a credential that breaks any of these rules, with the code the rule names.
The relying party may expect an agent, a workload, a Responsible Party, or any of them, and a verifier compares each it is given.

1. **Form.**
   The credential is a JSON object that the agent deployment credential schema [KYA-OS-ADC] accepts, and an I-JSON message [RFC7493], which has an RFC 8785 form [RFC8785].
   Its `proof.expires`, where it states one, is a date-time of §4.1.
   A status entry of 2 bits or more gives exactly 2 to the power of its `statusSize` messages, and one of 1 bit that gives messages gives two.
   A credential that breaks this rule is refused as `deployment_malformed`.
   A verifier MAY also refuse, as `deployment_malformed`, a credential larger or more deeply nested than it reads, one holding an integer outside the range I-JSON holds exactly ([RFC7493] §2.2), or one that names a member its platform cannot hold as data, such as `__proto__`; REFERENCE-IMPLEMENTATION.md gives the reference implementation's limits.
   Other than under those limits, a verifier MUST NOT refuse a credential for a member the schema does not name, and reads none of them but `proof.expires`.
2. **Whose word.**
   The credential's `issuer` is one §5.2 lets the verifier believe, else `untrusted_issuer`; where the configuration that names the issuers failed to answer, `runtime_error`.
   A verifier SHOULD decide this before it resolves the issuer's DID, so that a credential from an issuer it would not believe cannot make it fetch a document.
3. **Proof.**
   The credential holds one proof, an `eddsa-jcs-2022` proof made for `assertionMethod`, whose `verificationMethod` is a DID URL of the credential's `issuer`, by a key the issuer's DID document lists under `assertionMethod` ([CID] §3.3) that is a usable Ed25519 key as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads one, and its signature verifies as [VC-DI-EDDSA] §3.3.2 verifies one, over the credential as received, members the schema does not name included.
   The allowance SPEC.md §6.10 makes during 1.x, for a proof whose configuration signed the credential's `@context` without stating it, is for a hop and a status list credential alone, and not for a deployment credential: a proof on one that states no `@context` is checked with none.
   A verifier resolves the issuer's DID as SPEC.md §4 and SPEC-ENTITY-CARD.md §5.5 say for its method, and codes each failure as SPEC-ENTITY-CARD.md Appendix D.6 codes the proof of a credential a Card carries and its issuer's DID document.
   A proof made for another purpose, or that names a key of another DID, or a key the issuer's DID document does not list under `assertionMethod`, is refused as `key_not_authorized`.
   What was read that is not a DID document of the issuer, as Appendix D.6 reads one, a `did:key` that does not decode to an Ed25519 public key, and a listed key that is not a usable Ed25519 key, are refused as `did_invalid`.
   An issuer's DID document that could not be read, because its host could not be reached or did not answer with one, the resolver found none and says no why, or a resolver the verifier depends on threw, is refused as `did_unavailable`; one not read in time as `deadline_exceeded`; and one whose host the verifier's own policy refused as `host_refused`.
   Any other failure of the proof, such as one that is not one `eddsa-jcs-2022` proof, a `proofValue` that is no signature, or a signature that does not verify, is refused as `invalid_proof`.
4. **Window.**
   The verifier's clock reads the credential inside its window, from its `validFrom` to the earliest end it states, of its `validUntil` and its `proof.expires`: a credential it reads past that end is refused as `deployment_expired`, and one it reads before `validFrom` as `deployment_not_yet_valid`.
   The bounds are inclusive, and a credential that states neither end has none.
   A verifier MAY hold each bound with a tolerance for the difference between its clock and the issuer's, of no more than 600 seconds, the largest skew of SPEC.md §10.1.
   A verifier that holds instants to a coarser precision than a bound is written in, such as the millisecond, reads a start as the first instant of that precision at or after it and an end as the last at or before it, so it never admits a clock outside the window.
   A clock that gives no time refuses the credential as `runtime_error`, which says nothing against the credential.
5. **Agent and workload.**
   Where the relying party expects an agent, the credential's `credentialSubject.id` is that DID; and where it expects a workload, its `credentialSubject.workload.spiffeId` is that SPIFFE ID.
   Each is compared as a string.
   A credential that names another agent or another workload than the one expected is bound to someone else, and is refused as `deployment_mismatch`.

### 6.2 Which code

A credential that breaks more than one rule is refused with the code of one of them, under the rule of the Conformance section: never a transient code where the verifier has found a rule broken whose code is not transient.
REFERENCE-IMPLEMENTATION.md gives the order the reference implementation checks the rules in.

### 6.3 What a verified deployment states

A credential that keeps every rule of §6.1 is a verified deployment, which states:

- the credential's `id` and `issuer`;
- the agent, and the workload with its trust domain;
- the end of the deployment, the earliest end §6.1 rule 4 reads, where the credential states one;
- the agent's Responsible Party, only where the relying party named it, as §5.2 holds the credential to it;
- the deployment's status entries, its `credentialStatus`; and
- the agent's registration entries, only where §5.2 lets them be read, and none otherwise, whatever the credential states.

A verifier MUST NOT report a Responsible Party the relying party did not name, or registration entries §5.2 does not let it read.

### 6.4 Whether it still stands

§6.1 is a question about the credential.
Whether the deployment still stands is a question about now, which its status lists answer.

A relying party that relies on a verified deployment MUST read the status of each entry in its `credentialStatus`, and of each registration entry §6.3 reports, as SPEC.md §6.6 reads a credential's status entry, and MUST NOT rely on the deployment while any of their bits is set, or while any of their lists could not be read or checked.

The keeper of the URL an entry names is decided by SPEC.md §6.6 rules 1, 2 and 4.
Rule 3, the root of a delegation chain, has no place here, since a deployment credential is no hop of a chain.
So, unless the relying party's configuration binds the URL to another issuer, the deployment's issuer keeps the lists its `credentialStatus` names, and the agent's Responsible Party, the only issuer whose registration entries a verifier reads, keeps the lists those name.

SPEC.md §6.6 refuses an entry of the `revocation` or `suspension` purpose that states a `statusSize` other than 1, before it reads any list.
The schema admits a larger one, so an issuer SHOULD NOT state one: a relying party that reads such an entry as SPEC.md §6.6 says refuses it, and the deployment does not stand.

This profile defines no codes of its own for status.
A relying party that does not rely on a deployment because of its status reports the code its reading of the entry gives, as for a delegation's status (SPEC.md §6.6, §6.10).

---

## 7. Carrying the credential

### 7.1 The `_meta` key

A request MAY carry a deployment credential under the `_meta` key `org.kya-os/deployment`, as the JSON object §4 defines, beside the agent's request proof (SPEC-ENTITY-CARD.md §8) and its delegation chain (SPEC-ENTITY-CARD.md §10.5).
The key's value is one credential.
SPEC-ENTITY-CARD.md §14.1 registers the key.

A request need not carry one: the credential is durable, so an enforcement point that holds a copy (§7.2) or can look one up (§7.3) needs none on the request.
An enforcement point believes a credential a request carries no more for being carried: it verifies it (§6) as it verifies any other.

The request proof does not cover the key, since SPEC-ENTITY-CARD.md §8.3 removes the whole of `_meta` before it hashes a request.
Whoever relays a request can therefore replace the credential, and the enforcement point does not rely on the request proof to bind it: it binds it by the agreement §8 checks.

### 7.2 Held copies

An enforcement point, such as a gateway, MAY keep a copy of a deployment credential it has verified, by agent and by workload, and verify that copy rather than ask each request to carry it.
It MUST hold a copy it relies on to §6 each time it relies on it, as it holds a credential a request carries: to its window, and to its status (§6.4), at that time.

### 7.3 Directories

A relying party MAY look deployment credentials up in a directory, such as a registry or a gateway's own index, by agent, for the workloads an agent runs as, or by workload, for the agents that run as it.
What a directory answers is a claim.
A relying party MUST verify each credential a directory answers (§6) before it believes it, expecting the agent or the workload it asked about, and the agent's Responsible Party where it names one, and drops each that does not verify.
A directory that answers no credential that verifies does not show that the agent runs as no workload, or that no agent runs as the workload: it may have withheld one, or failed to answer.

---

## 8. The enforcement point

A deployment credential says that an agent runs as a workload.
It does not say that the caller is that agent, or that workload.
A request proof says which agent signed a request, and nothing of the workload that sent it; a workload proof says which workload sent it, and nothing of the agent.
The enforcement point is where all three arrive together, and it relies on none of them to vouch for the others: it checks the workload proof against the platform's bundle, the request proof against the agent's key, and the deployment credential against its issuer's.

An enforcement point that relies on this profile to serve a request as from an agent that runs as a workload MUST:

1. verify the workload's identity (§3) from the connection the request arrived on, or from the request's own header fields, and hold its SPIFFE ID;
2. verify the agent's request proof (SPEC-ENTITY-CARD.md §8, §11.2), and hold the DID it verified;
3. find a deployment credential: one the request carries (§7.1), a copy it holds (§7.2), or one a directory answers (§7.3);
4. verify it (§6), expecting as the agent the DID the request proof verified, and as the workload the SPIFFE ID the workload proof verified, so that a credential that pairs them otherwise is refused as `deployment_mismatch`; and
5. read whether it still stands (§6.4).

Where more than one Responsible Party shares the workload's trust domain, it SHOULD also expect the agent's Responsible Party (§5.2).
Where it expects one, it SHOULD expect the root issuer of the agent's delegation chain as it verified the chain (SPEC-ENTITY-CARD.md §10.2, §11.4), so that the deployment is held to the party the agent's authority comes from.
It serves the request as from that agent running as that workload only when each check holds, and refuses it otherwise with the code of the check that refused.

This version of the profile gives no code to a request for which an enforcement point finds no deployment credential.
An enforcement point that requires one refuses such a request under its own policy.

---

## 9. Security Considerations

### 9.1 Whose word, in a shared trust domain

A credential names no Responsible Party, and nothing in it lets a verifier check whose agent its subject is.
Where a relying party names none, every issuer it believes for a trust domain is believed about every agent of that domain (§5.2).
In a trust domain that several Responsible Parties share, one of them can then state that another's agent runs as one of its own workloads, and be believed.
Naming the agent's Responsible Party, as §5.2 and §8 recommend, holds each credential to the party the agent's delegation chain is rooted at.

A deployment issuer is believed about the agents of every Responsible Party accepted for its trust domain, so a relying party names one only where it would trust that party with every deployment of the domain.

### 9.2 Bearer credentials

A JWT-SVID proves no key.
Anyone who learns one can present it to its audience until it expires ([JWT-SVID] §7.1), so an enforcement point that needs the caller to prove it is the workload requires the `x509-svid` or the `wit` form (§3.4).
A record SHOULD keep the digest of a JWT-SVID rather than the token, and SHOULD NOT keep a raw WPT, which [WIMSE-WPT] §3.1.5 asks implementations not to log.

### 9.3 A chain sent as data

A certificate chain is public.
A chain read from a header field or a body names whoever the sender likes, and only the TLS handshake proves that the caller holds the leaf's key (§3.3 rule 1).

### 9.4 Replay of a workload proof

A WPT accepted once can be replayed until it expires, unless every instance of a relying party shares the record of the `jti`s it accepted (§3.5 rule 4).
Each instance accepts a proof until its own clock passes the proof's `exp` and the tolerance it allows, so a shared record SHOULD hold each `jti` until the latest clock of the fleet that is within that tolerance could still accept it.

### 9.5 The audience a proof names

A relying party that reads the URI it is addressed at from the request's `Host` or forwarding header fields lets a sender choose it, and so accepts a WPT made for another relying party ([WIMSE-WPT] §3.1.7).
An alias is the operator's statement that a URI reaches this relying party alone: a WPT that names one is accepted on whatever path the request arrives on.

### 9.6 The credential beside the request proof

The request proof does not cover the `_meta` key that carries the credential (§7.1).
A relayer can replace one credential with another, but not make the enforcement point accept one that pairs another agent or another workload, since §8 holds the credential to the agent and the workload the two proofs verified.
A credential that was revoked or suspended is refused by its status (§6.4), so replacing a current credential with an older one gains nothing.

### 9.7 Freshness of status

A relying party that verifies a deployment and does not read its status relies on a deployment that may have been suspended or revoked.
How fresh a status read is, is SPEC.md §6.6's and §11.10's to say.
A held copy (§7.2) is no fresher than its last status read.

### 9.8 What refusals tell a presenter

A workload verifier that told a presenter why no authority vouches for a credential would tell it which trust domains the verifier knows, and which kinds of SVID each issues.
§3.2 rule 4 gives each cause one code.

### 9.9 Directories

A directory can withhold a credential, but not forge one, since a relying party verifies each before it believes it (§7.3).
A relying party that reads a directory over HTTP SHOULD NOT follow a redirect: it would let an origin nobody configured answer in the directory's place, and withhold every deployment.

### 9.10 Cost

A relying party SHOULD bound what one presentation, one credential or one directory answer can make it do: the size of what it reads, how long it waits for a bundle, a DID document or a directory, and how many credentials it verifies for one question.
Deciding whose word a credential is before it resolves the issuer's DID (§6.1 rule 2) keeps a forged credential from making it fetch an untrusted issuer's document.

### 9.11 Revocation of SVIDs

This profile asks no check of an X.509-SVID's revocation: as [WIMSE-CREDS] §9.4.1 does, it relies on short certificate lifetimes, and a relying party MAY check revocation as well.
A deployment, unlike the SVIDs that prove its workload, is long lived, and has the status lists of §4.5 for that reason.

---

## 10. Privacy Considerations

A deployment credential discloses the pairing of an agent with a workload to every party it is presented to, and to every directory that holds it.
A SPIFFE ID often names a cluster, a namespace or a service account, so the pairing can disclose how a Responsible Party runs its agents.
A relying party SHOULD NOT disclose a deployment it verified further than its purpose needs.

The registration entries of one agent are the same in each of its deployments (§4.5), so whoever reads two of its credentials can tell that one agent runs as both workloads.
That is by design, so that one status stops the agent everywhere; a Responsible Party that does not want two deployments of an agent linked deploys two agents.

A status list's host learns which entries a relying party reads, and so which deployments it checks.
SPEC.md §6.6 asks a list to hold at least 131,072 entries so that each entry is one among many.

A directory that answers by agent or by workload discloses where an agent runs, or which agents run on a workload, to whoever may ask it.
A directory SHOULD answer only the relying parties it serves.

The workload credentials themselves disclose the workload's identity to the peer and to any TLS-terminating intermediary, as [WIMSE-CREDS] §10 describes.

---

## 11. Registry Considerations

This profile registers:

- **The `_meta` key** `org.kya-os/deployment` (§7.1), in the registry of SPEC-ENTITY-CARD.md §14.1, where the other `org.kya-os/*` keys are registered.
- **The JSON-LD context** `https://kya-os.org/ns/workload/v1` (§4.3), whose document is served at `https://schema.kya-os.org/v1/protocol/workload/context/v1.0.0` [KYA-OS-WORKLOAD-CONTEXT].
  It defines the credential type `AgentDeploymentCredential`.
- **The JSON Schemas** of the agent deployment credential [KYA-OS-ADC] and of the workload credential form names [KYA-OS-FORM].
- **The form names** `x509-svid`, `wit` and `jwt-svid` (§3.1), which the workload credential form schema defines.

Each document is published at version 1.0.0, at the address its `$id` or URL names, and does not change there.

---

## 12. References

### Normative References

- **[RFC2119]** IETF. *Key words for use in RFCs to Indicate Requirement Levels*. https://datatracker.ietf.org/doc/html/rfc2119
- **[RFC8174]** IETF. *Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words*. https://datatracker.ietf.org/doc/html/rfc8174
- **[SPEC.md]** KYA-OS Working Group. *KYA-OS Protocol Specification*. [SPEC.md](./SPEC.md)
- **[SPEC-ENTITY-CARD.md]** KYA-OS Working Group. *KYA-OS Entity Card - Profile Specification*. [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md)
- **[SPIFFE-ID]** SPIFFE. *The SPIFFE Identity and Verifiable Identity Document*. https://github.com/spiffe/spiffe/blob/88f6cddc4a/standards/SPIFFE-ID.md
- **[X509-SVID]** SPIFFE. *The X.509 SPIFFE Verifiable Identity Document*. https://github.com/spiffe/spiffe/blob/88f6cddc4a/standards/X509-SVID.md
- **[JWT-SVID]** SPIFFE. *The JWT SPIFFE Verifiable Identity Document*. https://github.com/spiffe/spiffe/blob/88f6cddc4a/standards/JWT-SVID.md
- **[WIT-SVID]** SPIFFE. *The WIT SPIFFE Verifiable Identity Document*. https://github.com/spiffe/spiffe/blob/88f6cddc4a/standards/WIT-SVID.md
- **[SPIFFE-BUNDLE]** SPIFFE. *SPIFFE Trust Domain and Bundle*. https://github.com/spiffe/spiffe/blob/88f6cddc4a/standards/SPIFFE_Trust_Domain_and_Bundle.md
- **[WIMSE-CREDS]** IETF. *WIMSE Workload Credentials*, draft-ietf-wimse-workload-creds-03. https://datatracker.ietf.org/doc/html/draft-ietf-wimse-workload-creds-03
- **[WIMSE-WPT]** IETF. *WIMSE Workload Proof Token*, draft-ietf-wimse-wpt-02. https://datatracker.ietf.org/doc/html/draft-ietf-wimse-wpt-02
- **[RFC3339]** IETF. *Date and Time on the Internet: Timestamps*. https://datatracker.ietf.org/doc/html/rfc3339
- **[RFC3986]** IETF. *Uniform Resource Identifier (URI): Generic Syntax*. https://datatracker.ietf.org/doc/html/rfc3986
- **[RFC5280]** IETF. *Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile*. https://datatracker.ietf.org/doc/html/rfc5280
- **[RFC7493]** IETF. *The I-JSON Message Format*. https://datatracker.ietf.org/doc/html/rfc7493
- **[RFC7638]** IETF. *JSON Web Key (JWK) Thumbprint*. https://datatracker.ietf.org/doc/html/rfc7638
- **[RFC8705]** IETF. *OAuth 2.0 Mutual-TLS Client Authentication and Certificate-Bound Access Tokens*. https://datatracker.ietf.org/doc/html/rfc8705
- **[RFC8785]** IETF. *JSON Canonicalization Scheme (JCS)*. https://datatracker.ietf.org/doc/html/rfc8785
- **[RFC9449]** IETF. *OAuth 2.0 Demonstrating Proof of Possession (DPoP)*. https://datatracker.ietf.org/doc/html/rfc9449
- **[VC-DATA-MODEL-2.0]** W3C. *Verifiable Credentials Data Model v2.0*. https://www.w3.org/TR/vc-data-model-2.0/
- **[VC-DATA-INTEGRITY]** W3C. *Verifiable Credential Data Integrity 1.0*. https://www.w3.org/TR/vc-data-integrity/
- **[VC-DI-EDDSA]** W3C. *Data Integrity EdDSA Cryptosuites v1.0*. https://www.w3.org/TR/vc-di-eddsa/
- **[BITSTRING-STATUS-LIST]** W3C. *Bitstring Status List v1.0*. https://www.w3.org/TR/vc-bitstring-status-list/
- **[CID]** W3C. *Controlled Identifiers v1.0*. https://www.w3.org/TR/cid-1.0/
- **[URL]** WHATWG. *URL Standard*. https://url.spec.whatwg.org/
- **[KYA-OS-ADC]** KYA-OS Working Group. *KYA-OS Agent Deployment Credential*, JSON Schema 1.0.0. https://schema.kya-os.org/v1/protocol/workload/agent-deployment-credential/v1.0.0
- **[KYA-OS-FORM]** KYA-OS Working Group. *KYA-OS Workload Credential Form*, JSON Schema 1.0.0. https://schema.kya-os.org/v1/protocol/workload/credential-form/v1.0.0
- **[KYA-OS-WORKLOAD-CONTEXT]** KYA-OS Working Group. *KYA-OS workload JSON-LD context* 1.0.0. https://schema.kya-os.org/v1/protocol/workload/context/v1.0.0

### Informative References

- **[SPIFFE-WORKLOAD-API]** SPIFFE. *The SPIFFE Workload API*. https://github.com/spiffe/spiffe/blob/88f6cddc4a/standards/SPIFFE_Workload_API.md
- **[TXN-TOKENS]** IETF. *Transaction Tokens*, draft-ietf-oauth-transaction-tokens. https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/
- **[WIMSE-HTTPSIG]** IETF. *WIMSE Workload-to-Workload Authentication with HTTP Signatures*, draft-ietf-wimse-http-signature. https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/
- **[MCP]** *Model Context Protocol Specification*. https://spec.modelcontextprotocol.io/

---

## Appendix A: Refusal Codes

Each code is snake_case, as SPEC.md and SPEC-ENTITY-CARD.md write theirs.
A transient code says the implementation could not decide, and asking again may decide otherwise; no other code is transient.

### A.1 Codes this profile defines

No appendix of SPEC.md or SPEC-ENTITY-CARD.md defines these codes; this profile does, for the rules that give them.
A workload credential and a deployment credential each have codes of their own, apart from the delegation codes of SPEC.md, since a relying party that is refused one acts on another party: the platform that issued the workload's credential, or the accountable entity that signed the deployment.
Within a credential, two codes are kept apart only where a relying party would act on them differently: a WPT presented before is a proof someone else may hold, where a WPT not bound to its request is a request built wrong.

| Code | Transient | Rules | Meaning |
|------|-----------|-------|---------|
| `workload_malformed` | no | §3.2 rules 1, 2 and 7, §3.3 rule 3, §3.4, §3.5 rules 1 and 3 | The presentation holds no form, or more than one; a credential is not of its form, names no workload, or is valid for longer than the relying party accepts; an X.509-SVID's leaf breaks [X509-SVID] §5.2; a WIT came with no WPT; or the request a WPT came with is one no WPT can be checked against. |
| `workload_chain_invalid` | no | §3.3 rule 3 | An X.509-SVID's path reaches an authority of the bundle, each signature on it verified, but breaks a constraint the relying party processes, or holds one it does not. |
| `audience_mismatch` | no | §3.4, §3.5 rule 3 | A JWT-SVID, or a WPT, names no audience that is the relying party. |
| `workload_expired` | no | §3.2 rule 6 | The relying party's clock reads a workload credential past its end. |
| `workload_not_yet_valid` | no | §3.2 rule 6 | The relying party's clock reads a workload credential before its start. |
| `workload_proof_unbound` | no | §3.5 rule 5 | A WPT is not bound to the WIT, the tokens or the method of the request it came with. |
| `workload_replayed` | no | §3.5 rule 4 | A WPT's `jti` was accepted before from the same workload. |
| `bundle_unavailable` | yes | §3.2 rule 5 | The trust bundle of the credential's trust domain could not be read, or, for a JWT-SVID that names no `kid`, offered an authority that can verify no signature. |
| `deployment_malformed` | no | §6.1 rule 1 | The deployment credential is not one §4 defines, or is beyond what the verifier reads. |
| `deployment_expired` | no | §6.1 rule 4 | The verifier's clock reads the deployment credential past the end of its window. |
| `deployment_not_yet_valid` | no | §6.1 rule 4 | The verifier's clock reads the deployment credential before the start of its window. |
| `deployment_mismatch` | no | §6.1 rule 5, §8 | The deployment credential names another agent or another workload than the one the relying party expected. |

### A.2 Codes this profile cites

These codes keep the meaning the cited specification gives them; this profile gives each to the rules named.

| Code | Transient | Defined in | Rules |
|------|-----------|------------|-------|
| `invalid_proof` | no | SPEC.md Appendix A; SPEC-ENTITY-CARD.md Appendix D.6 | §3.2 rule 8, §3.5 rule 2, §6.1 rule 3 |
| `key_not_authorized` | no | SPEC-ENTITY-CARD.md Appendix D.6 | §3.2 rule 4, §3.3 rule 3, §6.1 rule 3 |
| `did_invalid` | no | SPEC-ENTITY-CARD.md Appendix D.6 | §6.1 rule 3 |
| `untrusted_issuer` | no | SPEC-ENTITY-CARD.md Appendix D.6 | §5.2, §6.1 rule 2 |
| `configuration_error` | no | SPEC-ENTITY-CARD.md Appendix D.6 | §3.3 rules 1 and 2, §3.5 rule 1 |
| `host_refused` | no | SPEC-ENTITY-CARD.md Appendix D.6 | §6.1 rule 3 |
| `did_unavailable` | yes | SPEC-ENTITY-CARD.md Appendix D.6 | §6.1 rule 3 |
| `deadline_exceeded` | yes | SPEC-ENTITY-CARD.md Appendix D.6 | §3.2 rule 5, §3.5 rule 4, §6.1 rule 3 |
| `runtime_error` | yes | SPEC-ENTITY-CARD.md Appendix D.6 | §3.2 rule 6, §3.5 rule 4, §5.2, §6.1 rules 2 and 4 |

`status_unavailable`, which is transient, is not given by a rule of this profile; a relying party may report it for a deployment's status (§6.4).
