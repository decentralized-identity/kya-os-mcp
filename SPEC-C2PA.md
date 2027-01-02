# KYA-OS evidence in C2PA Content Credentials

**Version** 0.1.0-draft

**Status** Discussion draft for DIF TAAWG and CAWG · [Issue #422](https://github.com/decentralized-identity/kya-os-mcp/issues/422)

This document proposes an optional binding. It does not change KYA-OS v1, register a CAWG assertion, or imply adoption by either working group. The rules below describe the proposed first interoperability test. The identifiers and wire choices may change before implementation.

## 1. What can a publisher verify?

A newsroom delegates a crop to an agent. The agent calls an editing service. A manifest creator packages the edited JPEG for a publisher. The publisher has the JPEG and its own trust policy, but no MCP session.

The publisher wants to know **which agent requested the crop, which grant the service evaluated, and whether the service identified this JPEG as its output**. Those are three separate checks. The party signing the manifest may be different from the agent, the service and the newsroom.

Start with one grant, one successful tool call, one selected action and one output JPEG. The manifest can describe other actions, such as opening the source. Only the selected action is attributed to the call.

A successful check establishes a signed account of the interaction. It does not prove that the service executed the crop faithfully, that the agent personally produced the pixels, or that anyone approved publication. Permission to invoke a tool, consent to downstream uses and editorial approval are separate decisions.

## 2. Roles and existing rules

| Role | Evidence | What the verifier checks |
|---|---|---|
| Responsible Party | Signed delegation credential | The verifier recognizes this issuer for this resource and the grant covers the requested operation. |
| Agent | Entity Card request proof | The terminal delegate signed this request for this service. |
| Editing service | KYA-OS response proof | The service linked this request proof and grant to a successful result identifying the output. |
| Manifest creator | C2PA claim signature | The claim covers the evidence, action and hard binding in the active manifest. |
| Agent as endorser, if present | CAWG Identity Assertion | The agent separately endorsed the completed evidence and the asset. See §6. |

For the single grant the immediate Principal and Responsible Party coincide. Derive these roles from the verified grant. A certificate common name, an embedded DID or a service's assertion of authority is insufficient to establish the issuer's real-world authority.

This draft uses the following definitions.

- [KYA-OS Core](./SPEC.md) §§6.10, 7.2–7.4 and 7.8 define credentials, response proofs, hashes and the signed forms used for proof and chain digests. Appendix C provides test inputs for these computations.
- [Entity Card](./SPEC-ENTITY-CARD.md) §§8, 10.5 and 11 define the caller's proof, carried delegation chain and verification procedure.
- [C2PA 2.2](https://spec.c2pa.org/specifications/specifications/2.2/specs/C2PA_Specification.html) defines claims, hashed references, actions, data hashes and asset validation. This edition is the initial test target.
- [CAWG Identity Assertion 1.4](https://cawg.io/identity/1.4/) defines the signer payload and validation of its referenced assertions.

## 3. Evidence carried by the manifest

For the first fixture, use one JSON assertion with the experimental label `org.example.delegation` in the active standard manifest. The claim must reference it directly. Reject duplicate instances, duplicate JSON member names and ambiguous references. An unknown profile is unsupported. Never interpret it as this version.

The fixture uses the proposed CAWG delegation envelope shared with the ZCAP example. The label is experimental. Require exactly these outer members and reject disagreements before accepting the native proofs.

| Member | Required value |
|---|---|
| `version` | Integer 1 |
| `profile` | `kya-os-card-crop-v1` |
| `delegate` | Request proof signer DID |
| `target` | Request audience and service DID |
| `operation` | Requested tool `newsroom.crop` |
| `action` | Object containing only `label` equal to `c2pa.actions.v2` and `index` equal to the signed result's zero-based edit index |
| `evidence` | Native KYA-OS evidence defined below |

The claim signature covers `action.index` through the evidence assertion's hashed reference, as does the agent's endorsement when present (§6). The service's response proof covers the result's `edit.index`. Compare the two before using either to select an action. If they differ, reject the assertion even when every signature and digest verifies, and report both values and what covers each.

A missing required member makes the evidence invalid. Do not report it as undetermined, since removing a proof would then soften a failure. Inputs that the assertion does not carry, such as status history, are treated under §7.

When present, the endorsement in §6 covers the complete assertion. Preserve the original service and request proof inputs inside `evidence`. Reject bare evidence and other envelope profiles in this reader.

| Required member | Value |
|---|---|
| `profile` | Literal `org.kya-os.c2pa.crop.v0` |
| `chain` | Array with exactly one original §6.10 delegation credential, using Entity Card §10.5 carriage order |
| `request` | Covered MCP request with `method` and `params`, excluding transport metadata |
| `requestProof` | Entity Card §8.2 request proof as presented |
| `result` | Complete MCP result excluding top-level `_meta` |
| `responseProof` | Core §7 response proof as received, including its detached signature |

The evidence contains the inputs needed to recompute the hashes. A pair of signed hash strings alone cannot tell the publisher which action or asset they describe. Trust anchors and expected identities come from verifier policy. Public keys, Cards and status evidence may require independent resolution.

For this fixture use the current covered request shape, no legacy control arguments, and the **envelope** response profile. The body profile leaves `structuredContent` outside the signature. Do not move evidence needed for a decision into unsigned `_meta`.

## 4. One crop, from request to signed output

### 4.1 Agent request

The following JSON shows the covered request. The fixture uses synthetic identifiers and an example tool name. The tool contract defines pixel coordinates from the upper left of the oriented input and positive dimensions in pixels.

```json
{
  "method": "tools/call",
  "params": {
    "name": "newsroom.crop",
    "arguments": {
      "source": "urn:example:photo:17",
      "story": "urn:example:story:42",
      "x": 20,
      "y": 10,
      "width": 640,
      "height": 480
    }
  }
}
```

Use a [Card delegation credential](./schemas/card-delegation-credential.json) with a top-level `id` so that Core §7.8 defines a `delegationRef`. The root capability names the editing service DID as both `invocationTarget` and `parentCapability`, the agent DID as `invoker`, and `["newsroom.crop"]` as `allowedAction`. For this fixture the newsroom owns that service resource. The verifier pins the newsroom issuer and maps the grant's verified chain digest to the permitted source and story in its local policy. This mapping is an input to the test, not a new credential caveat.

The grant may bound its lifetime with `validFrom`, `validUntil` or a `ValidUntil` caveat. This version defines no evaluation for any other caveat, so a verifier refuses a grant that states one instead of ignoring it.

The agent signs the request for the editing service. The service verifies the caller and grant at invocation, including time, audience, nonce, capability, status and applicable resource limits. The example policy requires the exact tool, source and story. A tool name alone cannot establish a restriction to story 42. If the credential and trusted resource policy cannot establish that restriction, report it as undetermined. A source identifier alone does not prove the bytes of the input photograph.

### 4.2 Service result

The service prepares the output and the actions assertion before signing the response. The result below illustrates the covered fields. Both digest values are placeholders, so this is not a verification vector.

```json
{
  "content": [],
  "isError": false,
  "structuredContent": {
    "profile": "org.kya-os.c2pa.crop.v0",
    "output": {
      "mediaType": "image/jpeg",
      "dataHash": "sha256:<64 lowercase hex digits>"
    },
    "edit": {
      "actionsDigest": "sha256:<64 lowercase hex digits>",
      "index": 1,
      "action": "c2pa.cropped"
    }
  }
}
```

For this version require exactly one claim-referenced `c2pa.hash.data` and one claim-referenced `c2pa.actions.v2` in the active manifest. Both use SHA-256 for the comparisons below. Require a JPEG data binding whose only exclusion is the embedded C2PA manifest storage. Reject unsupported layouts instead of guessing which bytes to hash.

- **Output.** Encode the validated data hash assertion's binary `hash` value as lowercase hex with the prefix `sha256:`. This is the digest of the included JPEG bytes. The claim's hash of the data hash assertion is a different value.
- **Action.** Set `actionsDigest` to the claim's hashed reference digest for the entire actions assertion, in the same text format. Use the C2PA hashed reference calculation, including any salt. Do not hash a JSON rendering of the actions. The zero-based `index` selects one entry in its `actions` array. Require the selected entry's `action` to equal both the signed value and the mapping for the requested tool, here `newsroom.crop` to `c2pa.cropped`. In this example entry 0 opens the source and entry 1 records the crop.
- **Rectangle.** The selected `c2pa.cropped` entry carries the experimental parameter `org.kya-os.crop`, an object with exactly the integer members `x`, `y`, `width` and `height`. They have the meaning and values of the request arguments in §4.1. The signed `actionsDigest` covers them. A missing parameter or a different value is a mismatch. The match shows that the request, the service and the manifest state the same rectangle. It does not prove which pixels the service kept.

The service signs the complete result excluding top-level `_meta` using `prf` set to `org.kya-os/response-proof.envelope`. Require signed `requestProofDigest`, `delegationRef`, `delegationChainDigest`, `requestHash` and `responseHash`. Follow Entity Card §8.9 for the service audience and sessionless proof. Only a successful result qualifies. A denial, challenge, step-up or tool error cannot establish an edit.

### 4.3 Assembly order

1. Preserve the source provenance as appropriate for an edit. Freeze the output bytes outside manifest storage and the encoded actions assertion, including its salt.
2. Compute the two values in §4.2. The service must verify them against its output before signing. A separate manifest creator must agree on those exact bytes with the service.
3. Collect the service proof and build the evidence assertion. Add the optional endorsement in §6 only after all assertions it references are fixed.
4. Sign the C2PA claim and validate the finished JPEG again. If packaging changed either signed digest, rebuild the evidence. Never put the hash of the completed manifest inside a proof carried by that same manifest.

An SDK that chooses action bytes or salt only at final signing may need a preparation step. Demonstrating this ordering across independent SDKs is an open implementation question.

## 5. Independent verification

Apply local size and parsing limits before processing untrusted evidence. Record the failed check and stop any dependent checks when a prerequisite fails.

1. **Asset.** Validate the active claim, signature, referenced assertions and hard binding against the received JPEG with a C2PA validator. Report signer trust separately. Resolve §3 and §4 references only in that claim. Evidence from an ingredient cannot authorize the active asset.
2. **Parties.** Establish the expected service and permissible grant issuers from local policy. Apply Entity Card §§10.5 and 11, including root admission, key purposes, issuer authority and the terminal delegate's match to the request signer. Follow the prescribed resolution order and SafeFetch rules. Never fall back to a different chain when the carried one fails.
3. **Call.** Verify both signatures and recompute the request hashes from the same request using each profile's own encoding. The Card uses `sha-256=:…:` and Core uses `sha256:…`. Check the request audience against the service signer and the response audience against Entity Card §8.9. If `clientDid` is signed, require it to equal the request signer DID. Recompute `delegationRef`, `delegationChainDigest` and `requestProofDigest` under Core §7.8 from the presented proof and grant. A matching credential ID alone is insufficient.
4. **Decision.** Verify the envelope profile, result hash and successful outcome under Core §7. Check the requested operation and resources against the grant and policy independently of the server's decision. Require the grant window to cover the response proof's `ts`, and refuse a caveat that cannot be evaluated (§4.1). That time is the service's own statement, so this check can expose a contradiction but cannot establish historical authority.
5. **Output.** Recompute the output, action and rectangle comparisons in §4.2. Reject a missing, non-integer, negative or out-of-range index. The service signature must cover all selectors. Report endorsement separately under §6.
6. **Time.** Apply §7. Preserve unknowns in the report. Never turn an archived proof into a fresh tool invocation or record it in a live nonce cache.

## 6. What did the agent sign?

The request precedes the edit. Its signature cannot establish that the agent saw or endorsed the output. The base example attributes the **request** to the agent and the **output statement** to the service.

For a separate endorsement experiment, have the agent sign a CAWG Identity Assertion whose signer payload references the active hard binding, the selected actions assertion and the evidence assertion. Verify all three hashed references and the CAWG signature. Require a verified link from the signing identity to the terminal delegate. A manifest creator signing with its own certificate cannot supply that link by naming the agent.

Report endorsement as one of the following. Do not infer it from the base example.

- **Absent.** The active manifest has no identity assertion covering the three references.
- **Invalid.** A reference or the CAWG signature fails, or the signing key is known to differ from the terminal delegate's.
- **Unverified.** The signature holds, but the verifier has no trusted link from the signing identity to the terminal delegate.
- **Verified under a local pin.** The signature and references hold, the verifier obtained the exact signing certificate outside the JPEG, and that certificate's key is the terminal delegate's request key.

A local pin is the verifier's own configuration. It establishes neither public trust nor a real-world identity, and another verifier may report the same assertion as unverified. The working groups have yet to select an interoperable credential profile for this link. Endorsement is optional in this profile. A verifier may require it by local policy, as the accompanying JPEG example does. No new CAWG signature type or assertion label is defined here.

## 7. Time, status and relying-party decisions

At invocation apply all live KYA-OS checks. Later, a publisher can recompute signature and content checks even after the short request lifetime has elapsed. This archival inspection does not confer live authentication. A verifier unable to separate these checks must report the unavailable result.

Report at least asset integrity, manifest signer trust, agent and service proof validity, delegation linkage, scope, output match, agent endorsement, current credential status and authority at execution. For each include the evidence or reason behind the result. Report these results separately and do not combine them into a single accepted result. A valid manifest signature is not an agent endorsement, and a valid grant signature alone does not show that the grant covered this edit. Endorsement keeps the four states in §6.

Distinguish a contradiction from missing evidence. A missing required member is invalid under §3. A missing external input leaves the result that depends on it undetermined. This profile carries no publication decision, so report publication authorization as not evaluated.

| Observation | Conclusion |
|---|---|
| Valid signatures and matching digests, no trusted history | The statements match the asset. Historical authority remains undetermined. |
| Only a signed clear status snapshot is available | The issuer made a status statement. Its currency at execution is unknown. |
| A trusted timestamp covers the claim | The signed claim existed by that time. This alone does not date execution or establish revocation status. |
| A grant is revoked today | Report current revocation. Determine earlier authority separately using effective times and historical evidence. |
| The service's signed time is outside the grant window | The evidence contradicts itself. Scope fails without any trusted time. |
| Trusted evidence places execution outside the grant window | Authority at execution fails. |

The base fixture supplies no historical authorization policy. A positive historical decision requires an independently trusted execution time or bounded interval, applicable key and grant validity, status evidence covering that interval, and evidence for any required live checks. Self-reported times alone cannot satisfy this rule. Never use an undetermined result to grant permission.

## 8. Privacy and limits

Assume that anyone receiving the JPEG can read the evidence. Use a purpose-built call with public identifiers. Exclude secrets, prompts, access tokens and private locations before signing. Redacting a covered argument afterwards invalidates the proof. If disclosure is unacceptable, omit this profile. A future private evidence profile could define authenticated retrieval and selective disclosure.

Bound assertion sizes, decompression, lookup count and total verification time. Treat embedded URLs as untrusted. Repeated verification of a file is expected. It does not consume a grant, prove exclusive use or authorize a second operation.

## 9. Proposed interoperability tests

Generate the call evidence in TypeScript, assemble the manifest with Rust and verify the finished JPEG independently. Publish the covered request, result, proofs, credential, expected digests, JPEG and policy alongside each fixture. Use synthetic keys. For negative cases re-sign unrelated outer layers where needed so each test reaches the intended check.

| Change from the baseline | Expected observation |
|---|---|
| One valid crop, separate agent, service and manifest keys | Content and interaction match, endorsement absent, historical authority undetermined |
| Change one included JPEG byte | C2PA hard binding fails |
| Wrap the original evidence in a valid manifest on another JPEG | Output digest mismatch |
| Reorder actions, or select the opening action in a newly signed result | Actions digest or tool-to-action mapping fails |
| Set the envelope's `action.index` to differ from the signed `edit.index`, then sign the claim again | Evidence assertion rejected although the signatures and digests verify. The report names both indices and what covers each |
| Omit a required evidence member, such as the response proof, then sign the claim again | Evidence invalid, not undetermined |
| Substitute a different grant with the same ID | Chain digest mismatch |
| Substitute a second signed request for the same arguments with a fresh nonce | Request proof digest mismatch |
| Supply a body-only response proof | Unsupported coverage for the output statement |
| Sign a request for another story and return success under the original grant | Resource scope fails under the example policy |
| State a service time outside the grant window, or add a caveat other than `ValidUntil` to the grant | Grant limits fail |
| Omit the recorded rectangle, or record one that differs from the request | Rectangle mismatch |
| Add the requesting agent's CAWG endorsement, with its certificate pinned by the verifier | Endorsement verified under a local pin |
| Supply a valid CAWG signature from an unrelated party | No agent endorsement |
| Verify after request expiry with only a saved status list | No live authentication or positive historical decision |
| Valid authorized crop, no publication decision supplied | Content, interaction and scope match, historical authority undetermined, publication authorization not evaluated. Do not report it as pending, refused or approved |

## 10. Questions for joint review

1. Can a service and an independent manifest creator reliably freeze the actions assertion before signing the result? Would a different commitment improve interoperability without losing the action selector?
2. Which Entity Card and resource policy evidence should a portable example carry to verify the story restriction without a newsroom lookup?
3. Which CAWG credential profile can bind the endorsement signer to the delegate DID? Should a stronger profile require endorsement?
4. What evidence should a future historical authorization profile accept for execution time and status? How should a later grant withdrawal interact with a separately issued consent?

Multi-hop examples, downstream consent declarations, private evidence retrieval and support for additional asset formats are follow-up work. Existing KYA-OS and C2PA implementations need no changes unless they opt into this experiment.
