# Upgrading @kya-os/mcp

This file holds the detail behind the Upgrading entries in CHANGELOG.md: the steps for each setup, the limits, and the tables of changed refusal reasons.

## Configuring status list signers

Existing wallet integrations can leave `statusListIssuers` unset. The built-in reader continues to require the admitting wallet's signature.
To opt in, first deploy a reader that understands the setting. Older versions can ignore it.

1. Get the authorized URLs from the operator. Keep the URLs for outstanding grants when rotating lists. Never infer a binding from the grant itself.
2. Set `delegation.statusListIssuers` on the middleware or pass `statusListIssuers` with the server on each standalone check. Use a map such as `{ 'did:web:wallet.example': ['https://lists.example/status/1'] }`. A custom `statusListResolver` must enforce the policy itself.
3. Check a valid grant and a revoked grant for each server. Verify that an unassigned wallet list fails with `configuration_error`. An empty map refuses every root relying on an entry note. To restore the previous behavior, omit the option.

## Key changes under a kept DID document

A verifier on 1.30.0 refuses a signature by a DID's new key until the document it keeps ends, up to `cacheTtl` after it was read.
It now checks a signature that fails once more, under the document read anew, within the same `dependencyTimeoutMs`.
This holds for grants, entry notes, status lists, grant requests, the credentials a Card carries and deployment credentials.

| Your setup | What to do |
| --- | --- |
| The library's own did:web and did:webvh resolvers | Nothing. For a failed signature they read a DID at most once in 30 seconds, counting every read the process makes of it. |
| Your own `DIDResolver` that keeps documents | Add `resolveAnew(did)`: read the document past your copy, answer it or `null`, and keep your copy when the read fails. Bound how often it reads one DID, since whoever sends a signature chooses the DID it names. |
| Your own `DIDResolver` that wraps another | Pass `resolveAnew` on where the other has it. |

A resolver without `resolveAnew`, the did:cheqd resolver among them, is asked nothing more, and the signature is refused as before.
A key taken out of a DID is still accepted under a kept document for up to `cacheTtl`: set a shorter `cacheTtl` if that is too long for you.

## A did:webvh log that ends before a version seen

A verifier refuses a DID whose log ends before a version it has seen, as a host put back from an older copy serves it.
It now refuses it as `did_unavailable`, which is transient, where 1.30.0 said `did_invalid`: the same grant is taken once the log is whole again, up to 30 seconds after.
A log that holds another entry at a version seen, and one that ends before a deactivation seen, are still `did_invalid`.

If you act on the code, in your operator log, an audit event or an answer of `createPresentedGrantCheck`, tell your caller to try again later on `transient`, and ask nobody for a new approval.
A `WebvhVersionStore` of your own needs no change: the library asks its `lastSeen` which of the two a refusal is.

## The clock skew and the signature of a card proof

`verifyCardProof`, and `requireProof` and every other guard built on it, now refuse two things they accepted.
`skewSec` was any number, and it is added to both ends of a proof's window of 60 seconds, so a large one kept a captured proof good for that much longer.
It is now a number from 0 to 600, the limit of SPEC-ENTITY-CARD.md §8.2, and anything else is a `TypeError` that names the option: `requireProof` throws it where the guard is built, and `verifyCardProof` rejects with it.
The header or the signature in a proof's `jws` was taken with white space or `=` in it, which SPEC-ENTITY-CARD.md §8.4 does not allow. Such a proof is now refused as `invalid_signature`.

| Your setup | What to do |
| --- | --- |
| `skewSec` left out, or from 0 to 600 | Nothing. |
| `skewSec` above 600 | Correct the clock that is off, and give 600 or less. |
| `skewSec` read from the environment | Give a number. A string, `NaN` and `null` throw; `null` used to stand for the default, which is now only `undefined`. |
| Proofs minted by `buildCardProof` | Nothing. |
| A client of your own that writes the `jws` | Write each segment in base64url with no white space and no `=`, as RFC 7515 does. |
| A verifier of your own | Check the type of the key against `alg`, and consume the nonce last, once everything else holds (SPEC-ENTITY-CARD.md §11.2 steps 8 and 11). |

## Conformance suite 1.19.0

The suite adds four vectors to `card-proof.json`, for 671, and each must fail: `alg-key-mismatch`, `signature-white-space`, `signature-padded` and `skew-past-limit`.
The last hands your verifier a `skewSeconds` of 3,600. If it throws for that, as `verifyCardProof` does, report `fail`.
`did-webvh-resolution/prerotation-honoured` now holds a log that did:webvh v1.0 allows, so a resolver that refused the one of suite 1.18.0 passes it.
CONFORMANCE.md, "Suite 1.19.0 adds", says what each vector holds.

## Upgrading grant agents from 1.30.0

`createGrantAgent` remembers which issuer first granted the agent access at its server. A later grant from another issuer requires explicit approval. The server still checks the signature on each call.

| Your setup | What to do |
| --- | --- |
| One agent per person | Keep the existing setup. A grant from a different issuer now raises `issuer_changed` by default. |
| An agent shared by several people | Prefer a separate key and agent per person. If users must switch accounts, ask for confirmation in `onIssuerChange` before accepting a new issuer. |
| An agent that keeps its key across restarts | Save `agent.issuer` with `agent.grants` and pass both back as `issuer` and `grants`, even after the last grant expires. |
| [Wallet agent example](examples/wallet-agent/README.md) | The terminal asks for confirmation and accepts only `yes`. |

### Pending approvals

A change to the selected wallet or signed approval terms can now produce a separate prompt for the same scopes.
Track each pending approval by its own ID. Equivalent requests still share a prompt, and a partial grant still requires `askAgain` to request a declined scope again.
This fix requires no migration of saved grants.

### A link to the server's own page

`approval.url` was always the wallet's page.
At a server that sets `delegation.approvalPage` it is now a page on that server's host, which leads on to the wallet.
Show it as before. If your agent calls it the wallet's page, or checks that it is on the wallet's host, use `approval.walletUrl`, which is always the wallet's.

### Restoring saved grants

The agent reads the issuer from each saved credential, including grants saved before `HeldGrant.issuer` existed. The JWT issuer, credential issuer and delegation's `issuerDid` must agree. A missing or inconsistent issuer in the credential or a mismatch with the grant's saved `issuer` causes `createGrantAgent` to throw a `TypeError`. Restore a consistent copy or request a fresh grant.

The agent's active `issuer` can differ from the issuer of an individual saved grant.
Without an explicit active issuer, the first grant for the current server in the saved list determines it. Grants for other issuers stay in the list and are never sent until their issuer is approved. Expiry or refusal of the active grant does not automatically switch accounts.

### Approving an issuer change

The optional `onIssuerChange({ server, wallet, was, now }, signal)` hook also runs for the first grant, with `was` set to `undefined`. Only `true` accepts the grant and selects the new issuer. Returning false, throwing or timing out refuses the grant with `issuer_changed`. The one-time code has already been spent, so retry with a new request.

The hook has five minutes by default. Set `issuerAnswerMs` to a positive integer up to 2,147,483,647 milliseconds. The signal aborts on timeout. The agent handles approvals one at a time and repeated calls to `collect` for the same request share a decision.
If the server rejects the first grant before any call succeeds, the agent can forget that provisional issuer when its last grant is dropped.

### Grants that give less than was asked

A person may now allow a part of what a server asks. `createGrantAgent` holds a grant with one or more of the scopes asked, where before it refused any that was not exactly what was asked, as `grant_invalid`.

| Your setup | What to do |
| --- | --- |
| A host that reads `outcome.state` | Handle `not-allowed`: the call needs `outcome.scopes`, which the person left out. Tell them, and call `agent.request(call, { askAgain: true })` only on their word. A TypeScript `switch` that covers every state needs the new one. |
| A host that saves `agent.grants` | Save them whole. `HeldGrant.notAllowed` is new, and a copy without it has the person asked again. |
| A wallet of your own | Give a grant an end, no more than the request's `maxGrantSeconds` after its `iat`. The agent now refuses one that lasts longer, or has no end, as `grant_invalid`. |

An agent on an earlier release refuses a narrower grant whole. A wallet can tell which agents take one: see [the agent's two calls](REFERENCE-IMPLEMENTATION.md#the-agents-two-calls).

### Grants the server could not check

An outage no longer costs a person their grant. The agent keeps a grant the server could not check, and the outcome `refused` then holds `unchecked: true`.

| Your setup | What to do |
| --- | --- |
| A host that shows `refused` | Where `outcome.unchecked` is set, say that the server could not check the call, and to try again in a moment. It also comes for a call without a grant, where [the server's store of used proofs](#a-store-of-used-proofs-that-fails) or [its grant store](#a-grant-store-that-fails) is down, or where the server [could not check a grant it keeps](#a-kept-grant-that-cannot-be-checked-just-now). Otherwise the grant may have been stopped. |
| A host that counts on a new link at the second refusal | A stopped grant that the server had taken before still brings one. A new grant the server never took brings one after half a minute, and a grant the server could not check after five minutes. `agent.request(call, { askAgain: true })` brings it sooner. |
| A server on an earlier release, or a gateway that does not send `unchecked` | Upgrade the server, or [send the member](#a-refusal-says-when-the-grant-could-not-be-checked). Until then the agent takes each refusal as one of a grant that was checked. |

## Release history

Each release has one section, newest first, and declares every change of behaviour against the release before it.
CHANGELOG.md says what changed and names the section here that says what to do about it.

## From 1.32.0 to 1.33.0

Existing imports continue to work.
Two sections above are of this release too: [the clock skew and the signature of a card proof](#the-clock-skew-and-the-signature-of-a-card-proof) and [conformance suite 1.19.0](#conformance-suite-1190).
A server that does not set `delegation.callRecords` sends nothing, and signs the same requests as before.

### Telling a person's wallet of an agent's calls

A server can now tell a wallet of the calls made under a grant the wallet admitted: see [Sending records](REFERENCE-IMPLEMENTATION.md#sending-records).
It tells only of a grant whose person asked for that when they approved it, so every grant from before stays private.

| Your setup | What to do |
| --- | --- |
| A server that sets `delegation.callRecords` | Give it a did:web or did:webvh on a public host, or nothing is sent. Where its key is a `CryptoKey`, give `createCallRecordSender` a `secret` of 32 bytes too. |
| A wallet of your own | Nothing, while it offers no such choice. Before it does, make sure that the servers your people use take a grant with `metadata`. The verifier of `@kya-os/id` up to 0.17.0 refuses one. |
| A gateway that calls `createPresentedGrantCheck` | Nothing. Where the operator's list denies such a grant, the refusal has `verified`, the denied grant, to make a stop record of. JSON leaves it out. |

## From 1.31.0 to 1.32.0

Existing imports continue to work.

### Asking for a checked person

A tool may now ask that a person's identity was checked, with `attestations`: see [Asking for a checked person](REFERENCE-IMPLEMENTATION.md#asking-for-a-checked-person).
A server that sets it on no tool signs the same requests as before.

| Your setup | What to do |
| --- | --- |
| A server that sets `attestations` | Upgrade first whatever reads its audit events, recorders and verifiers alike. The events of such a tool have the new member `authorization.attestations`, and an earlier release refuses an event with a member it does not know. |
| A wallet of your own | Nothing, while it shows no credentials: it refuses such a request as `attestation not shown`, and servers leave it out of one. To show them, name the kinds in the `attestations` of its service, pass them to `grantRequestFault`, and answer the collect call with what `makeShowing` returns. |
| A TypeScript `switch` over `GrantRequestFault`, or over the `stage` of a refusal by `createPresentedGrantCheck` | Add `attestation not shown` and `showing`. |
| An agent built on `createGrantAgent` | Upgrade it before it calls such a tool. One on an earlier release is told so in the answer's `reason`. |
| A host that saves `agent.grants` | Save them whole. `HeldGrant.showing` is new, and a copy without it has the person asked again. |
| A `grantStore` of your own | Save each grant whole. `Grant.showing` is new, of at most 16,384 characters, and a grant kept without it has the person asked again. |
| Code that reads the errors of a gated tool | `attestation_required` is new. Only a tool with `attestations` answers it. |

The agent says `attestations` in `params._meta["org.kya-os/agent-accepts"]` on every call it makes without a grant. A server on an earlier release ignores the word.

## From 1.30.0 to 1.31.0

Existing imports continue to work.
The four sections above are of this release too: [status list signers](#configuring-status-list-signers), [key changes](#key-changes-under-a-kept-did-document), [a did:webvh log that ends early](#a-didwebvh-log-that-ends-before-a-version-seen) and [grant agents](#upgrading-grant-agents-from-1300).

### A status list older than one already seen is refused

A reader that verifies a status list's proof now keeps the newest time of each list it accepts, and refuses a list stated as older, as `status_unavailable`.
Before, an older version of a list, signed before a credential was revoked, was read for the rest of its window.
A cache or a replica that is behind still causes no failure: the verifier answers from the newer list it holds while that list's window runs.

Do I need to do anything?
Not to get the protection within a process: the process's shared store keeps the times in memory.
A restart empties it, so a deployment that restarts, or that runs more than one process, gives the readers the store it keeps did:webvh versions in.
`withKyaOs` does that for the reader it builds, from `delegation.didWebvh.versionsSeen`.
A checker or resolver you build takes `versionsSeen`.
A store of your own adds `admitStatusList`, which `createWebvhVersionStore` has already; see `examples/webvh-version-store`.

A list whose time goes backwards for one signer and URL, such as a test that serves lists of 2030 and then of today at one URL in one process, is refused.
Give such a test a store of its own: `new WebvhVersionsSeen()`.

### A refusal says when the grant could not be checked

The delegation gate's `delegation_invalid` answer has a new member, `unchecked: true`, where the server could not check the grant: a list or a DID document could not be read, a list had ended or was older than one the server had seen, a dependency of yours threw, or a deadline passed.
It is left out of every other refusal, and `error` and `reason` are as they were.
It stands where the reason already said so, by the ending `; the verifier's log says why`, by naming a deadline, or by naming the time of the list, so it tells a caller nothing new.
`RevocationStatus`, the answer of a `createRevocationChecker` checker, has the same optional member for a list that has ended or is older than one it has seen.

| Your setup | What to do |
| --- | --- |
| `withKyaOs` or `wrapWithDelegation` | Nothing. A client that compares the whole answer has to allow the new member. |
| A gateway that calls `createPresentedGrantCheck` | Pass `verdict.unchecked` on as `data.unchecked`, beside `data.reason`. Keep `verdict.transient` in your own log: it can tell a caller whether a host it chose was down. |

### A store of used proofs that fails

A holder proof is taken once, so the last check of a call asks your `nonceCache` whether the proof was used.
Where that store fails, the call is refused as before, but no longer as one whose proof is not bound: `holder_binding_failed` then holds `unchecked: true`, and an agent keeps its grant and tries again.
A store that does not answer held the call open for good.
It now gets `dependencyTimeoutMs`, 5 seconds by default, as every other dependency does, and the call is then refused in the same words.

A call that brings a proof and no grant was answered `needs_authorization` while the store was down, also where the server had kept a grant for that agent.
It is now refused as above, so nobody is asked for a grant the server could not take.

A handshake asks the same store, and then the session store.
Where either fails or does not answer in time, the handshake is refused as `handshake_failed`, in words that no longer say what the store answered.

| Your setup | What to do |
| --- | --- |
| A `nonceCache` or a session store that can take longer than 5 seconds | Raise `delegation.dependencyTimeoutMs`, or `dependencyTimeoutMs` of a `ProofVerifier` or `SessionManager` you build. |
| Anything that reads `Handshake validation failed: ...` in a handshake's answer | The answer now says `The handshake could not be checked; the verifier's log says why`. What the store said is in the log line that begins `[SessionManager] The handshake could not be checked:`. |
| Alerts on the log line of a proof that did not bind | Where the store failed, the line now begins `[kya-os] Holder binding unchecked for`, has what the store said, and has the code `runtime_error` or `deadline_exceeded`. |
| A gateway that calls `createPresentedGrantCheck` | Pass `verdict.unchecked` on for the stage `holder-proof` too. `verdict.code` is then `runtime_error` or `deadline_exceeded`, so tell a refused proof by `verdict.stage`. |
| `ProofVerifier`, `assertHolderBinding` or `verifyDelegatedCallProof`, called yourself | Nothing. Their result has `unchecked: true` and `error` in this case. Log `error`, and do not show it to the caller. |

### A session store that fails after the handshake

A tool's result is proved under a session, which is read after the tool has run.
Where a session store of your own failed at that point, the caller of a tool you wrap with `wrapWithProof` got an error with the store's own words, and where it did not answer, the caller of any tool got nothing.
A caller that tried again had the tool run twice.
The caller now gets the tool's result, without a proof and with `_meta.proofError`, after `dependencyTimeoutMs` at most for each read.

| Your setup | What to do |
| --- | --- |
| The library's own session store, in memory | Nothing. |
| A session store that can take longer than 5 seconds | Raise `delegation.dependencyTimeoutMs`. |
| `SessionManager.getSession`, called yourself | Expect it to reject once `dependencyTimeoutMs` of the `SessionManager` has passed. It waited for good before. |
| Alerts on the audit code `PROOF_SESSION_NOT_FOUND` | Watch `PROOF_SESSION_UNAVAILABLE` too: a session that could not be read as the result was sent now has that code. |
| A client that requires a proof | Do not call the tool again for the proof alone. See [a result without its proof](REFERENCE-IMPLEMENTATION.md#specmd-75-a-result-without-its-proof). |

A refusal whose session could not be read now has `_meta.proofError` as well.

### A grant store that fails

A call that carries no grant has the server look for one it kept, in your `grantStore`.
Where that store failed, the caller got an error with the store's own words, and where it did not answer, the caller got nothing.
The tool did not run in either case.
The call is now refused as `delegation_invalid` with `unchecked: true`, after `dependencyTimeoutMs` at most for each read, and the log has what the store said.
Nobody is asked for a grant meanwhile, since the server cannot tell whether the agent has one.

A call that brings its grant runs, also where the store cannot keep that grant.
A store that did not answer held up such a call for good.
It now waits `dependencyTimeoutMs`, and the log line `[kya-os] Grant bind failed` says why the grant was not kept.

| Your setup | What to do |
| --- | --- |
| No `grantStore`, so grants are kept in memory | Nothing. |
| A `grantStore` that can take longer than 5 seconds | Raise `delegation.dependencyTimeoutMs`. |
| Alerts on a store that is down | Watch for the log line that begins `[kya-os] The grants kept for`. Its code is `runtime_error` or `deadline_exceeded`. |

### A kept grant that cannot be checked just now

The server verifies a grant it kept again for each call that uses it.
Where a status list or a DID document could not be read then, the call was answered `needs_authorization`, and the person was asked for a grant they had already given.
The request still comes, since a list may never come back and the person must be able to approve again.
The answer now says why: `unchecked: true`, and the `reason` a call that brings that grant is refused with.
The kept grant stays, and is used again once it can be checked.

`createGrantAgent` waits five minutes before it has the person asked, and answers its host `refused` with `unchecked: true` until then.
It asks at once with `askAgain`, and where a grant it held itself has just had its five minutes.
An approval that is already open is given to the host as before.

A kept grant that has ended, was revoked or is for another server adds neither member.
Where the server keeps several grants for the call and one of them is good, the call runs.

| Your setup | What to do |
| --- | --- |
| `withKyaOs` or `wrapWithDelegation` | Nothing. |
| A host that shows `refused` of `createGrantAgent` | Where `outcome.unchecked` is set, say that the server could not check the call, and to try again in a moment. |
| A client of your own that reads `needs_authorization` | Nothing has to change. To spare the person, try the call again for a while where the answer has `unchecked: true`, and ask them after that. |
| A `formatChallenge` that builds an answer of its own | Pass `unchecked` and `reason` on. |
| Alerts on lists and DID documents that cannot be read | Watch for the log line that begins `[kya-os] The grant kept for`, whose code says what failed. |

### Check wallet grants before deployment

Existing servers need no migration. Setting `delegation.trustedRootWallets` alone adds no startup check. Verification of real requests stays in place.

1. In your deployment script, import `runPersonGrantRefusals` from `@kya-os/mcp/middleware/testing`. Run it on the release with the configuration that will serve traffic.
2. Promote only if the report's `status` is `'passed'`. Block on exceptions, incomplete runs and inconclusive results. Repeat the check after policy or provider changes.
3. If the configuration can change at startup, optionally import `personGrantRefusals` from the same path and set `delegation.refusalSuite` to `personGrantRefusals('strict')`. This requires a complete pass before the KYA-OS transport starts and can add up to 15 seconds to startup.

See [the refusal suite](./REFERENCE-IMPLEMENTATION.md#the-refusal-suite) for both examples, standalone verifiers and custom resolver requirements.

## From 1.29.3 to 1.30.0

Existing imports continue to work. Check these two cases if they apply to your deployment.

- If `delegation.trustedRootWallets` is empty, the server now warns that no wallet can admit a grant. A tool can still use `consentUrl` with an empty list. To request a grant through a wallet or set `maxGrantSeconds`, `assurance` or `returnTo`, list at least one wallet you trust.
- If your Entity acts on a resource named in a call's arguments, check how the caller delegates authority over that resource. [Entity Card §10.6](./SPEC-ENTITY-CARD.md#106-resources-a-call-names) explains when the Entity may use its own authority and when it should require a delegation from the caller.

### A bundle that reads no did:webvh DID can leave its code out

Nothing here changes what an app gets.
`RuntimeFetchProvider` resolves a did:webvh DID with the package's resolver, so every bundle that builds it carries that resolver and `didwebvh-ts`: a browser's bundle of it is 166 KB minified.
Loading them with `import()` would not leave them out, since a bundler that does not split code, as esbuild does not by default, puts what `import()` loads in the same file.
`BaseRuntimeFetchProvider` is `RuntimeFetchProvider` without that resolver, and a bundle of it is 44 KB.
It reads did:key, did:web and status lists as `RuntimeFetchProvider` does, with the same options except `didWebvh`, and under the same private-network rule.
`RuntimeFetchProvider` extends it, and its default and options are as they were.

| You | Do this |
| --- | --- |
| Build `RuntimeFetchProvider` in a Worker or a page, and read no did:webvh DID | Build `BaseRuntimeFetchProvider` with the same options. A did:webvh DID then resolves to nothing, and nothing is read for it. |
| Read did:webvh DIDs too, and build `BaseRuntimeFetchProvider` | Pass the resolver, `didResolvers: { webvh: createDidWebvhResolver }`, and the bundle carries it. A policy you gave `RuntimeFetchProvider` as `didWebvh` goes to the resolver: `(provider, context) => createDidWebvhResolver(provider, { ...context, requireWitnesses: true })`, with `trustedRootIssuers` too if a root you name serves its log on a private host. The base class refuses `didWebvh`. |
| Read did:webvh DIDs with `RuntimeFetchProvider` | Nothing. |
| Verify grants with `withKyaOs`, or call tools with `@kya-os/mcp/agent` | Nothing. They bring the did:webvh resolver themselves, since a person's wallet is a did:webvh DID. |

## From 1.29.2 to 1.29.3

Applications using the SDK need no migration. This release changes how the source conformance harness reports coverage.

- If you run your own adapter, an empty selection or a run in which every vector was skipped now returns `allMatched: false` and `status: "no_checks_run"`.
- For a nonempty run with matching checks and optional skips, `allMatched` remains true. Check `allSelectedPassed` to require every selected vector to run and match.
- For a full-suite claim, also check the executed IDs against the pinned suite. A filtered selection can pass on its own.

The [reporting table](./CONFORMANCE.md#running-the-reference-implementation) lists the four outcomes. Suite 1.18.0 and its vectors are unchanged.

## From 1.29.0 or 1.29.1 to 1.29.2

Both versions need these fixes. Version 1.29.1 only changed the TypeScript type for a compact credential in a Card proof.
If you signed credentials with a narrower explicit scope list, check what they actually grant. Revoke and reissue those that grant more than intended.

### Do I need to do anything?

Most apps need nothing.
Check these, where they apply to you:

- You call `wrapDelegationAsVC` with its `scopes` option: [Explicit scopes in wrapDelegationAsVC](#explicit-scopes-in-wrapdelegationasvc).
- You verify credentials with `DelegationCredentialVerifier` yourself, and take some from an issuer with code of its own: [A credential's issuer is its delegation's issuerDid](#a-credentials-issuer-is-its-delegations-issuerdid).
- You call `withKyaOs` or `createKyaOsMiddleware` more than once in a process, as a host that builds a server for each session does, and give no `nonceCache`: [One default nonce store for the process](#one-default-nonce-store-for-the-process).

### Explicit scopes in wrapDelegationAsVC

A delegation credential can state its scopes as `delegation.scopes` and as `delegation.constraints.scopes`, and a verifier grants what either one states.
`wrapDelegationAsVC(record, { scopes })` wrote the scopes it was given to the first and left the record's own in the second, so the credential granted those too.

An explicit list now replaces the record's string scopes in both places. An empty list clears those string scopes.
This option controls what the issuer writes. Chain verification still permits a child to keep the same scopes or narrow them and rejects broader scopes (SPEC.md §6.4).
A record with no `constraints.scopes` still gets none there.
`constraints.crisp.scopes` is kept as it is, and its matchers are still granted beside the scopes given.

| You | Do this |
| --- | --- |
| Pass `scopes` to narrow what the record states | Nothing in your code. A credential you signed before this release still grants the record's own scopes: revoke it and issue it anew. |
| Pass `scopes` to add to what the record states | Pass the whole list, the record's own scopes included. |
| Pass the record's own scopes, or no `scopes` | Nothing. |
| Issue with `DelegationCredentialIssuer` | Nothing: it takes the record's scopes alone. |

### A credential's issuer is its delegation's issuerDid

A delegation credential names its issuer as `issuer`, whose key signs it, and as `credentialSubject.delegation.issuerDid`.
The gate and `validateDelegationChain` refuse a chain in which the two differ, as `chain_invalid`.
`DelegationCredentialVerifier` used by itself compared nothing, so it took a credential signed by one party for a delegation that names another.

`verifyDelegationCredential` and `verifyDelegationJwt` now refuse it as `delegation_malformed`, at the `basic` stage and before any DID is read.
The gate and `validateDelegationChain` answer as before.

Everything this library issues states the two the same.
An issuer that overwrites `issuer` after `wrapDelegationAsVC` must give that DID as the record's `issuerDid`, and issue the credential anew.

### One default nonce store for the process

A server keeps the nonces it has taken, so that a holder proof or a handshake is good once.
Given no `nonceCache`, `withKyaOs`, `createKyaOsMiddleware` and `SessionManager` each made a store in memory, one for every call of theirs.
A server built anew for each session therefore knew only the nonces of that session, and a proof was good once in each.
The table under [A grant a wallet admits needs its agent's proof](#a-grant-a-wallet-admits-needs-its-agents-proof) asked nothing of a server with the default store, which was right only where one middleware serves every session.

All of them now share a default store on the same JavaScript global object, keyed by server DID.
Across worker threads, isolates, processes or replicas, configure a shared atomic `nonceCache` for each server identity.
A proof taken in one session is refused in every other as `holder_binding_failed`, and a handshake as `nonce_replay`.
Servers with different DIDs in one process take no nonce from each other.
The store drops nonces past their time as new ones come, and runs no timer.

| You | Do this |
| --- | --- |
| Run one process and give no `nonceCache` | Nothing in your code. |
| Cannot upgrade yet, and build a server for each session | Make one `new MemoryNonceCacheProvider()` as the process starts, and pass it as `nonceCache` each time. |
| Run more than one process or instance | Pass a `nonceCache` they all share, with an atomic `consume()`, as before. The default store protects one process. |
| Give a `nonceCache` of your own | Nothing, if every middleware of a server gets the same one. It is used as given. |
| Check one call with two middlewares of one DID in one process | Give each a `nonceCache` of its own. With the default store the second finds the proof already taken. |
| Send a fixed nonce, or one proof, to several middlewares of one DID in your tests | Give each `nonceCache: new MemoryNonceCacheProvider()`. |

`createPresentedGrantCheck` has no default store, so it is unchanged.

## From 1.28.0

### Do I need to do anything?

Most apps need nothing.
Check these, where they apply to you:

- You set `delegation.trustedRootWallets`, pass `trustedRootWallets` to `validateDelegationChain`, or write a wallet whose entry notes such a server takes: [A root a note admits states its audience and its end](#a-root-a-note-admits-states-its-audience-and-its-end), and [A grant a wallet admits needs its agent's proof](#a-grant-a-wallet-admits-needs-its-agents-proof).
- You set `delegation.trustedRootWallets`, and something of yours reads the `needs_authorization` answer or its link: [A server that lists wallets signs what it asks](#a-server-that-lists-wallets-signs-what-it-asks).
- You issue delegations with code of your own, or take them from such an issuer: [A credential that states a fact twice states it the same](#a-credential-that-states-a-fact-twice-states-it-the-same), and [A VC-JWT's aud names the server](#a-vc-jwts-aud-names-the-server).
- You verify X.509-SVIDs for a trust domain whose root or intermediates another CA signs: [A CA limited by its extended key usages issues no X.509-SVID](#a-ca-limited-by-its-extended-key-usages-issues-no-x509-svid).
- You issue delegation credentials with an embedded proof, or cheqd status lists, with code of your own, and the proof names a `cryptosuite`: [A proof that names a cryptosuite is held to it](#a-proof-that-names-a-cryptosuite-is-held-to-it).

### A root a note admits states its audience and its end

A wallet list pins no root: a note admits a grant by any person whose DID document names a listed wallet.
A note carries no audience and no end of its own, so in 1.28.0 a grant that stated neither was one for every server that listed the wallet, for good.

A root that an entry note admits must now state both, and one that states either not at all is refused as `untrusted_root`, before any DID is read.
The audience is the credential's `constraints.audience`; an absent one, or an empty string, is none.
The end is any one of the VC-JWT's `exp`, the credential's `expirationDate` and its `constraints.notAfter`, each of which the gate already refuses a grant past, and keeps a grant until.
The refusal's reason says which is missing: `it states no constraints.audience`, `it states no end (exp, expirationDate or constraints.notAfter)`, or both, joined by `and no`, each followed by `which a root an entry note admits must`.

| You | Do this |
| --- | --- |
| Take grants under `delegation.trustedRootWallets` | Nothing, where the wallets you list write an audience and an end into each grant. A grant that states either not at all is refused, and a stored grant made from one is not reused: the gate asks for a delegation anew. |
| Write a wallet whose notes a server takes | State the server's DID as `constraints.audience`, and an end as `exp`, `expirationDate` or `constraints.notAfter`, in every grant you give a note for. |
| Pin your roots with `trustedRootIssuers` alone | Nothing: a root that list names is asked for neither, as before. |

What the gate does with a bound a root states is unchanged.
A stated audience that leaves the server out is still refused as `chain_invalid`, now before the note is checked and before any DID is read, and a stated end that has passed as `delegation_expired`, after the note has held.
`validateDelegationChain` applies the same rule under its `trustedRootWallets`.

### A grant a wallet admits needs its agent's proof

A grant and its entry note travel with every call made under them.
In 1.28.0 the two were enough for a root a note admits, unless `delegation.holderBinding` was `enforce`, so whoever held a copy of both could act as the person's agent.

A call under such a grant must now carry the agent's own proof, whatever `delegation.holderBinding` and `delegation.requestBinding` say, or it is refused as `holder_binding_failed`.
The proof is the one `generateRequestProof` makes, in `params._meta` under `org.kya-os/holder-proof` or as the `_kyaos_proof` argument: for this call, this server and this grant, and good once.
A grant the gate kept is held to the same: a later call with no delegation reuses it only with a proof by the same agent, and no longer by its session alone.

| You | Do this |
| --- | --- |
| Take grants under `delegation.trustedRootWallets` with the default nonce store | Nothing in your code, where one middleware serves every session. If you build one for each session, see [One default nonce store for the process](#one-default-nonce-store-for-the-process). |
| Give a `nonceCache` of your own beside `trustedRootWallets` | Give it an atomic `consume(nonce, ttlSeconds, agentDid?)`. Creating the middleware over one that has none now throws a `TypeError` that says so, since two copies of one proof sent together could both pass. |
| Write an agent that presents a person's grant, and make a proof for each call with `delegation` set to that grant | Nothing: your proof already names its grant. |
| Write an agent that presents a person's grant and sends no proof, or one that does not name the grant | Pass the grant as `delegation` to `generateRequestProof`, and send the proof with the call. |
| Write a wallet | Make each grant to the agent's Ed25519 did:key. A grant to a subject of any other kind is refused, since no proof of it can be checked. |
| Pin your roots with `trustedRootIssuers` alone | Nothing: `holderBinding` decides for them, as before. |

A gateway or a runtime that authorizes calls itself, with no gate, makes the same check with the new `createPresentedGrantCheck`.
**A valid verdict of it says nothing about the tool: a host that does not then call `scopeSatisfies` for every scope the tool needs lets the grant run anything.**
The gate, `wrapWithDelegation`, makes that comparison itself.

### A credential that states a fact twice states it the same

A delegation credential names its agent as `credentialSubject.id` and as `credentialSubject.delegation.subjectDid`, and a VC-JWT may name it once more as `sub`.
In 1.28.0 the call ran as the first and `operatorList` was asked about the second, and nothing compared them.

A credential whose two names differ is now refused as `delegation_malformed`, whoever signed it, in either form, anywhere in a chain and on the reuse of a stored grant.
So is a VC-JWT whose `sub` is not the credential's subject, and one whose `jti` is not the credential's `id` where it states both.
A VC-JWT may leave out `sub` or `jti`, or state a `jti` for a credential with no `id`, as before.

Everything this library issues states each of them the same, so most apps need nothing.
A grant signed by an issuer's own code can stop working: have the issuer write the agent's DID in `credentialSubject.id`, `delegation.subjectDid` and any `sub`, and one id in `id` and any `jti`, and issue the grant anew.

### A VC-JWT's aud names the server

A delegation presented as a VC-JWT may state the servers it is for as `constraints.audience` and as the JWT's own `aud`.
1.28.0 read the first alone, so an issuer that wrote only `aud` had not limited its grant at all.

A VC-JWT that states `aud` is now refused as `chain_invalid` unless `aud` is this server's DID, or a list that holds it, as RFC 7519 section 4.1.3 asks of a reader.
This holds for every root, for a re-delegation and for a stored grant, beside `constraints.audience`, which is held as before.
A VC-JWT that states no `aud` is taken as before.

An issuer that writes something else in `aud`, such as the server's URL or a name of its own for it, writes grants this version refuses.
Have it write the server's DID there, beside the other value in a list if another reader needs that, or leave `aud` out and state `constraints.audience`.

`validateDelegationChain` reads `aud` from the VC-JWT you pass as the new `presentedJwt`.
Pass it if you walk a chain yourself and take VC-JWTs; without it, only `constraints.audience` is compared.

### A server that lists wallets signs what it asks

Under `delegation.trustedRootWallets`, the `needs_authorization` answer of a tool wrapped with `wrapWithDelegation` now also has `audience`, the server's DID, and `wallets`, the DIDs it lists.
To a call that carries the agent's holder proof, it also has `signedRequest`, a grant request the server signed for that agent, and its `authorizationUrl` ends in `#request=` and that request.
A server that lists no wallet answers as before.

| You | Do this |
| --- | --- |
| Compare the answer, or its link, with one you wrote down | Expect the new members, and a fragment on the link. A `consentUrl` with a fragment of its own is left as it is. |
| See the warning `this server signs no grant request` at start | Give the server a did:web or a did:webvh, if you want it to ask. A person is shown the host that asks, and the server's DID names none, so it answers as before. |
| See the warning that a scope `is not one a person can be asked for`, as the tool is wrapped | Nothing, or rename the scope. A person is asked for `resource:action`, each half 1 to 128 of `A-Z`, `a-z`, `0-9`, `_`, `.` and `-`, and no request is signed for another scope, such as one with a wildcard. |

`consentUrl` may now be left out of `wrapWithDelegation`'s config, so `consentUrl` has the type `string | undefined` where your code reads one from that config's type.

### A proof that names a cryptosuite is held to it

A delegation credential or a cheqd status list with an embedded proof may now carry a W3C Data Integrity proof: `type` `DataIntegrityProof`, `cryptosuite` `eddsa-jcs-2022`, and a `proofValue` in base58btc that starts with `z`.
It is checked as that suite says, so the signature covers the proof's own members too, and a stated `expires` ends it.

1.28.0 did not read `cryptosuite`.
It checked every embedded proof as SPEC.md section 6.2 writes one, over the credential alone, whatever suite the proof named.
A credential signed that way that names a suite verified in 1.28.0, and is now refused as `invalid_proof` before its issuer's DID is read.

| The proof's `type` | Its `cryptosuite` | Now |
| --- | --- | --- |
| `Ed25519Signature2020` | none | Checked as before. |
| `DataIntegrityProof` | none | Checked as before. |
| `DataIntegrityProof` | `eddsa-jcs-2022` | Checked as that suite, and refused where it is signed as section 6.2 writes one. |
| `DataIntegrityProof` | any other | Refused. |
| `Ed25519Signature2020` | any | Refused. |

Nothing this library issues names a suite unless you ask for one, and VC-JWTs are read as before, so most apps need nothing.
If you issue with code of your own, leave `cryptosuite` out of a section 6.2 proof, or sign with `createEddsaJcs2022SigningFunction`.
A verifier on 1.28.0 or earlier refuses a credential signed that way, so upgrade your verifiers before your issuers.

### A CA limited by its extended key usages issues no X.509-SVID

`verifyX509Svid` now reads the extended key usage extension of every CA on a path, the trust anchor included, where 1.28.0 read the leaf's alone.
A CA that states the extension states `id-kp-clientAuth` or `anyExtendedKeyUsage` in it, or the path through it is refused as `trust-domain`, and the operator's log gives the cause as "a signing certificate its chain names may not issue for it".
A CA that does not state the extension is not limited, and is read as before.

The CA certificates SPIRE writes itself state no extended key usages, so a trust domain whose SPIRE server signs its own CA needs nothing.
Check a trust domain whose root or intermediates another CA signs, such as an upstream authority or a cloud provider's private CA: `openssl x509 -noout -text -in ca.pem` prints a certificate's extensions, and a CA that states extended key usages has an `X509v3 Extended Key Usage` line among them.
A CA whose line names neither `TLS Web Client Authentication` nor `Any Extended Key Usage` is reissued without the extension, or with client authentication in it.

### verifyCard warns when its attestation verifier is given no requirement

Nothing changes in what `verifyCard` answers.
A verifier is asked only about an attestation a requirement of `requireAttestations` names, as since 1.28.0: see [Attestations are checked against their own credential, and refuse the Card only where required](#attestations-are-checked-against-their-own-credential-and-refuse-the-card-only-where-required).
Given an `attestationVerifier` and no requirement, `verifyCard` now warns once for the process through `logger.warn`, the first time that leaves an attestation of a kind this version defines unchecked.

If you see the warning, state in `requireAttestations` the kinds, parties and issuers you require, or pass no verifier on the calls where you require none.
To have a Card's KYC or KYB credential checked without refusing a Card that carries none, state the requirement with `required: false`.

### The agent deployment credential is specified

[SPEC-WORKLOAD.md](./SPEC-WORKLOAD.md) specifies the agent deployment credential, the rules a relying party verifies one by, and the `_meta` key `org.kya-os/deployment` a request carries one under, so neither is experimental any longer.
`issueAgentDeployment` issues what it did in 1.28.0.
`verifyAgentDeployment` gives the reasons it did, with the codes of the next section, and accepts and refuses as the profile says where 1.28.0 did otherwise, as the sections after it say.

Where more than one Responsible Party shares a trust domain, name the agent's Responsible Party, the root issuer of its delegation chain, in `expect.responsibleParty` or in the `responsibleParty` of a `resolveAgentDeployments` query, as SPEC-WORKLOAD.md §5.2 recommends.
Without it, any issuer accepted for the trust domain is believed about any of its agents, and the result carries no `registration` entries.

### Workload and deployment refusals have codes of their own

A refusal of a workload's identity, by `verifyJwtSvid`, `verifyX509Svid`, `createWorkloadIdentityVerifier` or `readWorkloadProof`, and a refusal of a deployment credential, by `verifyAgentDeployment` or `resolveAgentDeployments`, carries the code SPEC-WORKLOAD.md Appendix A gives it.
1.28.0 gave them delegation codes, which meant other things.
Every reason is unchanged, and so are the codes of delegations and Entity Cards.
Code that branches on `refusalCode`, `code` or `isTransientRefusal` for these verifiers changes as this table says:

| Verifier | Reason | 1.28.0 code | Code now | Transient |
|---|---|---|---|---|
| Workload | `malformed`, `subject`, `leaf`, `lifetime`, `confirmation`, `form`, `request`, `proof-malformed`, and each of them with a `svid-`, `x509-`, `wit-` or `proof-` prefix | `delegation_malformed` | `workload_malformed` | no |
| Workload | `chain`, `x509-chain` | `chain_invalid` | `workload_chain_invalid` | no |
| Workload | `audience`, `svid-audience`, `proof-audience` | `chain_invalid` | `audience_mismatch` | no |
| Workload | `expired`, and each with a prefix, `wit-expired` and `proof-expired` among them | `delegation_expired` | `workload_expired` | no |
| Workload | `not-yet-valid`, and each with a prefix | `delegation_not_yet_valid` | `workload_not_yet_valid` | no |
| Workload | `proof-identity-token`, `proof-transaction-token`, `proof-other-tokens`, `proof-method` | `holder_binding_failed` | `workload_proof_unbound` | no |
| Workload | `proof-replayed` | `holder_binding_failed` | `workload_replayed` | no |
| Workload | `unavailable`, and each with a prefix, where the trust bundle could not be read | `did_unavailable` | `bundle_unavailable` | yes |
| Deployment | `malformed` | `delegation_malformed` | `deployment_malformed` | no |
| Deployment | `responsible-party`, `deployment-issuer` | `untrusted_root` | `untrusted_issuer` | no |
| Deployment | `expired` | `delegation_expired` | `deployment_expired` | no |
| Deployment | `not-yet-valid` | `delegation_not_yet_valid` | `deployment_not_yet_valid` | no |
| Deployment | `agent`, `workload` | `holder_binding_failed` | `deployment_mismatch` | no |

Every other workload and deployment code, `invalid_proof`, `key_not_authorized`, `configuration_error`, `host_refused`, `did_unavailable` for a deployment issuer's DID document, `deadline_exceeded` and `runtime_error`, is unchanged.
A caller that treats every transient code alike through `isTransientRefusal` needs no change for `bundle_unavailable`.

### A deployment credential is held to the profile's rules

Where `verifyAgentDeployment`, and `resolveAgentDeployments` with it, accepted or refused otherwise than SPEC-WORKLOAD.md §6 says, it now follows §6.
Credentials `issueAgentDeployment` issues are unaffected by each change below unless it says otherwise.

- A `validFrom` finer than a millisecond is read as the millisecond after it, where 1.28.0 read the millisecond before it, so a credential is no longer accepted in the fraction of a millisecond before its start (§6.1 rule 4).
- A proof's `expires` is read: a credential is refused as `expired` (`deployment_expired`) once it passes, though its `validUntil` has not, and the result's `validUntil` is the earlier of the two.
  A `proof.expires` that is not a date is refused as `malformed` (`deployment_malformed`).
  1.28.0 did not read it, though the signature covers it (§6.1 rules 1 and 4).
  `issueAgentDeployment` writes none.
- A proof that states no `@context` is checked with none, as the cryptosuite reads it, where 1.28.0 also took the shape 1.22.0 to 1.25.0 wrote for a delegation, whose configuration signed the credential's `@context` without stating it.
  Such a proof is now refused as `signature` (`invalid_proof`) (§6.1 rule 3).
  `issueAgentDeployment` has stated `proof.@context` since the credential was added in 1.28.0, so only a credential signed by other code in the older shape is affected; sign it again as the cryptosuite says.
- A proof that does not hold is coded as SPEC-ENTITY-CARD.md Appendix D.6 codes a Card credential's, where 1.28.0 gave `invalid_proof` to every failure that was not a DID document it could not read (§6.1 rule 3).
  A proof made for another purpose, or that names a key of another DID or a key the issuer's DID document does not list under `assertionMethod`, is `key_not_authorized`.
  What the resolver answered that is not a DID document of the issuer, which 1.28.0 refused as `unavailable` (`did_unavailable`) or as `signature` (`invalid_proof`), and a listed key that is no usable Ed25519 key, are `did_invalid`; each is refused as `signature`, and is not transient.
  A DID that resolves to no document, by a resolver that gives no cause, is `unavailable` (`did_unavailable`), which is transient, where 1.28.0 refused it as `signature` (`invalid_proof`).
  The key is read as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads it, as §6.1 rule 3 says: from the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58` its method states, a `publicKeyMultibase` as a Multikey with its Ed25519 header.
  A `publicKeyMultibase` without that header, or a `publicKeyJwk` whose `x` is not the one base64url spelling of its bytes, which 1.28.0 read, is `did_invalid`; publish the key as a Multikey or a JWK.
- Every check that needs no DID document runs before the issuer's DID is resolved: what the proof is, the window, the agent and workload expected, and the Responsible Party the credential names (§6.1 rule 2, §6.2).
  A credential past its window, or naming another agent or workload than expected, is refused as `expired`, `not-yet-valid`, `agent` or `workload` though its issuer's DID document could not be read, where 1.28.0 refused it as `unavailable` (`did_unavailable` or `deadline_exceeded`), and nothing is fetched for it.
  A lookup in `accepted` or `deploymentIssuers` that failed, and a clock that gave no time, are reported only where every check that can refuse the credential for what it is has held, where 1.28.0 reported them first, as `unavailable` or `clock` (`runtime_error`).
  So a code that is transient is given only where no rule whose code is not transient was found broken.
  `accepted` is read for the Responsible Party a deployment issuer names before the deployment issuer's DID is resolved, where 1.28.0 read it after.

### Conformance suite 1.18.0

The suite adds 122 vectors of the workload identity profile, SPEC-WORKLOAD.md, for 667 vectors: 51 in `agent-deployment.json` and 71 in `workload-identity.json`.
Each file is a category of its own, `agent-deployment` and `workload-identity`, with an adapter method of its own, `verifyAgentDeployment` and `verifyWorkloadIdentity`.
Both methods are optional, so an adapter written for suite 1.17.0 still type-checks against `conformance/types.ts`, and the runner reports the vectors of a category your adapter has no method for as skipped, neither passed nor failed, and `formatReport` counts them under `Skipped`.
`ConformanceReport` gains `skipped`, the count of those vectors, a result's `actual` may be `skipped`, and `failed` counts no skipped vector.
To claim the profile, implement the method of each role your implementation plays: `verifyAgentDeployment` for a deployment verifier, `verifyWorkloadIdentity` for a workload verifier.
Each returns `{ outcome: "fail", code, transient }` on a refusal, with the code of SPEC-WORKLOAD.md Appendix A, and `{ outcome: "pass", deployment }` or `{ outcome: "pass", identity }`, plain JSON of what the verified credential states, on acceptance.
The runner hands `verifyAgentDeployment` a `resolveDid` in place of `didDocuments`, as it does for `verifyEntityCard`, and counts each call.
A `workload-identity` input may carry `earlier`, presentations to verify first with the same verifier and replay record, so that one vector can present a WPT twice.
Where a vector's input breaks more than one rule, its `expectedReport` gives the codes as a list, in code-point order, and the runner passes any of them.
If your own code reads `expectedReport` or `referenceReport`, either may now be a `WorkloadExpectation` as well as an `EntityCardExpectation`.
CONFORMANCE.md, "Workload Identity Profile Conformance", has the input of each vector, what each negative breaks, and the X.509 path validation the suite leaves to x509-limbo.

## From 1.27.0

### Do I need to do anything?

Most apps need nothing: code written for 1.27.0 compiles against this version unchanged, except where a case below says otherwise, and a 1.27.0 client still works against it.
Check these, where they apply to you:

- You verify Card request proofs for a call with no params, such as `tools/list`: [A Card request proof covers a call with no params by its method](#a-card-request-proof-covers-a-call-with-no-params-by-its-method).
- You write a session-profile client, or call a wrapped handler yourself rather than through `toMcpToolCallback`: [A call carries its KYA-OS data in params._meta](#a-call-carries-its-kya-os-data-in-params_meta).
- You read the handshake response, or send `clientProtocolVersion`: [The handshake states its protocol version](#the-handshake-states-its-protocol-version).
- You keep response proofs as evidence of your calls, or run an Entity Card server: [A response proof can name the call it answers](#a-response-proof-can-name-the-call-it-answers).
- You read `ProofMeta.sessionId`, or call `ProofGenerator.generateProof` with a session of your own: [ProofMeta.sessionId is optional](#proofmetasessionid-is-optional).
- You issue KYC or KYB credentials, verify Card attestations, gate anything on a Card's attestations, or show them: [Attestations are checked against their own credential, and refuse the Card only where required](#attestations-are-checked-against-their-own-credential-and-refuse-the-card-only-where-required).
- You load the Card or detached proof schema by its `$id`, implement the conformance adapter, mount a did:webvh Card, run several processes that resolve did:webvh DIDs, or resolve did:webvh on Node 20: [A Card DID may be a did:webvh](#a-card-did-may-be-a-didwebvh).
- You check a delegation's status with `StatusList2021Manager.checkStatus` or `CheqdStatusListResolver`, and act on why it refuses: [A status entry no list could answer is refused before any list is read](#a-status-entry-no-list-could-answer-is-refused-before-any-list-is-read).
- You gate tools on a delegation and match the words the gate throws or warns when no setting names whose roots it takes, accept grants people make in a wallet you trust, keep a list of the grants you deny, or keep grants in a `GrantStore` of your own: [Roots admitted by a wallet's entry note, and the operator's list](#roots-admitted-by-a-wallets-entry-note-and-the-operators-list).
- You run the conformance suite against an adapter of your own: [Conformance suite 1.17.0](#conformance-suite-1170).

### A Card request proof covers a call with no params by its method

A Card request proof rides `params._meta`, so the call a verifier holds always has `params`, and once `_meta` is removed they are an empty object.
The verifier hashed `{ method, params: {} }` while a minter that followed SPEC-ENTITY-CARD §8.3 hashed `{ method }`, and the proof was refused as `request_hash_mismatch`.

The covered request is now read from the call alone: `params` that are absent, `null`, or empty once `_meta` is removed are left out.
`verifyCardProof` and `requireProof` apply it, and for the 1.x line also accept a proof over `{ method, params: {} }`.
A host can hand `requireProof` the call as it arrived, `_meta` and all, and a proof for a call with no params passes however its host hands it over.

What a client signs is unchanged: `computeRequestHash` and `buildCardProof` sign a call given `params: {}` as `{ method, params: {} }`, as 1.26.0 did, so servers on 1.26.0 and earlier keep accepting it.
2.0.0 signs the covered request alone.

### A call carries its KYA-OS data in params._meta

A session-profile call carries its session, its delegation, its holder-of-key proof and its approval grants in `params._meta`, under the keys SPEC.md §14 lists, and none of them in the tool's arguments:

| Datum | `params._meta` key | Export | 1.x argument, still read |
| --- | --- | --- | --- |
| Session | `org.kya-os/session` | `KYA_OS_SESSION_META_KEY` | none |
| Delegation credential | `org.kya-os/delegation-credential` | `KYA_OS_DELEGATION_META_KEY` | `_kyaos_delegation` |
| Holder-of-key proof | `org.kya-os/holder-proof` | `KYA_OS_HOLDER_PROOF_META_KEY` | `_kyaos_proof` |
| Approval grants | `org.kya-os/approvals` | `KYA_OS_APPROVALS_META_KEY` | `_kyaos_approvals` |

A server still reads the arguments, and reads `params._meta` when a call carries a datum both ways.
`McpServer.registerTool` strips arguments its schema does not name, so a delegation in `params._meta` reaches a gated tool registered with a schema, where `_kyaos_delegation` did not.

#### A client

Put the session id of the handshake response in `params._meta["org.kya-os/session"]`.
The session a call names is a claim, so a call is proved under it only where a call that names none would be: under the server's only live session, when that is the one it opened last.
A server that has more than one live session serves a call that names one, and does not prove it, as it serves one that names none.
Move the delegation, holder proof and approvals from the arguments to their keys.
Make the holder proof with `generateRequestProof` from the arguments the call sends, and pass the credential as `delegation`, since the arguments no longer hold it.

#### A server

`toMcpToolCallback` reads the call's `params._meta` from the SDK's request context, `extra._meta` or, from SDK 2, `ctx.mcpReq._meta`, and hands it to the wrapped handler as the call context's `requestMeta`.
A host that calls a wrapped handler itself passes `{ requestMeta: params._meta }` as the third argument.

The session a call names is the caller's claim, and every proof carries session ids, so anyone who has seen one can name it.
The wrappers, and the `withKyaOs` transport, prove a result under it only when it is the session a call that names none is proved under, which the server's own record of its latest handshake chooses.
Otherwise the result is proved as that of a call that names no session, never under another session, and the session's idle time is not renewed.
A grant is bound to, and resolved from, only a session the host threads as the second argument, as before.

The `_kyaos` tool `withKyaOs` registers is the handshake tool SPEC.md §14 now names, with `action: "handshake"`.
`_kyaos_handshake` is deprecated, as `DEPRECATIONS.md` lists.

### The handshake states its protocol version

The handshake response now states `protocolVersion: "1.0"`, the version the server speaks, in an acceptance and in a refusal, and `sessionTtl`, the session's idle timeout in seconds.
It validates under `schemas/handshake-response.json`, which now takes `success` and `serverKid`.
The `identity` action states `protocolVersion: "1.0"`, where it stated `"1.0.0"`.

A handshake whose `clientProtocolVersion` is of another major version, such as `"2.0"`, is refused with `protocol_version_unsupported` before its nonce is spent.
A version of this major is served, in the form `"1.0"` or the `"1.0.0"` form 1.x clients were told to send.
A value that is not a version is read, for the 1.x line, as no version, as before; 2.0.0 refuses it.
The `_kyaos` tool declares `clientProtocolVersion`, so the MCP SDK no longer strips it.

### A response proof can name the call it answers

`requestHash` covers the tool and its business arguments (SPEC.md §7.3), and nothing that tells two sendings of a call apart.
Two calls of one tool with the same arguments therefore have one request hash, and a response proof for one of them verifies as the proof for the other.
A request proof does tell them apart, since its nonce and time are its own.
A response proof now names the request proof its call carried, as `requestProofDigest` (SPEC.md §7.8), and then answers that call alone.

A verifier that predates the claim rejects a proof that carries it, so the server signs it only when you ask:

```ts
await withKyaOs(server, { crypto: new NodeCryptoProvider(), bindResponseProofs: true });
```

With `bindResponseProofs: true` every response proof about a call signs the request proof the call carried, and the delegation it presented, as `delegationRef` and `delegationChainDigest`: on an allowed call, a `needs_authorization` challenge, a denial and a step-up alike.
On an allowed call it names a request proof only when the server verified it as the call's own, which takes `delegation.holderBinding: 'enforce'` or `'warn'`, or a grant resolved by its holder.
On a refusal it names what the call carried, as evidence.
The option is `false` by default for the 1.x line and becomes `true` at 2.0.0, as `DEPRECATIONS.md` lists.
Turn it on once the clients that verify your proofs run this release.

#### A client

Pass the request proof you sent with the call to `verifyProof`, and a response proof for any other call is refused with `REQUEST_PROOF_BINDING_MISMATCH`:

```ts
const result = await verifier.verifyProof(proof, serverKey, { request, response, requestProof: sentProof });
```

`requestProofDigest(proof, hash)` computes the digest of a request proof of either form, the session form `{ jws, meta }` or an Entity Card `org.kya-os/proof.v1`.
A proof that names no request proof, as one from a server without `bindResponseProofs`, is refused when you pass `requestProof`, so pass it only to a server that signs the claim.

#### An Entity Card server

The Card form has no session, and a response proof named one, so a Card server had no response proof to sign.
`createResponseProofSigner` from `@kya-os/mcp/card` signs one, beside `requireProof`, which checks the request proof on the way in.
A pass of `requireProof` now carries the request proof it verified, as `requestProof`, and a response proof for an allowed call takes that pass:

```ts
const signer = createResponseProofSigner({ identity, bindResponseProofs: true });
const verified = await guard(request, request.params._meta);
if (!verified.ok) return refuse(verified.error);
const result = await runTool(request);
const proof = await signer.sign({ request, verified, response: { data: result.content } });
result._meta = { ...result._meta, 'org.kya-os/response-proof': proof };
```

The response proof names the request proof and no session.
On an allowed call it names only the request proof in the pass, and a raw `requestProof` is a `TypeError`: one read from the call and not verified may be another caller's, and that caller would take the response proof as its own.
A refusal, with its `outcome`, takes the request proof the call carried as `requestProof` instead, as evidence.
Code that builds a pass of `ProofGateResult` itself, as a stand-in for the guard, adds `requestProof`.
Without `bindResponseProofs` it needs the call's `sessionId`, and names that instead.
Pass `outcome` and `reason` for a refusal, and the `delegationChain` the call presented, which the response proof signs by digest.

### ProofMeta.sessionId is optional

A proof names its session, the request proof it answers, or both (SPEC.md §7.2), so `ProofMeta.sessionId` is now `string | undefined`.
Every proof the session middleware makes still names its session.
Code that reads `meta.sessionId` as a string handles `undefined`, which a response proof from an Entity Card server gives.
`ProofGenerator.generateProof` takes a `ProofSession`: a `SessionContext`, as before, or the audience alone with an optional session id. It throws a `TypeError` for a proof that would name neither a session nor a request proof.
`validateDetachedProof` and the verifier accept a proof with no `sessionId` that carries a `requestProofDigest`, and refuse one that carries neither.
`schemas/detached-proof.json` moves to `https://schema.kya-os.org/v1/protocol/proof/detached/v1.3.0` to say so; v1.2.0 is unchanged.

### Attestations are checked against their own credential, and refuse the Card only where required

A Card's `attestations` admitted two kinds, `IdentityVerification` and `CapabilityAttestation`, and the schema refused any other, so a Card carrying a kind that a later version or a profile adds was refused whole.
An attestation's `subject` and `issuer` were labels the Card stated: `verifyCard` handed the `attestationVerifier` the label `subject` as the party to check the credential against, so a genuine credential about any party passed when the Card labelled that party its subject, the unverified `principal` included.
And an attestation that did not verify refused the whole Card.

SPEC-ENTITY-CARD §4.1.2 now has an attestation checked against what its credential states, and it refuses the Card only where the relying party requires its kind:

- An attestation is `{ type, vc }`, and `type` is one of the types the credential states for itself.
  This version defines `KYCCredential`, about a person, with `verificationLevel` one of `IAL1`, `IAL2` and `IAL3`, and `KYBCredential`, about an organisation.
  A credential lists one of them, not both, and lists `https://kya-os.org/ns/attestation/v1` in its `@context` right after a base context; that context defines each kind and member as a full IRI, and the library exports it as `ATTESTATION_CONTEXT_DOCUMENT`.
- A credential a Card carries, an attestation's or a capability's, is a Verifiable Credential of one data model: its `type` lists `VerifiableCredential`, its `@context` lists the model's base context first, it states its window with that model's members, `validFrom` and `validUntil` in VC Data Model 2.0, `issuanceDate`, which 1.1 requires, and `expirationDate` in 1.1, and as a JWT it is a 1.1 credential in a VC-JWT's `vc` claim or a 2.0 credential as the payload.
  Any other is `attestation_malformed`.
- The issuer and the subject are read from the credential.
  The subject must be the Entity, or the Card's `responsibleParty` once the accountability check has verified it and while the Card is not revoked, and is never the `principal`.
  When neither check decided whether the Card binds the party, a credential about it takes the first of their codes, the accountability check's then the revocation check's, that is not transient, such as `configuration_error`, else the accountability check's.
  A `KYCCredential` about the Entity counts only where the Card's `entityType` is `human`, and a `KYBCredential` about the Entity only where it is not.
- `verifyCard` checks an attestation only where one of your requirements asks for it.
  One of a kind no requirement names, or about a party of the Card no requirement of its kind names, is reported `{ type, verified: false, checked: false }`, with no code and nothing resolved for it; one about a party is reported with the `issuer`, `subject` and `expiresAt` its credential states.
- The issuers trusted for KYC and KYB are the ones your requirements of the kind name for the party the credential is about, and no others: an issuer you name for the responsible party's KYC verifies no KYC about the Entity, and `trustedIssuers` is for capability credentials only.
- `verifyCard` reads each credential it checks, holds it to its label, its kind, its context, the Card and the issuers your requirements of its kind name for its subject, and only then asks the `attestationVerifier`, with the credential's own subject as `subjectDid` and those issuers as `trustedIssuers`.
  The `attestationVerifier` reads the validity window at its own clock.
- No attestation changes the level, and none changes `ok` unless a requirement of `requireAttestations` needs it.
  Each is reported with whether it verified and, when it did not, the code of why.
- An attestation of a kind the verifier does not recognise is not checked, and is reported as `{ type, verified: false, recognized: false, checked: false }`.

The library now ships the verifiers to pass: `createAttestationVerifier` checks a KYC or KYB credential, and `createCapabilityVerifier` each capability's `CapabilityAttestationCredential`, each from a trusted issuer, under a key its DID document lists for `assertionMethod`, and against its status list when it states one.
Each trusts an issuer only as the credential spells it in normal form, a `did:web` host, or a `did:webvh` DID's after its SCID, in lower case and each segment with every character but ASCII letters, digits, `.`, `-` and `_` percent-encoded in upper-case hex, so a Card cannot make it resolve one trusted issuer once per spelling.
Credentials checked at once share one resolution of an issuer, and copies of one credential on one Card, the same JSON member order aside, are checked once: `verifyCard` asks your `attestationVerifier` once about each attestation however many times the Card carries it, and reports each copy with that answer.
`signCardCredential` signs such a credential as its issuer.

The Card schema moves to `identity/card/v1.3.0`, the version [A Card DID may be a did:webvh](#a-card-did-may-be-a-didwebvh) names too: one version carries both changes.
It admits any non-empty `type`, and keeps an attestation's `subject` and `issuer`, deprecated and not read, so every Card valid under `identity/card/v1.2.0` is valid under it.

| | Before | Now |
| --- | --- | --- |
| An attestation of a known kind that does not verify | `ok: false` | `ok` unchanged unless its kind is required; the entry is `verified: false`, with `code`, `transient` and `reason` |
| A KYC or KYB credential you require | Read from `ok`, which passed a Card with none | `requireAttestations`, naming the kind, whose credential (`subject`), the issuers you trust for it (`issuers`) and, for KYC, `minLevel`; the Card is `ok` only when one met each, and `requiredAttestations` says why not |
| The issuers trusted for KYC and KYB | `trustedIssuers`, default `did:web:example.com` | The `issuers` of your requirements of the kind about the credential's subject; `trustedIssuers` is for capability credentials only |
| An attestation of a kind no requirement names, or about a party no requirement of its kind names | Passed to the `attestationVerifier` | Not checked: `checked: false`, no code, and the `attestationVerifier` is not asked |
| An attestation of another kind | Refused by the schema | Parses; reported `recognized: false` and `checked: false`, and not passed to the `attestationVerifier` |
| An `IdentityVerification` or `CapabilityAttestation` attestation | One of the two kinds | A kind this version does not recognise, so it counts for nothing |
| An attestation's `subject` and `issuer` | Labels; `subject` was the verifier's `ctx.subjectDid`, the Card's `id` when absent | Deprecated and not read; `ctx.subjectDid` is the subject the credential states, already held to the Card |
| A credential about the `principal`, or about a party the Card is not bound to | Verified when the `attestationVerifier` said so | `attestation_subject_mismatch`, and the `attestationVerifier` is not asked |
| An expired credential, or one not yet valid | As the `attestationVerifier` decided | Still the `attestationVerifier`'s to decide, at its own clock; `createAttestationVerifier` refuses it as `attestation_expired` or `attestation_not_yet_valid` |
| What the `attestationVerifier` answers | `boolean` | An `AttestationVerdict`, `{ verified, code?, reason? }`; a `boolean`, or any other answer, is `configuration_error` |
| An `attestationVerifier` that throws | `verifyCard` rejects | That entry is `verified: false`, with `runtime_error` or the code the thrown refusal carries |
| An entry of `VerifyCardResult.attestations` | `{ type, subject?, verified }` | `CardAttestationResult`: `{ type, verified, checked?, recognized?, issuer?, subject?, expiresAt?, claims?, code?, transient?, reason? }` |
| `Attestation['type']` | `'IdentityVerification' \| 'CapabilityAttestation'` | `string`; `KNOWN_ATTESTATION_TYPES` and `isKnownAttestationType` name the kinds this version defines |

The new refusal codes are `attestation_malformed`, `attestation_subject_mismatch`, `attestation_expired`, `attestation_not_yet_valid`, `attestation_revoked`, `attestation_suspended`, `untrusted_issuer` and `attestation_required`; none is transient.
`RefusalCode` gains them, so a `Record<RefusalCode, string>` or an exhaustive `switch` over `RefusalCode` no longer compiles until it names them.
`Attestation['type']` is now a `string`, so code that assigns it to the old union `'IdentityVerification' | 'CapabilityAttestation'` no longer compiles, nor does an exhaustive `switch` over the two old kinds whose `default` assigns the kind to `never` (`const exhaustive: never = a.type`), nor a function with a declared return type, or any function under `noImplicitReturns`, that returns from a `switch` over the two old kinds with no `default`.
Without either, such a function still compiles and returns `undefined` for an attestation of a new kind, as does a `switch` that does not return from each case, which matches none of them, so search for the two old names as well.
Neither old kind counts for anything now, so remove that code, or give the `switch` a `default` that handles a kind it does not name, in place of one that asserts there is none.
For the same reason `AttestationSchema.shape.type` is a `ZodString`, with no `options`; read the kinds this version defines from `KNOWN_ATTESTATION_TYPES`.

What to do, where it applies to you:

- **You issue KYC or KYB credentials.**
  Issue a `KYCCredential` whose `credentialSubject` is `{ id, verificationLevel, provider? }`, stating the identity assurance level the check met, or a `KYBCredential` whose `credentialSubject` is `{ id, provider? }`.
  Make `id` the Entity's DID or its responsible party's, never the principal's, and put it on the Card as `{ type: 'KYCCredential', vc }` or `{ type: 'KYBCredential', vc }`, without `subject` or `issuer`.
  List `https://www.w3.org/ns/credentials/v2` first and `https://kya-os.org/ns/attestation/v1` second in its `@context`, list `VerifiableCredential` and one kind in its `type`, state its window as `validFrom` and `validUntil`, and spell your DID as its `issuer` in normal form, a `did:web` host in lower case.
  A VC Data Model 1.1 credential lists `https://www.w3.org/2018/credentials/v1` first instead, states `issuanceDate` and `expirationDate`, and as a JWT goes in a VC-JWT's `vc` claim; a 2.0 credential as a JWT is the payload itself, and states its `issuer`, which VC Data Model 2.0 requires, so a JWT's `iss` alone, which names the issuer of a 1.1 VC-JWT, does not name it (`attestation_malformed`).
  Write each date with its offset from UTC, a 1.1 date too, although 1.1 lets a date leave it out: one without it is `attestation_malformed`.
  A 1.1 credential as an object should also list after the attestation context `https://www.w3.org/ns/credentials/status/v1` when it states a `BitstringStatusListEntry`, then `https://w3id.org/security/data-integrity/v2`, and `signCardCredential` adds each to one that does not.
  State a proof's `created`, when you state one, as an RFC 3339 date-time with its offset from UTC and its `T` and `Z` in upper case, the `dateTimeStamp` VC Data Integrity requires: any other is refused as `invalid_proof` before your DID is resolved, and `signCardCredential` refuses to sign with one.
  Make the proof's `verificationMethod` your DID, as the credential's `issuer` spells it, then `#` and the key's fragment, with no path or query, and state no `previousProof`: a member of a proof chain is not one proof, and either is refused before your DID is resolved.
  You may carry your `eddsa-jcs-2022` proof in a proof set, a `proof` that is an array of objects, beside a proof of another suite, such as a post-quantum one: a verifier reads each `eddsa-jcs-2022` proof of the set and no other, needs at least one, and refuses the credential when any proof it reads fails, so a proof you add of a suite this version does not define is neither read nor refused.
  Sign the `@context` you state: a credential whose proof states an `@context` other than the credential's own, such as one with a context appended after it was signed, is refused as `attestation_malformed`, and `signCardCredential` signs the whole `@context`.
  Sign a JWT with the `alg` `EdDSA`, or `Ed25519`, the name RFC 9864 registers for the same signature, give it no `kid`, or one written as a `verificationMethod` is or as `#` and the key's fragment alone, and state neither `crit` nor `b64` in its header, which RFC 7797 forbids a JWT; any other is refused before your DID is resolved.
  Serve each status list as a credential as an object with its `eddsa-jcs-2022` proof embedded, as SPEC.md §6.6 reads one: a verifier refuses a list served as a compact JWT as `status_signer_untrusted`.
  State the key you sign credentials and lists under in the first of `publicKeyJwk`, `publicKeyMultibase` and `publicKeyBase58`, in that order, its verification method states, a `publicKeyMultibase` as a Multikey, with its header `0xed 0x01`, and a `publicKeyJwk`'s `x` as RFC 7515 §2 writes base64url, with no padding, no white space and no set bits past its last byte: a verifier reads the key from that member alone, whatever the others state, reads no other member of a JWK, such as `key_ops`, and refuses a key that member does not give as `did_invalid`.
  Serve your DID document as a document of your DID, as W3C Controlled Identifiers v1.0 §2.2 writes one: its `id` your DID, and each of its `verificationMethod` a map whose `id`, `type` and `controller` are non-empty strings, in a list; a verifier refuses any other as `did_invalid`, whichever method your proof names and whichever resolver read it, where a malformed method your proof did not name was let through.
  Make the method you sign under one whose `controller` is your DID, listed once by its `id`, under `verificationMethod` or embedded under `assertionMethod`: a verifier finds no key in a method of another controller, in an `id` two methods have, or in a method embedded under another relationship alone, and refuses the credential as `key_not_authorized`.
  Leave out a member you do not state rather than writing it as `null`: a `credentialStatus`, or a JWT's `exp` or `nbf`, of `null` is `attestation_malformed`, and a `proof` of `null` is `invalid_proof`.
  Name each member of a JWT's header and payload once: of the members that share a name a verifier reads the lexically last, as SPEC.md §7.8 reads a VC-JWT's.
  Write each `statusListCredential` as a `URI` as RFC 3986 §3 writes one, with nothing before or after it: one with white space, a character outside ASCII or a `%` that opens no two hexadecimal digits is `attestation_malformed`.
  Give each status entry a `type`, and a `BitstringStatusListEntry` its `statusPurpose`; a verifier reads only a `BitstringStatusListEntry` of the purpose `revocation` or `suspension`, and refuses a credential with another entry as `configuration_error`, which it cannot show holds.
  A verifier on an earlier release refuses a Card that carries either kind, since its schema admits only the two old ones, so carry them only for verifiers that have upgraded.
- **You issue capability credentials.**
  List `https://kya-os.org/ns/capability/v1` second in a `CapabilityAttestationCredential`'s `@context`, right after its base context, as SPEC-ENTITY-CARD §9.2 now requires; `createCapabilityVerifier` refuses one that does not, and `CAPABILITY_CONTEXT_DOCUMENT` is that context's document.
  Its other rules are those of a KYC or KYB credential above: `VerifiableCredential` in its `type`, the window members of its data model, and your DID as its `issuer` in normal form.
- **You verify Cards.**
  Pass `attestationVerifier: createAttestationVerifier({ didResolver, statusListChecker })` and `capabilityVerifier: createCapabilityVerifier({ didResolver, statusListChecker })`, with the issuers you trust for capability credentials as `trustedIssuers`.
  A credential that states a status needs the `statusListChecker`, and is reported `configuration_error` without one.
  Build it with `verifyStatusList`, which reads each list only from its keeper: both factories throw a `TypeError` for a `createRevocationChecker` without it, as `statusListChecker` or `suspensionChecker`, since that checker reads whatever list the entry's URL serves, and a list nobody signed would show a revoked credential as clear.
  They also throw a `TypeError` for a `createRevocationChecker` built with a `statusPurpose` other than the one it is asked about, `revocation` for `statusListChecker` and `suspension` for `suspensionChecker`, since it would refuse every entry it reads as malformed.
  A checker you write yourself is taken as it is, and must hold each list to its keeper (SPEC.md §6.6) itself.
  A checker built with `verifyStatusList` refuses a list served as a compact JWT, which it cannot verify, as `status_signer_untrusted`, where it gave `status_unavailable`, for a credential's list and for the Card's own; asking again does not change it.
  Give such a checker a `fetch` that answers `text()`, as `createSafeFetch` does: through one that answers only `json()`, a list that is not JSON, a compact JWT among them, cannot be told from a JWT, and is `configuration_error`, where it was `status_unavailable`.
  A checker built with `verifyStatusList: createStatusListProofVerifier(...)` reads the key a list is signed under as a credential's is read, for a credential's list, the Card's own and a delegation hop's: a list whose proof names a key its signer lists that is not a usable Ed25519 key is `did_invalid`, as that code's documentation says, where the checker gave `status_signer_untrusted`.
  A `publicKeyMultibase` without its Multikey header, which the checker read before, is such a key; the function `createStatusListProofVerifier` returns still resolves `false` for such a list, as it does on every failure.
  A credential JWT whose signature is not 64 bytes, the length of an Ed25519 signature, is `invalid_proof` before its issuer is resolved, where an issuer that could not be reached made it `did_unavailable`.
  An issuer or list signer that is a `did:key` not decoding to an Ed25519 public key, such as a P-256 `did:key`, is `did_invalid` from the DID alone, and your `didResolver` is not asked for it, where a resolver that found it no document and said no why made it the transient `did_unavailable`; a delegation's issuer is held to the same rule.
  A `did:webvh` DID with no location after its SCID, which did:webvh v1.0 does not allow, has no normal form, so `didNormalForm` throws a `URIError` for it, it is never a trusted issuer, and a credential about it is about no party, where it was read as a DID whose location is empty.
  One that states a `suspension` entry, as Bitstring Status List v1.0 lets an issuer pause a credential it may later restore, also needs a `suspensionChecker`, such as `createRevocationChecker` given `statusPurpose: 'suspension'` and the same `verifyStatusList`; a set bit is `attestation_suspended`.
  A `BitstringStatusListEntry` of purpose `refresh` or `message` is not read; an entry of another type is never left unread for its purpose, and is `configuration_error`, below.
  Entries are read in the credential's order, and the first set bit decides, though a list before it could not be read; only when no bit is set does a list that could not be read refuse the credential, with that list's code.
  An entry whose index is at or past the end of its list names no bit, and is `attestation_malformed`, which asking again does not change.
  So is an entry no list could answer, which the checker refuses before it fetches the list: a `statusListIndex` that is not a string of ASCII digits, which may open with zeros, a `statusListCredential` that is not an absolute URL, or an `id` that is the URL of its list.
  An absolute URL is a `URI` as RFC 3986 §3 writes one, with nothing before or after it, whether or not its host can be reached: one with a port past 65535 is read, and its list could not be read (`status_unavailable`).
  A list at an `http` URL your checker's configuration does not bind is `host_refused`, before any request.
  An entry that states no `type`, or a `BitstringStatusListEntry` that states no `statusPurpose`, is `attestation_malformed`, and its issuer is not resolved.
  An entry whose `type` is an array is a `BitstringStatusListEntry` when the array lists that type.
  An entry of another type, such as a `StatusList2021Entry`, or of a purpose Bitstring Status List v1.0 does not define, which it lets an issuer name, is `configuration_error`: the verifier has no checker to read it, and a system that scores Entities does not count it against the Entity.
  A credential as an object is canonicalized as RFC 8785 writes it, so an integer beyond 2^53, which the library's own signed objects refuse, verifies in a credential a Card carries.
  A credential whose arrays and objects nest more than 64 levels deep, the protocol's nesting bound, is `attestation_malformed`; one nested exactly 64 deep is read.
  A credential's `eddsa-jcs-2022` proof that states no `@context` is checked with none, as W3C vc-di-eddsa §3.3.2 checks it, so the 1.x allowance for a proof that signed the document's `@context` without stating it, which delegations and status lists keep, does not reach it (`invalid_proof`).
  A `did:web` subject or issuer is compared with its host's ASCII letters in either case, and no other character folded.
  Each verifier gives the check of one credential, the resolution of its issuer and each read of its status together, its `dependencyTimeoutMs`, 5 seconds by default, and answers within it, so `verifyCard` adds no deadline of its own to a verifier passed to it directly whose deadline is no longer than its own; give `verifyCard` a longer one than a verifier you wrap in a function of your own ([Deadlines](#a-dependency-that-can-take-longer-than-5-seconds-to-answer)).
  Name the issuers you trust for KYC and KYB in your requirements, below; `trustedIssuers` does not reach attestations.
- **You require a verified KYC or KYB credential, or relied on `ok: false` for a Card whose KYC or KYB did not verify.**
  Say so to `verifyCard`, and gate on `ok` and on whether each met requirement speaks for the caller:

  ```ts
  const result = await verifyCard(card, {
    ...deps,
    requireAttestations: [{ type: 'KYCCredential', subject: 'entity', issuers: ['did:web:kyc.example'], minLevel: 'IAL2' }],
  });
  const admitted = result.ok && result.requiredAttestations!.every((requirement) => requirement.required === false || (requirement.met && requirement.forCaller));
  ```

  The Card is then `ok` only when a `KYCCredential` about the Entity, from `did:web:kyc.example`, at `IAL2` or above verified.
  A Card is public, so whoever presents one gets the same `ok`: `forCaller` is `true` only when `result.proof` verified and its `did` is the Card's `id`, so the caller holds the Entity's key, and `admitted` above acts on a met requirement only then; it skips a requirement with `required: false`, which refuses nothing, so a Card that carries such a credential admits whom the same Card without it would.
  For the credential of the Card's responsible party, such as an agent's operator, say `subject: 'responsibleParty'`; to trust one issuer for the Entity and another for its responsible party, state two requirements.
  Otherwise it is refused with the code of one that would have met the requirement had it verified, a transient one first, so a `did_unavailable` says to ask again, or with `attestation_required` when none could; `result.requiredAttestations` has one entry per requirement, saying whether it was met and why not.
  A `KYBCredential` takes no `minLevel`.
  A requirement without an `attestationVerifier`, of a kind this version does not define, with a `subject` other than `entity` or `responsibleParty`, with no `issuers` or one that is not a DID, with a `minLevel` that is not a level, with a `required` that is not a boolean, or with a member other than `type`, `subject`, `issuers`, `minLevel` and `required` makes `verifyCard` reject with a `TypeError`.
  To check a KYC or KYB credential where a Card carries one, without refusing a Card that carries none, add `required: false` to the requirement: it is checked and reported in `requiredAttestations` as any other, and leaves `ok` as it is.
  Without a requirement of its kind, no KYC or KYB credential is checked.
  To compare two DIDs as `verifyCard` does, use `didNormalForm` and `sameDid` from `@kya-os/mcp/card`; the package root's `normalizeDid` only trims whitespace.
- **You wrote an `attestationVerifier`.**
  It is now asked only about a credential that a requirement of `requireAttestations` asks for: without one, `verifyCard` never calls it, and reports every attestation `checked: false`.
  To have it check a Card's KYC or KYB credential without refusing a Card that carries none, state a requirement with `required: false`.
  It is asked only about a credential `verifyCard` has read, held to the Card and found from an issuer that requirement names for its subject, which it receives as `ctx.trustedIssuers`.
  It answers an `AttestationVerdict`, `{ verified, code?, reason? }`, and no longer a boolean: one that answers a boolean no longer compiles, and a boolean answer is refused as `configuration_error`, as is a verdict whose `verified` is `true` and that states a `code`, which contradicts itself.
  A verdict is an object, so a refusal is truthy: a verifier composed as `(await inner(attestation, ctx)) && other` would answer `true` for `inner`'s refusal and pass a forgery, which is why a boolean is never read.
  Read `verdict.verified === true`, and never test a verdict itself: `async (a, ctx) => { const verdict = await inner(a, ctx); return verdict.verified ? await sanctionsCheck(ctx.subjectDid) : verdict; }`, where `sanctionsCheck` answers a verdict too.
  Since `verifyCard` asks it only under a requirement, which is new in this release, a verifier that answers a boolean is never asked until you state one.
  It reads the validity window at its own clock.
  Answer `{ verified: false, code, reason }` to say why one did not verify.
  If it throws, `verifyCard` no longer rejects: that one entry is reported unverified, with `runtime_error` or the code the thrown refusal carries.
- **You call a function typed `AttestationVerifier` yourself.**
  Its answer is an `AttestationVerdict`, an object, so code that keeps it as a `boolean`, as `const ok: boolean = await verify(attestation, ctx)`, no longer compiles.
  Code that tests the answer itself, as `if (await verify(attestation, ctx))` or `(await verify(attestation, ctx)) ? accept() : refuse()`, still compiles, and now always takes the first branch, a refusal included.
  Read `(await verify(attestation, ctx)).verified === true` instead.
- **You show a Card's attestations.**
  State a requirement, with `required: false` where the Card need not carry the credential, for each kind and party you show: an attestation no requirement asks for is not checked, so it is never `verified: true`.
  Show as verified only an entry whose `verified` is `true`, and never one with `recognized: false`.
  An entry with `checked: false` was not checked, so count it neither for nor against the Entity.
  Count no transient code, nor `configuration_error` or `host_refused`, against the Entity: each says the verifier could not decide, the last by its own policy on a host.

### A status entry no list could answer is refused before any list is read

`StatusList2021Manager.checkStatus` and `CheqdStatusListResolver.checkStatus` now hold a delegation's status entry to SPEC.md §6.6 before they read any list, as the Card's checkers do.
An entry whose `statusListCredential` is not an absolute URL, a `URI` as RFC 3986 §3 writes one with nothing before or after it, or whose `id` is the URL of its list, which each read like any other before, throws a `RefusalError` with the code `delegation_malformed`.
An index that is not a string of ASCII digits, a `statusListCredential` that is not a string, and a `statusSize` other than 1 throw as before, with the same messages.

### A Card DID may be a did:webvh

| If you | Do this |
| --- | --- |
| Load `schemas/kya-os-card.schema.json` and look it up or `$ref` it by `$id` | Name `https://schema.kya-os.org/v1/protocol/identity/card/v1.3.0`. |
| Load `schemas/detached-proof.json` and look it up or `$ref` it by `$id` | Name `https://schema.kya-os.org/v1/protocol/proof/detached/v1.4.0`. |
| Implement `ConformanceAdapter` for your own verifier | Add `resolveDidWebvh`, which suite 1.16.0 requires of every adapter, an existing one too: see CONFORMANCE.md. |
| Mount a did:webvh Card with `withKyaOsCard(card, { byRef: true })` | Pass `serviceEndpoint`, the Card URL your log's `KyaOsEntityCard` service names. |
| Resolve did:webvh DIDs in more than one process, or in one that restarts | Pass `didWebvh.versionsSeen`, a `WebvhVersionStore` over storage the processes share: `createWebvhVersionStore` makes one from a read and a compare-and-set of that storage, and `evaluateWebvhVersionStoreContract` checks it. |
| Resolve did:webvh DIDs that callers you have not met can name, in a `kid` or a Card `id` | Lower `didWebvh.maxLogEntries` and `didWebvh.maxSignatureChecks` to what the logs you expect need: each such DID's log is read and checked before the signature it names a key for. |
| Write a `WebvhVersionStore` that bounds the DIDs it keeps | Never forget a DID `admit` is told is `pinned`, and keep deactivated DIDs apart, where other DIDs cannot push them out. |
| Resolve did:webvh DIDs in the gate with your own `delegation.didResolver` | Give it `methods: ['webvh']`, which a `DidWebvhResolver` has, or configure it as `delegation.didResolvers.webvh`, not both: the gate asks an undeclared one for no did:webvh DID, and warns once that it passed it over. |
| Write a `WebvhVersionStore` over storage that can cancel a query | Stop the work when the `signal` in `admit`'s options, or in `lastSeen`'s new second argument, is aborted. |
| Resolve did:webvh DIDs on Node 20 | Use Node 22.12.0 or later, since Node 20 is past its end of life. On Node 20, npm, pnpm and yarn 1 install the library without `didwebvh-ts`, and every did:webvh DID is refused as unavailable; to resolve did:webvh there anyway, add `didwebvh-ts@3.2.1` to your own dependencies, which yarn 1 installs only with `--ignore-engines`. |

A Card's `id`, `responsibleParty`, `principal`, a proof's `kid`, and the issuer of a delegation credential or of a status list may now be a `did:webvh` DID (did:webvh v1.0), wherever they took a `did:web` (SPEC-ENTITY-CARD.md §5.1).
A did:webvh is resolved from its log, `did.jsonl`, which is verified whole before any entry is used: its SCID, its hash chain, each entry's proof under the update keys then in force, its version times and its witness approvals (§5.5).
A log that fails any check refuses the DID.
A did:web document at the same location is a different DID: it is never read in place of the did:webvh, and `alsoKnownAs` joins nothing.
Cards, chains and status lists that name only did:key and did:web DIDs verify as before.

The DID resolver the library composes, in `withKyaOs`, the delegation verifier and the runtime fetch provider, now resolves did:webvh through `DidWebvhResolver`, a new export.
A resolver of your own composition takes it from `createDidWebvhResolver(fetchProvider, options)`, which reads every log through the provider, under the private-network rule, as `createDidWebResolver` does, and reads no URL but the DID's own log and witness file.
Its options are those of the did:web resolver, plus `requireWitnesses`, which refuses a DID whose entry in force names no witnesses, `versionsSeen`, below, and `maxLogEntries` and `maxSignatureChecks`, the bounds below.
`resolve(did, { signedAt })`, for evidence verified after the fact, resolves the DID to the entry in force when the evidence was signed; without `signedAt` it resolves to the log's last entry.
`signedAt` must be a time you have from outside the evidence's own signature, such as when you recorded it, since whoever holds a rotated-out key can sign any time.

Every did:webvh verifier of the process holds each log to the last version of it that any of them has seen, kept in one store, `sharedWebvhVersionsSeen()`.
It refuses a log that ends before that version, holds another entry at it, or does not end in a deactivation seen, so a deactivated DID never resolves live again.
`RuntimeFetchProvider`, `withKyaOs` (as `delegation.didWebvh`) and `resolveCard` take `didWebvh: { requireWitnesses, versionsSeen, maxLogEntries, maxSignatureChecks }`, and `DidWebvhResolver` takes them as options of its own, to set the policy, name another store and set the bounds.
The store in memory never forgets the roots the verifier's operator pins, keeps 65,536 deactivated DIDs apart from the rest unless `maxDeactivatedDids` sets another bound, and 16,384 other DIDs unless `maxDids` does, forgetting first the DIDs it has seen at version 1 alone; it forgets them all when the process ends.
A verifier that forgets a DID's last version loses rollback protection for it, so a deployment of several processes, or one that restarts, passes a `WebvhVersionStore` of its own, whose `admit` and `lastSeen` read and write storage the processes share, `admit` as one transaction for each DID.
`createWebvhVersionStore(records)` makes one from two calls over that storage: `read`, the record kept for a DID, and `compareAndSet`, which keeps a new record only while the record kept is still the one read.
It holds each log to the record, keeps the log's last version with a compare-and-set even when the record is that version already, and reads again when another verifier changed the record first; a record it cannot read, or a read behind the record, fails the call, so the DID is refused as unavailable.
`evaluateWebvhVersionStoreContract`, from `@kya-os/mcp/delegation/testing`, checks a store under any test framework, or none, and [examples/webvh-version-store](./examples/webvh-version-store/) has stores over Postgres, Redis and Durable Objects that pass it.
`admit(did, log, { pinned })` says whether the DID is a pinned root, which a store that bounds what it keeps never forgets.
A verifier waits for the store no longer than the resolution's deadline, and refuses the DID as unavailable when it has no answer by then.
It makes one call of the store for each DID, and for `admit` each version, however many resolutions wait on it, and aborts the `signal` it passes once none waits any longer.
A log whose checks pass only after the deadline is refused, and its version is still kept, by a call no resolution waits on, whose failure is logged.

A resolution is bounded: a log of more than 1,000 entries, a witness file that asks more than 8,192 witness proof checks, more than 8,192 signature checks in all, or a resolution still running at `dependencyTimeoutMs` refuses the DID.
A did:webvh DID costs nothing to mint, and the resolution comes before the signature it names a key for is checked, so whoever can send the verifier a DID can ask it for that work.
On Cloudflare Workers the clock advances only at I/O, not while code runs, so there `dependencyTimeoutMs` bounds the reads and the waits and not the CPU the checks spend; the entry and signature bounds are what bound that.
`maxLogEntries` and `maxSignatureChecks` set the first and third bounds, 1,000 and 8,192 by default; lower them where the logs you expect are short, and a witness file is then held to no more witness proof checks than `maxSignatureChecks` either.
Of each witness, the resolver keeps the first proof that verifies, the latest version first, and counts each proof it checks against the signature bound.
The process checks at most 8 logs at once, all its resolvers and `resolveCard` together, and holds none of those slots while a file is read; up to 256 more resolutions wait, each within its deadline, and one beyond them, or whose deadline passes while it waits, is refused as unavailable, which is never remembered, so the DID resolves once the flood has passed.
The resolver keeps a log it verified for `cacheTtl`, while its last version is still the last seen, and answers `resolve(did, { signedAt })` at another time from it, with no read and no signature checked again, so evidence signed at many times costs one verification of each DID's log; resolutions of one DID that run at once share one verification.
The resolver remembers a refusal of the log for 30 s, or `cacheTtl` when that is shorter, and never a failed read, a missed deadline or a store that failed, which may pass on the next call.

The gate decides a did:webvh DID with one resolver, chosen by declaration: `delegation.didResolver` when its `methods` names `webvh`, or `delegation.didResolvers.webvh`, otherwise its own did:webvh resolver under `delegation.didWebvh`.
Configuring both throws a `TypeError` as the middleware is created.
The resolver chosen decides the DID, a document or none, and no other is asked after it; `delegation.didResolver` that does not declare `webvh` is not asked for a did:webvh DID at all, and when `delegation.didResolvers.webvh` is not configured either, the gate logs one warning the first time it passes it over.
`RuntimeFetchProvider` no longer asks its built-in did:webvh resolver after its configured `didResolvers.webvh` finds none.

`resolveCard` reads a did:webvh Card through the `KyaOsEntityCard` service of the document its log resolves to; a did:webvh has no derived card URL, so `didWebToCardUrl` throws for one.
It holds every log to the process store unless `didWebvh.versionsSeen` names another, so a call refuses a log older than one any verifier of the process has seen.
Its `SafeFetch` must answer `text()`, since a log is read as text; a did:webvh resolution through one that does not is refused.
`bindClientId` maps a did:webvh to its location's URL, one way: `didFromClientId` never yields a did:webvh, so a did:webvh client declares its DID in its CIMD document's `_meta["org.kya-os/did"]`.

`schemas/kya-os-card.schema.json` moves to `https://schema.kya-os.org/v1/protocol/identity/card/v1.3.0`, since its five DID members accept did:webvh DIDs the schema published at `identity/card/v1.2.0` refuses; the same version admits any attestation `type` ([Attestations are checked against their own credential, and refuse the Card only where required](#attestations-are-checked-against-their-own-credential-and-refuse-the-card-only-where-required)).
`v1.2.0` stays published as it is.
`schemas/detached-proof.json` moves on to `https://schema.kya-os.org/v1/protocol/proof/detached/v1.4.0` too, since its `meta.did` accepts a did:webvh DID the schema published at `proof/detached/v1.3.0` refuses; `v1.3.0` stays published.
A refusal of a DID of another method now says `uses "did:ion", not did:key, did:web or did:webvh`.

The library takes `didwebvh-ts` 3.2.1, DIF's did:webvh implementation, as an optional dependency, which it loads only when it first resolves a did:webvh, and none of its published types names it.
That package declares Node 22.12.0 or later, where npm, pnpm and yarn 1 install it with the library.
On Node 20, which has been past its end of life since April 2026, each of them installs the library without it, yarn 1 included, which refused the whole install while the package was a dependency like any other.
A project on Node 20 that needs did:webvh adds `didwebvh-ts@3.2.1` to its own dependencies: npm installs it with an `EBADENGINE` warning and pnpm without a word, and its own tests and this library's did:webvh tests pass there, while yarn 1 needs `--ignore-engines`.
Where the package cannot be loaded, every did:webvh DID fails closed: it is refused as unavailable before anything is read, with a reason that names `didwebvh-ts` and the Node it declares, and no other DID method is affected.

### Roots admitted by a wallet's entry note, and the operator's list

| If you | Do this |
| --- | --- |
| Accept grants people make in a wallet you trust | Set `delegation.trustedRootWallets` to the wallets' DIDs, beside `delegation.trustedRootIssuers` or in its place, and have the client carry each grant's entry note. |
| Keep a list of grants or agents your server refuses, beside the status lists their issuers keep | Pass it as `delegation.operatorList`, whose `isDenied({ grantId, agentDid })` answers `true` or `false`, and throws when it cannot answer. |
| Match the words `wrapWithDelegation` throws or warns when no setting names whose roots it takes | Expect them to name `delegation.trustedRootWallets` too, after the same opening, `delegation.trustedRootIssuers is not set`. |
| Keep grants in a `GrantStore` of your own | Keep the new `entryNote` member of each `Grant` as you keep `credentialJwt`. |

`delegation.trustedRootWallets` admits a chain's root, beside the DIDs `trustedRootIssuers` names, when the call carries an entry note for it that holds for a listed wallet.
The note rides `params._meta` under `org.kya-os/entry-note`, or the `_kyaos_entry_note` argument; where a call carries both, `params._meta` is read, as for the delegation.
A note is a compact JWS of at most 8,192 characters, each segment base64url as RFC 7515 writes it, with a 64-byte signature.
Its header is exactly `{ "alg": "EdDSA", "typ": "kya-entry-note+jwt", "kid": "<wallet>#entry-note" }`.
Its payload is exactly `{ iss, sub, iat, grantIssuer, grantSha256, credentialStatus }`: the wallet's DID, which the list must name; the `jti` of the presented VC-JWT; a whole number of seconds since the epoch, at least 0, which nothing else reads; the JWT's `iss`, which is its credential's issuer; the SHA-256 of the JWT exactly as presented, in base64url; and the credential's status entry, member for member.
The gate checks the note's form and members first, with nothing read.
It then reads the wallet's DID document, as a pinned root's is read, and verifies the note's signature with the key of the `#entry-note` method it lists under `assertionMethod`.
It then reads the person's DID document, the root issuer's, which must hold exactly one service with the id `#list-signer`, relative or under the person's DID, of type `KyaOsStatusListSigner`, whose `serviceEndpoint` is the wallet's DID.
A note that fails any of these is refused as `untrusted_root`; one that cannot be checked because either document does not resolve is refused as the resolution is, `did_unavailable`, or `deadline_exceeded` for one that does not answer within `dependencyTimeoutMs`, both transient.
Each entry of the list is a DID, as `trustedRootIssuers` takes one; creating the middleware with any other value throws a `TypeError`.
The list meets the gate's rule that a server names whose roots it takes, so `wrapWithDelegation` needs no `trustedRootIssuers` beside it, and `allowAnyRootIssuer: true` beside it throws a `TypeError`.
It pins no root: it admits any person whose DID document names a listed wallet as its list signer.
A note says that the grant is that person's own, made in that wallet, and nothing of what the person may do on your server: decide that yourself from the person's DID, which a tool handler is given as `context.principal.responsibleParty`, and as the `did` of `context.responsibleParty`.
A root a note admits is not pinned: the person's DID document is read under the private-network rule, so one on a private or local host is refused outside development, and nothing that trusts a pinned root, such as the status list a pinned root's credential names, trusts it.
A grant the gate binds from a VC-JWT keeps the note as `Grant.entryNote`, and each reuse checks it again, reading both DID documents anew, so a wallet that stops naming itself the person's list signer ends the grant's reuse.
The status list the root's own `credentialStatus` names, byte for byte, is kept by the note's wallet: a list there that the wallet signed is read with no `statusListIssuers` entry, and must state that URL as its `id`, and one any other issuer signed is refused.
A `statusListIssuers` binding of that URL or its origin to the same wallet changes nothing, and one to another issuer refuses the call as `configuration_error`.
**A limit:** a note admits only the credential the call presents, as a VC-JWT, a chain of one.
A root that `resolveDelegationChain` returns for a re-delegation is admitted only by `trustedRootIssuers`, so a re-delegated chain under a person's root is refused as `untrusted_root` for now.
`validateDelegationChain` takes `trustedRootWallets`, and the note as `entryNote`, of the type `@kya-os/mcp/delegation` exports as `EntryNoteCheck`, beside `trustedRootIssuers`, and the package root and `@kya-os/mcp/middleware` export `KYA_OS_ENTRY_NOTE_META_KEY`.
The note's format is the library's own, stated in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#a-root-admitted-by-a-wallets-entry-note): no specification requires a verifier to take a note, or a wallet to give one.

`delegation.operatorList` is asked about every credential of a chain that has verified, root first, after `revocationChecker`, for a presented delegation and a reused grant alike, each answer within `dependencyTimeoutMs`.
It is asked by `grantId`, the credential's id as SPEC.md §7.8 reads it from the form it came in, which is the id the call is recorded by, and by `agentDid`, the DID the credential was granted to.
Only `false` lets the call through: `true` refuses it as `delegation_revoked`, a throw as `status_unavailable`, or with the code of a `RefusalError` it throws, any other answer as `status_unavailable`, and no answer in time as `deadline_exceeded`, so a list that cannot be read refuses.
A reused grant the list denies authorizes nothing, and the gate asks for a delegation anew, as for any grant that no longer verifies.
Creating the middleware throws a `TypeError` for a value without an `isDenied` function.
`validateDelegationChain` takes `operatorList` too, and the package root and `@kya-os/mcp/delegation` export the types `OperatorList` and `OperatorListEntry`.

### Conformance suite 1.16.0

The suite adds thirty-nine did:webvh vectors in four files, for 270 vectors, and the category `did-webvh-resolution`, with the adapter method `resolveDidWebvh`.
An adapter written for suite 1.15.0 or earlier does not type-check against `conformance/types.ts` until it implements that method.
The `delegation-chain` input may now carry `didLogs`, the log of each did:webvh DID, from which its issuer resolves.
CONFORMANCE.md has the input of each vector and what each negative breaks.

### Conformance suite 1.17.0

The suite adds 271 `entity-card` vectors in `entity-card-attestation.json`, for 541 vectors: each rule of SPEC-ENTITY-CARD.md §4.1.2 a credential can break, each step of deciding a requirement, and the capability context of §9.2.
It adds no adapter method, so an adapter written for suite 1.16.0 still type-checks against `conformance/types.ts`.
The `entity-card` input may now carry `requireAttestations`, `statusLists`, `didDocuments`, `nowMs`, `callerProof` and `accountabilityUnanswered`, a vector may carry `expectedReport` beside its `expected` outcome, never given to your adapter, and `AdapterResult` may carry `report`, a plain `EntityCardReport` of the Card: each attestation `checked` and `verified`, and `recognized` where your implementation reports it, with its `code` and whether it is `transient`, each requirement, the verified capabilities, and a refused Card's `code` and `transient`.
The runner hands your adapter `resolveDid` in place of `didDocuments`, and counts each call.
A vector may give `card` as the Card's JSON text: parse it keeping, of the members of one object that share a name, the lexically last, as `JSON.parse` does, before you verify it.
Every vector of the file states `expectedReport`, and the runner passes it only when your outcome is the vector's `expected` and your `report` matches `expectedReport`, a refused Card's `code` included, so an adapter that returns no `report` fails every vector of the file.
Where a credential breaks more than one rule, or a Card is refused for more than one reason, `expectedReport` gives the code as a list of the codes your verifier may give, in code-point order, and the runner passes any of them.
Beside a list whose codes differ in whether they are transient, it gives no `transient`, and your `report` must say whether the code you give is transient.
`expectedReport` never gives `didResolutions`, so the suite does not count how many DIDs your verifier resolves, or when.
If your own code reads `expectedReport`, read each code as a string or a list of strings (`ExpectedCode` in `conformance/types.ts`); `AdapterResult` and `EntityCardReport` are unchanged.
The reference suite holds twenty more, in `conformance/reference/`, and the reference's own report of many of the file's vectors: the order in which it makes its checks, the code it gives where several apply, which failed candidate a requirement reports, and how many DIDs it resolves.
It is not normative, and a verifier that fails only its vectors still conforms; run it with `pnpm run conformance --reference`, or with `loadReferenceVectors()` in place of `loadVectors()`, to see where yours differs from the reference.
Wire your attestation and capability verifiers, and the signer of each status list, to a resolver that reads a did:key from the DID itself and any other DID through `resolveDid`, whose calls the runner counts, your status-list checkers to the vector's `statusLists`, a list given as a string served as that text, your accountability check to no answer where `accountabilityUnanswered` is `true`, and your clock to `nowMs`, and return what your verifier reports of the Card as `report` on either outcome, as the `entity-card` section of CONFORMANCE.md says.
`pnpm run conformance:generate:card-attestation` writes the file and the reference suite's, the same bytes on every run.

## From 1.25.0

### Do I need to do anything?

Most apps need nothing: code written for 1.25.0 compiles against this version unchanged.
Two cases need work:

- **You act on a delegated call** through `requireDelegation`, `verifyRequestDelegation`, `evaluateDelegationChain` or `validateDelegationChain`.
  Hold each call to the verdict's `caveats` with `caveatRefusal`, as [A delegation verdict carries the caveats it grants under](#a-delegation-verdict-carries-the-caveats-it-grants-under) says.
- **More than one process writes status lists through a store of your own**, as replicas or serverless instances of an issuing service do.
  Implement `getStatusListWithEtag` and `setStatusListIfMatch`, as [Status-list stores take a conditional write](#status-list-stores-take-a-conditional-write) says.

Check these too, where they apply to you:

- You register delegations an agent submits, or implement `DelegationGraphStorageProvider`: [A delegation's status entry is the one allocated for it](#a-delegations-status-entry-is-the-one-allocated-for-it).
- You sign card proofs with a `ProofSigner` of your own, or attach `_kyaos_delegation` after making a request proof: [A client](#a-client).
- You run the audit provider contracts against an adapter of your own: [Audit ledger](#audit-ledger).
- You compare a refusal's words, not its `code`: [A refusal says when the operator's log has why](#a-refusal-says-when-the-operators-log-has-why).
- You compare the `reasons` of a refused request proof, or count the calls your `resolveKey` gets: [Card](#card).
- You pass `buildOutboundDelegationHeaders` a target with no scheme: [Delegation gate](#delegation-gate).
- You counted on a carried chain of more than 10 credentials being refused, or one check of a delegation takes your dependencies more than 30 seconds: [A chain may be any length, and a check has 30 seconds](#a-chain-may-be-any-length-and-a-check-has-30-seconds).
- Every client of your server signs with 1.26.0 or later: set `delegation.requestBinding: 'require'`, as [A server](#a-server) says.

### A delegation verdict carries the caveats it grants under

`requireDelegation`, `verifyRequestDelegation`, `evaluateDelegationChain` and `validateDelegationChain` checked that each hop's caveats narrow its parent's, and then returned a verdict without them.
A host that trusted the verdict alone never learned that the call was limited, for example by a `MaxAmount` of 100, and the library never sees the amount a call spends, so nothing held the call to the limit.
Each verdict now carries `caveats`, every limit the chain states at its tightest, the chain's own expiry among them, and lists apart in `unknownCaveats` those the library does not interpret.
Hold each call to them with the new `caveatRefusal`.

The library reads caveats by one rule of its own: every caveat applies to every call.
A `MaxAmount` limits the amount of every call: one that names a currency also requires the call to be in that currency, and one that names none limits the amount whatever its currency.
So `MaxAmount` limits of 100 USD and 90 EUR together permit no call, and a limit of 100 beside one of 50 USD permits calls in USD up to 50.
SPEC.md §6.10 states this rule: it is the reading under which a hop that adds a caveat, or pins a currency its parent left open, only narrows its parent.
A host that held a call only to the limits in the call's own currency would pass 1,000,000 EUR under a grant limited to 100 USD.

`caveats` holds the lowest `MaxAmount` of each currency the chain names, the lowest of those that name none, the earliest `ValidUntil`, and each caveat the library does not interpret, once, as written, in the order each first appears.
Each hop's own `validUntil` counts as a `ValidUntil` read after every caveat the hops state, so the earliest of them stands in for a later `ValidUntil` caveat, or is added when the chain states none, and a verdict you keep for later is still held to the chain's expiry.
A limit that names a currency never stands in for one that names none, so both stay.
Two caveats of one kind in one hop are read at the tightest, so a looser duplicate never shows.
The narrowing check reads each hop the same way, once, in time linear in its caveats.
Over well-formed caveats it passes and refuses the same chains as 1.25.0, apart from the caveats with a member the library does not know, below.

The library does not interpret a caveat of a type it does not know, a type written in another case such as `maxAmount` included, or a caveat of a known type with a member it does not know, such as `{ "type": "MaxAmount", "limit": "100", "per": "day" }`.
Each is listed, as written, in `unknownCaveats`.
§6.10 requires a caveat of an unknown type, or of a known type with a member it does not define, to be replicated verbatim, and the library now holds both to that rule: a hop below must replicate it as written.
The library still holds a hop to the date of such a `ValidUntil`.
It still passes a call under such a caveat, and warns once per process, in fixed words, when it returns a passing grant or evaluation that carries one: `[kya-os] A delegation chain carries a caveat this library does not interpret, so it does not enforce it. ...`.
`validateDelegationChain`, which runs before the proof, holder and root checks, never warns, and neither does a refused chain.

A caveat in a form the library cannot read is now refused as `delegation_malformed`, on any hop, ahead of every other rule a hop breaks:

- a `ValidUntil` that states no `date`, or one that is not an RFC 3339 date-time with its offset, which was already refused, as §6.10 requires of every date a hop states;
- a `MaxAmount` that states no `limit`, a `limit` that is not a plain non-negative decimal string, such as `"abc"`, `"-5"`, `" 100 "`, `"1e3"` or `"100."`, or a `currency` that is not a string, none of which the library can compare as the exact decimals §6.10 compares, and §6.10 refuses each;
- a caveat of any type whose arrays and objects nest more than 64 levels deep, `MAX_CREDENTIAL_NESTING_DEPTH`, the bound SPEC.md §7.8 sets on a whole credential. Such a caveat is never read whole, so it can no longer run the guard out of stack.

The reason names the hop, such as `hop 0: MaxAmount caveat limit "1e3" is not a non-negative decimal`.
Should the chain rules themselves ever fault, `verifyRequestDelegation` and `requireDelegation` now refuse the call as `runtime_error` and log what was thrown, rather than reject.
A reason now quotes at most 64 characters of any date, limit or amount it names, as reasons already quote other values another party chose, so a hop's window reads `hop 0: expired (validUntil "2026-01-01T00:00:00Z" is in the past)`.

Both members are optional in the types, so a result your own code builds still compiles, and the library sets both on every verdict it returns.
A verdict without them, such as a test double or a grant cached from an earlier version, would read as unlimited to code that reads a missing list as no caveats; `caveatRefusal` refuses it instead.

```ts
import { caveatRefusal } from '@kya-os/mcp/card';

const authority = await delegationGuard({ meta, proofDid: proof.did, action: request.params.name });
if (!authority.ok) return { status: authority.status, error: authority.error };
// Price the call from your own records, never from an amount the caller states.
const order = priceOf(request.params.arguments); // { amount: '60.00', currency: 'USD' }, or undefined
if (order === undefined) return { status: 400, error: { code: 'invalid_order', message: 'unknown item or quantity' } };
const refusal = caveatRefusal(authority, order);
if (refusal !== undefined) return { status: 403, error: { code: refusal.code, message: refusal.reason } };
```

`caveatRefusal(verdict, { amount, currency, at, maxClockSkewMs, enforcedTypes })` returns `undefined` when the call keeps to every caveat, or a refusal `{ code, reason, transient }`.
Pass it the whole verdict: one that does not pass refuses every call, with the code it was refused with.
It compares `amount`, a plain non-negative decimal string, with every `MaxAmount` exactly, by the rule above, and a call outside one is `insufficient_scope`.
It reads each `ValidUntil` at `at`, in epoch milliseconds, the time of the check by default, with the guard's clock tolerance of 120 seconds unless `maxClockSkewMs` sets it, and one that has passed is `delegation_expired`.
It refuses a malformed caveat as `delegation_malformed`.
It refuses as `configuration_error` a verdict without `caveats` or `unknownCaveats`, a caveat of an unknown type that `enforcedTypes` does not name, and a `MaxAmount` or `ValidUntil` that states a member the library does not interpret.
It throws a `TypeError` naming an option it cannot use, `MaxAmount` or `ValidUntil` in `enforcedTypes` among them, since naming either would pass every member of it the library does not interpret.

| If you | Do this | Effect |
| --- | --- | --- |
| Act on a call that `requireDelegation` or `verifyRequestDelegation` passes, or a chain `evaluateDelegationChain` passes | Call `caveatRefusal` with the whole verdict and what the call spends, priced from your own records, and refuse the call when it returns a refusal. `examples/chain-by-value` shows how. | The call keeps to every limit each hop delegated. |
| Hold calls to `caveats` with code of your own | Hold every call to every `MaxAmount`, refusing a call in a currency other than the one it names, and refuse when `caveats` is missing; or call `caveatRefusal`. | A limit in another currency, or a verdict without the list, no longer reads as no limit. |
| Keep a grant or a verdict to act on later | Call `caveatRefusal` at the time of each call. | The chain's expiry is among its `caveats`, so a verdict kept past it refuses the call. |
| Pass a call whose verdict lists a caveat in `unknownCaveats` | Enforce it yourself and name its type in `enforcedTypes`, or refuse the call. | Nothing in the library enforces it, and the warning above says so once. |
| Read caveats from the chain yourself, with `readDelegationChain(meta)` or from `credentialSubject.caveats` | Read `caveats` from the verdict instead. | A hop may state two caveats of one kind, and the first one written may be the looser; the verdict holds the tightest of the whole chain. |
| Issue a `ValidUntil` with no `date`, or a `MaxAmount` whose `limit` is not a plain decimal string | State the `date` as an RFC 3339 date-time with its offset, and the `limit` as digits with an optional point and fraction. | The chain was read as if the caveat set no end or no limit; it is now refused. |
| Issue a `MaxAmount` or `ValidUntil` with a member of your own, such as `per` | Move the member into a caveat type of your own, or have every hop below replicate the caveat as written. | A hop that restates it narrower, or drops the member, is refused, since the library cannot tell whether the change narrows it, and `caveatRefusal` refuses every call under it. |
| Match the text of a reason that names a hop's `validUntil`, `validFrom` or `ValidUntil` | Match the refusal code instead. | The reason now quotes the date. |
| Compare a whole verdict in a test, as with `toEqual` | Add `caveats` and `unknownCaveats` to what you expect, with the hops' earliest `validUntil` as a `ValidUntil` in `caveats`. | The verdict has these two members more. |
| Build a `DelegationChainResult` or a grant in your own code, as a double | Nothing, but pass the double through `caveatRefusal` only once it has `ok: true` and both members. | It compiles as before; without them, `caveatRefusal` refuses it. |

### Status-list stores take a conditional write

`StatusList2021Manager` changes a list by reading it whole, setting or clearing one bit, signing it again and writing it whole.
It serialised those changes within one manager only, and a `StatusListStorageProvider` has only `getStatusList` and `setStatusList`, so the store could not tell which list a writer had read.
Two managers over one store, as two replicas of an issuing service, two serverless instances, or a process that builds a manager per request have, could each read a list, change a different bit, and write it back.
The second write replaced the first, both calls resolved, and the first revocation was gone from the signed list, so a verifier that read the list accepted the revoked credential.
`CascadingRevocationManager` revokes through the manager, so its revocations could be lost the same way.

A store may now implement `ConditionalStatusListStorageProvider`, an optional contract beside the three methods every store has, as `AtomicDelegationGraphStorageProvider` is beside the delegation graph's store:

- `getStatusListWithEtag(statusListId)` answers the stored list with its etag, a string that names the write that stored it, or `null` when no list is stored.
  It must read where the conditional write checks the etag, such as a database's primary rather than a replica that may lag it, or a writer keeps reading an old list and every write it makes is refused.
- `setStatusListIfMatch(statusListId, credential, etag)` stores the list only while the stored list is the one `etag` names, or, for a `null` etag, only while no list is stored.
  It resolves `true` when it stored the list and `false` when it did not.
  The comparison and the write must be one atomic step for every writer of the store, and a write through `setStatusList` must change the etag too.

An etag must never be given twice for one `statusListId`, even after the list is deleted and stored again, or a writer that read the old list could match the new one and replace it.
Draw it from a sequence that never resets, such as a database sequence shared by every row, or make it a random UUID for each write.
A version column that starts again at 1 when its row is created again repeats, so do not use one as the etag.
A strong hash of the stored bytes, such as their SHA-256, is safe too: it repeats only where the bytes do, so a write made over a list identical to the one it read replaces nothing another writer stored.
An object store's own ETag, which S3 and R2 compare with `If-Match`, qualifies on the same ground, as does a GCS object's generation number, which `ifGenerationMatch` compares.

Over such a store a manager writes a list only over the list it read.
When another writer stored the list first, the manager waits, reads the list again, applies only its own change, signs it and tries again.
Each wait is a random part of a delay that doubles from 2 ms, held under a ceiling: 100 ms, or, where it is longer, the length of the try just refused, doubled every four refusals, and never more than 10 s.
Waits so keep pace with slow tries, as a remote signer makes them, and keep spreading out while more writers contend, so each writer of a list gets its turn.
With the defaults, the package's tests land every change when 200 managers each change one list at once and each try takes 150 ms, and a slower try does not lower that count, since the waits grow with it.
A change refused every time gives up after `maxWriteConflicts` + 1 tries with a wait of at most 10 s between each, which with the default 32 is at most about 2.5 minutes when each try takes 150 ms and 9 minutes when each takes 10 s, while the manager's other changes to that list wait behind it; set `maxWriteConflicts` lower to give up sooner.
The new option `maxWriteConflicts` of `StatusList2021Manager` and `createStatusListManager` says how many refusals one change outlasts: a whole number, 0 or more, 32 by default, and any other value throws a `TypeError` naming the option.
When the change is refused once more than that, the manager throws `StatusListWriteConflictError`, whose `code` is `STATUS_LIST_WRITE_CONFLICT`, and stores nothing, so the list keeps every other writer's change and the caller can make its own again.
`isStatusListWriteConflict(error)` tells one by its code, so it also knows one that another copy of the package threw, where `instanceof` is false.
The manager throws a `TypeError` when the store reads a stored list with an etag that is not a string, or is empty, before it writes anything.
It throws one too when `setStatusListIfMatch` resolves anything but a boolean, since it cannot then tell whether the list was stored: the write may already be stored.
`allocateIndex` must hand out each index once across every manager of the store as well, or two credentials share one bit.

The guarantee holds once every writer of the store writes this way.
During a rolling upgrade, a replica still on 1.25.0 writes through `setStatusList`, which changes the etag but can replace a list an upgraded replica just stored, so a revocation can still be lost until the last replica is upgraded.

`MemoryStatusListStorage` implements the contract.
Its conditional write reads and stores through `getStatusList` and `setStatusList`, so a subclass that overrides them to count, log, delay or copy what is stored sees every read and write the manager makes, as on 1.25.0, and one more read before it creates a list, to see that none is stored.
An override that calls the method it overrides keeps the etag the base class gives each write.
A subclass that keeps its lists elsewhere and never calls `super` gets an etag made from the list it reads, the SHA-256 of its JSON, so a write is still made only over the list it was made from and never creates a list over one that is stored.
That holds among the writes made through one instance: where other instances or processes write the same lists, implement `getStatusListWithEtag` and `setStatusListIfMatch` on the subclass over a store that compares and writes in one atomic step.
An override of `setStatusList` must not call `setStatusListIfMatch` for the same list, since the conditional write stores through `setStatusList` while it holds the list's turn, and the two would wait on each other forever.
A `Proxy` around the store, as a wrapper that logs or measures it makes, works too.

A store without the conditional write works as before, and is safe with one manager writing to it.
The first write a manager makes to one in a process warns once through `logger.warn`, in fixed words: `[kya-os] StatusList2021Manager wrote to a status-list store with no conditional write, ...`, naming `ConditionalStatusListStorageProvider` and this section.
A manager that only reads lists, as one that checks status does, never warns.
The warning is shared across package copies in the process.

| If you | Do this | Effect |
| --- | --- | --- |
| Use `MemoryStatusListStorage`, or a subclass whose overrides call `super` | Nothing. | No warning, and managers over one store keep every change. |
| Subclass `MemoryStatusListStorage` to keep lists elsewhere, with overrides that never call `super` | Nothing, while every writer of those lists writes through one instance. Where other instances or processes write them too, implement `getStatusListWithEtag` and `setStatusListIfMatch` on the subclass. | Within one instance, no revocation is lost and a stored list is never replaced by a new, empty one. |
| Run more than one manager over a store of your own: replicas, serverless instances, or a manager per request | Implement `getStatusListWithEtag` and `setStatusListIfMatch` on it, with an etag from a sequence that never resets and `UPDATE ... WHERE etag = ?`, a compare-and-set, or HTTP `If-Match` and `If-None-Match: *`, reading from where the write is checked, as `adopters/fixtures/status-list-replicas.ts` does. Upgrade every replica before you rely on it. | No revocation is lost, and the warning stops. |
| Write through one manager only, in one process | Nothing, or implement the two methods to stop the warning. | The store is read and written as on 1.25.0. |
| Call `updateStatus` or `allocateStatusEntry` over a store with the conditional write | Treat an error `isStatusListWriteConflict` knows as a change that was not made, and make it again. | A change that could not be stored is reported, never lost. |
| Call `CascadingRevocationManager.revokeDelegation` or `restoreDelegation` over a store with the conditional write | On a `StatusEntryUnchangedError` with an entry in `unchanged` whose `cause` is an error `isStatusListWriteConflict` knows, call it again. A revocation sets that entry, and setting the entries it already set changes nothing but tells `onRevoke` of their delegations again; a restore changed nothing. | A change a write conflict left unmade is made, never left part done. |
| See `StatusListWriteConflictError` often | Raise `maxWriteConflicts`, or write each list from fewer replicas at once. | Each change outlasts more refusals before it gives up. |

### A delegation's status entry is the one allocated for it

On 1.25.0 `DelegationGraphManager.registerDelegation` stored whatever status list entry it was given, and `CascadingRevocationManager` set that entry's bit on a revoke and cleared it on a restore, whichever delegation the entry was allocated to.
A delegation credential carries its entry, and whoever signs the credential writes it.
An operator that registered each re-delegation an agent submits with the entry the agent wrote let the agent name another delegation's entry, its root's included.
Revoking the re-delegation, or the agent above it, then revoked that other delegation on the published status list, and restoring the re-delegation made a credential the operator had revoked read as live there.

What is guaranteed now depends on whether the graph reads the owners the status list manager records.

**With owners.**
Allocate each entry with `allocateStatusEntry(purpose, { delegationId })` and build the graph with `new DelegationGraphManager(storage, { statusEntryOwners: statusList })`, passing the same `StatusList2021Manager` the cascade uses; `CascadingRevocationManager` throws a `TypeError` when given another.
Choose `delegationId` as the operator, the id you register the delegation under; never read it, or the entry, from a submitted credential alone.

- `registerDelegation` registers a delegation only with an entry allocated to its `id` and not retired.
  Any other is refused with a `RefusalError` of code `delegation_malformed`, and nothing is stored: an entry allocated to another delegation, one allocated without a `delegationId`, one not allocated yet (an index past the end of its list among them), one of a list never created, and one retired.
  The refusal reads the same for each, so it names no other delegation and does not say whether the entry is in use.
  This holds across `DelegationGraphManager` instances over one storage provider, since only the entry's owner can pass it.
- `removeDelegation` retires the entry allocated to the delegation it removes, so no delegation, under any id, the removed one's included, is registered with it again.
  An index allocated and not yet registered cannot be claimed first either.
- `allocateStatusEntry` records the owner last, once the list holds the entry's index, and only where the entry has no owner recorded yet.
  An allocation that throws, with a `StatusListWriteConflictError` or because a store could not be reached, records none, and a graph with owners registers no delegation with its index: allocate again.
  An index that already has an owner, as a store whose `allocateIndex` gave it twice hands back, throws an `Error` and records nothing, so the first delegation's entry stays its own.
- Replicas that share one status list store each build their own manager, graph and cascade over it, and the store implements both optional contracts, as `MemoryStatusListStorage` does, so no revocation is lost ("Status-list stores take a conditional write").
  An owner record needs no conditional list write: `setEntryOwnerIfAbsent` writes it once, only for an entry with none, and retiring it only marks it retired.

**Without owners**, the graph cannot tell which delegation an entry was allocated to.

- `registerDelegation` refuses, in the same words, an entry another registered delegation holds, when the graph's storage provider implements `getNodeIdsByStatusEntry`, as `MemoryDelegationGraphStorage` does.
  Registrations that carry one entry run one at a time within one `DelegationGraphManager`; two managers over one storage provider can each register a delegation with one entry.
- It cannot refuse an index allocated and not yet registered, an index past the end of its list, nor the entry of a delegation since removed with `removeDelegation`.
  Wiring owners refuses all three.
- The first registration with an entry in a process logs a warning through `logger.warn`, in fixed words that say so: `[kya-os] A delegation was registered with a status list entry by a delegation graph built without statusEntryOwners, ...`.
  The warning is shared across package copies in the process.

**Cascading revocation, in both modes,** reads the owner the status list manager recorded for an entry, whether or not the graph reads owners.

- A revocation sets an entry whose owner was recorded only when a delegation registered under the owner's id lies in the subtree it revokes, and a restore clears one only for a delegation registered under that id.
  With owners, `removeDelegation` retires the entry, so neither changes the status of a delegation outside what it revokes or restores.
  A graph that allocates with `delegationId` but was built without `statusEntryOwners` never sets or clears an entry for a delegation registered under an id other than its owner's, though it registers that delegation.
  It retires nothing when it removes a delegation, so a delegation registered again under the removed one's id, carrying its entry, reads as that entry's owner, and restoring it clears the removed delegation's revoked bit.
  Build the graph with `statusEntryOwners`, whose `removeDelegation` retires the entry, to refuse that registration.
- A revocation sets an entry with no owner recorded, revoking on the status list, the safe way, any delegation outside the subtree registered with it too; each `RevocationEvent` names those in `statusEntrySharedWith`.
  A restore never clears such an entry when another delegation is registered with it.
- A revocation never stops part way for an entry.
  It marks every delegation of the subtree in the graph, and records as unchanged an entry it may not set, one the node stores but no list can hold, and one the status list manager could not set, as for an index past the end of its list, a list never created, or a list a store with the conditional write refused every write of, whose `cause` is a `StatusListWriteConflictError`.
  Once the walk is done it throws a `StatusEntryUnchangedError`, never a `RefusalError`, with the `events` of each delegation and each entry in `unchanged`, its `reason` and, for a failure, its `cause`.
  A restore throws the same error before it changes anything, and the delegation stays revoked.
  A dry run runs the same checks, and throws the same error, but for what only changing the list shows.
- A delegation whose mark the graph storage provider dropped, and whose entry was not set, is recorded nowhere; the revocation names it in an `Error` once the walk is done, rather than stopping there.
- `StatusList2021Manager.updateStatus` sets and clears an entry only when the list stored under its `statusListCredential` was created with that id, so a storage provider that reads two spellings of a URL as one list never has the other spelling's entry set.
  Lists created under an earlier `statusListBaseUrl` are still set and read as before, and `checkStatus` reads as on 1.25.0.
- An index no status list can hold is refused when the delegation is registered, rather than when it is revoked.

| If you | Do this | Effect |
| --- | --- | --- |
| Allocate one entry for each delegation and register each delegation with its own | Allocate with `allocateStatusEntry(purpose, { delegationId: id })` and build the graph with `{ statusEntryOwners: statusList }`. | Revocation and restore are unchanged, and the warning is not logged. An entry allocated to one delegation is never registered, set or cleared for another. |
| Register a re-delegation an agent submits with the entry its credential carries | Allocate the re-delegation's entry with `allocateStatusEntry(purpose, { delegationId })` before the agent signs it, have the agent carry that entry, and build the graph with owners. | A re-delegation that carries any other entry is refused when it is registered. |
| Register a subtree's delegations with one shared entry, so one bit revokes them all | Allocate an entry for each delegation, register each with its own, and revoke the subtree's root with `revokeDelegation`, which sets every entry below it. | A child carrying its parent's entry is refused, with owners or without them over a provider with `getNodeIdsByStatusEntry`. |
| Remove a delegation and register it again under the same id | Allocate a new entry for it with `allocateStatusEntry(purpose, { delegationId })`. | With owners, the removed delegation's entry is retired, and refused for any id. |
| Register delegations with entries allocated before upgrading, in a graph with owners | Issue each again with an entry allocated for it. | An entry with no owner record is refused at registration. Delegations already registered revoke and restore as entries with no owner recorded do. |
| Implement `DelegationGraphStorageProvider` yourself | Implement `getNodeIdsByStatusEntry(entryKey)`, indexing each node by `statusEntryKey(node)` as you store it, and leaving out a node for which `statusEntryKey` throws. | The graph refuses an entry another delegation holds without owners, and the cascade names the delegations a revocation revokes too and refuses a restore that would clear their entry. Without it, it can do none of these. |
| Implement `StatusListStorageProvider` yourself and allocate with `delegationId` | Implement `setEntryOwnerIfAbsent`, `setEntryOwner` and `getEntryOwner`, the optional `StatusEntryOwnerStorageProvider` contract, storing the `{ delegationId, retired }` record keyed by the list id exactly as given, and apart from the lists, so no write of a list, conditional or not, changes it. `setEntryOwnerIfAbsent` records an owner only for an entry with no record, in one atomic step, and resolves whether it did. | `allocateStatusEntry` records each entry's owner, and retiring rewrites it. A list written back over a copy read before a retirement never brings the entry back. With a provider that cannot, `allocateStatusEntry` throws a `TypeError` before taking an index. |
| Hold delegations registered on 1.25.0 that share an entry | Find them with `graph.getStatusEntryClaim(entry)`, remove the one the entry was not allocated for with `removeDelegation`, and issue it again with an entry of its own. | Until then a revocation of either sets the entry, revoking both on the status list, and a restore of either is refused. |
| Catch the error the status list manager throws for an entry, through `revokeDelegation` or `restoreDelegation` | Catch `StatusEntryUnchangedError`: the manager's error is the `cause` of the entry in `unchanged`. For a `StatusListWriteConflictError` there, call the method again. | A revocation no longer stops at the first such entry: it revokes the rest of the subtree first. |

### Status lists take the W3C Bitstring Status List terms

An issuer that sets none of the options below changes nothing: `StatusList2021Manager` writes `StatusList2021Credential` lists that state no end, as on 1.25.0.

To issue the lists of W3C Bitstring Status List v1.0, build the manager with `format: 'BitstringStatusList'`.
It then writes a `BitstringStatusListCredential` and allocates `BitstringStatusListEntry` entries, the entry a card delegation credential requires.
Give that manager a `statusListBaseUrl` no StatusList2021 list is stored under: a stored list keeps the format it was created in, and `allocateStatusEntry` throws a `TypeError` for a list of the other format.
Keep revoking on, and renewing, the lists you have already published, through a manager of either format; each list is signed again in its own.
2.0.0 makes `BitstringStatusList` the default (DEPRECATIONS.md), so an issuer that means to stay on StatusList2021 sets `format: 'StatusList2021'`.

To bound how long a copy of a list is read, set `validityPeriodMs`, a whole number of milliseconds from 1 to a century, 3,155,760,000,000.
Each version the manager signs then states its end that long after it is signed, as its `validUntil`, or as the `expirationDate` of a `StatusList2021Credential`.
Call `renewStatusList(statusListId)` for each list before its end, as every half period, or every credential on that list is refused once it ends.

`ttl`, which only the Bitstring Status List format has, is the `credentialSubject.ttl` each list states: how long, in milliseconds, a reader keeps the list before it fetches it again.
It never extends a list past its `validUntil`, so serve the list with a `Cache-Control` `max-age` that agrees with it.

The manager throws a `TypeError` where it is built for a `format` that is neither of the two, a `validityPeriodMs` or a `ttl` out of that range, a `ttl` with the StatusList2021 format, a `ttl` longer than `validityPeriodMs`, and a `defaultListSize` under 131,072 with the Bitstring Status List format.

In TypeScript, a store written for 1.25.0 compiles as it is.
`StatusListStorageProvider`, the other store contracts and `MemoryStatusListStorage` take the type of the lists they hold as a type argument, which defaults to `StatusList2021Credential`.
Type a store that holds W3C lists with `BitstringStatusListCredential`, and one that holds lists of both formats with `StatusListCredential`, as `new MemoryStatusListStorage<StatusListCredential>()`; a manager takes any of the three.
A manager built with `format: 'BitstringStatusList'` written out types the entries it allocates as `BitstringStatusListEntry`, so one goes on a card delegation credential as `credentialStatus` with no cast.

`CheqdStatusListResolver` still reads a `StatusList2021Credential` alone, so an issuer whose lists are read through it keeps the default format for now.
`RuntimeFetchProvider.fetchStatusList`, which nothing in the library calls, still answers a `StatusList2021Credential` alone, and `null` for a W3C list: read W3C lists with `createRevocationChecker` or the manager's `checkStatus`.

### A request proof names the delegation it is made for

A holder's request proof covers the tool name and the business arguments.
The delegation credential travels beside it, outside the request hash, so the proof was good beside any delegation of its subject.
A party on the path that held another delegation of the same agent, and no key, could put it in place of the one the agent chose, or take the delegation away so that a grant the server retained under another one answered, and the call ran and was recorded under that one.

A request proof now states the delegation its call presents in its JWS protected header, under `org.kya-os/delegation`: the SPEC.md §7.8 digest of the credential, in the form it is sent, or `none` for a call that presents none.
The header is part of what the proof signs, so the statement cannot be changed or removed without the holder's key.
A verifier holds the proof to it, and refuses a proof that names one credential beside another.

#### A client

A client that calls `generateRequestProof` with the arguments it sends changes nothing.
The generator reads `_kyaos_delegation` from `args` and names it, or states `none` when the arguments hold none.
Three clients have something to do:

- A client that makes the proof from its business arguments and attaches `_kyaos_delegation` afterwards makes a proof that states `none` beside a delegation.
  Make the proof from the arguments as they are sent, or pass the credential as the new `delegation` input.
- A client that sends no delegation, and whose agent the server retains grants for under more than one delegation, passes the credential it means as `delegation`.
  The server then resolves only that delegation's grant.
- A client that signs card proofs with a `ProofSigner` of its own writes the parameters `sign` now receives as its second argument into the protected header, beside `alg` and `kid`.
  `ed25519SignerFromJwk` and the other signers the library builds already do.
  `buildCardProof` names the last credential of the chain in the request's `params._meta`, or the credential passed as `delegation` when the chain is added to `_meta` after the proof is made.

A proof that names a delegation needs nothing from the client about the delegation's ancestors.
A client that signs proofs without the library states the parameter as SPEC.md §7.8 and its Appendix C.5 give it.

#### A server

`withKyaOs` holds every request proof that `delegation.holderBinding` checks to the delegation presented, with no new setting.
Under `'enforce'`, a proof that names another credential is refused as `holder_binding_failed`; under `'warn'` the mismatch is logged, as every failed binding is.
For a call that presents no delegation, only a grant retained under the credential its proof names is resolved, under either.
The new `delegation.requestBinding` decides how a proof that names no credential is taken:

| `requestBinding` | A proof that states nothing, as a client before 1.26.0 makes it, or states `none` beside a delegation |
| --- | --- |
| `'prefer'`, the default | Binds as before, with one warning per process. Such a proof is still good beside any delegation of its subject. |
| `'require'` | Refused as `holder_binding_failed`. |

Set `'require'` once every client that calls the server signs with 1.26.0 or later.
Version 2.0.0 makes it the default, and `DEPRECATIONS.md` lists the acceptance it ends.

An enforcement point that calls `assertHolderBinding` itself moves to the new `verifyDelegatedCallProof`.
It takes the same input and `presented`, the credential the call presented as it was received, or `null`, which it requires, so the check cannot be left out.
On `bound` it reports `named`, whether the proof named the delegation, `ancestorsPinned`, and the proof's `claims`; authorize a call that presented none only under authority `admitsRetainedDelegation` admits for those claims.
`assertHolderBinding` still answers whether the caller holds the subject's key, and compares nothing with the delegation.

The causes a refused proof carries, for the server's log:

| `cause` | The proof |
| --- | --- |
| `delegation_mismatch` | names another credential than the one presented, or signs the `delegationRef` or `delegationChainDigest` of another |
| `delegation_statement_malformed` | states a value that is neither a credential digest nor `none` |
| `delegation_stated_none` | states `none` beside a presented delegation, under `'require'` |
| `delegation_unnamed` | states nothing, under `'require'` |

On the card path, `requireProof` returns the statement it verified as `statedDelegation`.
Hand it to the delegation guard, `delegationGuard({ meta, proofDid: proof.did, statedDelegation: proof.statedDelegation, action })`; a guard that is not handed it reads it from the proof in `meta`.
`requireDelegation` and `verifyRequestDelegation` refuse a chain whose last credential is not the one the proof names as `delegation_invalid`, with the refusal code `holder_binding_failed`, take the same `requestBinding`, and report `delegationNamed` and `ancestorsPinned` on the grant.

#### An issuer

A re-delegation of the base profile may now state `credentialSubject.delegation.parentCredentialDigest`, the SPEC.md §7.8 digest of its parent credential, as a card hop already may.
Pass the parent credential as `parent` in the options of `DelegationCredentialIssuer.createAndIssueDelegation` to write it.
A verifier checks the digest whenever a credential states it, and refuses one that is not its parent's, or that a credential with no parent states, as `chain_invalid`.
With every hop committed, a proof that names the presented credential fixes the whole chain, and a parent issued again under the same id is refused.
A credential that states none is verified as before.

#### Servers that have not upgraded

A verifier that does not know a header parameter ignores it (RFC 7515 §4), so a proof that states its delegation verifies wherever the same proof without the statement does.
`pnpm test:released-verifiers` measures this against the released packages: it installs each from the registry, and has it verify proofs this version signs.
Run on Node 22 for this release:

| Verifier | Request proof, as signed | Request proof, statement swapped or stripped | Card proof, as signed | Card proof, statement swapped or stripped |
| --- | --- | --- | --- | --- |
| 1.11.0 | `bound` | `INVALID_JWS_SIGNATURE` | no verdict on the statement | no verdict on the statement |
| 1.16.0 | `bound` | `INVALID_JWS_SIGNATURE` | `ok` | `invalid_signature` |
| 1.22.0 | `bound` | `INVALID_JWS_SIGNATURE` | `ok` | `invalid_signature` |
| 1.25.0 | `bound` | `INVALID_JWS_SIGNATURE` | `ok` | `invalid_signature` |
| 1.26.0 | `bound` | `INVALID_JWS_SIGNATURE` | `ok` | `invalid_signature` |

Each verifier gives the proof that states its delegation the verdict it gives the same proof made without the statement.
1.11.0 verifies card proofs of an earlier profile, `org.kya-os/proof@1`, and refuses this version's as `malformed_proof` with and without the statement.
A server before 1.26.0 accepts the proof and compares the statement with nothing, so the protection starts when the server upgrades.
`adopters/README.md` says how to run the measurement against other versions.

### A refusal says when the operator's log has why

A refusal tells whoever presented the request nothing the verifier learned from its network, and none of the words a dependency of yours threw, so those go to the operator's log.
On 1.25.0 such a refusal stopped at its fixed words, as `Could not resolve issuer DID: "<did>"` did, and a developer who read it could not tell that the log had more.
Each now ends with `; the verifier's log says why`:

- A DID the resolver found no document for, unless the DID alone or the deadline decided why, which the reason still shows in parentheses.
- A status list that could not be read or checked.
- A step that threw: a DID resolver, a proof or signature verifier, a status checker, a chain resolver, a revocation checker, or the chain rules themselves.
  A `RefusalError` it throws still gives its own code and words, with no ending.
- A chain that the resolver answered and that does not link, or that descends from a root that is not admitted, where the refusal names only the credential presented.

The ending names no cause, so it tells the presenter only what the fixed words already did, and the log has a line for each such refusal.
A resolver of your own whose `lastFailure` reports a detail the refusal does not show has it logged, as `[kya-os] the DID resolver could not resolve "<did>": <detail>`; on 1.25.0 the library logged no such detail.
A check that compares a whole reason, or its end, with one of these compares it with the ending added, so compare `code` instead.

### A chain may be any length, and a check has 30 seconds

A delegation may be re-delegated any number of times (SPEC.md §6.10), and a limit on that is the verifier's own policy, set as `maxChainLength`.
Through 1.25.0 one path applied a limit nobody had set: `verifyRequestDelegation`, `requireDelegation` and `readDelegationChain` refused a chain a request carried once it held more than 10 credentials.
They now read a carried chain of any length, as they always read a resolved one, and as `validateDelegationChain` and the delegation gate read every chain.
To keep the old limit, set `maxChainLength: 10`; the exported `MAX_DELEGATION_DEPTH` is that number.
`DEFAULT_CARRIED_CHAIN_LIMIT` is still exported, deprecated, and applied to nothing.

Length was never what a hostile presenter could spend, because of the order a chain is checked in.
The root must be one you trust before anything is read, each hop's issuer is the party a verified hop delegated to, status lists are read only once every hop's proof holds, and the first failure ends the check.
A delegate that adds 200 hops, each naming another party's host, has one of those hosts asked, not 200; SPEC-ENTITY-CARD.md §10.5 now requires that order of every verifier.

What a chain's own signers can spend is time: hosts they run can each answer just inside `dependencyTimeoutMs`.
So every check of a chain now has a time for all of it, `totalTimeoutMs`, 30 seconds by default: the chain's resolution, every hop proof or credential verification, and every status or revocation answer together.
`verifyRequestDelegation`, `requireDelegation`, `evaluateDelegationChain`, `evaluateRevocationChain`, `validateDelegationChain` and the middleware's `delegation` configuration each take it.
A check out of time is refused as `deadline_exceeded`, which is transient, and asks no dependency anything more.
Its reason ends `the delegation check did not finish within 30 seconds`, or `the revocation check did not finish within 30 seconds` from `evaluateRevocationChain`.
Under 1.25.0 a check of 10 credentials could wait 5 seconds on each DID document and each status list in turn, about 100 seconds in all.
If your dependencies honestly need more than 30 seconds for one check, raise `totalTimeoutMs`; a value that is not a number of milliseconds from above 0 to 2,147,483,647 is refused where `dependencyTimeoutMs` is.

`CascadingRevocationManager.revokeDelegation` refused to revoke a delegation more than 100 levels below its root unless you passed a larger `maxDepth`.
It now revokes one at any depth.
`maxDepth` is deprecated and still honoured when set, and one that is not a positive integer throws a `TypeError`, where 0 meant 100.

### Delegation gate

Under `holderBinding: 'enforce'`, the gate refuses a delegation whose subject is a did:key that does not encode an Ed25519 key, with the cause `unsupported_subject_key`, since a request proof is checked only with an Ed25519 key.
`isHolderBindingApplicable` is now true for every did:key, so such a subject is no longer let through as a bearer.
An issuer that names such a subject issues the delegation to an Ed25519 did:key or to a did:web instead.

A delegation credential whose `issuanceDate` is more than 120 s ahead of the verifier's clock, or cannot be read, is refused as `delegation_not_yet_valid`.
An issuer stamps `issuanceDate` with the moment it signs, so keep the issuer's clock and the verifier's within that tolerance.

A credential's `credentialSubject.id` must be a URL as it stands, with no unprintable character, as an issuer's is; any other is refused as `delegation_malformed`.
An agent that re-delegates writes its subject's DID there as it is, with no white space or control character around or in it.

The `KYA-OS-Session-Id` header that `buildOutboundDelegationHeaders` writes now carries an anchor of the session for the target's host, `sha256:` and 64 hex digits, and never the session id.
A downstream service that read the session id from it reads it as an opaque value that stays the same for every call of the session to that host.

`buildOutboundDelegationHeaders` reads a `targetUrl` with no scheme, as `host`, `host:port` or `host/path`, as that host.
Through 1.25.0 `api.example.com:8443` gave the delegation proof an empty `aud`, and `api.example.com/v1` gave it the whole string.
A downstream service that accepted either as its audience now accepts its own host.

`buildOutboundDelegationHeaders` throws for a delegation record that is not in force: one that is not active, is before its `notBefore` or past its `notAfter`, or names an audience that does not admit the server.
Check the record before forwarding the call, or catch the error and refuse the call.

### Card

`requireProof` throws a `TypeError` when it is built with a `minLevel` other than `"L3-minus"` or `"L3"`, where a level it does not rank, a misspelt one included, set no floor at all.
Pass one of the two levels, or leave `minLevel` out.

`verifyCardProof` and `requireProof` decide what a request proof's own claims decide before they read its key: whose key it names, its audience, the request it signs and its window.
A proof these refuse is answered with those reasons alone, and `resolveKey` and `resolveDidKeys` are not called for it.
Through 1.25.0 the key was read first, so such a proof could also report `key_unresolvable`, `did_keys_unresolvable`, `kid_not_in_did_document`, `alg_key_mismatch` or `invalid_signature`.
A check of yours that expects one of those beside a failed claim expects the claim alone.

A verdict about a status list reaches the presenter only once the list's proof verifies.
Until then the refusal names the list, `the status list at "<url>" could not be read or checked; the verifier's log says why`, and its reason and remedy go to the operator's log.
Read the log, not the refusal, to learn why such a list was refused.

A custom `StatusListResolver` that asks `acceptStatusList` before it verifies the list's proof throws that reason in an error that is not a `RefusalError`, so the verifier gives its words to the log.
Only a reason given once the proof has verified may be thrown as a `RefusalError` of code `status_signer_untrusted`.

A delegation hop past its `expirationDate`, or past its proof's `expires`, is refused whatever its `validUntil` says.
An issuer that set `validUntil` later than either sets them to agree.
A hop before its `issuanceDate`, held with the same clock tolerance, is refused as `delegation_not_yet_valid` whether or not it states a `validFrom`.
An issuer stamps `issuanceDate` with the moment it signs, or leaves it out.
A hop's `expirationDate`, its proof's `expires` and its `issuanceDate` are read as its `validFrom` and `validUntil` are, as an RFC 3339 date-time with its offset from UTC, so one with no offset, such as `2026-12-01T00:00:00`, or a date alone is refused as `delegation_malformed`.
An issuer writes each with its zone, as `toISOString()` does.

A pinned root's own status list on a private or local host is read only at the root's own did:web origin, host and port.
Bind any other list on a private host, and every list of a did:key root, to its signer in `statusListIssuers`.

A hop may now commit to its parent with `credentialSubject.parentCredentialDigest`, the SPEC §7.8 digest of the parent credential.
Sign each hop with `signDelegationCredential(hop, signer, { parent })` to write it.
A verifier checks the digest whenever a hop states it, and refuses a hop whose digest is not its parent's as `chain_invalid`.
A digest stated in any other form, `null` included, is not its parent's, and `verifyRequestDelegation` and `requireDelegation` refuse it as `chain_invalid`, as `evaluateDelegationChain` does, where they refused it as `delegation_malformed` before.
`signDelegationCredential` signs no hop that states one in another form.

### Delegation graph

When the ancestors the chain resolver resolved do not link to the presented credential, or link to it from a root that is not admitted, the refusal names only the presented credential, in fixed words, and the resolver's answer goes to the operator's log.
Each such refusal quotes the presented credential's id, and its `parentId` where it names it, as a JSON string, such as `Delegation "leaf" references parent "middle"`.
So does the refusal of a presented credential whose chain resolver answers no ancestors at all: `Delegation "leaf" references parent "middle" but the resolved chain is empty`.
A refusal of an ancestor's own signature, status, audience or attenuation still names that ancestor, as `Delegation middle invalid: ...` does.
Match a refusal on its `code`, not on its text.

`isRevoked` throws a `RefusalError` of code `status_unavailable` when the graph holds no chain from the delegation to a root, and `validateDelegation` checks the chain first, so it answers `valid: false` for such a delegation instead.
A caller of `isRevoked` catches the error, or calls `validateDelegation`.
`getRevokedInSubtree` asks `isRevoked` of each delegation in the subtree, so it throws that error too, once one of them has no such chain, and returns no partial list.
A caller of `getRevokedInSubtree` catches it, and reads the subtree again once the graph holds the missing node.

A storage provider that implements `registerNodeAtomic` changes nothing of the parent but adding the child's id to its `children`, so a revocation of the parent stored in between is kept.
It also refuses, storing nothing, a node whose parent is not stored, or is stored as `removed`, the record `removeDelegation` leaves of a delegation removed while revoked: throw a `RefusalError` of code `delegation_revoked` for that one, as `MemoryDelegationGraphStorage` does.
`DelegationGraphManager` reads the parent again in its turn, but when another process removes the parent between that read and the write, only your `registerNodeAtomic` can refuse the child, which would otherwise hang under a revoked record.

A re-delegation must copy, as written, every member of `constraints` and of `constraints.crisp` its parent states that the chain walk does not interpret, and must not widen its parent's budget.
An agent that re-delegates copies those members from its own credential; one that does not is refused as `chain_invalid`.
Under a parent's `fixed` budget window, a re-delegation states no window, a `fixed` window of the same `durationSec`, or a `rolling` window at least as long; a `fixed` window of another length is refused as `chain_invalid`.
SPEC.md §6.3 now says where a `fixed` window starts: it counts from the Unix epoch in consecutive spans of `durationSec`, not from the credential's own start, so a re-delegation that states its parent's `fixed` window has the parent's windows.
An enforcer of your own that counts a `fixed` window from any other start must count it from the epoch.

`removeDelegation` throws, removing nothing, for a delegation with others registered under it.
To remove a whole subtree, call `removeDelegation(id, { subtree: true })`, and when it throws a `SubtreeRemovalError`, call it again.
A removed delegation that reads as revoked stays as a revoked record, and its id cannot be registered again, whether or not it has a status list entry.
Registering a delegation again under that id, or under that record as its parent, is refused with a `RefusalError` of code `delegation_revoked`.
One with an entry was deleted whole in 1.25.0, and a delegation registered again under its id read as not revoked, even when the entry had not recorded the revocation.
Register a new delegation under a new id; a removed delegation that never read as revoked is still deleted whole, and its id registers again.

A change to the graph may throw a `RefusalError` of code `deadline_exceeded`, which is transient and names the node, when another change to that node held it past the wait; the change was not made.
Make the change again.
A revocation that could not mark a node so throws a `RevocationStalledError`, a `RefusalError` of that code, once it has walked the whole subtree, and carries the walk's `events`, `stalled`, `unrecorded` and `unchanged` reports.
`onRevoke` is told of a delegation only once its revocation landed, marked in the graph or set on its status list, so it is not told of a node whose turn did not come and that has no entry set.

### Audit ledger

`evaluateAuditJournalProviderContract` now fails a journal whose compare-and-append is not atomic: one that commits more than one of several concurrent appends on one expected head, or accepts an expected head that is no longer the head.
`evaluateAuditObserverProviderContract` now fails an observer that accepts a checkpoint whose signature does not verify.
Without `fixtures.fork`, it reports the check that an observer refuses a larger checkpoint that does not extend the observed tree as `skipped`; pass `fork` to run it.
An adapter that passed the 1.25.0 contracts runs them again before upgrading.

The recorder and the checkpoint builder now verify the journal entries they read by default when the signer's key is a private JWK, a `KeyObject` or an extractable `CryptoKey`, and refuse an entry that does not verify with `AUDIT_JOURNAL_FAILURE`.
The checkpoint builder holds every leaf of an epoch to the recorder key the epoch's genesis entry names, and refuses a leaf under any other with `AUDIT_JOURNAL_FAILURE`.
A builder that signs with the recorder's own key verifies every leaf.
A builder that signs with a key of its own keeps working: when the genesis names another key, it trusts the epoch's leaves as written, and warns once per process for that key.
It still recomputes the digest of each leaf it trusts, and of the genesis on every run, and refuses one whose core is not the one its digest was made from.
Pass `signatures`, resolving the recorder's key, to verify them.
With a non-extractable `CryptoKey`, or a signer of your own without `verifier()`, they derive a verifier from the signer's `ref` when it names an Ed25519 did:key the signer signs with, which they check by having the signer sign one self-check payload when they first read the journal.
For any other signer, pass `signatures` to either; otherwise the journal is trusted as written, with a warning once per process.

`kya-audit verify` evaluates a bundle at the present time.
So under `keyRevocationMode` `current` or `both`, or with `requiredCheckpointFreshnessMs`, a bundle that exited 0 when it was made can exit 1 later, once a key it was signed with has ended or its checkpoint has grown stale.

### Audit bundle and proofs

A replay bundle reports checkpoint integrity, or observation integrity, as `indeterminate`, and fails AAP-3 or AAP-4, while its selections run past its last checkpoint, or past its last observed or anchored one.
Export ranges that end inside a checkpoint's tree.
Content in a bundle outside its selections gets scope completeness `invalid`.

A proof verifier now returns the meta its signature covers as `result.meta`.
Read that, not `proof.meta` as received: a member no signature covers is not in it, and an optional claim written as an empty string is absent from it.
Keep data no signature covers outside a proof's meta.
A valid result now carries `meta`, so a deep-equality check against `{ valid: true }` changes to check `valid` alone or to expect `meta`.

`generateProof` now leaves out of `meta` an option the detached proof schema does not name, an optional claim given as `""`, and any option named after a member the generator sets itself: `did`, `kid`, `ts`, `nonce`, `audience`, `sessionId`, `requestHash`, `responseHash` or `prf`.
The JWS it signs is unchanged, since such a member never reached its payload, but `meta` as it goes on the wire can lose it.
A caller that read such a member back from a proof's `meta` keeps it beside the proof instead.

### Audit records whose key has ended

Once a verification policy no longer lists a recorder key as valid at `verifiedAt`, the entries and checkpoints it signed read `indeterminate`, with `AUDIT_KEY_ENDED_UNDATED`, unless evidence the signer does not control dates them before the key ended.
Until now they read `valid` on the time they state, which whoever still held the key could write.
This applies under every `keyRevocationMode`, never makes a dimension `invalid`, and leaves the exit code of `kya-audit verify` as it was, since that exits 1 only for an `invalid` dimension.
A key that is still valid at `verifiedAt` is taken at its word as before.

The evidence an ordinary rotation leaves is the successor epoch's genesis, signed by the new key and committing to the old epoch's terminal checkpoint: it keeps every record that checkpoint holds `valid`.
Give it to the verifier:

- In a replay bundle, as a component of media type `AUDIT_BUNDLE_MEDIA_TYPES.successorGeneses`, whose content is the array of successor geneses, beside the epoch's entries and its terminal checkpoint.
  A successor epoch the bundle selects already carries its genesis.
- Outside a bundle, in `AuditVerificationContext.successorGeneses`, with the terminal checkpoint in `checkpoints` and the epoch's entries from its genesis, so the checkpoint's root can be recomputed.

Set the old key's `validUntil` at or after the successor genesis's `recordedAt`, or end the key with `validUntilCheckpoint` at the terminal checkpoint: a genesis dated after the old key's end dates nothing before it.
A checkpoint signed by another key that is still valid, an observation by an observer whose key is still valid, a supporting anchor and a checkpoint the policy ends a key or an epoch at date records too.
A successor genesis that dates nothing, because it does not verify or commits to another checkpoint than the one carried, is reported as `AUDIT_SUCCESSOR_GENESIS_MISMATCH`, also `indeterminate`.

A verifier with no clock takes any key with an end as ended.
Give `AuditArtifactVerifier` its `verifiedAt` option, and `verifyAuditBundle` the new `verifiedAt` dependency when it builds its own verifier.

A bundle exported before this release carries no successor geneses.
It reads as it did while every key that signed it is still valid at `verifiedAt`.
Once its recorder key has ended, its entries and checkpoints read `indeterminate` unless it carries other evidence that dates them, such as a selected successor epoch, an observation or a supporting anchor; export it again with the successor genesis to read them `valid`.
Nothing dates an export, so once its exporter key has ended the bundle's cryptographic integrity reads `indeterminate` whatever it carries; export it again under a valid key.
Observation receipts are read as before.

A consumer that lists every audit reason code adds `AUDIT_KEY_ENDED_UNDATED` and `AUDIT_SUCCESSOR_GENESIS_MISMATCH`.

## From 1.24.0

### The delegation gate shows the failure your DID resolver reports

The delegation gate asks `delegation.didResolver` first, then the resolver `delegation.didResolvers` configures for the DID's method, then its own did:key and did:web resolvers, and goes on to the next whenever one finds no document.
On 1.24.0, when none found one, the refusal showed the failure the last of them reported, so the gate's own did:web read replaced the failure your resolver reported through `lastFailure`.
The refusal now shows the failure of the first resolver that reported one, yours before the gate's, as `lastFailure` has documented since 1.23.0.
The gate still asks its own resolvers after yours, and uses a document one of them finds.
The rule for what the presenter sees of a failure is unchanged: its detail only where one of the library's resolvers decided it from the DID alone, or where the deadline passed.

| If you | Do this | Effect |
| --- | --- | --- |
| Give the gate a resolver that wraps one of the library's | Pass its failure on, as `lastFailure: (did) => inner.lastFailure?.(did)`. | The refusal is coded by your resolver's failure. A resolver that reports none leaves the refusal to the next one that does, as before. |
| Set `development: true` on the middleware only so that the gate's own did:web read would not refuse a local name your resolver reads in development | Nothing; once your resolver passes its failure on, the setting is no longer needed for that. | The gate's refusal of the local name no longer replaces your resolver's failure. |
| Match the reason or code of a refusal where your resolver and the gate's own both found no document | Expect your resolver's: a document of another DID is `did_invalid` with no detail, where 1.24.0 gave the gate's `host_refused` and its detail. | The reason and code follow the resolver you chose. |

### A `didResolvers` entry that throws is answered as `didResolver` is

On 1.24.0 the delegation gate swallowed an error a resolver in `delegation.didResolvers` threw: it logged nothing, and refused the DID as `did_unavailable` with no cause, so its log said only that the resolver might not serve the DID's method.
A throw now ends the resolution as one of `delegation.didResolver` does.
A `RefusalError` it throws is the refusal's code and words, as documented for any resolver of yours.
Any other error is logged once, as `[kya-os] The DID resolver delegation.didResolvers configures for "<method>" threw resolving "<did>": <message>`, and the DID is refused as `did_unavailable`, transient, with the reason `Could not resolve issuer DID: "<did>"` and none of the error's words.
Where `delegation.didResolver` was asked first and reported why it found no document, the refusal shows that failure, as above.

| If you | Do this | Effect |
| --- | --- | --- |
| Throw a `RefusalError` from a `didResolvers` entry to refuse a DID | Nothing. | The refusal takes its code and words, where 1.24.0 gave `did_unavailable` and none. |
| Let a `didResolvers` entry throw on a failure | Nothing; look for the warning above in your log. | The refusal is `did_unavailable` as before, and the error is no longer lost. |

### A checkpoint conflict says whether the journal forked

`AuditCheckpointBuilder.createCheckpoint` refused two different events with the same `AUDIT_CHECKPOINT_CONFLICT` and, from 1.17.0, the same `details`, `{ treeSize }`.
One is a lost race: another signer stored a checkpoint over the same tree first, and the stored checkpoint stands.
The other is a fork: the journal no longer holds the tree of a checkpoint already signed, because it was rewritten or restored.
Only the message told them apart, so code that took a conflict with a tree size for a lost race took a fork for one too.
A third event read as a lost race, message and all: a checkpoint the store already held at the tree size over another tree, as two diverged copies of a journal produce.

Every `AUDIT_CHECKPOINT_CONFLICT` the builder and `MemoryAuditCheckpointObserver` raise now names why in `details.reason`, `lost-race` or `fork`, as AUDITABILITY.md, "Checkpoints, observations, and anchors", has it.
`isLostCheckpointRace(error)` is true for a lost race alone.
The code, `details.treeSize`, and the messages of a lost race and of a rewritten journal are unchanged.
A checkpoint stored over another tree is now a `fork`, with the message `A checkpoint over a different tree already exists at this tree size`.

| If you | Do this | Effect |
| --- | --- | --- |
| Take an `AUDIT_CHECKPOINT_CONFLICT` that carries a `details.treeSize` for a lost race | Call `isLostCheckpointRace(error)`, and treat every other conflict as a fork. | A fork is no longer taken for a lost race. |
| Match the message `A different checkpoint already exists at this tree size` | Call `isLostCheckpointRace(error)` instead. | The match still finds every lost race, and no longer takes a checkpoint stored over another tree for one. |
| Alarm on every `AUDIT_CHECKPOINT_CONFLICT` | Nothing, or leave out the conflicts `isLostCheckpointRace` accepts. | Every fork keeps the code. |

### Send the delegation credential downstream

`buildOutboundDelegationHeaders` takes the delegation credential as `credentialJwt`, the compact VC-JWT its issuer signed, and sends it unchanged as `KYA-OS-Delegation-Credential`.
SPEC.md §8.1 makes that header authoritative: a downstream service that follows it derives the granted scopes and the chain from the credential, and never from `KYA-OS-Delegation-Chain`.
On 1.24.0 the helper had no way to send it, so such a service could authorize nothing the helper sent.

| If you | Do this | Effect |
| --- | --- | --- |
| Call `buildOutboundDelegationHeaders` | Pass `credentialJwt`: the VC-JWT the agent presented, or a grant's `credentialJwt`. | The headers carry `KYA-OS-Delegation-Credential`. |
| Call it without `credentialJwt` | Nothing breaks; look for the warning below in your log, and pass the credential. | The headers are as on 1.24.0, with no credential header. |
| Pass the credential object, or its JSON text | Pass its VC-JWT instead. | The call throws a `TypeError` that names `credentialJwt` and does not repeat the value. |
| Verify these headers downstream | Verify the credential with `DelegationCredentialVerifier.verifyDelegationJwt`, as `examples/outbound-delegation` does. | Authorization follows the credential's signature, expiry, status and scopes. |

The first call in a process without `credentialJwt` warns once through `logger.warn`, in fixed words that hold nothing the caller or the agent passed: `[kya-os] buildOutboundDelegationHeaders was given no credentialJwt, ...`.
The warning is shared across package copies in the process.
A credential that arrived as a JSON object with an embedded proof has no VC-JWT form until its issuer signs one, so it cannot be sent in this header.
A future major version may require `credentialJwt`.

## From 1.23.0

### Hosts a presenter names are resolved and pinned

`RuntimeFetchProvider` now resolves the host of every did:web and status-list read before it connects, every redirect included, where the runtime resolves names, as Node does.
It refuses a host with any address that is not public, and connects only to the addresses it checked, trying each in turn as `fetch` did, so a public-looking name such as `did:web:169.254.169.254.nip.io` no longer reaches the cloud metadata address, and a second lookup cannot rebind the connection.
On 1.23.0 the rule read the URL alone.
The presenter is told only that the DID or the list could not be read, with the code a name that does not resolve gets, `did_unavailable` or `status_unavailable`, both transient, so the code tells nobody what your DNS answered; the log says `host_refused` and names the host and the address.
A refusal the URL decides by itself, such as an IP literal or a local name, keeps `host_refused`.
`SafeFetch`, and so `createRevocationChecker` and the Card readers, codes a name its lookup finds private the same way, where 1.23.0 coded it `host_refused`.

| If you | Do this | Effect |
| --- | --- | --- |
| Verify DIDs or status lists hosted on private addresses, such as an internal registry | Pin the DIDs in `trustedRootIssuers`, bind the lists in `statusListIssuers`, or set `allowPrivateNetworkHosts: true` on the provider. | Those reads go through the provider's own `fetch` wherever the host is. A redirect from a URL you pin or bind to one you do not is held to the rule, so bind each URL a list moves to. |
| Build `RuntimeFetchProvider` or `DidWebResolver` yourself | Give it `trustedRootIssuers`, and the provider `statusListIssuers`, as you give the verifier. | The middleware does this itself for the provider and resolver it builds. |
| Fill `trustedRootIssuers` from the chain you are checking, as a script that checks the soundness of any chain might | Set `allowAnyRootIssuer: true` instead, and pin only roots you chose yourself. | A pinned DID is yours, so it is read even on a private host: pinning the root a presenter names lets the presenter choose a host on your network. On 1.23.0 the same pin already accepted any chain, but read no private host. |
| Serve a status list over http, on any host | Serve it over https, or bind its exact URL in `statusListIssuers`, the provider's or `createRevocationChecker`'s. | A list a presenter names, and every redirect, is read over https alone, under `allowPrivateNetworkHosts` and on a private host too: over http, an on-path party can replay an older signed list from before a revocation. On 1.23.0 http was read from any host the rule admitted. An exact URL you bind is read over http on any host; an origin binding is `https://` alone, and `development: true` still reads http from a private or local host. `createRevocationChecker`, which read https alone on 1.23.0, now reads an exact http URL its `statusListIssuers` binds too, through `SafeFetch`'s `operatorNamed`, and a pinned root's own list over https alone. |
| Put credentials in a URL a reader reads, such as `https://user:secret@host/` | Take them out of the URL, and send them in a header: the cheqd resolver's `headers`, or a `fetch` of your own. | Every reader refuses such a URL before any request, first or redirected, as the runtime's `fetch` does; `SafeFetch` and the pinned connection sent them to the host as Basic credentials. |
| Serve DID documents or status lists compressed | Serve them gzipped, or not compressed. | The pinned connection sends `Accept: */*`, `User-Agent: node` and `Accept-Encoding: gzip`, as the runtime's `fetch` did, and decodes gzip under the byte cap, which holds the decoded body. A body in another coding, such as `br`, is refused, and the log names the coding. |
| Stub the global `fetch` in tests that read through `RuntimeFetchProvider` | Pass `lookup` and `transport: fetchTransport`, or a `FetchProvider` of your own. | Reads no longer reach the global `fetch` unless the provider's lookup says the host is public. |
| Route `node:https` through a proxy, with a package such as global-agent, or set options on `https.globalAgent` | Have the global `fetch` take the same proxy and pass `transport: fetchTransport`, or pass a `transport` of your own. | A pinned read, `SafeFetch`'s included, connects to the address it checked over a connection of its own. On 1.23.0 `SafeFetch`'s went through `https.globalAgent`, so it could reuse a socket pooled for another request, or go through a proxy installed there. It keeps that agent's TLS settings, such as a `ca`, and nothing else. |
| Run on a serverless runtime where the pinned connection fails | Pass `transport: fetchTransport`. | It connects by name after the check, as `SafeFetch`'s option does, which reopens the rebinding window: the connection's own lookup may answer an address the check never saw. |
| Route the global `fetch` through a proxy, with undici's `setGlobalDispatcher(new ProxyAgent(...))` or `EnvHttpProxyAgent`, or Node's `NODE_USE_ENV_PROXY=1` and `HTTPS_PROXY` | Nothing, but have the proxy refuse private and local addresses. | Reads the proxy carries go through `fetch`, as on 1.23.0, held to the URL alone, and the provider warns once. A host `NO_PROXY` names is resolved, checked and pinned, as it would go straight to the host. |
| Route the global `fetch` through a dispatcher of your own that proxies, or through undici's proxy agents composed with interceptors, or serve tests through a global `MockAgent` | Pass `transport: fetchTransport`, with a `lookup` in tests. | Any dispatcher other than undici's `ProxyAgent` and `EnvHttpProxyAgent`, including either one composed with interceptors, which may resolve the host and connect on their own, is taken to connect straight to the host, so reads are pinned around it unless the transport is `fetchTransport`, which makes each checked request through `fetch` by name. |
| Keep a pinned root's status list on a private host | Pass `verifyHopProof` to `evaluateDelegationChain`, and to `verifyCard` the `trustedRootIssuers` you pin; `verifyRequestDelegation` and `requireDelegation` need nothing. | `createRevocationChecker` reads the list the root's own credential names on any host, pinned, once that credential's proof has verified, and reads the lists `statusListIssuers` binds on any host too. |
| Bind a status-list URL or origin in a form the URL parser writes otherwise, such as with `:443` or an upper-case host | Where a redirect leads to that list, bind the form the warning names as well. | The binding still holds a status entry that names it as written. A redirect, matched as the parser writes the URL it resolves to, never reaches it, and `RuntimeFetchProvider` and `createRevocationChecker` say so once when configured. |

```ts
import { RuntimeFetchProvider, fetchTransport } from '@kya-os/mcp';

const fetchProvider = new RuntimeFetchProvider({
  trustedRootIssuers: ['did:web:registry.corp.example'],
  statusListIssuers: { 'did:web:registry.corp.example': ['https://status.corp.example'] },
  // Only where the pinned node:https connection fails, as on some serverless runtimes:
  // transport: fetchTransport,
});
```

A custom `FetchProvider`, or a subclass of `RuntimeFetchProvider` whose `fetch` is its own, makes its own connections, so the rule still reads its URLs alone.
So does every provider in a runtime that resolves no name, such as a Cloudflare Worker or a browser, whose egress must refuse private addresses.
Each logs once, with its reason, that its reads are held to the URL alone.
A root credential whose proof fails, or is not checked, has its list read as one the presenter named, so a chain that claims your pinned root cannot point the checker at a private host.

### Check hop proofs before reading status

| If you | Do this | Effect |
| --- | --- | --- |
| Call `evaluateDelegationChain` | Pass `verifyHopProof: createDelegationProofVerifier({ didResolver })` in its context. | Local checks run first, then every hop proof, then status, with both walks sequential and root to leaf. |

```ts
const verdict = await evaluateDelegationChain(chain, checkRevocation, {
  resource,
  resourceOwner,
  verifyHopProof: createDelegationProofVerifier({ didResolver }),
});
```

The first failed proof refuses the chain with its `code`, `transient`, a `hop N: ...` reason and `fresh: false`, without reading any status list or verifying later hops.
The existing `dependencyTimeoutMs` bounds each proof-verifier answer as well as each status-checker answer; its default is 5 seconds per answer.
A verifier that throws `RefusalError` preserves its code and presenter-safe message; an unexpected exception is `runtime_error`, with its words logged only for the operator.
The library's proof verifier preserves DID-resolution outage codes when passed directly, as it does for `verifyRequestDelegation`.

Without `verifyHopProof`, results remain as in 1.23.0 and the first call that reaches status evaluation warns through `logger.warn` that status is read without checking hop proofs and names the option to pass.
The warning is shared across package copies in the process.
**`verifyHopProof` becomes required in the next major version.**
`verifyRequestDelegation` and `requireDelegation` already require this verifier, and keep their verification order and refusal precedence.

### A Card reaches L3 only on a proof its own DID signed

`verifyCard` now lifts a Card to L3 only when the live proof's `did` is the Card's own `id`.
It compares the two as `resolveCard` compares a fetched Card's `id` with the DID it was resolved for: a did:web host in any case and each segment in one percent-encoding, and any other DID as written.
On 1.23.0 a valid proof by any DID lifted the Card, so a caller holding any key could present another Entity's Card at L3.
A Card whose proof another DID signed now verifies at L2, with the same `ok`.
Its `proof` still reports the verifier's verdict and the DID that signed it, and the accountability verifier still receives that DID as `proofDid` for the leaf join.
An Entity that signs its requests with a key of a DID other than its Card's reaches L3 by signing with a key its Card's own DID lists.

### A Card's did:web DID is read as the did:web resolver reads it

`resolveCard`, `didWebToCardUrl` and `didWebToDidDocUrl` now map a did:web DID through the did:web resolver's own parser.
A DID whose host decodes to more than a host, or one of whose path segments decodes to an empty segment, a dot-segment or one that holds a separator, a query or a `%`, names no URL.
Examples are `did:web:example.com:bob:..:alice`, `did:web:example.com:bob:%252E%252E:alice` and `did:web:example.org%40example.com:alice`.
`resolveCard` rejects such a DID before any request, with `resolveCard: "<did>" names no URL`, and `didWebToCardUrl` and `didWebToDidDocUrl` throw for it.
Before, the Card resolver decoded a DID with no check, so a DID under bob's path resolved the Card alice serves, and userinfo in the host fetched from another host.
A DID that names a URL maps to the same URL as before, a port, an IP literal, an internationalized name and an encoded `:` inside a segment included.

### The cheqd resolver follows a redirect by hand

`DidCheqdResolver`, `createDidCheqdResolver` and `cheqdResolver` now read the resolver endpoint as a did:web or status-list read is read.
Each request asks the provider's `fetch` for `redirect: "manual"`, and the resolver follows at most 3 redirects itself, refuses a step from https down to http, and sends an origin other than the resolver's only the CORS-safelisted request headers and the request's `Cache-Control` and `Pragma`.
On 1.23.0 the runtime followed redirects itself, up to 20 in Node, to any host, and sent every header the `headers` option sets, such as an API key, to wherever they led; Node drops only the credentials it knows, such as `Authorization`.
The operator names the resolver, so its host, and any host a redirect leads to, may still be private or local; the resolver URL, and each redirect, must be an absolute http or https URL.
A resolver that redirects more than 3 times, or from https to http, now resolves no document: the failure's `cause` is `unavailable` or `host_refused`, and the log says why.
A custom `FetchProvider` given to the resolver must pass `redirect` on and return a response that names the URL asked for, or none, as "A custom `FetchProvider` whose response names a URL other than the one asked for" says below.
`CheqdDidRegistrarClient` now posts to the registrar through the same checked redirects, but a POST follows only a 307 or 308 on the registrar's own origin, sending the same headers and body again; on 1.23.0 the runtime followed the registrar's redirects too, to any host, with the request body and `headers`, and took that host's answer as the registrar's.
A 301, 302 or 303, or a redirect to another origin, from http to https included, now makes `createDid`, `updateDid` and `createResource` reject with an error that says so, and the log names the origin; if your registrar URL redirects, set `registrarUrl` to the URL it redirects to.
In a browser, which hides where a redirect leads, a resolver that redirects resolves no document.

### A Card that declares a revocation entry needs a checker

| If you | Do this | Effect |
| --- | --- | --- |
| Call `verifyCard` on Cards that may declare `revocation` | Pass a `statusListChecker`, such as `createRevocationChecker` with `verifyStatusList: createStatusListProofVerifier(...)`. | The Card's entry is read, as before when a checker was given. |
| Call `verifyCard` only on Cards that declare no `revocation` | Nothing. | The Card is verified as before. |
| Use `requireDelegation` or `verifyRequestDelegation` | Nothing: they already require `checkRevocation`, and they do not verify a Card's own entry. | None. |

A Card's `revocation` entry is its kill switch: the list at the entry's URL says whether the Card was revoked.
Until 1.23.0, `verifyCard` ignored the entry when no `statusListChecker` was given, so a revoked Card verified `ok: true`, with no `revocation` in the result.
Now such a Card is refused, as an accountability or attestation that no verifier checks is: `ok: false`, with `code: 'configuration_error'` and `transient: false`, and the level collapses to L1.
The result's `revocation` is `{ revoked: true, fresh: false }`, with the `reason` `the Card declares a revocation entry and no statusListChecker was supplied to check it`.
`revocation` is now in the result whenever the Card declares an entry.
A Card that declares no `revocation` is not checked, and needs no checker.

### A status list outside its validity window is refused

| If you | Do this | Effect |
| --- | --- | --- |
| Publish status lists that state a `validUntil` or an `expirationDate` | Republish each list before that time passes, with a new window, by more than the longest cache your verifiers keep a list for. | A list past its end no longer clears a credential anywhere. |
| Verify with a status list that has passed its `validUntil`, or has not reached its `validFrom` | Have its issuer republish it; nothing to change in your code. | The credential is refused as `status_unavailable`, which is transient, until the list is republished. |
| Require `fresh`, or L3, from a verdict | Nothing. | An out-of-window list is refused before the freshness gate, rather than demoted by it. |
| Wrote your own `StatusListResolver` or `BitstringRevocationChecker` | Read a list only when `acceptStatusListValidity(list, Date.now())` accepts it, once its proof verifies, and otherwise throw its reason as a `RefusalError` of code `status_unavailable`. | Your reader decides as the library's do. |

A status list's proof does not tell its versions apart, so an earlier version of a list, signed before a credential was revoked, still verifies.
Until 1.23.0, a list past its own `validUntil` (or `expirationDate`) still cleared a credential: the verdict read `fresh: false`, which only a verifier that required `fresh` refused, so `requireDelegation`, `verifyRequestDelegation`, `evaluateDelegationChain` and `verifyCard` passed.
Now every status-list reader in the library reads a list only inside the window it states: the Card's revocation checker, `createRevocationChecker`, with or without `verifyStatusList`; `CheqdStatusListResolver`; `StatusList2021Manager`; and the conformance reference adapter.
A list past its `validUntil`, before its `validFrom`, or stating either bound as something that is not a date is refused as `status_unavailable`, with `transient: true`, whatever its bits say.
A list that states neither `validUntil` nor `validFrom` reads the VC 1.1 `expirationDate` and `issuanceDate` in their place, and a list that states no end is read as before.
The bounds are inclusive.

The reason quotes the time the list states, and names the member it went by:

| List | Reason |
| --- | --- |
| Past its end | `status list expired at "2026-11-15T00:00:00Z" (its validUntil)` |
| Before its start | `status list is not valid until "2026-12-01T00:00:00Z" (its validFrom)` |
| A bound that is not a date | `status list states a validUntil ("never") that is not an RFC 3339 date-time with a time zone` |

The time comes from the list itself, once its proof has verified, never from the network.
The `fresh` of a library checker's verdict, and so of a chain walk over it, is now `true` for every list it reads; a checker of yours that answers from a cache still reports `false` for a verdict it did not read live.
`CheqdStatusListResolver` fetches a list again, rather than reading the copy it keeps, once that copy's window has ended.
`withStatusCache` keeps only verdicts read inside a list's window, and may serve one past that window's end for no longer than its `maxStalenessMs`.
Each bound is held with a clock tolerance, and must be an RFC 3339 date-time with its time zone, as the next section sets out.

### Dates in a window name one instant, and each bound has a clock tolerance

| If you | Do this | Effect |
| --- | --- | --- |
| Issue status lists or delegation credentials whose dates state no time zone, such as `2026-11-17T00:00:00` | Write each date with its zone, as `Z` or as an offset such as `-06:00`; `new Date().toISOString()` does. | Each verifier reads the date as one instant, wherever it runs. |
| Issue dates in another form, such as `2026-11-17` or `Tue, 17 Nov 2026 00:00:00 GMT` | Write each as an RFC 3339 date-time with its zone. | The same. |
| Publish a list or sign a hop whose `validFrom` is the moment you issue it | Nothing. | A verifier whose clock runs up to 120 seconds behind yours reads it at once. |
| Need a different tolerance | Set `maxClockSkewMs`, from 0, which holds each bound exactly, to 600,000, on each reader you build. | Every bound that reader holds moves by that much. |
| Wrote your own `StatusListResolver` or `BitstringRevocationChecker` | Nothing: `acceptStatusListValidity(list, Date.now())` now applies the default tolerance, and takes another as its third argument. | Your reader decides as the library's do. |

A time with no zone names no single instant, and `Date.parse`, which every window was read with until now, reads it in the zone of the machine it runs on.
So one list, or one delegation hop, was read in a window hours apart on two verifiers, and a list one verifier read another refused.
`Date.parse` also took forms RFC 3339 does not write, and rolled a day no calendar has, such as the 30th of February, into the next month.
Every date in a window is now read as an RFC 3339 date-time with its time zone, `Z` or an offset, by one parser, and anything else is refused by its text alone, the same way in every zone:

| Where | Bounds | Refused as |
| --- | --- | --- |
| Status lists, in `createRevocationChecker`, `CheqdStatusListResolver`, `StatusList2021Manager` and `acceptStatusListValidity` | `validFrom` and `validUntil`, or `issuanceDate` and `expirationDate` | `status_unavailable`: `status list states a validFrom ("2026-11-17T00:00:00") that is not an RFC 3339 date-time with a time zone` |
| Entity Card delegation hops, in `validateDelegationChain`, `evaluateDelegationChain`, `verifyRequestDelegation` and `requireDelegation` | `validFrom`, `validUntil` and each `ValidUntil` caveat's `date`, and the dates the narrowing check compares | `delegation_malformed`: `hop 0: validFrom "2026-11-17T00:00:00" is not an RFC 3339 date-time with a time zone` |
| VC 1.1 delegation credentials, in `isDelegationCredentialExpired` and the chain's stated expiry | `expirationDate` | `delegation_expired`, as an `expirationDate` that cannot be read always was |

VC Data Model 2.0 types `validFrom` and `validUntil` as `xsd:dateTimeStamp`, which requires a zone.
VC Data Model 1.1 lets an `issuanceDate` or `expirationDate` leave it out, and such a date is refused all the same, since it names no single instant.
Each date the library chooses itself, it writes with `toISOString()`, which states its zone, so no credential or list it dated is affected; a date you pass it, such as the `expirationDate` of `DelegationCredentialIssuer`, is written as you give it.

A list or hop stamped the moment its issuer published it, by an issuer whose clock runs a second ahead of the verifier's, was refused until the verifier's clock caught up.
Each bound of a status list's window and of a delegation hop's is now held with a clock tolerance, `maxClockSkewMs`, by one rule: a window is read from its start less the tolerance to its end plus the tolerance.
It defaults to 120 seconds, the proof verifier's default skew for a request's timestamp, and takes a number of milliseconds from 0 to 600,000, the proof verifier's longest.
Set it on `createRevocationChecker`, `CheqdStatusListResolver`, `StatusList2021Manager` (in its `options`), `requireDelegation`, `verifyRequestDelegation`, or the context of `validateDelegationChain` and `evaluateDelegationChain`.
Any other value throws a `TypeError` naming the option where the reader is built, as `[kya-os] maxClockSkewMs must be a number of milliseconds from 0 to 600000 (got -1)`, and rejects a chain as `configuration_error` where it is passed per call.
The tolerance does not reach a VC 1.1 delegation credential's `expirationDate` or `constraints`, nor a VC-JWT's `exp`, which are still held exactly; a VC-JWT's `nbf` keeps its 30 seconds.

### Cache TTL and size options are checked when they are set

Each option that bounds a cache a verifier or resolver keeps is now checked where that verifier or resolver is built, as `dependencyTimeoutMs` is, and a value it cannot keep entries by throws a `TypeError` naming the option.

| Option | Must be |
| --- | --- |
| `maxStalenessMs` of `withStatusCache`, `cacheTtl` of `DelegationCredentialVerifier`, `createDelegationVerifier`, `DidWebResolver`, `createDidWebResolver`, `DidCheqdResolver`, `createDidCheqdResolver` and `cheqdResolver`, `cacheTtlMs` of `CheqdStatusListResolver`, and `delegation.verificationCache.ttlMs` of `withKyaOs` and `createKyaOsMiddleware` | A finite number of milliseconds, 0 or more, where 0 keeps nothing. |
| `maxEntries` of `withStatusCache`, `maxCacheSize` of `DelegationCredentialVerifier` and `createDelegationVerifier`, and `delegation.verificationCache.maxEntries` of `withKyaOs` and `createKyaOsMiddleware` | A whole number greater than 0. |

On 1.23.0 a TTL that was not a finite number, such as the `NaN` that `Number(process.env.UNSET)` gives, or `Infinity`, never expired.
A "not revoked" verdict in `withStatusCache`, a verified list in `CheqdStatusListResolver` and a signature result in `DelegationCredentialVerifier` were then served for as long as the process ran, and a capacity of `NaN` never evicted.
The did:web and cheqd DID resolvers kept a document for ever under `Infinity`, and cached nothing under `NaN`.
The error reads, for example, `[kya-os] maxStalenessMs must be a finite number of milliseconds, 0 or more (got NaN)`.
An option left out keeps its default, and `withStatusCache` still requires `maxStalenessMs`, which has none.
Two values that used to turn a cache off now throw: a negative TTL, and a capacity of 0; set the TTL to `0` instead.
A string or `null` is refused, not converted, so read an environment variable with a default, as `Number(process.env.STATUS_TTL_MS ?? 60_000)`.

### Status-list remedies, proof canonicalization and the inflation cap

A checker that refuses a list another DID signed ends its reason with a `statusListIssuers` line that now binds the list's own URL, never its origin, which would let that DID keep every list at the origin on the word of one list it signed.
A reason that ended `; if "<signer>" signs this issuer's lists, name it in statusListIssuers: { "<signer>": ["<origin>"] }` now ends `; if "<signer>" signs the list at this URL, name it in statusListIssuers: { "<signer>": ["<url>"] }`.
Where the line cannot be printed whole, the reason ends `; if the list's issuer signs the list at this URL, bind the URL to it in statusListIssuers` in every case.
An operator who means the DID to keep every list at the origin still binds the origin, as "How to write `statusListIssuers`" says.

Status-list and delegation-hop proofs (`eddsa-jcs-2022`) hash the document in its RFC 8785 form with the package's own canonicalizer, which sorts the members of an object with a member named `toJSON` as it sorts any other.
The previous one wrote such an object's members in the order they arrived, so a proof another implementation made over it did not verify, and one this package made did not verify once its members were reordered.
A proof over plain JSON is unchanged, byte for byte.
`signStatusListCredential` and `signDelegationCredential` now throw a `TypeError` for a document holding a value with no JSON form, such as a member set to `undefined`, where they dropped it; leave such a member out instead.
The verifiers read such a document as not verified.

Every status-list reader now passes its decompressor a second argument, `{ maxBytes }`, typed `DecompressLimits`: the most bytes the bitstring may inflate to, 16 MiB, so that it can stop inflating there and reject rather than hand back a decompression bomb whole.
That is the `decompress` option of `createRevocationChecker`, and a `DecompressionFunction` given to `BitstringManager`, `isIndexSet`, `StatusList2021Manager` or `CheqdStatusListResolver`.
The shipped `statusListGzipCodec` stops at the cap it is given.
A decompressor that takes one argument still works, and the reader still checks its output after; one built on `DecompressionStream`, as in Workers, should stop reading once its output passes `maxBytes`.

### A chain's credential verifier answers within the deadline

`validateDelegationChain` now gives each call of its `verifier` `dependencyTimeoutMs` to answer, as it gives `resolveDelegationChain` and the `revocationChecker`.
In `wrapWithDelegation` that verifier resolves each credential's issuer DID and reads its status, so the two together now get `delegation.dependencyTimeoutMs`, 5 seconds by default.
A credential whose DID resolution and status read take longer than that between them is refused as `deadline_exceeded`, with the reason `Delegation "<id>" could not be verified: the credential verifier did not answer within 5 seconds`.
Where a DID or status host is that slow, raise `delegation.dependencyTimeoutMs`.

`validateDelegationChain` no longer throws for an answer it did not expect:

| What the chain walk gets | Refused as |
| --- | --- |
| A `resolveDelegationChain` answer that is not an array, such as `undefined` | `runtime_error` |
| A `verifier` that throws | `runtime_error`, or the code of the `RefusalError` it throws |
| A credential whose `constraints.audience` is neither a string nor an array, such as `42` | `chain_invalid` |

`wrapWithDelegation` refused each of these as `runtime_error` before, with the reason `Delegation credential could not be verified`.
It refuses a credential whose issuer DID is of a method only an object's prototype holds, such as `did:constructor:x`, as `did_invalid`, as any method it does not serve, where it refused it as `did_unavailable`.

### A scope under a delegation that grants none

A delegation that states no scopes, neither flat nor as CRISP matchers, grants no scope: `wrapWithDelegation` runs no tool for it.
A re-delegation under it was still accepted with any scope, so a delegate holding an identity-only or audience-only grant from a trusted root could sign itself any scope, and the gate ran the tool.
Such a re-delegation is now refused as `chain_invalid`, at any hop of a chain, with the reason `Delegation <child> widens scopes beyond parent <parent>, which grants no scope`.
`wrapWithDelegation` answers it as `delegation_invalid`, and `validateDelegationChain` and `validateScopeAttenuation` refuse it the same way.
A re-delegation that states no scope either is still accepted, so a chain used only for identity or audience keeps validating, and a tool still needs a scope to run.
One whose scope fields are not lists is refused, since it cannot be shown to grant nothing.
If a chain relied on the old reading, have the root issuer grant the scopes its re-delegations need.

### URLs read as they are checked

A did:web DID is percent-decoded once.
A host or path segment that still holds a `%` after that decode, such as `did:web:example.com:bob:%252E%252E:alice` or `did:web:example%252Ecom`, now names no URL, and the resolver refuses it before any request.
The URL parser and the server would decode it again, so `%252E%252E` became a dot-segment and two DIDs named one document.
A DID that writes each character it encodes once, a port as `%3A` included, resolves as before.

The private-network rule now hands the transport the URL as the parser writes it, the URL it checked, rather than the string it was given.
A custom `FetchProvider` is asked for `https://example.com/list` where it was asked for `HTTPS://Example.COM:443/a/../list`, and for a host in its ASCII form.
A test double that matches the URLs it is asked for by their exact text may need the parser's form.

`createSafeFetch`'s `timeoutMs` now bounds a whole read: the DNS lookup of each hop, every redirect hop and the body together, from the call.
It bounded each hop on its own, and the DNS lookup and a body a custom transport read lazily were not bounded at all.
The fetcher it returns also takes an optional second argument, `{ signal }`, as `fetch` does; the read ends with the signal's reason when it aborts.
The redirect cap is unchanged.

### Each Card DID is a DID as DID Core writes it

| If you | Do this | Effect |
| --- | --- | --- |
| Build, publish or validate Cards whose DID members are DID URLs, such as a key id ending in `#key-1`, or hold characters DID Core does not allow | Give each member the bare DID, with any other character percent-encoded. | The Card is accepted under `identity/card/v1.2.0`, and still under `v1.1.0`. |

A Card's DID members, `id`, `responsibleParty`, `principal`, and an attestation's `subject` and `issuer`, now take only a DID as W3C DID Core §3.1 writes one, of did:key or did:web (SPEC-ENTITY-CARD.md §4.1.1).
`CARD_DID_METHODS`, exported from `@kya-os/mcp/card`, lists the methods a Card's DID members take.
In 1.23.0 they took anything after `did:key:` or `did:web:`, so a DID URL passed validation and failed later, where the reason was harder to see: a key id such as `did:web:acme.example#key-1` given as `responsibleParty` never equals the root issuer of a delegation chain, and a DID with a path names another document.
`Did`, `EntityCardSchema`, `parseCard`, `resolveCard` and the published schema now refuse such a value.
The rule is DID syntax alone: whether a DID is a usable one of its method is still for its resolver to say.

| Value | Now |
| --- | --- |
| `did:web:acme.example` | Accepted. |
| `did:web:acme.example:agents:pay-1` | Accepted. |
| `did:web:localhost%3A8443` | Accepted: a port is percent-encoded. |
| `did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK` | Accepted. |
| `did:web:acme.example#key-1` | Refused: `is a DID URL: drop the "#key-1" fragment` |
| `did:web:acme.example?v=1` | Refused: `is a DID URL: drop the "?v=1" query` |
| `did:web:acme.example/agents` | Refused: `is a DID URL: drop the "/agents" path` |
| `did:web:has space` | Refused: `contains a space` |
| `did:web:acme.example` with a no-break space, U+00A0, at its end | Refused: `contains the white-space character U+00A0, which a DID writes percent-encoded` |
| `did:web:exämple.com` | Refused: `contains "ä", which a DID writes percent-encoded` |
| `did:web:acme.example:` | Refused: `ends with ":", so its last part is empty` |
| `did:web:acme.example:#key-1` | Refused: `has an empty part before "#key-1"` |
| `did:web:` | Refused: `has no method-specific id` |
| `did:web:ex%2` | Refused: `has a "%" not followed by two hex digits` |
| `DID:web:acme.example` | Refused: `starts with "DID:"; the scheme is written in lower case: "did:"` |
| `did:ion:abc` | Refused: `uses "did:ion", not did:key or did:web` |
| A string longer than 1,048,576 UTF-16 code units | Refused: `is longer than 1048576 UTF-16 code units` |

A refusal said `must be a did:key or did:web DID`, and now says what is wrong, as the table shows.
It is decided by the value alone and quotes at most 64 characters of it, so it may be shown to whoever presented the Card.
The library refuses a value longer than 1,048,576 UTF-16 code units for its length alone, before it reads the value's syntax, as no document it reads may hold more than 1,048,576 bytes; the published schema states no such bound.
To comply, give each member the bare DID: drop a fragment, query or path, since a key id belongs in `kid`, and percent-encode any character other than an ASCII letter, a digit, `.`, `-`, `_` and `:`, as a port is in `did:web:localhost%3A8443`.
Every DID the library itself mints already complies.

`schemas/kya-os-card.schema.json` moves to `https://schema.kya-os.org/v1/protocol/identity/card/v1.2.0`, since its five DID members refuse values the schema published at `identity/card/v1.1.0` accepts.
`v1.1.0` stays published as it is, and a document that names it is still validated against it.
Code that loads the file from the package and looks it up or `$ref`s it by `$id` names the new `$id`.
The A2A extension URI, `https://kya-os.org/a2a/ext/entity-card/v1`, pins only the major version, so it does not change.

The members that share the Card's DID schema follow the same rule: the request proof's `did` and `audience`, as `CardProofMetaSchema` reads them, and a Card delegation credential's `issuer` and its subject's `controller` and `invoker`, as `DelegationCredentialSchema` reads them.
The published delegation credential schemas, which take any DID, do not change.

### Conformance suite 1.6.0

The suite adds `delegation-chain/scopeless-parent-widening`, a re-delegation that states a scope under a parent that states none, which must be refused, and has 141 vectors.
`delegation-chain.json` is generated whole by one run, its earlier vectors signed again under that run's keys; the other 11 vector files change only their `version`.
`delegation-chain/tampered-signature` now changes the first character of the signature, since a change to the last can decode to the same signature.

### Conformance suite 1.7.0

The suite adds eight status-list vectors in a new file, `status-list-validity.json`, and has 149 vectors.
Each list is its issuer's own and verifies, so the window it states decides alone: a list inside its `validFrom` and `validUntil`, or its `issuanceDate` and `expirationDate`, must be read, and one past its end, before its start, with a `validUntil` that is not a date, or with a past `validUntil` beside a future `expirationDate` must be refused.
The other 12 vector files change only their `version`.

### Conformance suite 1.8.0

The suite adds `entity-card/revocation-unchecked`, the accountable agent card declaring a `revocation` entry with no status list supplied to check it, which must be refused, and has 150 vectors.
In `agent-accountable` and `accountability-join-broken` the agent card no longer declares a `revocation` entry, so each holds the accountability join alone; their ids and expected outcomes are unchanged.
`entity-card.json` is generated deterministically; the other 12 vector files change only their `version`.

### Conformance suite 1.9.0

The suite adds ten `signed-proof` key-retrieval vectors in a new file, `signed-proof-key-relationship.json`, and has 160 vectors.
Each supplies the signer's DID document rather than its key, so the verifier must select the key that document lists under `assertionMethod` before it verifies the proof, and must refuse an authentication-only or unlisted key, a key defined twice, a foreign controller or document, a foreign `kid`, or, with no `kid`, an unusable first `assertionMethod` entry.
The key-relationship generator writes this file and regenerates `delegation-chain-key-relationship.json` and `status-list-key-relationship.json` with fresh keys and the same cases and expected outcomes; the other 11 vector files change only their `version`.

### Conformance suite 1.10.0

The suite adds four status-list vectors to `status-list-validity.json`, and has 164 vectors.
A list whose `validFrom` states no time zone, a StatusList2021 list whose `expirationDate` states none, and a list whose `validUntil` is an HTTP date must each be refused; a list whose bounds are stated at offsets from UTC, one with nine digits of a second, must be read.
A verifier that reads a list's bounds with `Date.parse` fails the three refusals.
`status-list-validity.json` is generated whole by one run, its earlier vectors signed again under that run's keys with the same cases and expected outcomes; the other 13 vector files change only their `version`.

### Detached proof and CIMD keys follow their verification relationship

`ProofVerifier.fetchPublicKeyFromDID` now retrieves only a key the signer's own DID document lists under `assertionMethod`.
`didKeyedJwks` projects only keys the document lists under `authentication`, the purpose of OAuth client authentication.
Both accept referenced and embedded methods, require the method to be defined once, and require its id and controller to belong to the document's DID.

| Who is affected | What to do |
| --- | --- |
| Servers with hand-written DID documents that publish a proof-signing key outside `assertionMethod` | List that key under `assertionMethod` before signing detached proofs with it. |
| Entities whose CIMD client-authentication key is outside `authentication` | List that key under `authentication` before using it for `private_key_jwt`. |
| Verifiers that call key retrieval without a `kid` | Pass `proof.meta.kid`; without one, retrieval uses only the first `assertionMethod` entry and refuses an unusable first entry. |
| Operators retaining historical proofs | Keep the old signing keys listed under `assertionMethod` while those proofs are retained for verification. |

did:key documents and `buildDidWebDocument` already list their signing keys under both relationships and are unaffected.
A proof key outside `assertionMethod` is refused as `VERIFICATION_METHOD_NOT_FOUND`, with a reason naming the relationship.
A method controlled by another DID, or a document identifying another DID, is refused as `KID_DID_MISMATCH`.
There is no opt-out; `fetchPublicKeyFromDID` keeps its signature.
`verifyProof` and `verifyProofArtifact` still take the caller's key and perform no DID retrieval; the caller must enforce the relationship when obtaining that key.

## From 1.22.0

### Do I need to change anything?

Find your setup below; most need nothing.

| If you | Do this | Details |
| --- | --- | --- |
| Use `withKyaOs` or `createKyaOsMiddleware` with their defaults, gating no tool with `wrapWithDelegation`, with your DID documents and status lists on public hosts | Nothing. | |
| Gate a tool with `wrapWithDelegation`, or verify a request's chain with `requireDelegation` or `verifyRequestDelegation` | Name the issuers you trust: `delegation.trustedRootIssuers` on the middleware, `trustedRootIssuers` or `resourceOwner` on the Card guards; or set `development: true` when running locally. | [Trusted root issuers](#a-verifier-that-accepts-a-delegation-must-name-the-issuers-it-trusts) |
| Run locally, with did:web documents or status lists on `localhost`, a `*.localhost` name or a private IP | Set `development: true` on `withKyaOs` and on any resolver or reader you build yourself, and never in production, where it throws. | [Private hosts](#a-didweb-did-or-status-list-served-from-a-private-ip-address-or-a-local-name-such-as-localhost-as-in-development) |
| Read did:web documents or status lists from private hosts in production, such as an intranet | Give the fetch provider `allowPrivateNetworkHosts: true`. | [Private hosts](#a-didweb-did-or-status-list-served-from-a-private-ip-address-or-a-local-name-such-as-localhost-as-in-development) |
| Have status lists signed by a DID other than the credential's issuer | Once you know that DID signs your lists, add the one `statusListIssuers` line the refusal prints, such as `{ "did:web:issuer.example:status": ["https://issuer.example"] }`. | [`statusListIssuers`](#how-to-write-statuslistissuers) |
| Publish status lists with your own code | State each list's URL as its `id`, as `StatusList2021Manager` does. | [Status lists](#status-lists-held-to-their-credential) |
| Wrote your own `FetchProvider` | Pass `redirect` on and return a response that names the URL asked for, or none; a response read through `text()` or `json()`, such as what `createSafeFetch` or node-fetch v2 returns, works unchanged. | [`FetchProvider`](#a-custom-fetchprovider-given-to-the-didweb-or-cheqd-resolver-or-to-cheqdstatuslistresolver) |
| Wrote your own `StatusListResolver` | Answer `true` or `false` within 5 seconds and hold each list to its credential with `acceptStatusList`; one that wraps `createRevocationChecker` and passes on only the entry works unchanged. | [`StatusListResolver`](#a-custom-statuslistresolver-given-to-withkyaos-or-delegationcredentialverifier) |
| Wrote your own `DIDResolver` | Return a document whose `id` is the DID, within the limits and within 5 seconds; add `lastFailure` if you want a refusal coded by why a DID did not resolve. | [`DIDResolver`](#a-custom-did-resolver-delegationdidresolver-a-resolver-in-didresolvers-the-didresolver-of-delegationcredentialverifier-cheqdstatuslistresolver-createstatuslistproofverifier-or-createdelegationproofverifier-or-a-fetchproviderresolvedid-that-proofverifier-uses) |
| Sign with a key your DID document lists outside `assertionMethod` | List each signing key under `assertionMethod`, and update issuers before verifiers. | [`assertionMethod`](#signing-keys-and-assertionmethod) |
| Have a dependency that can take longer than 5 seconds to answer | Set `dependencyTimeoutMs` on whatever waits for it. | [Deadlines](#a-dependency-that-can-take-longer-than-5-seconds-to-answer) |
| Match on the text of a refusal's reason, in code or tests | Match on its `code` instead, and on `transient` to tell a failing dependency from a refusal, since many reasons were reworded. | [Refusal codes](#refusal-codes) |
| Send a `requireDelegation` or `verifyRequestDelegation` rejection to your client as it is | Send its `status` and `error` alone, since it now also carries `refusalCode` and `transient`, which are for your logs. | [Where the code is](#where-the-code-is) |
| Compare a verifier's result or a revocation checker's answer exactly, in tests | Allow for the new `code` and `transient` members, and for `reason` on a status that is not clear. | [Where the code is](#where-the-code-is) |
| Wrote a resolver, checker or verifier that throws to refuse in its own words | Throw a `RefusalError` with a code of the catalog; any other error still refuses, but its words now reach only your log. | [Your own](#a-verifier-or-checker-of-your-own) |
| Show your client the `reasons` of a `requireDelegation` rejection | Allow for a status checker's reason of up to 640 UTF-16 code units and a hop's of up to 512, where each was a short fixed text. | [Where the code is](#where-the-code-is) |
| Switch over `ProofVerificationErrorCode` with a check for exhaustiveness | Add a case for `OUTCOME_MISMATCH` and one for `DELEGATION_BINDING_MISMATCH`. | [Proof binding](#checking-a-proof-against-a-delegation-chain) |

This is a minor release, made for security.
Code that was correct on 1.22.0 keeps working, but for code that sends a guard's result whole, compares a result exactly or switches over `ProofVerificationErrorCode` exhaustively, as the table says.
What may be refused after you upgrade is input that was unsafe to accept, such as a status list another DID signed or a key outside `assertionMethod`; a private or local host, which one setting admits in development and another in production; or a reason whose wording changed, as "Changed refusal reasons" lists, which a refusal's code does not.
One setup no longer starts outside development: a server that gates a tool on a delegation, or a Card guard that verifies a request's chain, without naming the issuers it trusts, since it would accept a delegation an agent signs for itself; [Trusted root issuers](#a-verifier-that-accepts-a-delegation-must-name-the-issuers-it-trusts) says what to set.

### A verifier that accepts a delegation must name the issuers it trusts

A delegation chain's root is the issuer accountable for the authority the chain grants.
A verifier pins it by naming the issuers it trusts: `delegation.trustedRootIssuers` on the middleware, and `trustedRootIssuers` or `resourceOwner` on the Entity Card guards.
With no root pinned, a delegation from any issuer is accepted, including one an agent signs for itself, and 1.22.0 only logged a warning at startup on the middleware and said nothing on the Card.
Now, outside development, each refuses to run with no root pinned, with an error that names every fix:

- `wrapWithDelegation` throws when it wraps a tool.
- `requireDelegation` throws when it builds the guard.
- `verifyRequestDelegation` rejects the call, before it reads the chain.

A server that gates no tool on a delegation and calls neither Card guard needs no setting, and logs no warning.

What each setup has to do:

| Setup | Action |
| --- | --- |
| Gates no tool with `wrapWithDelegation` and calls neither Card guard | None. |
| Middleware accepting delegations from a known issuer, such as a consent host that signs with the server's own identity | Set `delegation.trustedRootIssuers` to that issuer's DID, as below. |
| `requireDelegation` or `verifyRequestDelegation` accepting chains from known roots | Set `trustedRootIssuers` to their DIDs, or `resourceOwner` to the one DID that owns the resource. |
| Runs locally | Set `development: true` on `withKyaOs` or in the guard's options, never in production, where it throws; or pin the root. |
| Accepts a delegation from any issuer on purpose | Set `delegation.allowAnyRootIssuer: true` on the middleware, or `allowAnyRootIssuer: true` in the guard's options. |

```ts
const kyaos = await withKyaOs(server, {
  delegation: { trustedRootIssuers: ['did:web:consent.example.com'] },
});

const delegationGuard = requireDelegation({
  resource: 'did:web:merchant.example',
  trustedRootIssuers: ['did:web:acme.example'],
  verifyHopProof,
  checkRevocation,
});
```

With `development: true` or `allowAnyRootIssuer: true` and no root pinned, each runs and logs one warning: the middleware when it wraps its first delegated tool, `requireDelegation` for each guard it builds, and `verifyRequestDelegation` once for each options object it is called with.
On the Card guards, `development: true` changes only this rule, and it throws while `NODE_ENV` is `production`.
`allowAnyRootIssuer` must be `true` or `false`, and setting it to `true` beside a pinned root contradicts the pin; either throws a `TypeError` when the middleware or the guard is created.
An empty `trustedRootIssuers` list is valid and trusts no issuer, so it refuses every delegation.
The lower-level `validateDelegationChain` that `@kya-os/mcp/delegation` exports enforces none of this: with no `trustedRootIssuers` it admits a root from any issuer, and it neither throws nor warns.
Code that calls it directly pins the root itself.
The middleware checks when a tool is wrapped, so wrap each delegated tool when the server starts: a server that wraps tools for each connection throws on its first request instead.

### Signing keys and `assertionMethod`

A delegation credential, a status list and a delegation hop verify only under a key their issuer's own DID document lists under `assertionMethod` (SPEC.md §6.2, §6.10, §11.5).
A key the document lists only under another relationship, such as `authentication`, or under none, no longer verifies one.
Update issuers before verifiers upgrade.

What each setup has to do:

| Setup | Action |
| --- | --- |
| did:key issuers | None: a did:key document lists its key under `assertionMethod`. |
| did:web documents built with `buildDidWebDocument` | None: every key is listed under `assertionMethod`. |
| `signDelegationCredential` and `signStatusListCredential` | None: each states `proofPurpose: "assertionMethod"` and names its key. |
| A `VCSigningFunction` you give `DelegationCredentialIssuer` or `StatusList2021Manager` | The proof it returns names the signing key in `verificationMethod`, and a `proofPurpose` it states is `assertionMethod`. |
| Hand-written did:web documents | List each signing key under `assertionMethod`, as below. |
| did:cheqd documents made with `@cheqd/sdk` before 5.3.3 | Update the DID as `src/integrations/cheqd/README.md` shows, since they list keys only under `authentication`. |

An issuer whose documents or credentials do not yet comply must:

1. List each signing key under `assertionMethod` of its own DID document, by reference or embedded.
   The method is defined once, has an id under the issuer's DID and a `type`, and names the issuer's DID as its `controller`.
2. Set each proof's `proofPurpose` to `assertionMethod`.
   Only the legacy proof profile of SPEC.md §6.2 permits an omitted purpose; the Card `eddsa-jcs-2022` profile requires it.
3. Name the signing key with a non-empty `kid` or `proof.verificationMethod`.
   A VC-JWT with no `kid`, or a status list read by `CheqdStatusListResolver` with no `verificationMethod`, is checked only with the first `assertionMethod` entry.
   Card `eddsa-jcs-2022` proofs must name their key.

### Issuer identifiers

A credential names its issuer, in `issuer`, in an issuer object's `id` and in a VC-JWT's `iss`, by a URL as written (SPEC.md §6.2).
A value with white space at either end, or with a control or format character, U+2028, U+2029, a character that renders as nothing by default or a lone surrogate anywhere, is refused before any DID is resolved.
The characters are a fixed list, `conformance/unseen-code-points.json`, the same on every runtime: Unicode's Cc, Cf, Zl, Zp and Default_Ignorable_Code_Point as of Unicode 17.0, such as a variation selector, a Hangul filler or a combining grapheme joiner.

### Delegations the gate cannot encode

The delegation gate refuses, as `delegation_invalid`, a delegation holding a value RFC 8785 cannot encode.
In 1.22.0 such a call threw a `TypeError` or ran the tool.
Its refusal code, in the operator's log line and the audit event, is `delegation_malformed`.
Issue no delegation that holds one.

### Refusal codes

Every refusal of a delegation credential, a delegation chain, an Entity Card, the delegation a request carries, a credential's status or the handshake's delegation verifier now carries a `code` from a fixed catalog, and `transient`, which says whether the same request may pass later.
A reason is text for people, and its wording changed in this release and may change in another; a code does not.
Branch on the code, and show or log the reason.
What the delegation gate of `withKyaOs` sends its client is unchanged: the same `error`, the same reason, and no new member.
A server of your own that sends its client a whole result, rather than the members the client needs, now sends the code too, as "Where the code is" says.

`REFUSAL_CODES`, its type `RefusalCode`, `isRefusalCode(value)` and `isTransientRefusal(code)` are exported from `@kya-os/mcp`, `@kya-os/mcp/delegation` and `@kya-os/mcp/card`.
A code has the name of a `KYA_OS_ERROR_CODES` value where the two mean the same.

```ts
import { isTransientRefusal } from "@kya-os/mcp";

const result = await verifier.verifyDelegationCredential(credential);
if (!result.valid) {
  if (isTransientRefusal(result.code)) {
    // A DID host, a status list or a dependency failed: refuse this call, and retry later or alert.
  } else if (result.code === "delegation_expired") {
    // Ask the user to delegate again.
  } else {
    // A verdict: refuse, and log result.reason for the operator.
  }
}
```

#### What each code means

| Code | The verifier refused because |
| --- | --- |
| `delegation_malformed` | The credential is not a well-formed delegation credential: it fails the schema, does not parse, is not plain data, nests too deep or holds a value that cannot be encoded, or its status entry is one no checker reads, such as one of another `statusPurpose`, one whose index is past the end of its list, or one that names its list by no string. |
| `delegation_expired` | The credential, or one in its chain, is past its expiry. |
| `delegation_not_yet_valid` | The credential, or one in its chain, is not yet valid. |
| `delegation_revoked` | The credential, one in its chain, or an Entity Card is revoked. |
| `delegation_invalid` | A credential verifier you gave a chain walk refused a credential and gave no code. |
| `invalid_proof` | A signature does not verify. |
| `key_not_authorized` | The proof's key is not listed under `assertionMethod` of the issuer's own DID document, or its `proofPurpose` is not `assertionMethod`. |
| `did_invalid` | The DID of the issuer, or of a status list's signer, can never be resolved, such as a did:key whose key does not decode, a did:web DID that names no URL, or a DID of a method none of the delegation gate's resolvers serves; its document is over a limit, the byte cap included, or is not a valid document of that DID; or the key it lists for the proof is not a usable Ed25519 key. |
| `host_refused` | The reader's own rules refused the host of a DID document or a status list, such as a private or local host without `development: true`. |
| `untrusted_root` | The chain's root issuer is not in `trustedRootIssuers`, or is not the `resourceOwner` the verifier pins. |
| `chain_invalid` | The credentials do not make one line of authority valid here, such as a broken link, a re-delegation wider than its parent, an audience that does not name this server, or a chain longer than `maxChainLength`. |
| `insufficient_scope` | The chain is valid, but does not grant the action. |
| `needs_authorization` | No delegation was presented for a call that needs one. |
| `holder_binding_failed` | The chain's leaf delegate is not the DID the request proof verified for. |
| `status_signer_untrusted` | A status list was read but may not answer for the credential: its issuer does not keep its URL, its proof does not verify, its `id` is another URL, or its `statusPurpose` does not include the entry's. |
| `claim_unverified` | An Entity Card's accountability or one of its attestations did not verify. |
| `configuration_error` | The verifier is not set up to decide, such as one missing a resolver or verifier, or with an option it cannot use. |
| `did_unavailable` | Transient: the DID document of the issuer, or of a status list's signer, could not be read just now: its host could not be reached or answered with an error, or the resolver found none and gave no cause, or threw. |
| `status_unavailable` | Transient: the credential's status could not be read. |
| `deadline_exceeded` | Transient: a dependency did not answer within `dependencyTimeoutMs`, 5 seconds by default. |
| `runtime_error` | Transient: a dependency you supply threw or gave an answer it may not give, or the verification faulted. |

#### Transient codes

`did_unavailable`, `status_unavailable`, `deadline_exceeded` and `runtime_error` are transient: the verifier could not decide, because a DID host, a status list or a dependency failed or did not answer in time.
The request is still refused, since the library fails closed, but the credential may be sound, so retry later, or alert whoever runs what failed.
Every other code is a verdict on the credential, its chain or your configuration, which asking again does not change: refuse the request.
Whether a code is transient is fixed by the code, so `transient` and `isTransientRefusal(code)` always agree.
A refusal that asking again cannot lift is a verdict, so a DID that can never be resolved, such as a did:key whose key does not decode, a did:web DID that names no URL, a DID of a method the delegation gate does not serve, or one whose document is over the byte cap, is `did_invalid`, and a status entry whose index is past the end of its list is `delegation_malformed`.
When `verifyCard` refuses several claims of a Card, it reports the code of the first that is not transient, so a failing dependency does not hide a verdict.

#### Where the code is

- `code` and `transient` are on a refusal from `DelegationCredentialVerifier` (`DelegationVCVerificationResult`, with its `StatusCheckResult` and `SignatureVerificationResult`), the delegation `validateDelegationChain` (`ChainValidationResult`), the Card's `validateDelegationChain` and `evaluateDelegationChain` (`DelegationChainResult`), `evaluateRevocationChain` (`RevocationChainResult`), the checker `createRevocationChecker` builds (`RevocationStatus`), and `verifyCard` (`VerifyCardResult`) and its `revocation` (`CardRevocation`).
- `refusalCode` and `transient` are on a rejection from `verifyRequestDelegation` (`RequestDelegationResult`) and from the `requireDelegation` guard (`DelegationGateResult`), since there `code`, or the guard's `error.code`, already holds the gate's code, such as `delegation_invalid`, and on a refused `readDelegationChain` (`CarriedChainRead`).
  The guard's `status` and `error` are unchanged, but a server that sends its client a rejection as it is, as `if (!authority.ok) return authority;` does, now sends `refusalCode` and `transient` as well.
  Send only what the client needs, such as `{ status: authority.status, error: authority.error }`, and log the code.
  The guard's `error.reasons`, which the client receives, now hold the reason a status checker gives, up to 640 UTF-16 code units, and the refusal a hop proof verifier throws as a `RefusalError`, up to 512, where each was a short fixed text, as "Changed refusal reasons" shows.
- `code` and `transient` are on the result of the handshake's `verifyOrHints` (`VerifyOrHintsResult`) when its delegation verifier refused or threw: the code the verifier's answer stated, `delegation_invalid` when it stated none, `runtime_error` when its answer could not be read or it threw, or the code of a `RefusalError` it threw.
  An answer that names no delegation gives no code.
  Its `authError`, which the client receives, carries no code, and for a verifier that threw says `Delegation verification error: the delegation verifier failed`, unless it threw a `RefusalError` or a deadline passed, which give words of their own.
- The delegation gate of `withKyaOs` records the code of a delegation it refuses as `authorization.verificationCode` of the `delegation.rejected` audit event, as `delegation.verified` records `DELEGATION_CHAIN_VALID`.
  The event's `reasonCode` stays `DELEGATION_VERIFICATION_FAILED`, and it carries no reason text and no other new member.
- The gate's warning for a refused delegation, `[kya-os] Delegation verification failed for "<tool>": <reason>`, has a second argument, `{ code, transient }`, and so have its missing-scope warning, with `insufficient_scope`, and its holder-binding warnings under `holderBinding: "enforce"`, with `holder_binding_failed`.
  Under `holderBinding: "warn"`, which lets the call through, a holder-binding warning carries no code and says `; the call was allowed, as holderBinding is "warn"`.
  The warning for a refused delegation keeps up to 1,024 UTF-16 code units of the reason, and a holder-binding warning up to 512, while the reason sent to the client is still cut after 256.

So under `withKyaOs` and its defaults, a root the server does not trust is still `delegation_invalid` to the client, while the warning and the audit event say `untrusted_root`.
`RefusalCoding`, the `code` and `transient` pair, is exported from `@kya-os/mcp`, `@kya-os/mcp/delegation` and `@kya-os/mcp/card`, and `RejectionCoding`, the `refusalCode` and `transient` pair, and `CardRevocation` from `@kya-os/mcp/card`.

#### A verifier or checker of your own

A `signatureVerifier` given to `DelegationCredentialVerifier`, the `verifier` and the `revocationChecker` given to the delegation `validateDelegationChain`, a `BitstringRevocationChecker`, and the `DelegationVerifier` of the handshake may name a code of the catalog as `code` in an answer that refuses, such as `{ valid: false, reason, code: "key_not_authorized" }` or `{ revoked: true, fresh: false, code: "status_unavailable" }`, and the refusal carries it, with the `transient` that code fixes.
`code` is typed `string` on the answer of a `RevocationChecker`, a `SignatureVerificationFunction` and a `DelegationVerifier`, so a code read from a variable or from JSON compiles, and `RefusalCode` on the others; a `transient` an answer states is not read.
An answer that refuses with no `code`, or with a value not in the catalog, is coded as the library codes that refusal: `invalid_proof` for a signature, `delegation_invalid` for a credential of a chain and for the handshake, and `delegation_revoked` for a status.
A revocation answer's `code` is read only from an answer that revokes, so one that does not revoke passes, even when reading its `code` throws.
A dependency that answers only `true` or `false`, such as a `StatusListResolver` or a `verifyHopProof`, refuses with a code by throwing a `RefusalError`, exported from `@kya-os/mcp`, `@kya-os/mcp/delegation` and `@kya-os/mcp/card`, such as `throw new RefusalError("status_unavailable", "the registry holds no list for this credential")`.
Any dependency may throw one, a DID resolver, a signature verifier, a chain resolver, a revocation checker, a status-list resolver or a proof verifier: its code, and its words, cut as the reason that holds them is, reach the refusal, and so whoever presented the request, so write them for that party.
Any other error a dependency throws still refuses, as on 1.22.0, but its words, which may be a transport's words about your network, now reach only the operator's log, and the reason says only what could not be done, as "Changed refusal reasons" shows.
A `RefusalError`'s `code` does not enumerate, so the error prints and compares as a plain `Error`; one whose code is not in the catalog is coded as any other throw.
An answer the library cannot read is coded `runtime_error`, or `status_unavailable` for a status, as is a throw the library turns into a refusal, and a dependency that does not answer in time `deadline_exceeded`.

### Changed refusal reasons

A refusal reason is text for people, and its wording changed where it quotes a value the other party chose.
`"<v>"` quotes a value as a JSON string of at most its first 64 characters, with `...` after it when cut, and with control and hidden characters, quote marks, backslashes and lone surrogates escaped.
A value that is not a string reads `of type <type>`.
A reason goes back to whoever presented the request, who chose the DIDs and status-list URLs the verifier reads, so it says why a DID or a status list could not be read only where the DID or the URL alone decided it, before any request or DNS lookup, or where the deadline passed.
Whatever the network answered, and whatever a dependency of yours threw other than a `RefusalError`, goes only to the operator's log, and the refusal's code says which kind of failure it was.
On 1.22.0 a reason quoted it, such as an HTTP status, the text of a body that is not JSON, a byte cap, a redirect target or a transport's error.
Code that matches on reason text needs the new wording; match on the refusal's code instead, as "Refusal codes" says, and the next change of wording will not touch it.

| 1.22.0 | Now |
| --- | --- |
| `Verification method <id> not found`, `Verification method <kid> not found in DID Document`, `Issuer DID document has no verification method matching "<id>"` | `Verification method "<id>" not found under assertionMethod of "<issuer>"` |
| `DID Document has no verification method`, `Issuer DID document has no verification method matching "(any)"` | `JWT kid is absent, and assertionMethod of "<issuer>" has no usable first entry`, or the same starting `Status list proof verificationMethod is absent` |
| `Proof missing verificationMethod` for `""`, `null` or `0`, `Verification method 42 not found`; an empty `kid`, or a list `verificationMethod` that is empty or not a string, read as none | `Proof verificationMethod "<v>" is not a DID URL`, `JWT kid "" is not a DID URL`, `Status list proof verificationMethod "<v>" is not a DID URL` |
| none: the key verified | `Verification method "<id>" under assertionMethod of "<issuer>" has another DID as its controller: "<did>"`, or `as its document's id: "<did>"` |
| none: the proof verified | `Proof purpose "<v>" is not assertionMethod` |
| `Could not resolve issuer DID: <issuer>`; for a VC-JWT `iss` that is not a string, ``Credential `issuer` does not match the JWT `iss` (the verified signer)`` | `Credential issuer "<v>" is not a URL`, `Credential issuer id "<v>" is not a URL`, `JWT iss "<v>" is not a URL` |
| a `TypeError`, or the tool ran | `Delegation credential holds a value that cannot be encoded as RFC 8785 text` |
| `Delegation status is revoked`, `Unsupported credential proof.type: <type>`, `Could not resolve issuer DID: <issuer>`, `Could not resolve issuer DID <issuer>: <error>`, `Credential revoked via <type> (<purpose>)`, `credentialSubject contains non-delegation field(s): <a>, <b>`, `Status list fetch failed: HTTP <status> for <url>`, `Revocation check failed for delegation <id>: <error>`, `Delegation <id> is revoked via ancestor <id>`, `Delegation <id> is revoked: <reason>` | the same with each value quoted, as in `Delegation status is "revoked"` and `credentialSubject contains non-delegation field(s): "<a>, <b>"` |
| `Status list issuer "<issuer>" is not the expected issuer "<issuer>"`, values as written | `status list issuer "<issuer>" does not keep this list's URL: "<keeper>" does, as <why>`, where `<why>` is `the issuer statusListIssuers binds this URL to`, `the issuer statusListIssuers binds this URL's origin to`, `the pinned root whose own credential names it`, `the issuer of the credential` or, from `CheqdStatusListResolver`, `the issuer this resolver is configured with`; or `status list names no issuer` for an `issuer` that is neither a string nor an object with a string `id` |
| `status list statusPurpose mismatch: "<purpose>" ≠ "<purpose>"`, values as written | `status list statusPurpose mismatch: the list's is "<purpose>" and the entry's is "<purpose>"` |
| `status list has no statusPurpose (expected "<purpose>")`, an em dash and `fail-closed`, also for a `statusPurpose` array | `status list has no statusPurpose (the entry's is "<purpose>")`, or for an array on a list that is not a Bitstring Status List, `status list statusPurpose is an array, which only a BitstringStatusListCredential with a BitstringStatusList subject may state (the entry's is "<purpose>")` |
| none: the list was read | `status list id "<id>" is not the URL it was fetched from ("<url>")`, adding `; they first differ at character <n>` when the two read the same once cut, or `status list states no id, but must state the URL it was fetched from ("<url>")` |
| none: the credential passed, or `Credential revoked via "<type>" ("<purpose>")`, for a `checkStatus` answer that is not a boolean | `Credential status could not be read: the status list resolver's answer (<v>) is neither true nor false` |
| none: the chain passed, a revoked reason, or a `TypeError`, for an `isRevoked` answer that is not an object with a boolean `revoked` | `Revocation status of delegation "<id>" could not be read: the revocation checker's answer (<v>) is not an object`, or ending `the revoked member of the revocation checker's answer (<v>) is neither true nor false` |
| `Invalid statusListIndex "<index>"`, an em dash and `must be a canonical non-negative decimal`; for an index that is not a string, such as `7` or `["7"]`, none: it was converted and read | `Invalid statusListIndex "<index>": must be a non-negative decimal string`, ending `must be a non-negative safe integer or a non-negative decimal string` from `StatusList2021Manager.updateStatus` and `CascadingRevocationManager`, which read their own records |
| `statusListIndex "<index>" exceeds the safe integer range`, the index as written | the same with the index quoted |
| `revocation: hop <n> (<url>#<index>) is revoked or unresolvable` and the rest, `<n>` counting only the hops with a status entry | `revocation: hop <n> (list "<url>", index "<index>") is revoked or unresolvable` and the same rest, `<n>` the hop's position in its chain, the root being 0, then `: <reason>` when the checker said why, as the checker `createRevocationChecker` builds does for every entry it fails closed on, saying only `the status list at "<url>" could not be read or checked` for a list it could not read or check; a reason is cut after 640 UTF-16 code units, never inside a `statusListIssuers` remedy, and marked with U+2026, with control and hidden characters read as U+FFFD |
| `Signature verification error: <error>`, `Could not resolve issuer DID <issuer>: <error>` for a VC-JWT, `Status check error: <error>`, `Failed to resolve delegation chain: <error>`, `Revocation check failed for delegation <id>: <error>`, and `delegation chain could not be resolved: <error>` from `verifyRequestDelegation` and `requireDelegation`, each quoting what a dependency or the network threw, such as an HTTP status, a body that is not JSON, a byte cap, a redirect or a transport's error | the same with the error's words only where it is a `RefusalError`, a read's refusal of the URL as given, before any request or DNS lookup, or a deadline that passed; otherwise `Signature verification error: the signature could not be checked`, or `Could not resolve issuer DID: "<did>"` where the DID resolver threw, `Status check error: the status list at "<url>" could not be read or checked`, `Failed to resolve delegation chain: the chain resolver failed`, `Revocation check failed for delegation "<id>": the revocation checker failed` and `delegation chain could not be resolved: the chain resolver failed`, with what was thrown logged |
| `Delegation verification error: <error>` in the challenge `verifyOrHints` returns, for a delegation verifier that threw | `Delegation verification error: the delegation verifier failed`, unless it threw a `RefusalError` or a deadline passed, with what was thrown logged |
| the `<error>` or `<reason>` in `Signature verification error`, `Could not resolve issuer DID`, `JWT envelope signature is not valid`, `Failed to resolve delegation chain` and `Revocation check failed`, as written | cut after 256 UTF-16 code units and marked with U+2026, with control and hidden characters and lone surrogates read as U+FFFD |
| the `<error>` in `Status check error`, and the `<reason>` a `RevocationChecker` gives in `Delegation <id> is revoked: <reason>`, as written | cut after 640 UTF-16 code units, never inside a `statusListIssuers` remedy, and marked with U+2026, with control and hidden characters and lone surrogates read as U+FFFD |
| the `<reason>` a credential verifier gives the chain walk, in `Delegation <id> invalid: <reason>`, as written | cut after 1,024 UTF-16 code units, never inside a `statusListIssuers` remedy, and marked with U+2026, with control and hidden characters and lone surrogates read as U+FFFD |
| the gate threw, for a value with no JSON form, such as `undefined`, among what a presented credential's issuer signed | `Unreadable credential content: <why>`, given before the reason above |
| the gate threw for a presented credential holding a value that is not plain data, such as an accessor or a class instance, and an ancestor holding one at its top level or in its `proof`, or a Proxy that passes every read through, verified | `Malformed delegation credential: it is not plain data`, or for an ancestor `Resolved delegation chain for <id> holds a value that could not be copied` |
| none: a credential nested deeper than 64 levels, and within the runtime's call stack, verified | `Malformed delegation credential: it nests more than 64 levels deep`, for an ancestor `Resolved delegation chain for <id> holds a value that could not be copied`, and for a VC-JWT `Invalid VC-JWT format` |
| `Delegation credential could not be verified`, where reading a value the resolver returned threw | `Resolved delegation chain for <id> holds a value that is not a delegation credential` |
| `Delegation chain of <n> credentials exceeds the maximum of <max>`, for a resolver that returned more values than `maxChainLength` | `Delegation chain of at least <n> credentials exceeds the maximum of <max>`, `<n>` the number of values returned |
| none: the gate threw when its hash provider failed on a verified delegation | `Delegation credential could not be verified`, with the fault logged |
| `Signature verification error: <error>` from the runtime's base64 decoder, or a verdict on the bytes it gave, for a `proofValue` with a character outside base64, `=` ahead of a base64 character, or no bytes | `Unreadable proofValue: A credential signature is base64url`, or the same and `of at least one byte`; for a status list `CheqdStatusListResolver` reads, `Status list signature verification FAILED against the issuer DID document` |
| none: the signature verified, for an Ed25519 `x` padded with `=` or holding white space, and, but for a response proof, one in the base64 alphabet | `Unreadable x in publicKeyJwk: <why>` for a delegation credential's embedded signature, `Status list signature verification FAILED against the issuer DID document` for a status list `CheqdStatusListResolver` reads, and `errorCode` `INVALID_JWS_SIGNATURE` for a response proof |
| none: the response proof verified, for a JWS segment padded to complete its last group or holding two spaces or a line break | `errorCode` `INVALID_JWS_SIGNATURE` |
| `Proof binds a response (responseHash present) but no response was supplied to verify against`, an em dash and `pass expected.response`; `A response was supplied but the proof binds none`, an em dash and `content/proof mismatch` | the same with a colon for the em dash |
| none: a checker `createRevocationChecker` builds with `verifyStatusList` read a list whoever signed it | for a list another DID signed, the `does not keep this list's URL` reason above, ending with the `statusListIssuers` configuration that would accept the list, such as `; if "did:web:issuer.example:status" signs this issuer's lists, name it in statusListIssuers: { "did:web:issuer.example:status": ["https://issuer.example"] }`, or where to name the signer when that cannot be printed whole, as "How to write `statusListIssuers`" lists |
| `Could not resolve issuer DID: <issuer>`, and `Could not resolve issuer DID <issuer>` from `CheqdStatusListResolver` | the same, the first with the issuer quoted, then ` (<detail>)` only where one of the library's resolvers decided why from the DID alone, before any request or DNS lookup, or the deadline passed, such as `Could not resolve issuer DID: "did:web:issuer.localhost%3A4101" (Request to "issuer.localhost:4101" refused: a private or local host. ...)`, `(the DID is not an Ed25519 did:key whose public key decodes)` or `(DID resolution deadline exceeded: no document arrived within 5 seconds)`; the detail is cut after 256 UTF-16 code units; whatever the network answered adds nothing, and the resolver logs it: a host that could not be reached or answered with an error, a document over the byte cap, not JSON or not the DID's, a refused redirect, or a name SafeFetch refused once it looked up its address; the detail of a resolver of your own is shown only for `deadline_exceeded` |
| none: the host was read, or `RuntimeFetchProvider` found nothing at an IP literal it refused | `Request to "<host>" refused: a private or local host. In local development, set development: true; to read private hosts in production, give the fetch provider allowPrivateNetworkHosts: true.`, or for a redirect `Redirect to a private or local host refused. In local development, ...`, which names no host and logs it; the first reaches a reason as the detail above or after `Status check error: `, and the second, which the network answered, only the log |
| `safe-fetch: refusing non-public address <address> for host "<host>"` after a lookup, for a non-public IP literal or `localhost`, or the lookup's own error, for a blocked IPv6 literal or a `*.localhost` name the system does not resolve | `safe-fetch: refusing host "<host>", a private or local host: in local development, set development: true; to read a host you own in production, list each origin you own in SafeFetch's allowOrigins`, before any lookup, which a verifier shows, coded `host_refused` |
| `safe-fetch: refusing non-public address <address> for host "<host>"`, for any other name | `safe-fetch: refusing host "<host>", which resolves to a non-public address: in local development, set development: true; to read a host you own in production, list each origin you own in SafeFetch's allowOrigins`, the address going to the log |
| `safe-fetch: cross-origin redirect blocked (<origin> → <origin>)` | `safe-fetch: cross-origin redirect from <origin> blocked`, naming the origin it left, the target going to the log |
| `hop <n>: proof did not verify` from `verifyRequestDelegation` and `requireDelegation`, for a hop whose issuer's DID document could not be read through the verifier `createDelegationProofVerifier` builds, or whose `verifyHopProof` threw | `hop <n>: Could not resolve issuer DID: "<did>"`, with a detail as above, or `hop <n>: DID resolution deadline exceeded`; for a `verifyHopProof` that throws a `RefusalError`, `hop <n>: <its words>`, cut after 512 UTF-16 code units; for any other throw, `hop <n>: proof did not verify` as before |
| none: the status was read, with no issuer to hold its list to | `Credential names no issuer DID to hold its status list to, so its revocation status cannot be verified`, the outcome `status_unresolvable` |
| none: a checker `createRevocationChecker` builds with `verifyStatusList` read a list for a call that named no credential issuer | `no credential issuer named to hold the status list to: a resolver or checker that wraps a library checker must pass its second argument on, or else the very entry it was given`, the checker's reason |
| the runtime's own error for a body that is not JSON, which quotes the text the server sent | `DID resolution response is not JSON` or `Status list fetch response is not JSON` |
| none: what the response's `json()` answered was read, or, for a response without `json()`, a `TypeError`, in the log or after `Status check error: ` | `<read> response has no body to read: a FetchProvider must return a Response whose body is a ReadableStream, or a response with a text() or json() method`, `<read> response text() did not answer a string` or `<read> response json() answered a value with no JSON text`, where `<read>` is `DID resolution` or `Status list fetch` |

### Status lists held to their credential

A status list is read only when the one keeper of its URL signed it, its `statusPurpose` includes the entry's, and it states as its `id` the URL it was fetched from (SPEC.md §6.6).
So a status check that passed on 1.22.0 can deny.
Read the first two subsections, then find your setup below.

#### Who keeps a status-list URL

Every `statusListCredential` URL has one keeper, the issuer whose signature a list fetched from it must carry.
A reader given `verifyStatusList` decides the keeper before it fetches, from its configuration and the signed credentials, never from the list, by the first of these that applies:

1. the issuer `statusListIssuers` binds that exact URL to;
2. the issuer `statusListIssuers` binds the URL's `https:` origin to;
3. the chain's root issuer, when the verifier pins it and the root's own credential's status entry names the same URL, byte for byte;
4. the credential's own issuer.

A list any other issuer signed is refused, with a reason that names the keeper and why it keeps the URL, such as `status list issuer "did:web:a.example" does not keep this list's URL: "did:web:b.example" does, as the pinned root whose own credential names it`.
The checker `createRevocationChecker` builds ends that reason with the `statusListIssuers` configuration that would accept the list, when one would, as "How to write `statusListIssuers`" shows.
The configuration decides before a root's credential does, and at a URL a configured issuer or the root keeps, a list the credential's own issuer signed is refused as any other is.
On 1.22.0 a list was read whoever signed it, so the DID that signed a list could differ from every one of these.

#### How to write `statusListIssuers`

`createRevocationChecker` takes `statusListIssuers`, keyed by the DID of the issuer that keeps the lists, each value the URLs that issuer keeps:

```ts
statusListIssuers: {
  'did:web:status.example': ['https://status.example'],
  'did:web:acme.example': ['https://lists.acme.example/herd/1', 'https://lists.acme.example/herd/2'],
}
```

A value is a whole origin, written `https://`, a lower-case host and an optional port with nothing after it, or an exact URL, which an entry must name byte for byte.
A URL is at an origin when it continues the origin's string with `/`, `?` or `#`; nothing is parsed or normalised, so `https://status.example.evil.example/1`, `https://status.example:8443/1` and `https://STATUS.example/1` are not at `https://status.example`.
An origin whose host is an IPv6 literal is not offered; bind exact URLs.
The map is not scoped by credential issuer: a credential opts in to a keeper by naming, in the status entry its issuer signed, a URL the map binds to that keeper.
One URL or origin has one keeper, so the same value under two issuers throws.
An exact URL of one issuer may lie at an origin of another, and the exact URL decides.

Three kinds of value are almost always an origin or a prefix written in another form, so they are refused, as SPEC.md §6.6 says a verifier should, with a `TypeError` that names the fix:

| Value | Example | The fix the error names |
| --- | --- | --- |
| An origin followed by `/` | `https://status.example/` | `write it as "https://status.example"` |
| An origin whose host has an upper-case letter | `https://Status.example` | `write the host in lower case, as "https://status.example"` |
| Any other value that ends in `/`, which reads as a path prefix | `https://lists.acme.example/herd/` | `bind the origin, "https://lists.acme.example", which keeps every list at it, one whose own URL ends in "/" included, or bind each list URL that does not end in "/"`; where the configuration binds that origin to another issuer, `bind each list URL that does not end in "/"; no binding can accept a list whose own URL ends in "/" there, since the origin, "<origin>", is bound to "<did>": change that list's URL`; and where no origin can hold it, as for an `http:` value, the same ending `and is at no https origin a binding can name: change that list's URL` |

Read as written, each would bind only itself, as an exact URL, and no list at that origin or under that path.
Any other exact URL is taken as written, upper-case letters included.
The standalone conformance harness, `conformance/loader.ts` and `conformance/status_list.py`, refuses the same values.

The checker throws a `TypeError` when it is built if the map is not a plain object, a key is empty, a value is not an array, an array holds anything but a string that starts with `https://` or `http://`, a value is one of the three above, or one value is under two issuers, or if the map is given without `verifyStatusList`.
A map from a credential issuer to the issuers accepted for it holds DIDs where URLs belong, so it throws as well, with a message that says each value names the URLs an issuer keeps.

You need not work the line out yourself.
When the checker refuses a list another DID signed, its reason ends with the configuration that would accept the list, written as a condition, since only you know whether that DID signs for the URL:

- `; if "<signer>" signs this issuer's lists, name it in statusListIssuers: { "<signer>": ["<origin>"] }` where the URL's keeper is the credential's issuer or the pinned root, `<origin>` being the list URL's origin as above, or the list's own URL where no origin can hold it, as for an `http:` URL or a host with an upper-case letter.
- `; if "<signer>" signs the list at this URL, name it in statusListIssuers: { "<signer>": ["<url>"] }` where the configuration binds the URL's origin to another issuer.
- `; if "<signer>" signs the list at this URL, move the URL's binding to it in statusListIssuers: { "<signer>": ["<url>"] }` where it binds the URL itself to another issuer.

Where the configuration cannot be printed whole and exactly within the reason's 512 UTF-16 code units, `CHECKER_REASON_LENGTH`, the reason ends `; if the list's issuer signs this issuer's lists, name it in statusListIssuers with this list's https origin or URL`, or `; if the list's issuer signs the list at this URL, bind the URL to it in statusListIssuers`, and where that does not fit either, with neither.
Nothing is added for a list whose `issuer` is no DID, for one at a URL no binding could give to its signer, such as one that ends in `/` at no https origin, or for a refusal by `CheqdStatusListResolver`, which holds every list to the one issuer it is configured with.
Wherever a reason is cut for length, the cut falls before a remedy it would split, so a reason carries the remedy whole or not at all.
`evaluateRevocationChain`, `verifyCard` and the `Status check error` of `DelegationCredentialVerifier` keep up to 640 UTF-16 code units of a reason a resolver or checker gives, so a wrapper may put up to 128 of its own before a library checker's reason and it still ends whole.
The chain walk keeps a credential verifier's reason up to 1,024, and the delegation gate of `withKyaOs` logs up to 1,024, so the operator's log line ends with the remedy.
The reason the gate sends its client is cut after 256, as every refusal it sends is, and so carries no remedy.
Each configuration is checked before it is offered: written into yours, with the URL's binding moved where it says so, it makes the list's signer the keeper of its URL.
The list must still meet the rest of the rule, such as stating its URL as its `id`.

#### A hop whose status entry is on a list its own issuer did not issue

With `verifyStatusList` it reads as revoked, unless the list's issuer is the keeper of the entry's URL: `statusListIssuers` binds that URL, or its origin, to the list's issuer, or the list's issuer is the chain's pinned root and the root's own credential names the same list.
A list signed by an issuer between the root and the hop needs its URL bound to that issuer in `statusListIssuers`.
A deployment whose lists one status service signs binds the service's origin, or each list URL, to the service.

#### A chain whose root signs the lists of the hops below it

The root's list counts for a hop below it only at the URL the root's own credential names, when the verifier pins the root, or at a URL `statusListIssuers` binds to the root.
Pin the root, with `trustedRootIssuers` or `resourceOwner` for `verifyRequestDelegation` and `requireDelegation`, or `resourceOwner` for `evaluateDelegationChain`, and a hop whose entry names the list the root's own credential is on is read from the root's list.
`revocationEntriesOf(chain, trustedRootIssuer)` reads that URL from the root hop's `credentialStatus` and names it to the checker as `trustedRootStatusList`.
A root that keeps other lists for its delegates, the shards of one herd list for example, binds them once, by URL or by origin, as `statusListIssuers: { [root]: [...] }`, and they count for every delegate, pinned or not.
A deployment whose root credential carries no status entry does one of two things: it binds the root's list URLs to the root in `statusListIssuers`, or it gives the root credential a status entry on that list.
Without either, a hop's entry is held to the hop's own issuer, so the root's list at the URL that entry names is refused.
That holds even where the root in fact serves a list at that URL: nothing the verifier holds says the URL is the root's, so the list is refused, which fails closed, and a list the hop's own issuer signs there is read as that issuer's own list.
A hop's issuer always decides the status of its own credential by the list it names; bind a URL to the root for the root's list to decide it there.

#### A Card whose `revocation` list another DID issues

With `verifyStatusList` it reads as revoked, unless `statusListIssuers` binds the list's URL, or its origin, to that DID.
That holds for the Card's `responsibleParty` too.
Once the Card's `accountabilityVerifier` verifies it as the root issuer of the Card's delegation chain, `verifyCard` names it to the checker as the root.
Its list then counts for the Card at the URL the verifier's verdict reports as `rootStatusList`, the list URL the status entry of the chain's root credential names, and at a URL the configuration binds to it.
A verifier that returns a bare `true`, or `{ verified: true }` with no `rootStatusList`, reports no URL, so the responsible party's list counts only at a URL the configuration binds to it, and at the Card's own list URL a list it signs is refused.
To have it count there, return `{ verified: true, rootStatusList }` with the URL read from the root credential whose proof the verifier checked, or bind the URL to the responsible party in `statusListIssuers`.
`rootStatusList` is read only beside a literal `verified: true` and only as a non-empty string, and `verifyCard` returns it as `accountability.rootStatusList`.
The checker reads that URL on a private host only when `verifyCard`'s `trustedRootIssuers` names the responsible party, since a verifier that accepts any root lets the presenter choose it; otherwise it is held to the private-network rule as a URL the presenter named.
A host that pins roots inside its `accountabilityVerifier`, with a root allowlist or a Card-to-root registry as SPEC-ENTITY-CARD.md §10.3 describes, must also pass those roots to `verifyCard` as `trustedRootIssuers`.
`verifyCard` cannot see a pin inside the seam, so without them a responsible party's list on a private host is refused before any connection, and the Card with it, as `status_unavailable`.
Each entry is compared with the responsible party as an exact string, so a pin spelled another way than the Card spells its `responsibleParty`, in another case or with a percent-encoded port, matches nothing and fails closed in the same way.

```ts
const pinnedRoots = ['did:web:registry.corp.example']; // the roots your accountabilityVerifier admits
const result = await verifyCard(card, { accountabilityVerifier, statusListChecker, trustedRootIssuers: pinnedRoots });
```

At a URL bound to it, the Entity's own list is refused.
A responsible party's list counts for its Cards only once verified, never as the Card states it.

#### A list that states no `id`, signed by anyone but the credential's own issuer

The checker with `verifyStatusList` rejects it, so a list from the pinned root, from an issuer `statusListIssuers` binds the URL to, or from a Card's responsible party must state, as its `id`, the URL it is served at.
`CheqdStatusListResolver` rejects every list that states no `id`.
`StatusList2021Manager` and the publisher in `examples/revoked` state the `id` of every list they write; re-issue any other list with its URL as its `id`.

#### A list that states no `id`, signed by the credential's own issuer

The checker with `verifyStatusList` reads it only where the credential's issuer keeps the URL as that issuer, by rule 4 or as the pinned root whose own credential it is, the verifier pins no other root, and `statusListIssuers` names no other issuer, whatever it binds to it.
Everywhere else it is rejected, since it could otherwise stand in for a list at another URL.
So it is rejected where the verifier pins a root other than that issuer, where `statusListIssuers` has a key other than that issuer, and where `statusListIssuers` binds the URL to that issuer itself.
A pinned root's own list is read without an `id` for the root's own credential, as on a verifier that pins no root, and for no hop below it.
So does `verifyCard` reject a Card's own list without an `id` once the Card's `responsibleParty`, another DID, is verified.
State the list's URL as its `id`.

#### A list that states an `id` other than its URL, byte for byte

The checker with `verifyStatusList` and `CheqdStatusListResolver` reject it.
A DID URL naming the same resource is another `id`, so `CheqdStatusListResolver`, which fetches only https URLs, refuses a list whose `id` is a DID URL.

#### A direct call to a checker built with `verifyStatusList`

Name the credential's issuer, `check(entry, { credentialIssuer })`, and, for a hop of a chain whose root you pin, the root as `trustedRootIssuer` with the URL the root's own credential names as `trustedRootStatusList`.
A `trustedRootStatusList` given without `trustedRootIssuer` is ignored.
Every call the library makes with that context, from `DelegationCredentialVerifier`, `withStatusCache`, `evaluateRevocationChain` and `verifyCard`, also passes the entry as a fresh copy that carries the context under the non-enumerable key `Symbol.for('@kya-os/mcp/status-check-context')`.
The checker reads the context there when it is given no second argument, and so does `withStatusCache`.
So a `StatusListResolver` or checker of yours that wraps the checker and passes on only the very entry it was given keeps working, as it did on 1.22.0.
A copy of the entry made by spreading it or through JSON does not carry the context, so a wrapper that rebuilds the entry must pass the second argument on.
A call with neither, such as your own call with a bare entry, resolves to revoked and not fresh, before any fetch, with the reason `no credential issuer named to hold the status list to: a resolver or checker that wraps a library checker must pass its second argument on, or else the very entry it was given`.
Pass `evaluateRevocationChain` the hops `revocationEntriesOf(chain, trustedRootIssuer)` builds.

#### A hop whose `credentialStatus` states a `statusPurpose` other than the checker's, or one that is not a string, `null` included

It resolves to revoked and not fresh, before any fetch.
On 1.22.0 its bit was read whenever its list declared the checker's purpose.

#### A `credentialStatus` whose `statusListIndex` is not a string, such as `7` or `["7"]`

Every status-list reader refuses it, so a checker `createRevocationChecker` builds resolves it to revoked and not fresh, and `CheqdStatusListResolver` and `StatusList2021Manager.checkStatus` throw.
On 1.22.0 it was converted to a string and that bit read.
Write each index as a string of decimal digits, as the library's issuers do.
`StatusList2021Manager.updateStatus`, which writes the manager's own record, still sets the bit of an index stored as a whole number, as on 1.22.0, but now throws on one that is neither a number nor a string, such as `["7"]`, which 1.22.0 converted to a string.
`CascadingRevocationManager` reads the delegation graph's stored entries, the same records, the same way.

#### A `credentialStatus`, or a Card's `revocation` entry, that states a `statusSize`

W3C Bitstring Status List v1.0 §2.1 lets an entry state `statusSize`, the size of its status in bits, an integer greater than zero that is processed as 1 when the entry states none, and its §3.2 (Validate Algorithm, step 10) reads an entry's status at the position its `statusListIndex` multiplied by its `statusSize` gives.
§2.1 describes the `revocation` and `suspension` purposes as one status bit each and gives entries of several values to the `message` purpose, so a checker of either purpose refuses a wider entry.
Every status-list reader in the library reads the one bit at the index.
So on 1.22.0 an entry of two bits at index 7 was read from bit 7, which is entry 3's, and not from its own bits, 14 and 15: a credential whose own bits were set passed, and one whose own bits were clear was refused on another entry's status.
Each reader now refuses, before it fetches or reads any list, every entry whose `statusSize` is not `1`.
An entry that states no `statusSize` is one bit wide and is read as before.
A checker `createRevocationChecker` builds resolves a refused entry to revoked and not fresh, so `evaluateDelegationChain`, `verifyRequestDelegation` and `requireDelegation` refuse its chain, the last two as `delegation_revoked`, and `verifyCard` reports its Card as revoked.
`CheqdStatusListResolver` and `StatusList2021Manager.checkStatus` throw `the entry's statusSize is 2, and only an entry of one bit is read`, which `DelegationCredentialVerifier` denies as `status_unresolvable`.
`StatusList2021Manager.updateStatus` throws the same and sets no bit, since the bit at that index is another entry's.
A `statusSize` that is not an integer greater than zero, such as `0`, `-1`, `1.5`, `"2"`, `null` or `[2]`, is refused the same way, with a reason such as `the entry's statusSize ("2") is not an integer greater than zero`.
The hop schema, `DelegationCredentialSchema`, and the Card's entry schema, `BitstringStatusListEntrySchema`, keep `statusSize` and `statusMessage`, so a checker is given the size a hop or a Card states, and reject a `statusSize` that is not an integer greater than zero and a `statusMessage` that is not an array of objects with a string `status` and a string `message`.
They do not check the two further requirements of §2.1, that an entry of more than one bit state a `statusMessage` and that a `statusMessage` have one element for each value the size allows, since every reader refuses such an entry for its size.
On 1.22.0 the hop schema dropped both members, and the Card's entry schema rejected a Card that stated either.
`schemas/kya-os-card.schema.json`, `schemas/card-delegation-credential.json` and `schemas/delegation-credential.json` describe both members.
The two delegation credential schemas reject a `statusSize` or `statusMessage` that the schema published at their old `$id` accepts, so each takes a new `$id`: `schemas/card-delegation-credential.json` is `delegation/credential/v1.2.0`, and `schemas/delegation-credential.json` is `delegation/credential/v1.0.1`.
`delegation/credential/v1.2.0` also requires `DelegationCredential` in `type`, as `DelegationCredentialSchema` has since 1.17.0, which the schema published at `v1.1.0` does not.
The Card's schema only gains the two members, so it keeps `identity/card/v1.1.0`.
A document that names an old `$id` is still validated against the schema published there, which does not change.
Code that loads either file from the package and looks it up or `$ref`s it by `$id` names the new `$id`.
`withStatusCache` keeps a verdict per `statusSize` as well, so an entry is never answered from the verdict of an entry of another size at the same index.
Issue every credential with an entry of one bit, as `StatusList2021Manager.allocateStatusEntry` does, and re-issue any that states another `statusSize`.
A custom `StatusListResolver` or `BitstringRevocationChecker` is given the entry whole: one that reads the bit at the index should refuse what `acceptEntrySize(status.statusSize)` refuses, before it fetches, and one that reads an entry of several bits where §3.2 places them, for the `message` purpose, is not affected.

#### An `accountabilityVerifier` that returns a value other than a boolean

`verifyCard` takes only a literal `true`, returned bare or as `verified`, as verified, so a truthy value such as `"false"` or `1` now fails the Card's accountability check, and it reads a `fresh` that is present and not a boolean as `false`, which demotes L3 to L2.
Since a verified responsible party is named to the checker as the root of the Card's chain, so that the lists the configuration binds to it count for the Card, SPEC-ENTITY-CARD.md §10.3 states what the verifier must check before it returns `true`: a check of the chain's structure alone, or a stub that always returns `true`, is not enough.

#### A checker built without `verifyStatusList`

It authenticates no list, so it still reads whatever list it is served, as on 1.22.0 (see DEPRECATIONS.md).
Give it `createStatusListProofVerifier`, or a check that resolves `true` only for a proof that verifies under a key the list's `issuer` lists under `assertionMethod`.

#### A custom `StatusListResolver` given to `withKyaOs` or `DelegationCredentialVerifier`

The library reads a list only through it, so a list is held to the credential only as the resolver holds it.
`checkStatus` is now told the credential's issuer; once a list's proof verifies, pass `acceptStatusList(list, statusListExpectationFor(status, context, statusListIssuers))`, with a `statusListIssuers` of your own in the shape above, as `CheqdStatusListResolver` applies the rule to its pin.
`CheqdStatusListResolver` names its `expectedIssuerDid` as the keeper of every URL it reads.
A resolver that wraps `createRevocationChecker` and calls it with only the entry it was given, as one written for 1.22.0 does, keeps working: the entry the verifier passes carries the context, as "A direct call to a checker built with `verifyStatusList`" says.
Pass the second argument on all the same, and always when the resolver rebuilds the entry before it calls the checker.

#### A `StatusListResolver` or `RevocationChecker` whose answer is not a boolean

`DelegationCredentialVerifier` takes only a literal `false` from `checkStatus` as not revoked and only a literal `true` as revoked.
Any other answer, such as `undefined`, `null`, `0`, `""`, `"false"` or `{}`, denies the credential with the outcome `status_unresolvable`.
`validateDelegationChain` reads a `RevocationChecker` the same way: a chain passes only on an answer whose `revoked` is `false`, is revoked only when it is `true`, and is refused on any other answer, one that is not an object included.
On 1.22.0 each answer was read by its truthiness, so a credential passed on `undefined`, `null`, `0` or `""`, was revoked on `"false"` or `{}`, and `validateDelegationChain` threw a `TypeError` on an answer of `undefined` or `null`.
An answer's `reason` and `revokedAncestor` are now used only when they are strings.
Each member of a `RevocationChecker`'s answer is read once, and an answer with a member whose getter throws is refused as well, with a reason that names the member, such as `Revocation status of delegation "del-1" could not be read: the revoked member of the revocation checker's answer threw when it was read`; `validateDelegationChain` returns that refusal and does not reject, and the delegation gate answers with it.
`withStatusCache` does not keep an answer that is not a boolean, so the next check asks its resolver again.
`CascadingRevocationManager` reads what its status list's `checkStatus` answers the same way: `isRevoked` reports a delegation as revoked, itself or through the ancestor concerned, when the answer is neither `true` nor `false`, with the reason `Credential status could not be read: the status list resolver's answer (<v>) is neither true nor false`, and does not throw on it; on 1.22.0 it read the answer by its truthiness, so `undefined`, `null`, `0` or `""` left the delegation reading as live.
A resolver or checker written in TypeScript against the library's types already answers a boolean and needs no change; make any other return `true` or `false`, or throw when it cannot tell.
Throw a `RefusalError` to refuse with its code and words, which reach whoever presented the credential; any other error still refuses, with the reason `Status check error: the status list at "<url>" could not be read or checked` or `Revocation check failed for delegation "<id>": the revocation checker failed`, and its words reach only the log.

#### A `BitstringRevocationChecker` whose answer is not `{ revoked, fresh }` with literal booleans

This is the checker given to `evaluateRevocationChain` and `evaluateDelegationChain`, to `verifyRequestDelegation` and `requireDelegation` as `checkRevocation`, and to `verifyCard` as `statusListChecker`.
Its answer is read by the reader the delegation side uses, so the rule is the same on both sides.
A hop or a Card passes only on an answer whose `revoked` is the literal `false`, is revoked only when it is the literal `true`, and is fresh only when `fresh` is the literal `true`.
Any other answer, such as `undefined`, `null`, `0`, `{}`, `{ revoked: 0 }`, `{ revoked: "false" }` or one with a member whose getter throws, refuses the hop with a reason that says what was wrong, such as `revocation: hop 0 (list "https://status.example/1", index "7") has a status that could not be read: the revoked member of the revocation checker's answer (of type number) is neither true nor false`.
`verifyRequestDelegation` and `requireDelegation` refuse the call as `delegation_revoked` with that reason, and the `refusalCode` `status_unavailable`.
`verifyCard` reports such a Card as `revocation: { revoked: true, fresh: false, reason, code: "status_unavailable", transient: true }`, where `reason`, a new optional member, says what could not be read; it is `ok: false` at L1, as any revoked Card is.
On 1.22.0 each member was read by its truthiness: a hop or a Card passed on `{}` or `{ revoked: 0 }`, was revoked on `{ revoked: "false" }`, was fresh on any truthy `fresh`, such as `1` or `"false"`, and `evaluateRevocationChain` threw a `TypeError` on `undefined` or `null`.
`RevocationStatus` has a new optional member, `reason`: why the status could not be proven clear.
The checker `createRevocationChecker` builds gives one whenever it fails closed, such as `status-list proof rejected` or the reason `acceptStatusList` gave, and a custom checker may give its own.
For a list it could not read or check, its reason says only `the status list at "<url>" could not be read or checked`, and the log has why, unless the read refused the URL before any request or DNS lookup or the deadline passed; a verdict on a list it read keeps its reason, the `statusListIssuers` remedy included.
`evaluateRevocationChain` appends it to the refusal of a revoked hop, and `verifyCard` reports it as `revocation.reason`, each cut after 640 UTF-16 code units, so that the configuration a keeper refusal ends with is not cut, even after 128 code units of a wrapper's own words; the checker's own reason is at most 512, `CHECKER_REASON_LENGTH`.
Every revoked verdict of that checker also carries `code` and `transient`, a set bit included, as `{ revoked: true, fresh: true, code: "delegation_revoked", transient: false }`, as "Refusal codes" says.
So code or a test that compares a verdict of that checker exactly, with `{ revoked: true, fresh: false }` or with a set bit's `{ revoked: true, fresh: true }`, must allow for these members, and one that compares a refused `verifyCard` result or its `revocation` exactly must allow for `code` and `transient` too.
A checker that `createRevocationChecker` builds, or one written in TypeScript against `RevocationStatus`, already answers two booleans and needs no change; make any other return `{ revoked: true, fresh: false }` when it cannot tell, with a `reason` written for whoever presented the credential, who receives it as it is.

### Status-list exports for a custom reader

These are new in `@kya-os/mcp`, `@kya-os/mcp/delegation` and `@kya-os/mcp/card`, for a `StatusListResolver` or checker of your own.

Given a fetched list and a `StatusListExpectation`, the entry's `statusListCredential` and `statusPurpose`, the `keeper` of that URL and `requireId`, `acceptStatusList` returns a `StatusListVerdict`, `{ valid: true }` or `{ valid: false, reason }`.
The list's `issuer` must be `keeper.did`, its `statusPurpose` must include the entry's, as one string unless the list is a `BitstringStatusListCredential` with a `BitstringStatusList` subject, and its `id` must be, byte for byte, the URL it was fetched from.
A list may leave the `id` out only when `requireId` is `false`.
The rule decides by the list's `issuer` and checks no proof, so a custom `StatusListResolver` applies it once the list's proof verifies under a key that `issuer` lists under `assertionMethod`.
`statusListKeeperFor(statusListCredential, context, statusListIssuers)` returns the keeper, `{ did, why }`, by the four rules above, where `why` is `configured-url`, `configured-origin`, `root-credential` or `credential-issuer`; a resolver with one pinned issuer, as `CheqdStatusListResolver` is, names `resolver-issuer`.
It throws the `TypeError` `createRevocationChecker` throws for a `statusListIssuers` it could not apply.
`statusListExpectationFor(entry, context, statusListIssuers)` builds the expectation `acceptStatusList` takes for an entry, as each reader in the library that holds a list to its credential does: the keeper `statusListKeeperFor` names, and `requireId: false` only where the credential's issuer keeps the URL as that issuer, by rule 4 or as the pinned root whose own credential it is, the context pins no other root and `statusListIssuers` names no other issuer.
So a custom `StatusListResolver` passes `acceptStatusList(list, statusListExpectationFor(status, context, statusListIssuers))`.
`acceptEntrySize(statusSize)` returns the same kind of verdict for an entry's `statusSize`: valid when the entry states none or states `1`, and otherwise not, with the reason, for a reader that reads one bit per entry.
All four, with their types, are exported from `@kya-os/mcp`, `@kya-os/mcp/delegation` and `@kya-os/mcp/card`.
`StatusListResolver.checkStatus` and `BitstringRevocationChecker` take a `StatusCheckContext` as an optional second argument: `credentialIssuer`, and for a chain whose root the verifier pins, `trustedRootIssuer` and `trustedRootStatusList`, the URL the root's own credential names.
`withStatusCache` passes it on and caches per context, and `revocationEntriesOf(chain, trustedRootIssuer)` builds it for every hop of a delegation chain, as a `RevocationChainEntry` that carries the hop's `statusPurpose` and its `position` in the chain.
The library also passes the entry as a copy that carries the context under `Symbol.for('@kya-os/mcp/status-check-context')`, which the checker `createRevocationChecker` builds and `withStatusCache` read when they are given no second argument, as "A direct call to a checker built with `verifyStatusList`" says.
`createRevocationChecker` takes `statusListIssuers`, described under "How to write `statusListIssuers`".
`CHECKER_REASON_LENGTH`, exported from `@kya-os/mcp/card`, is how long the reason of the checker `createRevocationChecker` builds may be: 512 UTF-16 code units, and a reader keeps 128 more of a reason a resolver or checker of yours gives.
The delegation middleware names only the credential's own issuer to its resolver, even when `trustedRootIssuers` pins the chain's root, so on that path a list the root signed for a re-delegated credential is refused unless the resolver's own configuration binds the list's URL, or its origin, to the root and the list states its `id`.

### Limits on DID resolution and status-list reads

DID resolution and status-list reads refuse inputs over fixed limits, and give up after 5 seconds, or after the time the host sets as `dependencyTimeoutMs`.
A DID may have at most 2,048 UTF-16 code units and a key id at most 4,096, whether a verifier is asked to resolve it or a DID document names it, as its `id` or, in `verificationMethod` and the verification relationships, as a method's `id` or `controller` or a reference to a method; any other identifier in a document, such as its top-level `controller` or an `alsoKnownAs` entry, is held only to the document's limits below.
A DID document may nest at most 64 levels deep and have at most 8,192 members, member names of at most 256 UTF-16 code units, 8,192 entries across `verificationMethod` and the five verification relationships, and 1 MiB of compact JSON.
A did:web response, and a status list read by `CheqdStatusListResolver` or `RuntimeFetchProvider.fetchStatusList`, may have at most 1 MiB decompressed, within the same nesting and member limits; a cheqd resolver response may have at most 4 MiB, 65 levels deep and 131,072 members, room for a DID Resolution Result that lists thousands of resources.
Each read has one 5-second deadline for the fetch and the body, a did:web or status-list read follows at most 3 redirects, and each built-in DID resolver caches at most 128 documents and 8 MiB, evicting the least recently used.
`DelegationCredentialVerifier`, `CheqdStatusListResolver`, `createStatusListProofVerifier`, `createDelegationProofVerifier` and `ProofVerifier` wait at most 5 seconds for any resolver and hold the document it returns to the same limits, and to plain JSON data: a document with a getter on an object member, enumerable or not, a cycle, a class instance or a value JSON cannot hold, such as a function or `NaN`, is refused.
So is a document, or an object inside it, that inherits from anything but `null` or an `Object.prototype`, of this realm or of another such as a `vm` context, so a verifier reads no member, and runs no getter, that an object inherits under a name `Object.prototype` does not have.
A getter on an array element is not refused: it runs, once, and the value it returns is held to the same limits and is the value a verifier reads, or the document is refused when it throws.
A verifier reads its own copy of a custom resolver's document, made as the document is measured: plain objects and arrays that hold each own enumerable data member and each array element by index, each read once.
So nothing else of the returned object reaches a verifier: a member that is not enumerable, which 1.22.0 read, an array's own or inherited `Symbol.iterator` or a method such as `find`, a `Proxy` trap's second answer, or a change made after the document was measured.
`DelegationCredentialVerifier`, `validateDelegationChain`, `verifyRequestDelegation`, `requireDelegation`, `evaluateDelegationChain`, `verifyCard` and `verifyCardProof` give the same 5 seconds to each other dependency the host supplies that they wait on, such as a `StatusListResolver`, a `resolveDelegationChain` or a `RevocationChecker`.
"A dependency that can take longer than 5 seconds to answer", below, lists each and how it is refused.
The `verifier` that `validateDelegationChain` is given to verify each credential gets the same deadline for each credential, as "A chain's credential verifier answers within the deadline" says.
A provider no function above calls, such as the nonce cache and the session store of `ProofVerifier` and the middleware, must set its own.
Anything over a limit is refused, never cut to fit, so check that your DID documents and status lists are within these limits before you upgrade.
SPEC.md §4.4.2 explains each limit.
Every did:web and status-list read also holds its host, and each redirect, to one private-network rule, whatever `FetchProvider` it reads through, which admits a private or local host only under `development: true` or a provider's `allowPrivateNetworkHosts: true`.
Find your setup below.

#### A custom `FetchProvider` given to the did:web or cheqd resolver, or to `CheqdStatusListResolver`

Its `fetch` may return a `Response` whose `body` is a WHATWG `ReadableStream`, which the readers read as it streams, counting each byte against the cap.
It may also return a response whose body is not one, such as the `{ ok, status, json, text }` that `createSafeFetch` answers, or a node-fetch v2 response, whose body is a Node stream.
The readers read such a response through its `text()`, which must answer a string, or, when it has none, through its `json()`, which 1.22.0 called for every response.
They wait for that answer within the read's one deadline, hold the UTF-8 bytes of the text to the same byte cap, and hold the text to the same JSON limits before they parse it.
`text()` and `json()` hold the whole body before the reader can count it, so only the provider bounds what that costs; `createSafeFetch` holds a body to its own `maxBytes`, 1 MiB by default.
A response with none of the three is refused, saying what a provider must return, as "Changed refusal reasons" lists.
A stream body that is not valid UTF-8 is refused, as `DID resolution response is not valid UTF-8` or `Status list fetch response is not valid UTF-8`, where `json()` replaced the invalid bytes.
A response read through its `text()` is read as the string it answers, so the provider's own decoding decides, and a `Response`'s `text()` replaces invalid bytes with U+FFFD.
Text that is not JSON is refused as `DID resolution response is not JSON` or `Status list fetch response is not JSON`.
`SafeFetchResponse` has a new optional member, `text()`, which `createSafeFetch` answers, so a provider over it is read from the exact text the server sent.

#### A `DidCheqdResolver` given `headers`

Each request now sends `Accept: application/did+ld+json`, which asks the cheqd DID resolver for the DID document alone, in place of any `Accept` header the option sets, and the provider's `fetch` receives the headers as a `Headers` object, not the object the option gives.
A `headers` function now runs under the read's 5-second deadline: one that has not answered by then fails that resolution, and the next resolution calls it again.

#### A custom DID resolver: `delegation.didResolver`, a resolver in `didResolvers`, the `didResolver` of `DelegationCredentialVerifier`, `CheqdStatusListResolver`, `createStatusListProofVerifier` or `createDelegationProofVerifier`, or a `FetchProvider.resolveDID` that `ProofVerifier` uses

The document it returns must have an `id` that is a DID, a string that starts with `did:`, of at most 2,048 UTF-16 code units.
Without one it verifies nothing, even when it lists the key.
Its document is checked on every resolution, and the object it returned is neither frozen nor changed.
The verifier copies it as it checks it and reads only the copy, so the resolver need not return a new object each time, and a change it makes to a returned object is seen at the next resolution, not during a verification.
A key the document must publish has to be an own enumerable member, and an array's entries its elements by index, as `JSON.stringify` would write them.

`DIDResolver` has a new optional member, `lastFailure(did)`, which answers why the resolver's last resolution of `did` found no document, as a `DidResolutionFailure`, `{ cause, detail }`.
The `cause` is `host_refused`, `deadline_exceeded`, `unavailable`, `too_large` or `invalid_document`, and the `detail` says what failed, and how to fix it where the library knows, in the library's own words, never quoting a transport's error, which stays in the log.
`too_large` is a document over the byte cap, which no document of the DID may be, and `invalid_document` is also the cause for a DID the resolver can never resolve, such as a did:key whose key does not decode or a did:web DID that names no URL.
A resolver of some methods records nothing for a DID of another, so a resolver that composes several reports the failure of the one that serves the DID; the delegation gate's own resolver records `invalid_document` for a DID of a method none of its resolvers serves.
`DidWebResolver`, `createDidWebResolver`, `createDidKeyResolver`, `DidCheqdResolver`, `createDidCheqdResolver`, `cheqdResolver` and the delegation gate's own resolver have it; `RuntimeFetchProvider.resolveDID` reports none.
A verifier that refuses a credential as `Could not resolve issuer DID` codes the refusal by the `cause`: `host_refused` and `deadline_exceeded` keep their names, `unavailable` is `did_unavailable`, and `too_large` and `invalid_document` are `did_invalid`.
Whoever presents a credential chooses its issuer's DID, so the reason adds the detail in parentheses only where it tells the presenter nothing the verifier's network answered: where one of the library's resolvers decided the failure from the DID alone, before any request or DNS lookup, such as a did:web DID that names a private IP or a local name or no URL, a did:key that does not decode, a did:cheqd DID of no network the resolver asks, or a DID of a method no resolver serves; and where the deadline passed.
Whatever the network answered is for the operator alone, such as an HTTP status, a document over the byte cap, not JSON or not the DID's, a refused redirect, or a host SafeFetch refused once it looked up its address: the reason then reads only `Could not resolve issuer DID: "<did>"`, and the library's resolvers log the detail.
The operator finds why in that log line and in the refusal's code; a presenter sees it only where it runs the server too, as in local development.
The delegation gate of `withKyaOs` sends that reason to its client, within its 256 UTF-16 code units, so the client sees a detail only where the reason shows one, such as the private-host refusal, which names the host the DID names.
The detail a resolver of your own reports is shown only for `deadline_exceeded`, since the library cannot tell what it learned from the network; its `cause` still sets the code.
A resolver without it is refused as before; one that wraps a library resolver may pass its failure on as it is, as `lastFailure: (did) => inner.lastFailure?.(did)`, and the refusal shows what the library resolver's would.
A resolver that throws is refused as `did_unavailable` with the reason `Could not resolve issuer DID: "<did>"`, its words logged, or with the code and words of a `RefusalError` it throws.
It reports the last failure for the DID, so a resolution that ends in between may answer for it: read it as a diagnosis, never as a security decision.
`DidResolutionFailure` and `DidResolutionFailureCause` are exported from `@kya-os/mcp` and `@kya-os/mcp/delegation`.

#### A custom `FetchProvider` that reads did:web documents or status lists, such as `delegation.fetchProvider`

Each read now calls its `fetch` with `redirect: "manual"` and follows a redirect itself, refusing a target the private-network rule refuses and a step from https down to http, and sending another origin only the CORS-safelisted request headers and the request's `Cache-Control` and `Pragma`; in a browser, which hides where a redirect leads, it refuses every redirect.
The provider's `fetch` must pass `redirect` on to the request.
One that drops it lets the runtime follow a redirect before the read sees the response: the read then refuses a response that says it was redirected, or names a URL other than the one asked for, but the request has been made.
A provider over `createSafeFetch`, whose `fetch` takes only a URL, passes nothing on, and needs no change: SafeFetch follows only a redirect to the same https origin, under the same address screen as the first request, and its answer names no URL.

#### A custom `FetchProvider` whose response names a URL other than the one asked for, such as a gateway, a proxy or a test double that rewrites URLs

Every did:web and status-list read through it is now refused as a redirect the provider followed itself (`Redirect followed by the fetch provider refused`).
Its `fetch` must pass `redirect` on, so that the read follows and checks each redirect, and return a response whose `url` is the URL asked for, or empty, and whose `redirected` is not `true`, such as `new Response(response.body, response)` built from the response it got.
Rebuilding a response after following a redirect itself would hide that redirect from the read.

#### A did:web DID or status list served from a private IP address or a local name, such as `localhost`, as in development

Every did:web read, by the delegation gate, `DidWebResolver`, `createDidWebResolver` or `RuntimeFetchProvider.resolveDID`, and every status-list read, by `CheqdStatusListResolver` or `RuntimeFetchProvider.fetchStatusList`, now refuses a URL whose host is a non-public IP literal or a local name, in any case and with any trailing dots, through any provider.
A local name is a single label, such as `ip6-localhost`, `metadata` or an intranet host's short name, or `localhost`, `localdomain`, `localdomain6`, `local`, `internal` or `home.arpa`, or a name under one of them, such as `localhost.localdomain`, `localhost6.localdomain6`, `printer.local`, `router.home.arpa` or `metadata.google.internal`.
It classifies an address as `SafeFetch` does, so it refuses more than `RuntimeFetchProvider` did, such as an IPv4-mapped, IPv4-translated or NAT64 IPv6 form of a private address, shared address space (100.64.0.0/10), the documentation ranges and multicast.
The refusal names both ways to admit the host: `Request to "<host>" refused: a private or local host. In local development, set development: true; to read private hosts in production, give the fetch provider allowPrivateNetworkHosts: true.`
A redirect to such a host is refused as `Redirect to a private or local host refused. In local development, ...`, which does not name the host; the log does.
For did:web, the refusal of the host the DID names reaches a verifier's reason inside `Could not resolve issuer DID: "<did>" (...)`, while a refused redirect, which the network answered, reaches only the log, the reason reading `Could not resolve issuer DID: "<did>"`.
Either way the refusal's code is `host_refused`, which is not transient: asking again does not change it.

In local development, set `development: true`:

- On `withKyaOs` or `createKyaOsMiddleware` (`KyaOsConfig.development`), for every resolver and reader the middleware builds.
  Its did:web resolver admits private and local hosts whatever provider it reads through, `delegation.fetchProvider` included, the `RuntimeFetchProvider` it builds when it is given no `delegation.fetchProvider` has `allowPrivateNetworkHosts: true`, and each factory in `delegation.didResolvers` gets `development: true` in its context.
  An object you build and hand it, such as a `CheqdStatusListResolver` as `statusListResolver` or a `delegation.didResolver`, takes its own setting.
- On `DidWebResolverOptions`, for `DidWebResolver` and `createDidWebResolver`, and on `CheqdStatusListResolverOptions`, for a resolver you build yourself.
- On `RuntimeFetchProviderOptions`, for a `RuntimeFetchProvider` you build yourself, such as one you give as `delegation.fetchProvider` or to `ProofVerifier`; its `allowPrivateNetworkHosts` member then reads `true`.
- On `SafeFetchOptions`, as "Code that calls `isBlockedAddress` or `createSafeFetch`" says.

It admits private and local hosts as `allowPrivateNetworkHosts: true` does, and changes nothing else: the scheme rule, checked redirects, byte caps and deadlines all hold.
It is for development alone.
The first time it is on in a process it logs one warning, and while `NODE_ENV` is `production` building what it is set on throws an error that names the setting, so `withKyaOs` rejects and `createKyaOsMiddleware` throws at startup.
It reads `process.env.NODE_ENV` as written, so a bundle in which a bundler has put `"production"` in its place, as for a Worker, refuses it too, and a runtime with no `process`, or one that refuses to read the environment, counts as not production.
Any value but `true` or `false` throws a `TypeError`, such as `KyaOsConfig.development must be true or false`.
A `didResolvers` factory of your own that builds a did:web resolver passes it on, as `createDidWebResolver(fetchProvider, { development: context?.development })`.

To read private hosts in production, such as an intranet, give the reader `new RuntimeFetchProvider({ allowPrivateNetworkHosts: true })`, as `delegation.fetchProvider` for the gate, or a custom provider whose `allowPrivateNetworkHosts` member, now declared on `FetchProvider`, is `true`; `RuntimeFetchProvider` now exposes its option as that read-only member.
Only `true` opts in: `RuntimeFetchProvider` no longer reads another truthy value, such as `1` or `'true'`, as `true`.
The rule resolves no name, so it does not refuse any other name whose address is private, such as a public name that points at a loopback address: a verifier needs an egress control that refuses private addresses for that.

#### Code that calls `isBlockedAddress` or `createSafeFetch`

An IPv4-translated IPv6 address (`::ffff:0:0:0/96`) is now classified by the IPv4 address it embeds, as an IPv4-mapped one is, so one that embeds a private address is refused.
`createSafeFetch` now refuses a non-public IP literal, IPv4 or IPv6, and `localhost` or a name under it, by the URL alone, before any lookup, as `safe-fetch: refusing host "<host>", a private or local host: in local development, set development: true; to read a host you own in production, list each origin you own in SafeFetch's allowOrigins`.
That refusal is `host_refused`, and a verifier shows it to whoever named the URL, since the URL alone decides it; a blocked IPv6 literal, whose lookup failed, and a `*.localhost` name the system does not resolve are refused so too, where they failed as a lookup error.
Its refusal of any other name that resolves to a non-public address now names the host, not the address, which goes to the log, and ends with the two ways to admit it: `safe-fetch: refusing host "<host>", which resolves to a non-public address: in local development, set development: true; to read a host you own in production, list each origin you own in SafeFetch's allowOrigins`; a verifier tells only the operator why, since the lookup decided it.
A body over its `maxBytes` is refused as too large whether or not the server declared its length, so a did:web document over the cap read through it is `did_invalid`.
Its refusal of a redirect to another origin names the origin it left, `safe-fetch: cross-origin redirect from <origin> blocked`, and logs the target.
`SafeFetchOptions` takes `development: true`, which admits private and local addresses for a local demo: SafeFetch still resolves and pins the host, reads only https, refuses a redirect to another origin, and holds the size cap and the timeout.
It warns once, throws a `TypeError` for any value but a boolean, and makes `createSafeFetch` throw while `NODE_ENV` is `production`, saying to list in `allowOrigins` the origins you own instead.
`SafeFetchResponse` has a new optional member, `text()`, which `createSafeFetch` answers, so a `FetchProvider` whose `fetch` returns SafeFetch's answer is read by the did:web and status-list readers, as "A custom `FetchProvider` given to the did:web or cheqd resolver, or to `CheqdStatusListResolver`" says.

#### A did:web or status-list URL whose scheme is not http or https

Every did:web and status-list read now refuses a URL that is not an absolute http or https URL, such as a `data:` or `file:` URL, before any request, whatever `allowPrivateNetworkHosts` or `development` says.
`RuntimeFetchProvider.fetchStatusList` read such a URL through the runtime's `fetch`.

#### A DID longer than 2,048 UTF-16 code units, such as a did:key for an ML-DSA-65 or ML-DSA-87 post-quantum key, or a did:peer:2 that lists many keys or services

A verifier now refuses it before asking any resolver, so no credential or proof such a DID issued verifies.
The limit is the reference implementation's, not DID syntax's, and cannot be changed.

#### Code that calls `RuntimeFetchProvider.resolveDID` or `fetchStatusList` directly

Each now applies these limits and its deadline itself, and returns `null` for a document or list over a limit, a read that misses its deadline, or a URL or redirect the private-network rule refuses.
`resolveDID` falls back from a resolver set in `didResolvers` to the built-in did:web or did:key resolver only when the configured one finds no document, not after it returns a document these limits refuse or misses the deadline, and spends one 5-second deadline across both.

#### Code that changes a resolved DID document

`DidWebResolver` and `DidCheqdResolver`, and `RuntimeFetchProvider.resolveDID` through them, return a deeply frozen document, which their cache and concurrent resolutions of the same DID share.
`RuntimeFetchProvider.resolveDID` also returns a deeply frozen document for a resolver set in `didResolvers`: the copy made as that resolver's document was checked, not the object the resolver returned.
Copy it before you change it: assigning to it throws in strict mode.

#### `delegation.trustedRootIssuers`, and the `trustedRootIssuers` of `requireDelegation` and `verifyRequestDelegation`

It must be an array of DIDs, each a string that starts with `did:` and has no white space around it, compared whole with the root's `issuer`.
Creating the middleware or a `requireDelegation` guard with any other value throws a `TypeError` naming the option, `verifyRequestDelegation` rejects with one, and `validateDelegationChain` returns `{ valid: false }` with its reason.
`null` no longer admits every root in the middleware, and a string is no longer searched for the issuer in either.

#### A `delegation.resolveDelegationChain`

For a VC-JWT whose leaf names a parent, it now runs on the leaf's payload before the envelope's signature is checked, so it must treat that payload as unauthenticated, as it already had to for a credential with an embedded proof, whose proof is checked after it runs.
The chain it returns is verified as before.
It now has 5 seconds to return, so a resolver that walks `parentId` one read at a time should finish, or give up, within that time.

#### A dependency that can take longer than 5 seconds to answer

Each call a verifier makes to a dependency the host supplies now has 5 seconds, and one that has not answered by then is refused as below, never thrown, where on 1.22.0 the verification waited without end.
The refusal's code is `deadline_exceeded`, which is transient, so the same request may pass once the dependency answers in time.
The dependency's own work is not cancelled, so one that reads over a network should bound each read itself, and a later verification asks it again.

| Dependency | Refused as |
| --- | --- |
| `StatusListResolver.checkStatus`, for `DelegationCredentialVerifier`, the shipped `CheqdStatusListResolver` and a resolver wrapped in `withStatusCache` included | the credential denied with the outcome `status_unresolvable` and `Status check error: the status list resolver did not answer within 5 seconds` |
| a custom `signatureVerifier` of `DelegationCredentialVerifier` | `Signature verification error: the signature verifier did not answer within 5 seconds` |
| `resolveDelegationChain`, for `validateDelegationChain` and the delegation middleware | `Failed to resolve delegation chain: the chain resolver did not answer within 5 seconds` |
| `RevocationChecker.isRevoked`, for the same two | `Revocation check failed for delegation "<id>": the revocation checker did not answer within 5 seconds` |
| `resolveDelegationChain` of `verifyRequestDelegation` and `requireDelegation` | the code `delegation_unresolvable` and `delegation chain could not be resolved: the chain resolver did not answer within 5 seconds` |
| `verifyHopProof` of the same two | the code `delegation_invalid` and `hop <n>: the hop proof verifier did not answer within 5 seconds` |
| `checkRevocation` of the same two, and the checker given to `evaluateDelegationChain` or `evaluateRevocationChain` | the code `delegation_revoked`, or a chain that is not ok and not fresh, and `revocation: hop <n> (list "<url>", index "<index>") is unresolvable: the revocation checker did not answer within 5 seconds` |
| `capabilityVerifier`, `accountabilityVerifier` and `attestationVerifier` of `verifyCard` | the claim unverified: no capability verified, the Card not accountable, or that attestation unverified |
| `proofVerifier` of `verifyCard` | the proof unverified, with the reason `the proof verifier did not answer within 5 seconds` |
| `statusListChecker` of `verifyCard` | the Card revoked and not fresh, with the `revocation.reason` `the revocation checker did not answer within 5 seconds` |
| `resolveKey`, `resolveDidKeys` and `consumeNonceIfFresh` of `verifyCardProof` and `requireProof` | the reasons `key_unresolvable`, `did_keys_unresolvable` and `nonce_cache_unavailable`, as when each throws |

The 5 seconds cover the whole call, so a checker built with `createRevocationChecker` has them for its list read and its `verifyStatusList` together, and `CheqdStatusListResolver` for its list read and its DID resolution together.
A dependency that throws refuses as on 1.22.0, but its words reach the reason only when it throws a `RefusalError`, as "A verifier or checker of your own" says; any other error's go to the log.

To give a dependency longer, set `dependencyTimeoutMs`, in milliseconds, on the verifier, resolver or provider that waits for it.
It is one option with one name on every entry point below, and its default is 5,000.
It must be a number greater than 0 and at most 2,147,483,647, the longest delay a timer holds, about 24.8 days.
Any other value, such as `0`, a negative number, `NaN`, `Infinity`, a numeric string or `null`, throws a `TypeError` that names the option where the verifier is built, and nothing is converted.

Two deadlines nest when `verifyCard` asks an `attestationVerifier` or `capabilityVerifier` from `createAttestationVerifier` or `createCapabilityVerifier`.
The verifier gives the check of each credential one `dependencyTimeoutMs`, 5 seconds by default, for the resolution of its issuer and each read of its status together, checks the credentials of one call at once, and answers within that deadline.
`verifyCard` gives each call of a verifier its own `dependencyTimeoutMs`, also 5 seconds by default, but adds none to a verifier from either factory passed to it directly whose deadline is no longer than its own, so that the verifier's answer, such as the code of the first status entry it could not read, is not lost to a deadline that ends at the same moment.
A verifier whose deadline is longer than `verifyCard`'s, or one you wrap in a function of your own, is still held to `verifyCard`'s: give `verifyCard` a longer `dependencyTimeoutMs` than such a verifier, so that its deadline does not end a check the verifier still has time for.

| Entry point | The waits its `dependencyTimeoutMs` sets |
| --- | --- |
| `delegation.dependencyTimeoutMs` of `withKyaOs` and `createKyaOsMiddleware` | every wait of the delegation gate: its DID resolution, a did:web read through the fetch provider it builds, `statusListResolver`, `resolveDelegationChain` and `revocationChecker`; a bad value is refused at startup as `delegation.dependencyTimeoutMs` |
| `DelegationCredentialVerifier` and `createDelegationVerifier` | the DID resolver, a custom `signatureVerifier` and the `StatusListResolver` |
| the dependencies of `validateDelegationChain` | `resolveDelegationChain` and `RevocationChecker.isRevoked`; a bad value returns `{ valid: false }` with its reason, as a bad `trustedRootIssuers` does |
| the dependencies of `verifyRequestDelegation` and `requireDelegation` | `resolveDelegationChain`, `verifyHopProof` and `checkRevocation`; the first rejects with the `TypeError`, the second throws it when the guard is built |
| the context of `evaluateDelegationChain`, and a new third argument of `evaluateRevocationChain`, `{ dependencyTimeoutMs }` | each answer of the revocation checker; each rejects with the `TypeError` |
| the dependencies of `verifyCard` | `capabilityVerifier`, `accountabilityVerifier`, `attestationVerifier`, `proofVerifier` and `statusListChecker`, each call as a whole; it rejects with the `TypeError` |
| `createAttestationVerifier` and `createCapabilityVerifier` | the check of one credential: the resolution of its issuer's DID and each read of its status together |
| the dependencies of `verifyCardProof` and `requireProof` | `resolveKey`, `resolveDidKeys` and `consumeNonceIfFresh`; the first rejects with the `TypeError`, the second throws it when the guard is built |
| `createRevocationChecker` | one check, its list read and its `verifyStatusList` together |
| `createDelegationProofVerifier` and `createStatusListProofVerifier` | the DID resolver |
| `DidWebResolver` and `createDidWebResolver` | one read of a did:web document, and how long resolutions of one DID share a pending read |
| `DidCheqdResolver`, `createDidCheqdResolver` and `cheqdResolver` | one resolution: its `headers` function, the request and the body |
| `CheqdStatusListResolver` and `createCheqdStatusListResolver` | the list read, and the resolution of the issuer's DID |
| `RuntimeFetchProvider` | one `resolveDID`, across a configured resolver and the built-in one, and one `fetchStatusList` |
| `ProofVerifier` | `fetchProvider.resolveDID` |

A deadline covers the whole call it is put on, so a dependency that is itself built from one of these needs the option too.
For example, a `verifyCard` given 30,000 still fails a status check after 5 seconds when its `statusListChecker` was built by `createRevocationChecker` without the option, or that checker's `verifyStatusList` resolves a DID through a `DidWebResolver` built without it.
The middleware passes `delegation.dependencyTimeoutMs` to the verifier, the did:web resolver and the fetch provider it builds itself, and to each factory in `didResolvers`, so a resolver that `cheqdResolver(options)` builds waits as long unless its own options set another time.
It does not pass it to an object the host built: a `fetchProvider`, a `didResolver`, a resolver instance in `didResolvers` or a `statusListResolver`, such as a `CheqdStatusListResolver`, each of which takes its own.
A `RuntimeFetchProvider` passes its `dependencyTimeoutMs` to the factories in its `didResolvers` the same way.
A `didResolvers` factory of your own receives it as the `dependencyTimeoutMs` of a new second argument, `DIDResolverFactoryContext`, which from the middleware also carries `development: true` under `KyaOsConfig.development`.
A reason states the time that was configured: `did not answer within 30 seconds` for 30,000, and in milliseconds when it is not a whole number of seconds, as in `did not answer within 7500 ms`.
A checker built with `createRevocationChecker` now also has this deadline when it is called directly, where on 1.22.0 it waited without end, and resolves revoked and not fresh when it is missed.
`verifyVcJwtSignature` takes the time for its DID resolver as an optional fifth argument.
`SafeFetch`'s `timeoutMs`, which bounds each of its own reads, is a separate option.

#### A custom `signatureVerifier`, or another dependency, whose verdict is not the boolean its type promises

`DelegationCredentialVerifier` takes the answer of a custom `signatureVerifier` as a verified signature only when it is an object whose `valid` is the literal `true`.
On 1.22.0 `valid` was read by its truthiness, so a credential whose signature did not hold verified on `{ valid: "false" }`, `{ valid: 1 }` or `{ valid: {} }`.
An answer whose `valid` is the literal `false` refuses the credential with the answer's `reason`, when that is a string, as text of at most 256 UTF-16 code units with no control character.
It may also name a code of the catalog as `code`, which the refusal then carries, as "Refusal codes" says.
Any other answer refuses it with a reason that starts `The verdict of the signature verifier could not be read`: one that is not an object, one whose `valid` is not a boolean, and one whose `valid` or `reason` throws when read.
`validateDelegationChain` reads the answer of the `verifier` it is given the same way, keeping its `reason` up to 1,024 UTF-16 code units, with a reason that names `the credential verifier`, where on 1.22.0 it passed a credential on any truthy `valid` and threw a `TypeError` on an answer of `undefined` or `null`.
A verifier written in TypeScript against the library's types already answers a boolean and needs no change; make any other return `{ valid: true }` or `{ valid: false, reason }`.
`verifyCard` reads its other seams as it already read `accountabilityVerifier`.
An `accountabilityVerifier` answer that is neither a boolean nor an object, whose `verified` is not a boolean, or that throws when read leaves the Card not accountable with `accountability.reason` saying why, where a member that threw made `verifyCard` throw.
An `attestationVerifier` verifies an attestation only on the literal `true`, where a truthy value such as `"false"` or `1` verified it.
A `proofVerifier` verifies the proof only on an object whose `ok` is the literal `true` and whose `did` is a string, and its `level` is reported only when it is `L3` or `L3-minus`; on the literal `false` the proof is unverified with the `reasons` that are strings, and on any other answer, `undefined` included, with the one reason `proof_verdict_unreadable`, where a truthy `ok` such as `"false"` lifted the Card to L3.
A `capabilityVerifier` must answer an object whose `verified` and `unverified` are arrays of strings, or no capability counts as verified and the Card stays at L1, where `verifyCard` threw a `TypeError` on an answer without a `verified` array; a `fresh` that is present and not the literal `true` reads as `false`, which demotes L3 to L2, where a truthy value such as `"false"` kept L3.
`CheqdStatusListResolver` takes a status list's signature as verified only when its `cryptoProvider.verify` answers the literal `true`, where a truthy value such as `"false"` or `1` verified it.
A nonce cache without `consume()` admits a nonce only when its `has()` answers the literal `false`: any other answer, such as `undefined`, `null` or `0`, now denies the request as a replay and adds nothing, where it admitted the nonce.
The audit verifiers read each boolean a dependency answers the same way, passing only on the literal `true`, where a truthy value such as `"false"`, `1` or `{}` passed.
`AuditArtifactVerifier` and `verifyAuditBundle` take `signatures.verify` so for an entry's, a checkpoint's, an observation's and a bundle's signature, and `verifyAuditBundle` its `verifySupportingAnchor` for an anchor.
`MemoryAuditCheckpointObserver` takes its `verifyCheckpoint` and `verifyConsistency` so, `AuditRecorderService` its `authorizer.authorize` and its `epochTransitionGuard.verifyAndSeal`, and `MemoryAuditEvidenceProvider` its `authorizeAccess`.
`verifyApprovalQuorum`, and the policy gate through it, counts an approver only when `isValidApprovalSignature` answers the literal `true`.
The delegation gate takes a credential's signature as verified only when the middleware's `CryptoProvider.verify` answers the literal `true`; any other answer is refused as `Signature verification failed`.
`verifyOrHints` authorizes an agent only when its `delegationVerifier` answers an object whose `valid` is the literal `true` and whose `delegation` is an object, and hands back a `credential` only when that is an object.
On 1.22.0 it read `valid` and `delegation` by their truthiness, and threw a `TypeError` on an answer of `undefined` or `null`; any answer that is not a verdict now leaves the agent unauthorized with a reason that starts `The verdict of the delegation verifier could not be read`.
`AuthorizationServerRegistry.resolve` skips an adapter only when its `isRequired` answers the literal `false`: on any other answer, such as `undefined`, `null` or `0`, the adapter now runs, where it was skipped.

#### Code that calls `DelegationCredentialVerifier` directly

It now reads a credential's status only once the signature has verified, not alongside it, so a credential whose signature fails causes no status read.
Its result then reports the status as not checked: `checks` has no `statusValid`, where it held the outcome of a status read, and there is no `statusOutcome`.

#### Code that reads `DelegationCheck.vc` on a failure

For a VC-JWT whose envelope does not verify, it now has the `proof: { type: "JwtProof2020", jwt }` marker that the gate adds to a VC-JWT's credential, where it was the embedded credential without one.

#### Code that matches on a failure `reason`

Match on the refusal's `code` instead, as "Refusal codes" says: the wording of a reason changed in each of the ways below and may change again, and a code does not.
What follows is for code that must still read the text.
A chain's links, and then its root's `issuer` against `trustedRootIssuers`, are checked before any credential is verified, so a broken link or an untrusted root now gives that reason even when a signature would also fail, and for a VC-JWT the reasons for a malformed chain, a missing `resolveDelegationChain`, `maxChainLength` and root admission come before the envelope's.
An untrusted root reads `Root delegation <id> is issued by "<issuer>", which is not a trusted root issuer`, the issuer quoted as other reasons quote a value.
`Could not resolve issuer DID` is the reason for an issuer DID over its limit, for a VC-JWT as for a credential with an embedded proof, without asking the resolver, and with nothing after the DID.
When a resolver finds no document and says why through `lastFailure`, as the library's own do, the reason ends with that detail in parentheses only where one of the library's resolvers decided it from the DID alone, before any request or DNS lookup, or the deadline passed, so match on its start, or branch on the refusal's code, which follows the `cause`: `host_refused`, `deadline_exceeded`, `did_unavailable` for `unavailable` and `did_invalid` for `too_large` and `invalid_document`.
A resolution that misses the verifier's deadline fails with a reason that ends `DID resolution deadline exceeded`, or, when the resolver's own deadline is the shorter, one that ends `(DID resolution deadline exceeded: no document arrived within <time>)`, and a status-list read with one that ends `Status list fetch deadline exceeded`, or names the limit it exceeded.
Any other dependency that misses it gives a reason that ends `did not answer within 5 seconds`, or within the time `dependencyTimeoutMs` sets, listed under "A dependency that can take longer than 5 seconds to answer".
A reason that quoted what a dependency or the network threw, such as `Status check error: <error>`, now holds those words only where they are a `RefusalError`'s, a read's refusal of its URL before any request, or a deadline's, and otherwise says what could not be done, as "Changed refusal reasons" lists.
The refusal of a private or local host, and `createSafeFetch`'s of a private IP literal, a `localhost` name or a host that resolves to a non-public address, now end by naming the settings that admit the host.
A reason a resolver or checker gives a status check, in `Status check error`, the chain walk and `verifyCard`, and a `RevocationChecker`'s in `Delegation <id> is revoked`, is cut after 640 UTF-16 code units, a credential verifier's reason in the chain walk after 1,024, and the other texts a reason quotes after 256, as "Changed refusal reasons" says, and no cut falls inside a `statusListIssuers` remedy.
The delegation gate of `withKyaOs` logs up to 1,024 UTF-16 code units of a reason, where it logged 256, and still sends its client at most 256.
`ProofVerifier` refuses a DID or key id over its limit with `DID or key identifier exceeds resource limit`, and an empty DID with `DID is empty`.

#### A did:cheqd DID whose unique id is not a UUID or letters and digits

`parseDidCheqd` reads only the unique id cheqd's DID method defines, a UUID or letters and digits, and `DidCheqdResolver` refuses any other DID before a request.
Its refusal of such a DID is `did_invalid`, a verdict that asking again does not change, and a verifier shows why, since the DID alone decides it; for a DID of another method it records no failure, so a resolver that composes it reports the failure of the one that serves that DID.
On 1.22.0 it read any unique id without `/`, `?` or `#`, and asked the resolver for it.
`didCheqdToResolverUrl` writes the DID as one path segment, percent-encoded except for its colons, so a DID of the method is written as before.

### Checking a proof against a delegation chain

A response proof can bind the delegation chain a call was decided under, and a verifier that holds the chain checks it.
SPEC.md §7.8 defines the two claims a proof may carry about a delegation, both covered by its signature: `delegationRef`, the reference of the credential the call presented, and `delegationChainDigest`, one digest over each credential of the chain, root to leaf, each taken over what its issuer signed and that signature, so a copy of a credential with other proof metadata, or its signature padded or broken across lines, gives the same value.
Signing either claim from the server is not part of this release: `withKyaOs` sets neither.

Whoever holds the chain checks it by passing `delegationChain` with the request and response that `ProofVerifier.verifyProof` and `verifyProofArtifact` compare.
The proof must then bind that chain, name its last credential, and record a call that was allowed.
A chain given as `null` is none, as an outcome given as `null` is, and one that is not an array, as an untyped caller may pass, is a chain no proof binds.
A refusal is signed too, and binds what the caller presented and its signer examined, which says nothing of whether it is valid: to check one, pass the new `outcome` member (`'denied'`, say) with the chain.
A failure names the comparison in `details`, in the shape of the new `ProofBindingMismatch` type, under two new error codes: `OUTCOME_MISMATCH` for a proof that records another outcome, and `DELEGATION_BINDING_MISMATCH` for one that binds no chain (`delegation-chain-unbound`), binds another (`delegation-chain`), or names another credential than the chain's last (`delegation-ref`).
`CONTENT_BINDING_MISMATCH` stays the code for a request or response that does not match, and now carries `details` as well.
`ProofVerificationErrorCode` gains the two new codes, so a `switch` over it that the compiler checks for exhaustiveness needs a case for each.

`delegationCredentialDigest`, `delegationChainDigest`, `digestDelegationChain` and `signedForm` compute the digests anywhere.
`delegationCredentialId`, `delegationReference` and `delegationRefOf` derive the reference a proof names a credential by.
`signingInput` gives the bytes a credential's signature is checked over, and a value that has no signed form throws `NoSignedFormError`.
They read a credential object as the JSON it stands for: an array's elements whether or not they are enumerable, any other member only when it is, and a member keyed by a symbol leaves it with no signed form.
Each takes the hash it digests with as a `Sha256`: a function from bytes to `sha256:<64 lowercase hex>`, such as a bound `CryptoProvider.hash`.
All of these are exported from the package root and from `@kya-os/mcp/delegation`, and the types `ExpectedContent` and `ProofBindingMismatch` from the root and from `@kya-os/mcp/proof`.
Exported beside them, from the root and from `@kya-os/mcp/delegation`, are the constants `DELEGATION_CREDENTIAL_DIGEST_DOMAIN`, `DELEGATION_CHAIN_DIGEST_DOMAIN` and `MAX_CREDENTIAL_NESTING_DEPTH` (64: how deep the arrays and objects of a credential may nest, SPEC.md §7.8), and the types `ReceivedCredential`, `DelegationChainDigests`, `SignedForm`, `SignedCredential`, `SignedJwt` and `Sha256`.

### Delegation audit events, and how the gate reads a credential

The audit events of the delegation gate's decision say which delegation it decided on, by the reference and the digests of SPEC.md §7.8.
`delegation.rejected` now carries `delegationRef` and `delegationCredentialDigest` in its authorization evidence, where it carried none, and the refusal's code as `verificationCode`, as "Refusal codes" says, and a retry allowed under a stored grant carries those of the delegation the grant was minted from, on `grant.used` and in the context handed to the handler.
`delegation.verified`, `delegation.rejected` and `grant.used` also list `delegationChainDigests`, one digest per credential evaluated.
On a refusal that is what the server had examined when it refused: the ancestors up to the one it stopped at, then the presented credential.
A refusal in which a value a resolver returned could not be read lists none.
`delegationCredentialDigest` is now the digest of SPEC.md §7.8 rather than a hash of the bytes presented, so it no longer changes with proof metadata the issuer did not sign.
The events recorded with the context the gate hands the handler take their evidence from `context.authorization`, and a call the gate refuses after its chain verified, on holder binding or scope, is recorded without the delegation, both as before.
Response proofs are unchanged and carry no delegation claim.
Along with it:

- `delegationRef` has one definition, in SPEC.md §7.8, for the audit trail and for a proof that carries it.
  A refused credential's id is no longer cut to 256 characters.
  An id that is too long is recorded as its `sha256:` digest, so two long ids with the same beginning stay apart.
  So is an id that holds a character that does not print as itself (a control or format character, a bidirectional override or a zero-width space among them, a line or paragraph separator, or a code point that renders as nothing by default, such as a variation selector, as SPEC.md §7.8 lists them), and so is one that holds a surrogate without its pair, hashed over its WTF-8 bytes.
  So is one that is itself written as such a digest, so a reference of that form never stands for an id a caller chose, and one that is the word `unknown`, which the events name a credential that shows no id by.
  A VC-JWT with no credential id is recorded by its `jti`.
  An empty `id` is no id: a credential whose `id` is `""` is recorded by the id of its delegation (`credentialSubject.delegation.id`), where the empty string used to be taken for its id.
  Every other audit reference that holds a character that does not print is now recorded as its digest too.
- A `proofValue` is read one way wherever it is checked, a delegation credential's and a status list's that `CheqdStatusListResolver` reads: its base64 characters in either alphabet, with ASCII whitespace passed over, and `=` passed over at the end.
  One written with those verifies on every runtime, where it used to depend on the decoder underneath.
  One with any other character, with `=` ahead of a base64 character, or of no bytes at all does not.
  A VC-JWT is read as it was: every JWT that verified still verifies, and none that did not now does.
- The gate reads the presented credential, and each value a resolver returns, once, as plain data: the credential when it is presented, and each value the resolver returns, root first, as soon as it is returned and before anything else reads it.
  It checks the value, copies it, and verifies and records the copy, so what it verifies and what it records are one reading, and `resolveDelegationChain` is handed the copy of the presented credential.
  The copy is not frozen, so a resolver that changes it changes what is verified and recorded, and how deep it nests is counted again each time it is read: one nested deeper than 64 levels since is refused with `Unreadable credential content: A credential object nests at most 64 levels deep`.
  Every server does this, whether or not it keeps an audit trail: the verdict on a credential does not turn on what the server records.
  A value that is not plain data is refused wherever in a credential it is, `proof` included: a Proxy, an accessor, a symbol-keyed member, an array element that is not enumerable (a copy leaves it out, and JSON has it), a class instance, a `Map` or any other object that is neither a plain object nor an array, and a function or a symbol.
  In 1.22.0 a presented credential holding one of these made the gate throw, an ancestor holding one at its top level or in its `proof` verified, and so did a Proxy that passes every read through, presented or resolved, wherever it stood.
  All of these are now refused.
  A resolved value that is not shaped as a delegation credential refuses the chain by name.
  The resolver's own copy of the leaf is read like the rest and then set aside, as in 1.22.0, whatever it holds; one that cannot be read now refuses the chain, where 1.22.0 passed over it.
  A resolver that returns more values than `maxChainLength` has the chain refused before any of them is read.
- The arrays and objects of a credential nest at most 64 levels deep (SPEC.md §7.8, `MAX_CREDENTIAL_NESTING_DEPTH`), counted before anything parses, copies or canonicalizes them.
  A credential object nested deeper, in what its issuer signed or in its `proof`, has no signed form, and neither has one that contains itself: presented, it is refused, and returned by a resolver it refuses the chain.
  A VC-JWT whose header or payload nests deeper is not parsed: `parseVCJWT` returns `null` for it, and the gate refuses it.
  The limit used to be the call stack of the runtime, a few thousand levels and different from one runtime to the next, so a credential nested deeper than 64 levels and within that limit verified, and is now refused.
- `ChainValidationResult` gains `evaluated`: the credentials the walk reached, root first, set on a refusal too, and absent when the walk never started.
  `validateDelegationChain` takes `snapshotAncestor`, which a host sets to copy each value the resolver returns, root first and before anything reads it, and to refuse one it will not read.
- A hash provider that fails while a verified delegation is being recorded used to make the gate throw.
  The call is now refused and the fault is logged.
- A presented credential that held a value with no JSON form made the gate throw.
  It now gets a verdict.
  Among what the issuer signed, `undefined`, a bigint, a hole in an array and a `Date` leave the credential with no canonical form, and it is refused.
  In `proof`, which no signature covers, they are passed over in an ancestor, and refuse a presented credential as one the gate cannot encode.
- `ProofVerifier` and `ProofGenerator.verifyProof` read a proof's JWS as SPEC.md §7.4 now says a verifier must: each segment as RFC 7515 §2 writes base64url, of the URL-safe alphabet alone with no white space and no `=`, the header and the payload as UTF-8 that is well formed, and the `x` of the key it is checked with as strictly.
  A proof whose segments or key were written in the base64 alphabet, padded with `=`, with white space inside, or with bytes that are not UTF-8 in its header or payload now fails.
  1.22.0 verified some of these: a segment or an `x` padded to complete its last group, a segment holding two spaces or a line break, and an `x` holding a space.
  A proof this library or a JWS library signed is unaffected.
- The embedded `Ed25519Signature2020` verifier of the delegation gate, and `CheqdStatusListResolver` for a status list's proof, read the key's `x` the same way, and require 32 bytes of it.
  In 1.22.0 they read `x` in either alphabet, padded or not, with white space passed over, and handed the runtime whatever bytes that gave.
  Such an `x` now refuses the credential or the list.

### A VC-JWT whose payload is not well-formed UTF-8

The delegation gate refuses, with `Invalid VC-JWT format`, a VC-JWT whose payload segment is not base64url of well-formed UTF-8 as SPEC.md §7.8 reads it.
On 1.22.0 a byte that is not UTF-8 was read as U+FFFD and the credential was verified.
An issuer that writes its payloads as RFC 7519 has them is not affected.

### Digests and keys to recheck

Two things to check: one if your server uses `wrapWithDelegation`, and one if you hand the verifier keys of your own.

- A consumer that recomputes `authorization.delegationCredentialDigest` from a credential it holds must compute the credential digest of SPEC.md §7.8, a domain-separated SHA-256 over what the issuer signed and the signature, in place of the SHA-256 of the VC-JWT string or of the canonical JSON of the whole credential, `proof` included.
  A digest recorded before the upgrade does not equal one recorded after it for the same credential, and the `delegation.rejected` event and the events of a retry allowed under a stored grant now carry it too.
  It should also expect `delegationRef` to be the `sha256:` digest of an id over 256 code units, of one that holds a character that does not print (SPEC.md §7.8 lists them) or a surrogate without its pair, of one written as a `sha256:` digest and of the id `unknown`, and the `jti` of a VC-JWT whose credential has no `id`.
- A custom DID resolver or key provider that hands the verifier an Ed25519 JWK must write its `x` as RFC 8037 has it: base64url of the URL-safe alphabet alone, with no `=` and no white space, of 32 bytes.
  An `x` in the standard base64 alphabet, padded or holding white space is refused even when it is the same key, for a response proof, a delegation credential's embedded signature and a status list that `CheqdStatusListResolver` reads.

### The Responsible Party of a delegated call

The delegation gate names the root issuer of the chain as the Responsible Party, as SPEC.md §2 defines it.
On 1.22.0 it named the `controller` of the presented credential, a value that credential's own issuer writes and no one else signs.
What changes:

- `context.responsibleParty` and `context.principal.responsibleParty`, which a tool handler and a composed `withPolicyGate` receive, are the issuer of the chain's root credential, whose signature the gate verified and whom `trustedRootIssuers` admitted.
  For a credential with no parent that is the credential's own issuer.
  Both are now always present; on 1.22.0 they were absent when the credential named no `controller`.
- The `delegation.verified`, `authorization.approved` and `grant.used` audit events name the same DID as `responsibleParty`.
  An audit consumer that grouped events by the old value will see the root issuer from the upgrade on.
- A grant the gate stores has `responsibleParty`, the root issuer, and no `userDid`.
  The gate verifies the stored delegation again on every reuse and honours the grant only while it verifies to that issuer.
  A grant stored by 1.22.0 keeps working: it is held to the `userDid` it recorded, and the call it authorizes is still attributed to the root issuer.
- After a rollback to 1.22.0 over the same grant store, 1.22.0 refuses a grant stored since the upgrade whose credential names a `controller`, and answers `needs_authorization`, so the user approves again.
  1.22.0 honours a grant only when its credential's `controller` equals the grant's `userDid`, which such a grant does not have; a grant whose credential names no `controller` keeps working there.
  The gate does not write `userDid` to spare that approval: the field would again hold a DID nobody verified, in a row that a `GrantStore` and whatever reads it take as the user on whose behalf the grant stands.
- A handler that needs the `controller` a credential states reads it from the credential it is given; the gate no longer hands it on under another name.
- A `withPolicyGate` that no `wrapWithDelegation` precedes verifies no delegation, and no longer gives its `PolicyEngine` a `principal.responsibleParty`.
  On 1.22.0 it gave the `controller` of the `_kyaos_delegation` argument, which nothing had verified, so whoever wrote the argument chose it.
  The `agentDid` and `delegatedScopes` it still gives are that argument's claims as well.
  An engine rule that reads `principal.responsibleParty` needs the gate composed inside `wrapWithDelegation`, where it is the verified root issuer.
- A root credential, one with no `parentId`, is refused unless the `issuerDid` of its delegation is the `issuer` of the credential itself, whose key signs it.
  `validateDelegationChain` and the gate refuse it before they resolve any DID, with `Root delegation <id> names issuerDid "<issuerDid>" but its credential names issuer "<issuer>"` (`"<v>"` as in "Changed refusal reasons"), and the gate answers `delegation_invalid`.
  1.22.0 accepted such a root and logged `Root delegation <id> names issuerDid <issuerDid> but is signed by <issuer>`; that warning is gone, from `ChainValidationResult.warnings` too.
  So the root's `issuerDid`, which SPEC.md §2 names, and the issuer the gate verified are one DID.
  `DelegationCredentialIssuer` and `wrapDelegationAsVC` write the two from one value, so a credential they issued is unaffected; an issuer that set `issuer` apart from `issuerDid` must issue the credential again with both naming the DID whose key signs it, and a stored grant that holds such a root is refused on reuse, so its user approves again.
  The Entity Card profile (SPEC.md §6.10) has no `issuerDid` beside `issuer`, so nothing changes there.

### Arguments named `__proto__`

A call whose arguments hold a member named `__proto__` reaches its handler with that member as an ordinary own member, and with `Object.prototype` as the prototype of the arguments object.
On 1.22.0 the member became the prototype of the object the handler received, so `args.amount` could answer from it when the call stated no `amount`.
A request hash, an approval and a holder-binding proof now cover the member, as they cover any other.
A handler that copies its arguments by assignment, as `target[key] = value`, should copy with `Object.fromEntries` or onto `Object.create(null)`.
`withoutControlArgs` is exported from `@kya-os/mcp` for a host that needs the same copy.

A tool result with a member named `__proto__` is now proven under the envelope profile (`responseProofProfile: 'envelope'`), and `responseHash` covers the member.
On 1.22.0 no proof could be made for it: the result was returned with `_meta.proofError` set, and a `PROOF_GENERATION_FAILED` audit event was recorded.
A verifier on 1.22.0 cannot check such a proof, because it fails to hash the result it received, so a client that verifies envelope proofs of such results needs this release too.
The body profile, the default, covers `content` alone and is unchanged.

### A `prefix` scope under a `path-prefix` parent

A re-delegation whose scope uses the `prefix` matcher is no longer accepted under a parent scope that uses `path-prefix`.
On 1.22.0 a child `prefix` scope `notes/` validated under a parent `path-prefix` scope `notes`.
The chain is now refused with the reason for a scope outside its parent.
Write the child's scope with the `path-prefix` matcher.

A `path-prefix` scope also treats a percent-encoded dot segment as the dot segment it encodes.
A segment made of one or two dots, each written as `.` or as `%2e` in either case, such as `%2e%2e`, `.%2E` or `%2e`, is refused as `..` and `.` already were.
So `notes/%2e%2e/secrets/x.md` no longer matches a `path-prefix` scope `notes`, a `path-prefix` pattern such as `notes/%2e%2e` grants nothing, and a re-delegation is not proven inside or through such a pattern.
On 1.22.0 each of these matched as ordinary text, which reached outside the grant only for a consumer that decodes a path before it resolves dot segments.
A `path-prefix` scope also refuses a percent-encoded separator: `%2f` or `%5c`, in either case, anywhere in a value or a pattern, beside a dot segment or not.
So `notes/..%2fsecrets/x.md`, `notes/%2e%2e%2fsecrets/x.md`, `notes/..%5csecrets/x.md` and `notes/a%2Fb.md` no longer match a `path-prefix` scope `notes`, a `path-prefix` pattern such as `notes%2f2026` grants nothing, and a re-delegation is not proven inside or through such a pattern.
On 1.22.0 each of these matched as ordinary text, which reached outside the grant only for a consumer that decodes a path before it splits it into segments.
Nothing else is decoded: `notes/%2ea/b`, `notes/a%2e/b`, `notes/a%20b.md` and `notes/100%.md` still match, and the `exact`, `prefix` and `regex` matchers compare the text as written.
A doubly encoded form such as `%252f` or `%252e%252e` still matches, because one decoding leaves the text `%2f` or `%2e%2e` and not a separator or a dot segment.
A consumer that decodes a path more than once has to refuse such a path itself.
A resource whose name is a dot segment or holds an encoded separator needs an `exact` scope.

### Conformance suite 1.4.0

The suite adds status-list vectors for the acceptance rule, each with a list whose proof verifies, and has 97 vectors in all.

Six new negative vectors check a revoked credential against a list with its bit unset and a proof that verifies: one another DID issued (`status-list/foreign-issuer-list`), a `suspension` list (`status-list/purpose-mismatch-list`), a StatusList2021 list that states its purposes in an array that includes `revocation` (`status-list/purpose-array-2021-list`), one that states another URL as its `id` (`status-list/id-mismatch-list`), and one that states no `id` from the pinned root of the credential's chain, at the URL the root's own credential names (`status-list/root-no-id-list`), or from an issuer the verifier binds the list's URL to (`status-list/configured-issuer-no-id-list`).
Those two carry the new optional inputs `trustedRootIssuer`, `trustedRootStatusList` and `statusListIssuers`, and a verifier without that configuration refuses their lists for the issuer.
Two new positive vectors check an active credential against its issuer's list re-issued without an `id` (`status-list/no-id-list`) and against its issuer's `BitstringStatusListCredential` for the purposes `suspension` and `revocation` (`status-list/purpose-array-list`), so an implementation that refuses either form fails.
`status-list.json` is regenerated in one run, so its three existing vectors change bytes with the same cases and verdicts, and the other files change only their `version`.
A new file, `status-list-authority.json`, adds nine vectors for the keeper of a list's URL, over one credential, one URL and a clear list that states its `id`.
The pinned root's list must be read at the URL `trustedRootStatusList` says the root's own credential names (`status-list/pinned-root-list`), and refused when that credential names another URL (`status-list/root-list-at-issuer-url`).
The list of a service `statusListIssuers` binds the exact URL to (`status-list/configured-service-list`), or the URL's origin (`status-list/configured-origin-list`), must be read, so an implementation that reads only the credential's own issuer's lists fails.
It must be refused when the bound origin is only a prefix of the URL's host (`status-list/lookalike-origin-list`), when nothing is bound (`status-list/unconfigured-service-list`), and when another URL is (`status-list/service-list-at-unbound-url`).
At a URL bound to the service, the credential's own issuer's list (`status-list/issuer-list-at-bound-url`) and the pinned root's, though its credential names that URL (`status-list/configured-over-root-list`), must be refused.
Four more hold a list without an `id`: it must be read when the credential's own issuer signed it, even if the verifier also pins that issuer as the root (`status-list/owner-root-alias-no-id`) and names the list's URL as the one the root's credential names (`status-list/pinned-root-own-no-id`); the same list must be refused for a delegate's credential whose entry names that URL (`status-list/pinned-root-no-id-for-delegate`), and so must the credential issuer's when the verifier pins another root whose credential names the URL (`status-list/owner-no-id-at-pinned-root-url`).
Five more vectors in that file hold a signed `statusListIndex` that is not a whole decimal string (`status-list/index-suffix`, `status-list/index-fraction`, `status-list/index-space`, `status-list/index-number`), which must be refused, or one that opens with zeros (`status-list/index-leading-zeros`), which must be read.
Three more hold a signed entry that states a `statusSize`: an entry of two bits whose value is set at its own bits while the bit at its index is clear (`status-list/status-size-two-bits`) and one that states `0` (`status-list/status-size-zero`) must be refused, and one that states `1` (`status-list/status-size-one`) must be read from the bit at its index.
The entry of `status-list/status-size-two-bits` states its value, 3, as `revoked` in its `statusMessage`, so an implementation that reads the two bits where Bitstring Status List v1.0 keeps them refuses it as well.
The reference adapter applies `acceptStatusList`, and `conformance/verify.py` checks every status-list vector too.

### SPEC.md §7.8 and conformance suite 1.5.0

SPEC.md §7.8: a response proof binds the delegation chain by digest.
The new optional `ProofMeta` member `delegationChainDigest` is a domain-separated SHA-256 over the digests of every credential the server evaluated, root to leaf, each taken over the credential's signed form: what its issuer's signature covers, and that signature.
It is covered by the proof's own signature.
§7.8 defines both digests, and gives `delegationRef` its one definition: the id a credential shows, or the SHA-256 of an id that is over 256 code units, holds a character that does not print (the control and format characters, the line and paragraph separators and the code points that render as nothing by default, listed by code point) or a surrogate without its pair, reads as a digest, or is the word `unknown`.
An id that is not well-formed Unicode is hashed over its WTF-8 bytes.
A number in a VC-JWT's payload is read whatever its length, and plays no part in the id.
Every JSON text §7.8 reads, a VC-JWT's header and payload and any text a credential object arrives in, is read keeping the last of the members of an object that share a name, as `JSON.parse` keeps it, whatever the parser an implementation uses.
It says how a signature string is read (a VC-JWT's as a JWS segment, a `proofValue` more loosely) and which values have no signed form, and so neither verify nor have a digest: among them a credential object holding a number that is an integer of magnitude above 2^53 - 1 once read as an IEEE 754 binary64 value, whatever the text it was written as.
It bounds how deep the arrays and objects of a credential nest, at 64 levels, counted before anything parses or canonicalizes them: a credential object nested deeper has no signed form, the header or payload of a VC-JWT nested deeper is not read as JSON, and an implementation's own failure to read a value is never reported as the value having no signed form.
Whether a credential verifies and has a digest then does not turn on the call stack of the runtime reading it.
It says what the two members mean on an allowed call and on a refusal, where they describe what was presented and examined and never that it is valid, and what the digest of each kind of refusal covers: the credentials the server examined, and none where a value handed to it for the chain could not be read.
A verifier that holds the chain MUST reject an outcome it does not expect (an allowed call, unless it is checking a refusal), a digest that differs or is absent, and a `delegationRef` that is not the reference of the chain's last credential.
Signing either claim from the server is not part of this release of the reference implementation: its server sets neither `delegationRef` nor `delegationChainDigest`, and its verifier checks both against a chain it is given.
§7.2 and §7.4 list the member, §7.7 uses it, §11.1 adds delegation substitution and a refusal shown as acceptance to the threat model, and Appendix C.4 gives a vector.
Additive: a proof without the member is unchanged.
`schemas/detached-proof.json` admits the member and its `$id` moves to `proof/detached/v1.2.0`.
CONFORMANCE.md adds L3.28, and conformance suite 1.5.0 adds the `signed-proof/delegation-chain-*` and `signed-proof/delegation-ref-*` vectors, which `conformance/verify.py` re-derives in Python.
Among them are credentials at the nesting bound and one level past it, ids at either edge of the control range, one a character longer than the digest form, ids holding a right-to-left override or a zero-width space, four ids each holding a code point that only renders as nothing by default (U+034F, U+3164, U+FE0F and U+E0100), and the id `unknown`, a VC-JWT whose payload holds an integer of 4301 digits, one whose payload holds the credential id twice, a credential object holding 9007199254740993.5, and a credential object whose issuer signed a `__proto__` member.
A verifier built against suite 1.4.0 or earlier fails them until it implements L3.28.

§7.4 now says how a verifier reads a proof's JWS, and it MUST refuse a proof that does not read so: exactly three segments, each base64url as RFC 7515 §2 writes it, with no white space and no `=`; a header whose `alg` is `EdDSA` and whose `kid` is the proof's; an Ed25519 key whose `x` is 32 bytes read the same way; and a signature that verifies over the payload rebuilt from `meta`, and over any other payload segment the JWS carries.
Every claim in `meta` is then held to what was signed, and two verifiers give one verdict on one proof.
§7.8 reads a VC-JWT's segments more loosely, as the JWS libraries that verify a credential read them, and that reading applies there alone.
The 15 `signed-proof/delegation-proof-*` vectors of suite 1.5.0 hold a verifier to it: a signature segment with one or four characters outside base64url, written in the base64 alphabet, holding a line break, or padded with `=`; a fourth segment; a header with a character outside ASCII; `requestHash`, `nonce` or `sessionId` altered after signing; a proof checked against another call than the one it proves; a header that names another algorithm, or another key of the signer's DID; a `meta` whose `did` is not the signer's; and a proof of a request with no `params`, which verifies.
`conformance/verify.py` checks them by a reading of its own, and refuses an Ed25519 key of small order, as the TypeScript reference does.
The reference adapter refuses a signed-proof vector that gives `now` or `skewSeconds` as anything but a number, as `verify.py` does.
`signed-proof.json` is generated whole by one run, its earlier vectors signed again under that run's keys; the other 11 vector files change only their `version`, and the suite has 140 vectors.
