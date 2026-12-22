# Adopter apps

These are small apps that use `@kya-os/mcp` the way adopters do: installed from the packed package, through its public exports only, combining its parts as real integrations combine them.
The library's own tests and examples import its source, so they cannot see a break that only shows once the package is installed and its parts are put together.

## Run

```sh
pnpm test:adopters
```

The runner builds the library, packs it with `npm pack` into a fresh temporary directory, and installs the tarball into a new project there, with TypeScript at the repository's version.
It type-checks and compiles the fixtures with the strict settings in `tsconfig.json`, runs each with plain `node`, prints a summary, and removes the directory.
It exits 1 when a fixture fails or has a type error.
`--keep` keeps the directory, `--no-build` packs the `dist/` already built, and naming fixtures runs only those, as in `pnpm test:adopters localhost-development`.
A run reads the npm registry for the project's install, and no other network.

## From an agent identity to evidence a reader can check

Run `pnpm test:adopters delegated-call` from the repository root. The runner packs and installs the SDK, then compiles and runs [one TypeScript application](./fixtures/delegated-call.ts). No wallet or external DID service is needed.

```mermaid
sequenceDiagram
  Owner->>Agent: Delegate notes.read for this server
  Agent->>Server: Send the chain and a fresh signed request
  Server->>Server: Check caller, grant, resource and action, then read the note
  Server->>Agent: Sign the result, request proof and chain
  Agent->>Reader: Export the evidence and inclusion path
  Reader->>Reader: Verify against the pinned server key and separately retained root
```

Follow the numbered blocks. First create three identities. Sign a stateless request as the agent, then check the signature and the owner's delegation before reading a note. Verify the bound response live. Serialize the evidence and use a fresh verifier to check the saved response offline. The same arguments under a different request proof and an edited response must both fail.

The two-leaf tree demonstrates inclusion against a trusted root. For a persistent journal, add signed checkpoints, historical key and status policy, and independent retention. This demo uses ephemeral keys and a grant without a status entry. [The audit walkthrough](../examples/audit-trail/) covers recording and checkpoints.

## Fixtures

Each fixture in `fixtures/` issues everything it verifies with the library's public API, so it also shows that what the library issues, the library verifies.
`fixtures/shared/` holds what they share: keys and DID documents, credentials, status lists, an in-memory network, and the case runner.
A fixture prints `PASS <fixture>: <what it showed>`, or one `FAIL <fixture>: <case>: <why>` line for each case that failed, and then exits 1.

| Fixture | The integration it uses |
| --- | --- |
| [delegated-call](./fixtures/delegated-call.ts) | Bound request and response, delegated tool execution, exported evidence and offline inclusion verification. |
| `safe-fetch-provider` | A `FetchProvider` whose `fetch` returns what `createSafeFetch` returns, given to `createDidWebResolver`. |
| `wrapped-status-checker` | The adopter's own `StatusListResolver` around `createRevocationChecker`, passing on only the status entry. |
| `localhost-development` | did:web documents on `*.localhost` names, read with `development: true`, which production refuses. |
| `separate-status-signer` | A status list signed by a DID other than the credential's issuer, trusted through `statusListIssuers`. |
| `with-kya-os-defaults` | `withKyaOs` with its defaults, called in process through `serveInProcess`, under a pinned root. |
| `trusted-root-issuers` | `withKyaOs` with a tool gated on a delegation: `delegation.trustedRootIssuers`, `development: true` and `delegation.allowAnyRootIssuer: true`, and the refusal when none is set. |
| [person-grant-refusals](./fixtures/person-grant-refusals.ts) | Check a wallet grant verifier before deployment with `runPersonGrantRefusals` from `@kya-os/mcp/middleware/testing`. Compare default startup with opt-in checks using `serveInProcess`. |
| [approval-page](./fixtures/approval-page.ts) | A server that has people approve at its own page (`delegation.approvalPage`): two instances share a store whose client reads JSON for itself, `createGrantAgent` calls one of them and shows the page's short link, and the page learns from the other what that link asks. While the store is down the agent shows the wallet's page. |
| `proofs-before-status` | `evaluateDelegationChain` with `verifyHopProof`: signed chains pass, while an edited hop is refused before the status checker or fetch runs. |
| `proof-key-relationships` | A builder-generated did:web document still verifies detached proofs and projects CIMD keys; authentication-only keys cannot verify proofs, and assertion-only keys cannot authenticate clients. |
| `card-root-issuers` | `requireDelegation` from `@kya-os/mcp/card`: `trustedRootIssuers`, `development: true` and `allowAnyRootIssuer: true`, and the refusal when nothing pins the root. |
| `expired-status-list` | `requireDelegation` and `verifyCard` with `createRevocationChecker` and `createStatusListProofVerifier`: a signed list past its `validUntil` or before its `validFrom` is refused as `status_unavailable`, while one in its window, or stating no end, is read. |
| `card-revocation-checker` | `verifyCard` with and without a `statusListChecker` built from `createRevocationChecker`: a Card that declares a revocation entry is refused as `configuration_error` when no checker is given, and a Card that declares none needs no checker. |
| `window-dates` | `createRevocationChecker`, `CheqdStatusListResolver` and `requireDelegation` over `RuntimeFetchProvider` and SafeFetch: a list or hop bound with no time zone, or not RFC 3339, is refused alike under `TZ=UTC` and `TZ=America/Chicago`, and one a few seconds outside its window is read within the clock tolerance. |
| `checkpoint-conflicts` | An on-demand checkpoint endpoint over `AuditRecorderService` and `AuditCheckpointBuilder`, with two signer processes sharing one checkpoint store: it answers success for a lost race and failure for a forked journal, told apart by `isLostCheckpointRace`. |
| `status-entry-owners` | `DelegationGraphManager` built with `statusEntryOwners`, over entries from `allocateStatusEntry(purpose, { delegationId })`, and `CascadingRevocationManager`: a re-delegation carrying another's entry is refused, a pre-upgrade row with one is revoked in the graph alone through a caught `StatusEntryUnchangedError`, and a removed delegation's entry stays retired, while one removed as revoked keeps its id revoked. |
| `status-list-replicas` | Two issuing replicas, each with its own `StatusList2021Manager`, over the adopter's own status-list table that implements `ConditionalStatusListStorageProvider` with etags from a sequence that never resets: revocations made at the same moment all reach the published list after at least one refused write, a write refused every time throws an error `isStatusListWriteConflict` knows, and the same table without the conditional write loses one and warns once. |
| `request-proof-binding` | `withKyaOs` with `delegation.holderBinding: 'enforce'` and a client that signs with `generateRequestProof` from the arguments it sends: the proof names the delegation among them, so another delegation of the agent put in its place is refused with no further setting; the `delegation` input names one attached after signing; a proof that names none, as an earlier client makes it, runs under the default and is refused under `delegation.requestBinding: 'require'`. |
| `bitstring-status-lists` | `StatusList2021Manager` built with `format: 'BitstringStatusList'`, `validityPeriodMs` and `ttl`, signing each list `eddsa-jcs-2022` through its signing function: the `BitstringStatusListEntry` it allocates goes on an Entity Card hop as written, `requireDelegation` with `createRevocationChecker` and `createStatusListProofVerifier` passes the call and refuses it as `delegation_revoked` once the issuer revokes, and the same manager goes on revoking on the StatusList2021 list published before, which stays a `StatusList2021Credential`; an entry on a list of the other format, and a `ttl` without the W3C format, are refused with a `TypeError`. |
| `deep-chains` | `requireDelegation` over a carried chain 25 hops deep, with no limit set and with `maxChainLength`, `createRevocationChecker` under hops that name other parties' hosts, and `totalTimeoutMs` under status answers that are each slow. |
| `workload-api-client` | `connectWorkloadApi` from `@kya-os/mcp/spiffe/workload-api`, with no gRPC package, over a real Unix socket to the library's stand-in agent (`createTestWorkloadApi` from `@kya-os/mcp/spiffe/testing`), which the fixture serves with a gRPC writer of its own and which refuses a call without the security header, as SPIRE does: a JWT-SVID asked for by name verifies with `verifyJwtSvid` against `workloadApiBundles` over another connection, the X.509 bundles it serves are read as it holds them, a start waits through PERMISSION_DENIED until the agent issues, and an agent that is down fails the call at `answerWithinMs` as UNAVAILABLE, while a verifier given its bundles refuses as `unavailable`. |

A case whose name starts with `control:` checks the setup the other cases rely on, so a failure beside a passing control is the library's, not the fixture's.

## Released verifiers

```sh
pnpm test:released-verifiers
```

A request proof states the delegation its call presents in its JWS protected header (SPEC.md §7.8), and a server that has not upgraded must go on verifying the proofs an upgraded client signs.
This measures that against the verifiers themselves.
It builds and packs the library, installs the tarball and each released version into projects of their own in a fresh temporary directory, makes session request proofs and card proofs with this version, and has every installed version verify four of each: one made without the statement, as the control, one as the generator signs it, and that one with its statement swapped for another digest and stripped after signing.
A verifier must give the proof as signed the verdict it gives the control, and refuse a statement changed after signing, since the header is part of what is signed.
It prints one table for each kind of proof and exits 1 when a verdict is not the expected one.
With no version named it measures 1.11.0, 1.16.0, 1.22.0 and 1.25.0; name others to measure those, as in `pnpm test:released-verifiers 1.23.0 1.24.0`.
`--keep` and `--no-build` are as above.
The control for a card proof is signed by a signer that leaves the statement out, so the run prints the warning such a signer gets.

A run installs published versions from the npm registry, so it is a measurement to run by hand before a release that changes what a proof carries, and is no part of `pnpm test` or of CI.
`UPGRADING.md` records the results for the release that added the statement.

## Adding a fixture

Add one `.ts` file to `fixtures/`, import only from `@kya-os/mcp` and its public entry points, and end it with `runCases` from `shared/cases.ts`.
A package a fixture needs beside the library goes in `runner/project.mjs`, at the version the repository installs.
