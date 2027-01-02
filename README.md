<p align="center">
  <a href="https://kya-os.org">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://kya-os.org/mcp/images/logo-mark_white.svg">
      <img alt="" src="https://kya-os.org/mcp/images/logo-mark_black.svg" width="64">
    </picture>
  </a>
</p>

<p align="center">
  <strong>KYA-OS: agent identity, delegation, and proof. This repo is the MCP binding.</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@kya-os/mcp"><img src="https://img.shields.io/npm/v/@kya-os/mcp" alt="npm"></a>
  <a href="https://kya-os.org/mcp"><img src="https://img.shields.io/badge/spec-KYA--OS-blue" alt="spec"></a>
  <a href="https://identity.foundation/working-groups/trusted-agents.html"><img src="https://img.shields.io/badge/DIF-TAAWG-purple" alt="DIF TAAWG"></a>
  <a href="./LICENSE"><img src="https://img.shields.io/github/license/decentralized-identity/kya-os-mcp" alt="license"></a>
</p>

---

## What KYA-OS is

**KYA-OS** (Know Your Agent Operating System) is an identity, authority, and accountability layer that other agent-facing protocols adopt, so that any time an agent acts you can verify *who* called (agent identity), *under what authority* (delegation chain rooted at a Responsible Party, plus consent where required), and *what they did* (signed proofs composing into audit trails).

The shape of the contribution is roughly analogous to TLS. TLS is not a transport, it is a security layer that transports adopt. KYA-OS is not a transport or a runtime, it is an identity and accountability layer that host protocols embed.

Three jobs, six primitives:

- **Identity.** Every agent and every server holds a Decentralized Identifier (`did:key`, `did:web`): a stable, cryptographically-controlled identifier that the agent can prove it owns, and that credentials can be issued against. Without this, there is nothing to bind authority to or hold accountable.
- **Authority.** W3C Verifiable Credentials carrying scoped, revocable delegation chains rooted at a Responsible Party. Per-tool consent gating for actions that require explicit human approval.
- **Accountability.** Detached JWS proofs over canonicalized request/response hashes, composing into tamper-evident audit trails. Invisible to the LLM, verifiable by anyone holding the agent's DID.

> **Note on the name.** This protocol was previously known as **MCP-Identity** / **MCP-I**. The rename to KYA-OS reflects the protocol's binding-agnostic scope. See the [1.3.1 entry in `CHANGELOG.md`](./CHANGELOG.md#131---2026-05-26) for the full rationale.

## What this repo is

`@kya-os/mcp` is the **MCP binding** of KYA-OS, the reference implementation for [Model Context Protocol](https://modelcontextprotocol.io) servers, and the first binding to ship.

KYA-OS primitives are intended to embed in three kinds of host surface:

1. **Transport bindings.** Wire protocols an agent's calls ride over (e.g. MCP, HTTPS, gRPC, SMTP).
2. **Runtime bindings.** Agent harnesses where the loop runs and tool invocations can be wrapped uniformly.
3. **Manifest / assertion embeddings.** Host formats that already carry signed assertions, where a KYA-OS proof can serve as one assertion type (e.g. C2PA-track content provenance manifests).

The [experimental C2PA profile](./SPEC-C2PA.md) covers one delegated crop. Its
[TypeScript example](./examples/c2pa-delegation/README.md) shows how to compare
the service's signed result with values from a validated JPEG.

The MCP binding ships first because MCP is the most concentrated agent-to-tool RPC surface today. Additional bindings will be specified in the working group as they reach consensus.

The KYA-OS protocol itself is defined in [`SPEC.md`](./SPEC.md). Binding-specific behavior is called out so future bindings can diverge cleanly where they need to.

```
npm install @kya-os/mcp
```

---

## Start here

To implement KYA-OS, or to check an implementation against it, read the documents in this order:

1. [CONFORMANCE.md](./CONFORMANCE.md): the conformance levels of each ladder (Core, Entity Card and Audit Assurance Profile), what each level requires, and the tests and vectors that check it.
   Pick the level you are building to, then read the specifications below for what it covers.
2. [SPEC.md](./SPEC.md): the core protocol, covering agent and server DIDs, delegation credentials, proofs and revocation.
   The other specifications build on it.
3. [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md): the Entity Card, the typed identity an agent, server or other party publishes, and the proof a caller sends with each request.
   Read it for the Card levels of CONFORMANCE.md.
4. [SPEC-MCP-EXTENSION.md](./SPEC-MCP-EXTENSION.md) (draft): how an MCP client and server declare KYA-OS support as an MCP extension.
5. [AUDITABILITY.md](./AUDITABILITY.md), then [SPEC-AUDIT-READ.md](./SPEC-AUDIT-READ.md) (draft), if you record audit trails: how a recorder turns proofs and other events into a signed, append-only ledger, and how a reader retrieves and re-verifies it.
6. [SPEC-WORKLOAD.md](./SPEC-WORKLOAD.md), if your agents run as SPIFFE workloads: how a workload proves its SPIFFE ID, and the deployment credential in which an agent's Responsible Party states the workload the agent runs as.
7. [SPEC-PQ.md](./SPEC-PQ.md) (draft for TAAWG review), if your signatures must stay trustworthy once Ed25519 can be forged: post-quantum companion signatures beside the Ed25519 ones, which a 1.x implementation may ignore.

[SPEC-CHANGES.md](./SPEC-CHANGES.md) lists every edit to the specifications since KYA-OS v1 was ratified, and what each asks of implementations.
[REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md) describes what `@kya-os/mcp` does where the specifications leave the choice to an implementation; it is not normative.

To use `@kya-os/mcp` in an MCP server, start with [Migrate any MCP server in 2 lines](#migrate-any-mcp-server-in-2-lines) below, and read [UPGRADING.md](./UPGRADING.md) when you move between releases.

---

## Upgrading to 1.20: proofs need a KYA-OS transport

> **Breaking for servers without a KYA-OS transport.** From 1.20, every response proof (under the default body profile as under the envelope profile) is made where the KYA-OS transport sends the result, after the MCP SDK has finished it. While no KYA-OS transport is open for the middleware, `wrapWithProof`, `wrapWithDelegation`, `withPolicyGate` and `proveOutcome` throw before they run anything.

| Your setup | What to do |
|---|---|
| `withKyaOs(server, …)` before `server.connect()` | Nothing. |
| Low-level `Server` with `createKyaOsMiddleware` | `await server.connect(createKyaOsTransport(transport, kyaos))`. It proves every tool's result, unwrapped tools included (unproven on 1.19.0); its third argument adds tools to leave unproven. |
| A script or test that calls a wrapped handler directly | `const local = serveInProcess(kyaos); const call = local.tool('name', handler); await call(args); await local.close();` |
| `withKyaOs` with `proofAllTools: false` | Leave it on; list tools to leave unproven in `excludeTools`. |
| `withKyaOs` after `connect()` | Call it before `connect()`. |
| Reading the proof inside the handler | The transport adds it when the result is sent; read it from what the client receives. |
| MCP task results fetched later | A result is proved the first time the same middleware sends it, within `pendingProofTtlMs` (default five minutes, at most 2147483647 ms); raise it for later fetches. |

See the [changelog](./CHANGELOG.md) for the details.

---

## Migrate any MCP server in 2 lines

**Before**, a standard MCP server with no identity or proofs:

```typescript
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

const server = new McpServer({ name: 'my-server', version: '1.0.0' });

server.registerTool('greet', { description: 'Say hello' }, async (args) => ({
  content: [{ type: 'text', text: `Hello, ${args.name}!` }],
}));
```

**After**, every tool response now carries a signed cryptographic proof:

```typescript
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { withKyaOs, NodeCryptoProvider } from '@kya-os/mcp';  // +1 line

const server = new McpServer({ name: 'my-server', version: '1.0.0' });
await withKyaOs(server, { crypto: new NodeCryptoProvider() }); // +1 line

server.registerTool('greet', { description: 'Say hello' }, async (args) => ({
  content: [{ type: 'text', text: `Hello, ${args.name}!` }],
}));
```

That's it. `withKyaOs` auto-generates an Ed25519 identity, registers the `_kyaos` protocol tool, and wraps the transport so every tool response includes a detached JWS proof in `_meta`. Invisible to the LLM, verifiable by anyone.

> See the full working example: [examples/context7-with-kya-os](./examples/context7-with-kya-os/), a real MCP server (Context7) migrated with exactly 2 lines of code.

---

## Protect tools with human consent

Some tools shouldn't run without a human saying "yes." KYA-OS adds per-tool authorization using W3C Verifiable Credentials:

```typescript
const checkout = kyaos.wrapWithDelegation(
  'checkout',
  { scopeId: 'cart:write', consentUrl: 'https://example.com/consent' },
  kyaos.wrapWithProof('checkout', async (args) => ({
    content: [{ type: 'text', text: `Order placed: ${args.item}` }],
  })),
);
```

When an agent calls `checkout` without a delegation credential, it gets back a `needs_authorization` response with a consent URL. The human approves, a scoped credential is issued, and the agent retries, now authorized.

> Try it yourself: [examples/consent-basic](./examples/consent-basic/) walks through the full consent flow end-to-end.

### Take grants people make in their own wallets

**A wallet grant can authorize repeated calls.** The one-time code collects the grant. The agent can reuse it within its scope and lifetime until it is revoked.
For example, approving `orders.place` does not establish that a person approved a particular $500 purchase. The signed grant request carries no payee, amount or currency. Where a purchase needs individual approval, verify separate evidence bound to those exact terms before execution.

List the wallets you take grants from, and your server asks the person itself: it signs what it asks, and their wallet shows them that.

```typescript
const kyaos = await withKyaOs(server, {
  crypto,
  identity, // a did:web or did:webvh, so the person is shown your host
  delegation: { trustedRootWallets: ['did:web:wallet.example'] },
});

server.registerTool(
  'save_note',
  { inputSchema: { text: z.string() } },
  toMcpToolCallback(kyaos.wrapWithDelegation('save_note', { scopeId: 'notes:write' }, saveNote)),
);
```

No `consentUrl` is needed: the link is the wallet's own page.
To have people start at a page of yours, which offers the wallet beside your other ways to approve, set `delegation.approvalPage` to its address: the agent then shows a short link to it, and [your page asks your server](./REFERENCE-IMPLEMENTATION.md#a-page-of-the-servers-own) what to show.
For each call under a grant the server reads the wallet's status list, so a grant the person stops is refused from then on; to keep lists for a while, give a `delegation.statusListResolver` of your own.
A person can be asked for a scope written `resource:action`, where each half may be any tool's name, such as `save_note:execute`.
Beside `scopeId` you may set `maxGrantSeconds`, the longest grant you ask for (30 days by default), `assurance: ['passkey:webauthn']` to ask for a passkey touch, and `returnTo`, a page of yours the person goes back to.
To have a person asked once for several tools, list their scopes in `delegation.askTogether`: they may leave any out. The strictest terms of those tools hold for the whole grant.

An agent answers such a server with `createGrantAgent`, over whatever MCP client it has.
Name the wallets it may go to with the `wallets` option where you know them, since a server chooses which wallet a person is sent to:

```typescript
import { createGrantAgent, refusalReadingFetch } from '@kya-os/mcp/agent';

const transport = new StreamableHTTPClientTransport(new URL(serverUrl), { fetch: refusalReadingFetch() });
await client.connect(transport);

const agent = createGrantAgent({
  identity, // the agent's own Ed25519 did:key
  crypto,
  serverUrl,
  name: 'Notes helper',
  wallets: ['did:web:wallet.example'],
  send: (request) => client.request(request, ResultSchema),
});

const save = { method: 'tools/call', params: { name: 'save_note', arguments: { text: 'hello' } } };
const outcome = await agent.request(save);
if (outcome.state === 'approval-needed') {
  show(`Open ${outcome.approval.url}, check what it asks for, and type the code it gives you.`);
  await outcome.approval.collect(await typedCode()); // { state: 'held' }
  await agent.request(save); // runs, and so do later calls the grant covers
}
if (outcome.state === 'not-allowed') {
  show(`You did not allow ${outcome.scopes.join(', ')}.`); // ask again only on the person's word: agent.request(save, { askAgain: true })
}
if (outcome.state === 'refused') {
  show(outcome.unchecked ? 'The server could not check the call just now. Try again in a moment.' : 'The server refused your grant. It may have been stopped.');
}
```

`request` never waits for the person, so a harness can show the link and go on.
The agent keeps a grant the server could not check, and has the person asked for another only after five minutes of that.
An agent on the person's own machine can take the code with `openLoopback`, and then nothing is typed.
Nothing comes there when the person declines, so call `collect()` with no code now and then while you wait: it says what the request has come to.
The format, the wallet's side and every check are in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#a-grant-request-a-server-signs), which is non-normative.

### Let people see their agent’s activity

An agent can keep working while its wallet is closed. For optional activity history, add
`callRecords: createCallRecordSender()` to the server's existing `delegation` settings.
Import the factory from `@kya-os/mcp/delegation`. Leave the setting out to disable reporting.

A person opts in when approving a new grant. Older grants stay private. The server sends signed
decisions in background batches to the wallet that admitted the grant. The activity can reveal
who used a grant, when, the scopes involved and whether access was allowed. It excludes tool names,
raw arguments and results. An allowed call can still fail, and history can have gaps.

The default queue lives in memory. For restarts and short-lived workers, use a durable
[store and delivery schedule](./REFERENCE-IMPLEMENTATION.md#sending-records).

For a local view on the agent’s device, a host can import `createUsageHistory` separately from
`@kya-os/mcp/agent/history`. It verifies bound responses using the server key the host already trusts.
The host wraps its existing transport with `history.wrap(send)`, reads `await history.entries()` and
can discard the history with `history.clear()`. This optional memory buffer never sends records or
asks for a signing key. Wallet activity works independently of it.

### Check which delegation a call was decided under

From a source checkout, run `pnpm test:adopters delegated-call` for a complete walkthrough against the packed SDK, from key generation to checking exported evidence. Follow the numbered blocks in `adopters/fixtures/delegated-call.ts`.

SPEC.md §7.8 defines two claims a response proof may carry about a delegated call: `delegationRef`, the reference of the credential the caller presented, and `delegationChainDigest`, a digest of the whole chain, root to leaf.
A reference is a name and does not pin bytes; the digest does.
Set `bindResponseProofs: true` in `withKyaOs` to sign the presented delegation and bind a response to a request proof. The option defaults to false in 1.x.
For an allowed call, use `delegation.holderBinding: 'enforce'` so the server verifies the request proof. Save that proof alongside the chain and the response. Two invocations with identical arguments can have different request proofs.
Whoever holds the chain checks it against a proof that carries them:

```typescript
const result = await verifier.verifyProofArtifact(proof, serverKey, {
  request,
  response,
  requestProof: sentProof, // the exact proof the caller sent
  delegationChain: [root, middle, leaf], // root first: credential objects or compact VC-JWTs
});
// result.valid: the proof's signer allowed this call under exactly this chain
```

Given a chain, the verifier accepts only the proof of a call that was allowed.
A refusal is signed too, and where it carries `delegationRef` and `delegationChainDigest` they describe what the caller presented and the signer examined, not a delegation that is valid: anyone can have a refusal name a chain of their own making by presenting it.
To check what a refusal recorded, say so with `outcome: 'denied'` beside the chain, and pass the credentials its digest covers: the ancestors the signer had examined when it refused, then the presented credential.
A proof that fails these checks says which one in `result.errorCode` and `result.details`:

| `errorCode` | `details` | The proof |
| --- | --- | --- |
| `OUTCOME_MISMATCH` | `{ binding: 'outcome', outcome }` | records `outcome`, not the one required |
| `DELEGATION_BINDING_MISMATCH` | `{ binding: 'delegation-chain-unbound' }` | binds no chain |
| `DELEGATION_BINDING_MISMATCH` | `{ binding: 'delegation-chain' }` | binds another chain than the one supplied |
| `DELEGATION_BINDING_MISMATCH` | `{ binding: 'delegation-ref' }` | names another credential than the chain's last |

`details` has the shape of the exported `ProofBindingMismatch` for these codes and for `CONTENT_BINDING_MISMATCH`, which the request and response comparisons keep.
The digest covers what each issuer signed and nothing else, so a copy of a credential with other proof metadata, or its signature padded or broken across lines, still matches.
SPEC.md §7.8 defines the reference and the digest and Appendix C.4 gives a vector; `digestDelegationChain` and `delegationRefOf` compute them.

### Prove the outcomes your own code decides

A server that enforces authorization itself, checking OAuth scopes in the tool handler for example, returns its own challenges and denials as tool results. `withKyaOs` proves the results it can attribute, but it sends an error result its own gates did not produce as the handler returned it, without a proof. `proveOutcome` gives that result the proof the gates attach to theirs, with the same claims, `_meta` keys and audit events:

```typescript
import { toMcpToolCallback } from '@kya-os/mcp';

server.registerTool('get_report', { inputSchema }, toMcpToolCallback(async (args) => {
  if (!grantedScopes.includes('reports:read')) {
    return kyaos.proveOutcome!({
      toolName: 'get_report',
      args,
      outcome: 'needs_authorization', // or 'step_up_required', 'denied'
      reason: 'insufficient_scope',
      result: {
        content: [{ type: 'text', text: 'Sign in to see this report.' }],
        structuredContent: { error: 'insufficient_scope', scope: 'reports:read', resource_metadata },
        isError: true,
        _meta: { 'mcp/www_authenticate': [`Bearer resource_metadata="${resource_metadata}"`] },
      },
    });
  }
  return { content: [{ type: 'text', text: report }] };
}));
```

- **Build the whole result before proving it**, and return what `proveOutcome` gives you from the handler.
- **Every proof is made where the result is sent.** The `withKyaOs` transport makes it when it sends the result, after the MCP SDK has finished the result, so it covers what the client receives. Under the default body profile it covers `content`, including a text item SDK 2 appends when `structuredContent` is not an object, and the `content: []` either SDK fills in when a handler leaves it out. Under the envelope response-proof profile (`responseProofProfile: RESPONSE_PROOF_PROFILE_ENVELOPE`) it covers every member except `_meta`, including the `resultType` that SDK 2 adds on the 2026-07-28 revision. This applies to `proveOutcome`, `wrapWithProof` and both gates.
- **Every wrapper needs an open KYA-OS transport.** `withKyaOs` wraps the transport you connect, unless `proofAllTools` is `false`; for a transport you connect yourself (the low-level `Server` API with `createKyaOsMiddleware`), wrap it with `createKyaOsTransport`, exported from `@kya-os/mcp`. Once a KYA-OS transport has been created for a middleware, every wrapper result must go out through one. While none is open (none was started, or all have closed), the wrappers and `proveOutcome` throw before they run anything, instead of sending a result they cannot prove.
- **`_meta` is outside every response proof** (SPEC §7.6). Repeat anything a client must be able to trust, such as `resource_metadata`, `scope` and `error`, in `content` or `structuredContent`.
- A `needs_authorization` proof binds the result; a denial or step-up proof binds none (SPEC §7.4).
- The result carries private members until the transport sends it, and the transport removes them. One of them is a one-time id: what the proof claims (by request hash) and its session stay in the middleware, and the transport redeems the id once. A result the SDK never sends, such as a cancelled call's, is closed in the audit trail with `proof.rejected` (`PROOF_NOT_SENT`) and, for an allowed call, `tool.call.failed` (`RESULT_NOT_SENT`).
- **A result is proved once, by the middleware that sends it, within `pendingProofTtlMs`** (default five minutes, at most 2147483647 ms). A task result fetched again, or later than the window, goes out with `proofError`, recorded as `PROOF_EXPIRED`. What the proof claims lives in that middleware's memory, so only the process that recorded the call can make the proof; [#250](https://github.com/decentralized-identity/kya-os-mcp/issues/250) proposes sealed claims so that any process holding the identity could.
- **Do not serialize a wrapped result into a string.** Its private members cannot be removed from inside the string, so the result that carries it goes out unproven (`PRIVATE_MEMBER_IN_RESULT`), and the serialized result's own proof is voided. Nest the result as an object instead: private members are removed at any depth from every outgoing message (results, notification and request `params`, and error `data`), and a wrapped result that goes out anywhere but as its own answer has its proof closed. On the answer to a `tools/call`, only a proof left for that tool is made.
- **Connect every server that shares a middleware through a KYA-OS transport.** The refusal checks only that some KYA-OS transport is open for the middleware. A second server sharing it over a plain transport therefore runs its wrappers, and its results leave with the lifecycle stamp and the pending-proof id in `_meta` and no proof. Those proofs are later closed as `PROOF_NOT_SENT`, although the results were sent.
- Leave `kyaos.sessionManager` alone. A second live session makes the fallback session ambiguous, and allow results then go out unproven, marked with `_meta.proofError`.
- `wrapWithDelegation`'s `formatChallenge` can return the same `{ content, structuredContent, isError, _meta }` shape for the library's own challenge, and all of it is set before signing.
- `toMcpToolCallback` adapts any wrapped handler to `registerTool` without a cast. The SDK's request context never reaches the handler as its session id.

---

## Turn proofs into a verifiable audit trail

Detached proofs establish origin and bind request/response content. The
`@kya-os/mcp/audit` service composes those proofs and the full authorization
lifecycle into an atomically ordered, signed ledger with RFC 9162 checkpoints,
independent observations, privacy-separated evidence, and offline replay
bundles.

```typescript
import { withKyaOs, NodeCryptoProvider } from '@kya-os/mcp';
import { createAuditTrail } from '@kya-os/mcp/audit';

const audit = createAuditTrail({
  recorder: checkpointRecorderClient, // or createLocalAuditRecorder(...)
  delivery: 'required',
  hasher,
  ledgerId: 'kya:tenant-opaque:prod:primary',
  expectedLedgerEpochId: 'epoch-2026-07',
  tenantRef,
  producer: pairwiseProducerRef,
  sourceId: 'mcp-server-1',
  binding: 'urn:kya-os:audit-binding:mcp:2025-11-25',
  privacy: { classification: 'internal', retentionClass: 'audit-365d' },
  clock: Date,
});

await withKyaOs(server, { crypto: new NodeCryptoProvider(), audit });
```

The MCP adapter records intent, terminal success/failure, denial/challenge,
proof, delegation, authorization, and replay-rejection paths without copying raw
tool arguments or response bodies. Delivery and assurance claims are explicit;
unsafe high-assurance combinations fail at startup.

See [AUDITABILITY.md](./AUDITABILITY.md) for the trust model, provider contracts,
assurance profiles, downstream services, replay CLI, and production checklist.
Run the local walkthrough with `npm run example:audit-trail`.

---

## Typed, DID-anchored identity: the Entity Card

Proofs answer *what an agent did*. The **Entity Card** answers *who is calling* — a typed, DID-anchored identity (`agent`, `mcp`, `client`, `verifier`, `human`) an entity publishes once and every discovery rail can index. It is claim-minimal: it asserts only identity, type, declared capabilities, and accountability locators. The trust **level** (L1/L2/L3) is never self-claimed — a verifier RECOMPUTES it from evidence. Three ergonomic calls, imported from the published `@kya-os/mcp/card` subpath:

```typescript
import { card, withKyaOsCard, requireProof, InMemoryNonceCache } from '@kya-os/mcp/card';

// 1. BUILD — describe the agent, fluently. No conformanceLevel: a verifier derives it.
const myCard = card({ did: 'did:web:acme.example:agents:pay', entityType: 'agent', name: 'Acme Pay' })
  .capability('search')                                  // L1: bare-string, self-declared
  .attestedCapability('payments.transfer', capabilityVc) // L2: VC-backed
  .accountableTo('did:web:acme.example:org', { via: 'vc_root>del_123' })
  .usesProof()
  .build();

// 2. EMIT — mount the three discovery artifacts (card.json, DID service entry, server.json _meta).
const mount = withKyaOsCard(myCard);
const serverJson = mount.mountServerJson({ name: 'acme-mcp', version: '1.0.0' });

// 3. GUARD — verify a per-request holder-of-key proof, fail-closed.
const nonces = new InMemoryNonceCache();     // ATOMIC replay defense — never hand-roll this seam
const guard = requireProof({
  resolveKey,                                // resolve the signing key from its kid (DID document)
  expectedAudience: 'did:web:acme.example:mcp:server',
  consumeNonceIfFresh: nonces.consume,       // test-AND-set; a replayed nonce is rejected
});

// Pass the call as it arrived ({ method, params }) and the params._meta that carried the proof.
// The guard leaves _meta out of what it hashes, and a call left with no params is its method alone.
const verdict = await guard(incomingRequest, incomingRequest.params?._meta); // { ok: true, did, level } or a 401-shaped reject
```

Miss the proof, replay a nonce, or tamper the body and `requireProof` fails closed. To go the other direction — DISCOVER and verify another entity's card — use `resolveCard` + `verifyCard` (the verifier recomputes the conformance floor rather than trusting the card).

To answer a call with a response proof, `createResponseProofSigner({ identity, bindResponseProofs: true })` signs one that names the call's request proof: on an allowed call, the one in the guard's pass (`sign({ request, verified, response })`, where `verified` is the `{ ok: true }` verdict), and on a refusal, the one the call carried.
It is then the response proof for that call, and for no other call with the same tool and arguments (SPEC.md §7.8).

> Run the full 10-minute path end-to-end: [examples/entity-card](./examples/entity-card/) — `npm run example:entity-card:server` (build → emit → guard, with a valid proof accepted and a replay + tamper rejected) and `npm run example:entity-card` (the discover → resolve → verify walkthrough). See [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md) for normative detail.

### Evaluate a delegation chain

Pass a hop-proof verifier when evaluating a chain directly, with your resource and its trusted owner pinned.
Local checks run first, then proofs root to leaf, then status root to leaf; a failed proof causes no status read.

```ts
import {
  createDelegationProofVerifier,
  createRevocationChecker,
  createStatusListProofVerifier,
  evaluateDelegationChain,
} from '@kya-os/mcp/card';

const checkRevocation = createRevocationChecker({
  fetch: safeFetch,
  verifyStatusList: createStatusListProofVerifier({ didResolver }),
});
const authority = await evaluateDelegationChain(chain, checkRevocation, {
  resource: SERVER_DID,
  resourceOwner: ACME_DID,
  verifyHopProof: createDelegationProofVerifier({ didResolver }),
});
```

Use your DID resolver and safe fetch provider for the issuers and status lists you accept.
For a request, use `requireDelegation` after `requireProof` to bind the caller and check the requested action as well.
A passing verdict, from either one, carries `caveats`, the chain's limits at their tightest, and `unknownCaveats`, those the library does not interpret.
Hold each call to them with `caveatRefusal(authority, { amount, currency })`, pricing the call from your own records, which returns a refusal `{ code, reason }` or `undefined`; [examples/chain-by-value](./examples/chain-by-value/) shows how.
Omitting `verifyHopProof` preserves the legacy status-only evaluation with one process-wide warning; the option becomes required in the next major version.
See [Upgrading from 1.23.0](./UPGRADING.md#from-1230).

---

## See it in action

### REVOKED: an on-chain kill switch for AI agents with wallet access

[![Watch the 3-minute demo: a live agent gets its spending authority revoked on-chain](./examples/revoked/docs/screenshots/revoked-page-killed.png)](https://www.loom.com/share/f32b82a292f14a6c952dba3a0a246e45)

A live agent (Claude Desktop) pays invoices from a testnet wallet under a signed, scoped, revocable credential. When it goes rogue, a FIDO2 hardware touch revokes that credential on a public chain: the StatusList2021 bit flips in a cheqd DID-Linked Resource, and the agent's next transaction is refused in about half a second. Funds never move.

Built in a weekend on this package (2nd place, DEF CON 34 Cryptocurrency Village), and everything the demo had to invent now ships here: the on-chain resolver, the always-fresh revocation checks, the DLR artifact type ([#165](https://github.com/decentralized-identity/kya-os-mcp/pull/165) through [#169](https://github.com/decentralized-identity/kya-os-mcp/pull/169)).

Start with the 60-second path: verify a genuinely revoked credential against the live testnet, zero configuration. **[examples/revoked](./examples/revoked/)**

### Run the example servers

```bash
git clone https://github.com/decentralized-identity/kya-os-mcp.git
cd kya-os-mcp && npm install
bash scripts/demo.sh
```

This starts all example servers and opens [MCP Inspector](https://github.com/modelcontextprotocol/inspector). Connect to any server, call a tool, and inspect the proof in `_meta`:

| Port | Example | What it demonstrates |
|------|---------|---------------------|
| 3001 | [node-server](./examples/node-server/) | Proofs + restricted tools (low-level API) |
| 3002 | [consent-basic](./examples/consent-basic/) | Human consent flow with built-in UI |
| 3003 | [consent-full](./examples/consent-full/) | Production consent UI ([@kya-os/consent](https://www.npmjs.com/package/@kya-os/consent)) |
| 3004 | [context7-with-kya-os](./examples/context7-with-kya-os/) | 2-line migration of a real MCP server |

Also available: [wallet-agent](./examples/wallet-agent/) (an agent that has a person approve from their wallet, and a small server for it to call), [chain-by-value](./examples/chain-by-value/) (a merchant verifies an agent for a company it cannot query, the delegation chain carried with the request), [outbound-delegation](./examples/outbound-delegation/) (gateway pattern), [verify-proof](./examples/verify-proof/) (standalone verification), [statuslist](./examples/statuslist/) (revocation lifecycle), [cheqd-dlr](./examples/cheqd-dlr/) (operator DID linkage + DLR publishing), [webvh-version-store](./examples/webvh-version-store/) (the did:webvh versions a deployment has seen, kept in Postgres, Redis or Durable Objects).

To run one example on its own, use its `npm run example:*` script, for example `npm run example:server`. The scripts and `scripts/demo.sh` run the examples from `src/` through `tsconfig.examples.json`, so they need no build step. The scripts also need nothing beyond the root `npm install`; `demo.sh` additionally installs each example's own dependencies.

## Try it against the live server

[![Live deployment probe](https://github.com/decentralized-identity/kya-os-mcp/actions/workflows/live-probe.yml/badge.svg)](https://github.com/decentralized-identity/kya-os-mcp/actions/workflows/live-probe.yml)

A public reference deployment runs the latest published release, with the identity `did:web:demo-mcp.kya-os.ai`.
Every surface is a plain HTTPS fetch, so no privileged access is needed to check any claim it makes.

| Surface | URL |
|---------|-----|
| MCP endpoint (streamable-http) | `https://demo-mcp.kya-os.ai/mcp` |
| DID document | [/.well-known/did.json](https://demo-mcp.kya-os.ai/.well-known/did.json) |
| Entity Card | [/card.json](https://demo-mcp.kya-os.ai/card.json) |
| Revocation status list | [/status-list](https://demo-mcp.kya-os.ai/status-list) |
| Exactly what is running | [/provenance](https://demo-mcp.kya-os.ai/provenance) |

Connect [MCP Inspector](https://github.com/modelcontextprotocol/inspector) to `https://demo-mcp.kya-os.ai/mcp`, call `vault_read`, and inspect the proof in `_meta`.
Then verify that proof yourself with [examples/verify-proof](./examples/verify-proof/), which resolves the server's `did:web` over the public internet and checks the signature.
A guided browser walkthrough of the same server (valid proof, tamper, replay, stolen key, live revocation, cross-language re-verification) runs at [poc.kya-os.ai](https://poc.kya-os.ai).

The [daily probe](./.github/workflows/live-probe.yml) in CI performs those same read-only checks: it fetches the discovery surfaces, round-trips a real tool call over MCP, and verifies the returned proof against the publicly resolved DID.
The server is operated by a maintainer on pinned releases; this repo does not deploy it, it independently verifies it.

---

## What's under the hood

| Capability | How it works |
|-----------|-------------|
| **Cryptographic identity** | Ed25519 (EdDSA) and P-256 (ES256, FIPS-eligible) key pairs, `did:key` / `did:web` resolution, optional `did:cheqd` resolver support |
| **Entity Card** | Typed, DID-anchored identity: fluent `card()` builder, `requireProof` per-request holder-of-key guard, CIMD OAuth on-ramp (`client_id` ⇄ `did:web`, MCP's default client auth), and `withKyaOsCard` projections that embed into MCP `server.json` / Server Cards (draft SEP-2127), A2A AgentCards, and NANDA AgentFacts |
| **Signed proofs** | Detached JWS over JCS-canonicalized request/response hashes |
| **Delegation credentials** | W3C Verifiable Credentials with scope constraints, rooted at a Responsible Party |
| **Revocation** | StatusList2021 bitstring with cascading revocation; lists are GZIP-compressed by the shipped `statusListGzipCodec`, the manager's default |
| **Replay prevention** | Nonce-based handshake with timestamp skew validation |
| **Verifiable auditability** | Typed producer events, authoritative atomic recorder, signed chain receipts, RFC 9162 checkpoints, independent observation, encrypted evidence references, replay bundles, and offline CLI |
| **Extensible** | Bring your own KMS, HSM, atomic nonce provider, or DID method |

### Multi-instance deployments

The in-memory defaults are **single-process only**. For a load-balanced /
multi-instance deployment, inject a durable Redis / Durable Object / DB-backed
implementation for **every** runtime-state seam — the nonce cache
(`NonceCacheProvider`) together with the consent stores (`GrantStore`,
`PendingFlowStore`, `SessionStore`) — so replay protection, grants, pending OAuth
flows, and sessions are shared across instances and survive restarts.

A `SessionStore` that is down costs a result its proof, and never the caller the result: see [a result without its proof](REFERENCE-IMPLEMENTATION.md#specmd-75-a-result-without-its-proof).
While a `GrantStore` is down, a call that brings its grant runs as before. One that relies on a kept grant is refused with `unchecked: true`, and nobody is asked for a new one: see [a grant the server refuses](REFERENCE-IMPLEMENTATION.md#a-grant-the-server-refuses).

Delegation grants must retain their original signed evidence: `credentialJwt` for VC-JWTs, or `delegationCredential` for object VCs.
`wrapWithDelegation` revalidates that evidence with the same verifier as a directly presented credential on every reuse, including chain resolution, audience, scope, expiry, and the configured status, revocation and operator's list checks.
Store providers must preserve these fields and return only active grants; cache availability alone does not authorize a request.
Grant expiry is bounded by the earliest credential or constraint expiry in the verified chain.

**Upgrade compatibility:** legacy grants without signed evidence intentionally return `needs_authorization`; re-present a valid delegation or complete the normal consent flow to replace them.
Do not reconstruct unsigned credentials from cached metadata.
Under `holderBinding: 'enforce'`, did:key session retries also require a fresh holder proof.
`off` and `warn` retain their documented session behavior, and non-did:key binding remains deferred; neither provides an enforced proof-of-possession guarantee for those requests.
A grant whose root a wallet's entry note admitted is the exception: it needs its agent's proof on every call, in every mode, and its session alone never reuses it.
Status and chain providers now receive reads on grant reuse as they do on direct calls, and an unavailable required provider prevents reuse.
This does not strengthen a provider's own status-cache freshness policy.

VC-JWT envelope `exp` and `nbf` are checked on every verification, including signature-cache hits and grant reuse.
Omitted claims remain supported.
A present claim must be a finite NumericDate.
An expired envelope denies authorization even when the embedded VC is otherwise current, and verified envelope expiry can shorten the cached grant's lifetime.
`nbf` allows `JWT_NBF_LEEWAY_SECONDS` (30 seconds) of clock skew; `exp` allows none.

**Delegation issuers:** each re-delegation must be signed by its parent's subject.
The `issuerDid` inside a credential is only a claim, so the chain walk also checks who signed it.
Set `delegation.trustedRootIssuers` to the DIDs allowed to issue root delegations, the Responsible Party for the whole chain.
With it set, a chain whose root is signed by any other DID is rejected, including when a stored grant is reused.
The list must be an array of DIDs, each a string that starts with `did:` and has no white space around it, compared whole with the root's `issuer`; creating the middleware with any other value throws a `TypeError`.
To accept grants people make in a wallet you trust, set `delegation.trustedRootWallets` to the wallets' DIDs.
A root that `trustedRootIssuers` does not name is then admitted when the call carries an entry note for it from a listed wallet, in `params._meta` under `org.kya-os/entry-note` or as the `_kyaos_entry_note` argument.
The note is a compact JWS, typed `kya-entry-note+jwt`, that the wallet signs with the `#entry-note` key its DID document lists under `assertionMethod`; it names the presented VC-JWT by its `jti`, its issuer, its status entry and the SHA-256 of the JWT as presented, and the person's DID document must name the wallet as its one `#list-signer` service.
Either list meets the gate's rule that a server names whose roots it takes, and only `trustedRootIssuers` pins a root: the wallet list admits any person whose DID document names a listed wallet as its list signer.
A person who moved to another wallet keeps the grants from before the move for up to 30 days, where their DID document names the wallet before too: keep that wallet listed for as long, as [the reference implementation's page](./REFERENCE-IMPLEMENTATION.md#a-root-admitted-by-a-wallets-entry-note) says.
A note says that the grant is that person's own, made in that wallet, and nothing of what the person may do on your server: decide that yourself from the person's DID, which a tool handler is given as `context.principal.responsibleParty`, and the wallet that admitted it is `context.principal.wallet`.
A root a note admits must state the server it is for, as `constraints.audience`, and an end, as the JWT's `exp`, `expirationDate` or `constraints.notAfter`; one that states either not at all is refused as `untrusted_root` before any DID is read, with a reason that says which.
A grant the gate binds keeps its note, which each reuse checks again.
Each call under such a grant must carry the agent's own proof, made with `generateRequestProof` and its `delegation` option, in `params._meta` under `org.kya-os/holder-proof` or as the `_kyaos_proof` argument.
This holds whatever `holderBinding` and `requestBinding` say: a grant and its note travel with every call, so without the proof they would be good for anyone who held a copy.
The agent must be a did:key, and your `nonceCache` must have an atomic `consume()`, as the default store does; creating the middleware over one that has none throws a `TypeError`.
A wallet's DID is read as a pinned root's is; the person's, whose root a note admits, is not pinned and is read under the private-network rule.
The note's format and the order of its checks are in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#a-root-admitted-by-a-wallets-entry-note), which is non-normative: no specification requires a verifier to take a note.
Only the credential the call presents can be admitted so: a root that `resolveDelegationChain` returns needs `trustedRootIssuers`.
By default, the built-in reader expects the wallet that admitted the grant to sign its status list.
To specify which lists that wallet may sign, set `delegation.statusListIssuers` from your server configuration.

```ts
const delegation = {
  trustedRootWallets: ['did:web:wallet.example'],
  statusListIssuers: { 'did:web:wallet.example': ['https://lists.example/status/1'] },
};
```

Use an exact URL, or an HTTPS origin such as `https://lists.example` only if the wallet signs every list there.
Once you supply the map, even `{}`, a wallet-admitted grant needs a matching assignment.
With `createPresentedGrantCheck`, pass the map alongside `serverDid` in `check(call, server)`.
If you provide a custom `statusListResolver`, configure signer policy there and omit the map.

Before it reads any status list or checks any credential's signature, the gate checks every link of the chain and then that the root is admitted, for object credentials and VC-JWTs alike; only an entry note's check reads a DID before then, the wallet's and the person's.
It then verifies each credential root first, with a key from its issuer's DID document, and reads a credential's status list only after that signature verifies, so a listed issuer still needs a valid signature.
For a re-delegation, the chain comes from `resolveDelegationChain`, which runs before these checks and must bound its own I/O.
Without it, any issuer would be accepted, including an agent signing a delegation for itself, so outside development `wrapWithDelegation` throws when it wraps a tool, with an error that names every fix.
In local development, set `development: true`; to accept any issuer on purpose, set `delegation.allowAnyRootIssuer: true`.
Either runs with one warning.
A credential that states a fact twice must state it the same: one whose `credentialSubject.id` and `delegation.subjectDid` differ is refused, and so is a VC-JWT whose `sub` or `jti` is not its credential's subject or id.
A VC-JWT that states `aud` must name this server there, as a string or as one of a list, beside what `constraints.audience` says; each of the three claims may be left out.
A root whose `issuerDid` is not the `issuer` of its credential is refused, with or without the list and before any DID is resolved, so the `issuerDid` of an accepted root is the DID that signed it.

**Checking a grant outside the gate:** a gateway or a runtime that authorizes calls itself makes the same check with `createPresentedGrantCheck`.
**It does not compare the grant with the tool: a valid verdict says nothing about the tool, and a host that does not then call `scopeSatisfies` lets the grant run anything.**
It takes with each call the server it is for, so one instance serves many servers and keeps the DID documents and status lists it read between their calls, and no answer.

```ts
const grants = createPresentedGrantCheck({ cryptoProvider, nonceCache });

const verdict = await grants.check(
  { toolName, args, grant, entryNote, holderProof },
  { serverDid, trustedRootWallets: ['did:web:wallet.example'] },
);

// Every scope the tool needs, and a tool that names none is refused.
const needed = scopesOf(toolName);
const covered =
  verdict.valid && needed.length > 0 && needed.every((scope) => scopeSatisfies(scope, verdict.grant.credential).satisfied);
```

Run the tool only where `covered` is `true`.
`scopeSatisfies` answers with an object, so read its `satisfied`: the object itself is never falsy.
`verdict.stage` says whether the `grant` or its `holder-proof` was refused, and `verdict.reason` is fit to show the caller.
Tell the caller `verdict.unchecked` too where it is set, as `data.unchecked` beside `data.reason`: you could not check the grant, and an agent then keeps it and tries again.

For a call that carries no grant, `grants.provenAgent({ toolName, args, holderProof }, { serverDid })` gives the DID of the agent that proved it made the call, or `undefined`.
Give it to `offerGrantRequest`, so your answer holds a request signed for that agent ([what the answer holds](./REFERENCE-IMPLEMENTATION.md#a-grant-request-a-server-signs)).
Each proof is good for one call: a proof that names a grant gives no agent here and is still good for `check`, and one that gave an agent is spent.

**The operator's list:** to refuse grants your server has denied, beside the status lists their issuers keep, pass `delegation.operatorList`, an object whose `isDenied({ grantId, agentDid })` answers whether the list denies a grant or the agent it was granted to.
The gate asks it about every credential of a verified chain, root first, after `revocationChecker`, for a presented delegation and a reused grant alike.
`grantId` is the id the call is recorded by, and `agentDid` the DID the credential was granted to.
Only `false` lets the call through: `true` refuses it as `delegation_revoked`, and a list that throws, answers anything else or does not answer within `dependencyTimeoutMs` refuses it too, so a list that cannot be read refuses.

**Reporting an agent:** when an agent misbehaves under a grant a wallet admitted, `reportGrant(verdict.grant, 'too_many_calls', { identity })` of `@kya-os/mcp/delegation` tells that wallet, which can then end that one grant.
The other reasons, the outcomes and what a report holds are in [REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#a-server-reports-a-grant).

**Nonce providers:** give your `NonceCacheProvider` an atomic `consume(nonce, ttlSeconds, agentDid?)`.
It must record an unseen `(agentDid, nonce)`, return literal `true` only to the call that recorded it, and reject on storage failure.
Implement the claim in the shared backend with a conditional insert and expiry, not with a local mutex around remote reads and writes.
Eventually consistent KV alone cannot provide it.
The bundled memory provider implements `consume`, but it protects only one cache instance and loses its state on restart.
Given no `nonceCache`, every middleware and `SessionManager` of a process shares one such provider, in which each server's nonces are kept under its DID, so you may build a server for each session.
`consume` is optional: a provider without it keeps working by falling back to `has` then `add`, which cannot stop concurrent duplicates of one signed request, and a warning is logged once.
Set `requireAtomicNonce: true` on the middleware, `ProofVerifier`, `SessionManager` or `consumeFromNonceCacheProvider` to refuse that fallback; each then throws at construction for a provider without `consume`.
Any result other than literal `true`, or a storage failure, denies admission.
A holder proof or a handshake whose nonce the provider does not take within `dependencyTimeoutMs`, 5 seconds by default, is refused as on a storage failure.
`withKyaOs` takes the same `nonceCache` and `requireAtomicNonce` options (and `responseProofProfile`) and passes them to the middleware.

Providers must honor the requested retention duration.
The verifiers retain nonces through the final accepted second, including future timestamps and clock skew, while preserving a longer configured TTL.
The detached verifier also covers later increases up to its supported `setTimestampSkew` maximum.
Custom card `consumeNonceIfFresh` callbacks must honor the new third `minTtlSec` argument; the bundled card cache and provider adapter do so.
Instances sharing a replay namespace must agree on the longest proof-acceptance policy and retain state accordingly.
Retire old non-atomic writers before claiming atomic protection.
Preserve or extend existing records through the full remaining acceptance window; merely keeping their old, shorter TTLs is insufficient.
If the backend cannot extend them safely, pause affected admission and wait out that window before cutover.
Do not clear records while their proofs may still be accepted.

---

## Integrations

KYA-OS integrates through typed **seams** — the adapter pattern is the whole
model. Every external dependency is a port with an in-memory or reference
default; bind your own backend, or drop in a shipped adapter. Adding one is
"implement this interface" (or, for a self-contained system, "drop a folder
under `src/integrations/`") — contributions welcome.

| Seam (port) | Reference / default | Bring your own |
| --- | --- | --- |
| DID resolution — `DIDResolver` | `did:key`, `did:web` | `did:cheqd`, custom methods |
| Revocation — `StatusListResolver` | not configured | cheqd StatusList2021 |
| Authorization — `AuthorizationServerAdapter` | `GenericOidcAdapter` (OIDC + PKCE) | Auth0, Okta, your IdP ([example](./examples/authz-inspector/)) |
| State — `GrantStore`, `SessionStore`, `NonceCacheProvider`, `PendingFlowStore` | in-memory | Redis, DynamoDB, Durable Objects, DB; atomic consumption for replay and pending state ([multi-instance](#multi-instance-deployments)) |
| Audit delivery — `AuditRecorder`, `AuditAnchorProvider` | local recorder | a remote recorder, on-chain anchoring ([AUDITABILITY.md](./AUDITABILITY.md)) |
| Crypto — `CryptoProvider` | Node, WebCrypto | your KMS / HSM |
| Policy — `PolicyEngine` | built-in default | custom engine |

### DID resolution and status-list limits

The built-in DID resolvers and status-list readers bound what a delegation or a request proof can make a verifier fetch, parse and keep.
They refuse an identifier, document, list or response over a limit, never cut it to fit, and give up on one that is too slow.
[REFERENCE-IMPLEMENTATION.md](./REFERENCE-IMPLEMENTATION.md#specmd-442-resource-limits) lists every limit, and the Upgrading notes in the changelog say what changes for callers.
Check that your DID documents and status lists are within those limits before you upgrade.
A custom `FetchProvider` may return a `Response` whose `body` is a WHATWG `ReadableStream`, which the readers read as it streams, or a response with a `text()` or `json()` method, such as what `createSafeFetch` returns, which they read through it under the same limits.
Verifiers bound how long they wait for any `DIDResolver` and check the document it returns, but a custom resolver must bound its own fetching and parsing.
The application still has to limit the size of incoming requests and how many resolutions run at once.

### cheqd: a fully-worked on-chain integration

cheqd is the reference for what filling the seams looks like end to end — one
package binds three at once: DID resolution (`did:cheqd`), revocation (on-chain
StatusList2021), and audit anchoring (DID-Linked Resources). Enabling the
resolver is a small config change:

```typescript
import { cheqdResolver } from '@kya-os/mcp/cheqd';

await withKyaOs(server, {
  crypto,
  delegation: {
    didResolvers: { cheqd: cheqdResolver({ resolverUrl: 'https://resolver.cheqd.net' }) },
  },
});
```

Its full reference (registrar writes, `did:web` <-> `did:cheqd` linkage,
DID-Linked Resource helpers, live testnet E2E) lives in
[src/integrations/cheqd/README.md](./src/integrations/cheqd/README.md); see
[examples/cheqd-dlr](./examples/cheqd-dlr/) for a complete operator flow.

### SPIFFE and WIMSE: the workload an agent runs as

`@kya-os/mcp/spiffe` verifies the SPIFFE identity of the workload that calls: a JWT-SVID, or the X.509-SVID of a mutual TLS peer.
`@kya-os/mcp/wimse` verifies a WIMSE workload identity token with its proof, and accepts every form by one rule.
Trust bundles come through the SPIFFE Workload API, which the library reads with a client of its own, over Node's `node:http2`, with no gRPC package:

```typescript
import { workloadApiBundles } from '@kya-os/mcp/spiffe';
import { connectWorkloadApi } from '@kya-os/mcp/spiffe/workload-api';

const bundles = workloadApiBundles(connectWorkloadApi()); // at SPIFFE_ENDPOINT_SOCKET
```

The full reference (the calls, how each one waits, what the operator reads, and how each one fails) lives in [src/integrations/spiffe/README.md](./src/integrations/spiffe/README.md); see [examples/spiffe/spire](./examples/spiffe/spire/) for a run against a real SPIRE server and agent.

`issueAgentDeployment` and `verifyAgentDeployment` pair an agent's DID with the workload it runs as, in one credential its accountable entity signs.
[SPEC-WORKLOAD.md](./SPEC-WORKLOAD.md) specifies that credential, whose word a relying party believes about it, and the `_meta` key `org.kya-os/deployment` a request carries it under.
Every refusal of a workload's identity or of a deployment credential carries a refusal code from SPEC-WORKLOAD.md Appendix A, such as `workload_expired`, `audience_mismatch` or `deployment_mismatch`, and `transient` is true only for a code that says a dependency failed, such as `bundle_unavailable` for a trust bundle that could not be read.

### Post-quantum signatures (experimental)

`@kya-os/mcp/post-quantum` reads an ML-DSA (FIPS 204) or SLH-DSA-SHA2-128s (FIPS 205) public key as a DID document publishes it, as an `AKP` JWK (RFC 9964) or a `Multikey`, and verifies a JWS signed with it.
It checks signatures with `node:crypto` where the runtime supports the suite: Node 24, and Node 22 releases built with OpenSSL 3.5, such as 22.23.
It decides that by testing the runtime, not by reading the Node version.
Node 20 cannot check these signatures; on Workers or in a browser, pass a `PostQuantumVerifier` of your own.

```typescript
import { readPostQuantumMethodKey, verifyPostQuantumJws } from '@kya-os/mcp/post-quantum';

const reading = readPostQuantumMethodKey(method); // a verification method of the signer's DID document
if ('key' in reading) {
  const result = await verifyPostQuantumJws(jws, reading.key, { detachedPayload });
  // 'verified', 'refused', or 'unsupported' where this runtime cannot check the suite
  console.log(result.status);
}
```

Nothing else in the package reads a post-quantum signature yet, and these exports may change in a minor release while the post-quantum profile is a draft.

## Links

- [Spec](./SPEC.md) | [Card Profile](./SPEC-ENTITY-CARD.md) | [Post-Quantum Profile (draft)](./SPEC-PQ.md) | [Spec changes](./SPEC-CHANGES.md) | [Reference implementation notes](./REFERENCE-IMPLEMENTATION.md) | [Changelog](./CHANGELOG.md) | [DIF TAAWG](https://identity.foundation/working-groups/trusted-agents.html) | [npm](https://www.npmjs.com/package/@kya-os/mcp)
- [CONTRIBUTING.md](./CONTRIBUTING.md) | [CONFORMANCE.md](./CONFORMANCE.md) | [SECURITY.md](./SECURITY.md) | [GOVERNANCE.md](./GOVERNANCE.md)

## License

MIT
