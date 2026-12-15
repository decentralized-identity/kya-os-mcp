# KYA-OS reference implementation notes

Status: non-normative.
Applies to: `@kya-os/mcp`, the TypeScript reference implementation of the KYA-OS MCP binding, from 1.30.0.

This document describes how `@kya-os/mcp` behaves where the specifications leave a choice to the implementation: the order it runs its checks in, which code it reports when one input breaks more than one rule, the limits and defaults it applies, and the options it offers.
It changes with the package, not with the specifications.
It is for developers who use `@kya-os/mcp` and need its exact limits, defaults and options, and for implementers who compare their own implementation with it.
Read the section of the specification each part annotates before that part.

The specifications are normative and always take precedence: [SPEC.md](./SPEC.md), [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md), [SPEC-MCP-EXTENSION.md](./SPEC-MCP-EXTENSION.md), [SPEC-AUDIT-READ.md](./SPEC-AUDIT-READ.md) and [SPEC-WORKLOAD.md](./SPEC-WORKLOAD.md).
Where this document and a specification differ, the specification governs, and the difference is a bug in the library, to be fixed in the library.
Nothing here is required of another implementation: one that behaves otherwise conforms wherever the specifications allow it.

The normative conformance suite, `conformance/vectors/`, checks only what the specifications require.
The reference suite, `conformance/reference/`, checks the behaviour this document describes, so that the library is held to it from release to release.

## SPEC.md §4.4.2 Resource limits

Annotates [SPEC.md §4.4.2](./SPEC.md#442-reference-implementation-resource-policy).

These are limits of `@kya-os/mcp`, not requirements of the specification, and not limits of DID syntax.
`@kya-os/mcp` refuses DID resolution and status-list inputs over the limits below, and never cuts an identifier, a document or a list to fit:

| Resource | Limit |
| --- | --- |
| DID: the one resolved, a document's `id` and a listed method's `controller` | 2,048 UTF-16 code units |
| Key identifier: the one a proof names, a listed method's `id` and a relationship reference | 4,096 UTF-16 code units |
| did:web response, and a did:webvh log or witness file | 1,048,576 decompressed UTF-8 bytes |
| cheqd resolver response, a bare document or a DID Resolution Result | 4,194,304 decompressed UTF-8 bytes, 65 containers deep, 131,072 object members in all |
| DID document | 1,048,576 bytes of compact JSON in UTF-8 |
| JSON nesting / object member name | 64 containers / 256 UTF-16 code units, decoded |
| JSON object members | 8,192 in all, counting duplicate names before parsing |
| Entries of `verificationMethod` and the five verification relationships | 8,192 in all |
| Status-list response | 1,048,576 decompressed UTF-8 bytes, under the same JSON nesting, member name and member limits as a DID document |
| Fetch and body consumption | One deadline for each DID resolution and each status-list read: 5 seconds, unless the host sets another as `dependencyTimeoutMs`; for a did:webvh DID, over its reads, its signature checks and the answers of the record of the versions seen together. A record that gives no answer by then refuses the DID as unavailable. A log whose checks pass only after the deadline is refused, and its version is still kept. The record is asked once for each DID, and for each version kept, however many resolutions wait on its answer, and the call's signal is aborted once none does. The deadline is read from the runtime's clock between checks; on Cloudflare Workers that clock advances only at I/O, not while code runs, so there the deadline bounds the reads and the waits for the record and for a check of a log to end, not the CPU the checks spend, and the signature bound below, with the entry bound, is what bounds that CPU |
| One check of a delegation chain | 30 seconds for the chain's resolution, every credential's verification and every status or revocation answer together, unless the host sets another as `totalTimeoutMs`; the number of credentials is not limited unless the host sets `maxChainLength` |
| Redirects a did:web, did:webvh, status-list or cheqd resolver read follows | 3 |
| Entries of a did:webvh log | 1,000 lines by default, counted before any entry is checked; the operator can set another as `maxLogEntries`, and lower it where the logs it expects are short, since a did:webvh DID costs nothing to mint and its log is read and checked before the signature it names a key for |
| Signatures one did:webvh resolution checks, entry proofs and witness proofs together | 8,192 by default, or another the operator sets as `maxSignatureChecks`, the witness proofs checked to choose one of each witness included; a witness file inside the bound on witness proof checks below can still exceed it once the entry proofs are counted, and then refuses the DID |
| Witness proofs a did:webvh witness file holds | One of each witness the log names: the first of its proofs that verifies, those of the latest version of the log first; proofs of versions the log does not hold, of DIDs it names no witness, and not in the form the method verifies are dropped unchecked; a file whose proofs kept would ask more than 8,192 witness proof checks of the method, or more than `maxSignatureChecks` where the operator sets that lower, each counted once for each entry it can approve, is refused before the method checks any |
| did:webvh logs the process checks at once | In two lanes that share nothing, all its verifiers together: 8 logs of DIDs no operator pins, and 2 logs of the roots an operator pins, as `trustedRootIssuers` names them and, on the delegation gate, `delegation.trustedRootWallets` too, in slots no other DID takes. Each check holds its slot from the read of its log to the end of its checks, holding none while a file is read. In each lane 256 more resolutions wait for a check of the lane to end, first come first, each within its own deadline, and a resolution beyond them, or whose deadline passes while it waits, is refused as unavailable before it checks a signature, which is never remembered. So no flood of DIDs no operator pinned has a pinned root wait for a slot or refused. The checks under way share one thread and each may run until its own deadline, which is why a pinned root has slots of its own and is not only served first; its check still shares that thread with the checks under way, 10 at most. Only the operator's configuration pins a DID; a caller can have a pinned root resolved at many signing times, each of which takes a slot of the pinned lane, so that lane bounds those that wait too |
| did:webvh refusals a resolver remembers | 1,024 refusals of a log, each for 30 seconds or the resolver's TTL, whichever is shorter: a check of the log or of its witness file, a bound above, the witness policy, a rollback or a deactivation; a failed read, a missed deadline and a record of the versions seen that fails or gives no answer are never remembered |
| did:webvh logs whose last version seen the in-memory record keeps (SPEC-ENTITY-CARD.md §5.5) | In the record every verifier of the process shares unless given another: the roots the operator pins, never forgotten; 65,536 deactivated DIDs, unless the operator sets another bound, forgetting the least recently held of them first, which no other DID can push out; and 16,384 other DIDs, unless the operator sets another bound, forgetting first the DIDs seen at version 1 alone, then the least recently held |
| Each built-in network resolver's cache | 128 documents and 8 MiB of compact JSON, plus its TTL, evicting the least recently used |
| Verified did:webvh logs the did:webvh resolver keeps (SPEC-ENTITY-CARD.md §5.5) | 128 logs and about 8 MiB, the text of each log and witness file and a record of each signature check that verified, each for the resolver's TTL and only while its last version is still the last seen, evicting the least recently used: a resolution at another signing time is answered from it without a read or a check made again, and resolutions of one DID that run at once share one verification of its log and its refusal of the log |

In a document, the identifier limits apply to its `id` and to each entry of `verificationMethod` and the five verification relationships: an embedded method's `id` and `controller`, and a reference to a method.
Every other identifier a document may carry, such as its top-level `controller`, its `alsoKnownAs` entries and the members of a service, is bounded only by the document's byte, nesting and member limits.

DID syntax sets no length limit, and some valid DIDs are longer than 2,048 UTF-16 code units: a did:key for a post-quantum key, such as an ML-DSA-65 or ML-DSA-87 public key (about 2,680 and 3,550 characters), and a did:peer:2 that lists many keys or services.
`@kya-os/mcp` refuses such a DID before it asks any resolver, so it verifies no credential or proof that such a DID issued.
`RuntimeFetchProvider.resolveDID` asks a resolver configured for the DID's method first, and falls back to its built-in did:web or did:key resolver only when the configured one finds no document: not after it returns a document these limits refuse, nor after it misses the deadline.
It never falls back for a did:webvh DID: a did:webvh resolver the operator configures decides it, since the built-in one, under another witness policy and another record of the versions seen, would undo its refusal.
`BaseRuntimeFetchProvider`, which `RuntimeFetchProvider` extends, has no did:webvh resolver of its own: it resolves a did:webvh DID only through a configured one, and to nothing without one.
The delegation gate decides a did:webvh DID with one resolver, chosen by what the host declares and never by what a resolver answers: the host's own `didResolver` when its `methods` names `webvh`, or the `webvh` entry of `didResolvers`, otherwise its built-in did:webvh resolver.
A host that configures both is refused as the middleware is built.
The resolver chosen decides the DID, with a document or none, and the host's own resolver that does not declare `webvh` is never asked for a did:webvh DID; where no `webvh` entry of `didResolvers` is configured either, the gate logs one warning the first time it passes that resolver over.
One deadline covers the configured resolver and the fallback; a fallback read the deadline abandons ends by its own deadline.

The built-in readers count the bytes they receive after content decoding, never trusting `Content-Length`, and check JSON nesting and members before `JSON.parse`.
The pinned connection `@kya-os/mcp` makes on Node asks for gzip alone, with the `Accept` and `User-Agent` the runtime's `fetch` sends, decodes a gzip body under the same cap, and refuses a body in any other content coding.
They refuse a non-2xx response whatever its body, and a body that is not valid UTF-8.
A refusal names the URL by its origin and path alone, never the credentials before its host, its query or its fragment, where an operator may keep a key.
They cancel a refused response, and refuse one that sends more than 64 empty body chunks.
A response buffer grows with the bytes received, up to the cap, so a stalled read does not reserve the whole cap.
A read that misses its deadline fails with that deadline's own reason, such as `DID resolution deadline exceeded`.
A response whose `body` is a WHATWG `ReadableStream` is read as it streams, never through its `text()` or `json()`, which hold the whole body before the reader can count it.
A custom `FetchProvider` may return a response whose body is not one, such as a response with no body, or one whose body is the Node stream that node-fetch v2 returns.
The reader reads such a response through its `text()`, which must answer a string, or, when it has none, through its `json()`, whose value it reads as the JSON text `JSON.stringify` writes for it, and it refuses a response with neither, and a value that has no JSON text.
It waits for that answer within the read's one deadline, counts the UTF-8 bytes of the text against the same byte cap, and holds the text to the same JSON limits before it parses it.
The provider has by then held the whole body, so only the provider bounds what that costs.

A status list a publisher writes holds at least 131,072 entries, 16 KiB, under both StatusList2021 and Bitstring Status List 1.0, GZIP-compressed and encoded in its credential as SPEC.md §6.6 states; during 1.x a reader also reads a shorter list (SPEC.md §6.6).
An incompressible list of that minimum encodes to about 22 KB, and 1 MiB holds an incompressible list of about 6.3 million entries, 48 times the minimum; a list with few entries set compresses to a few hundred bytes.
A credential's status list is read only after the credential's own signature has verified, and in a delegation chain only after the chain's links have been checked, so a credential that merely names an issuer causes no status read.
`DelegationCredentialVerifier` reports a status it did not read as not checked: when the signature fails, its result's `checks` has no `statusValid`.

The cheqd resolver asks for the DID document alone, with `Accept: application/did+ld+json` in place of any `Accept` header the application configures, which the cheqd DID resolver answers without resolution metadata.
It still accepts a DID Resolution Result, whose `didDocumentMetadata` lists every resource the DID has published, within the larger response limits above, and the document inside it meets every document limit.
It resolves the application's `headers` within the read's one deadline, so a headers function that never answers ends that resolution at the deadline.
It follows a redirect from its endpoint as a did:web read does, below, so a redirect to another origin carries none of those `headers` but the CORS-safelisted ones; since the operator names the resolver, a private or local host is admitted for it and for each redirect.

Every did:web read, and every read of a did:webvh log or witness file, by the delegation gate, `DidWebResolver`, `createDidWebResolver`, `DidWebvhResolver`, `createDidWebvhResolver` or `RuntimeFetchProvider.resolveDID`, and every status-list read, by `CheqdStatusListResolver` or `RuntimeFetchProvider.fetchStatusList`, goes through one private-network rule, whatever `FetchProvider` it is given.
Before any request, the rule refuses a URL that is not an absolute http or https URL.
It refuses a URL that includes credentials, a user name or a password before its host, first or redirected, operator-named or not, as the runtime's `fetch` refuses one; `SafeFetch` refuses it too, and neither refusal echoes them.
A status-list read also refuses an http URL, first or redirected, on a private host and under `allowPrivateNetworkHosts: true` too, since over http an on-path party can replay an older signed list from before a revocation (SPEC.md §6.6).
It reads http only at an exact URL the operator's `statusListIssuers` binds, given to `RuntimeFetchProviderOptions`, on any host but never for a redirect, and from a private or local host under `development: true`, as a local deployment serves its lists.
`createRevocationChecker`, which reads through `SafeFetch`, holds a list to the same rule: it reads http only at an exact URL its own `statusListIssuers` binds, on any host but never for a redirect.
Unless the provider's `allowPrivateNetworkHosts` is `true`, or the reader was built with `development: true`, it also refuses a URL whose host is a non-public IP literal or a local name, in any case and with any trailing dots.
A local name is a single label, such as `ip6-localhost` or `metadata`, which a resolver completes through its search domains to a host on the local network.
It is also `localhost` (RFC 6761 §6.3), `localdomain`, `localdomain6`, `local` (RFC 6762), `internal`, which is reserved for private use, or `home.arpa` (RFC 8375), or a name under one of them, such as `localhost.localdomain`, `localhost6.localdomain6` or the cloud metadata names `metadata.google.internal` and `instance-data.ec2.internal`.
It classifies an IP literal as `SafeFetch` classifies a resolved address, so an IPv4-mapped, IPv4-translated or NAT64 form of a private address is refused as that address is.
Where the provider makes its connections for the rule and the runtime resolves names, as `RuntimeFetchProvider` does on Node, each request, every redirect included, also resolves its host once before it connects, is refused when any address the host resolves to is not public, classified as above, and is connected only to the addresses it checked, each tried in turn when the one before cannot be reached, pinned, so a second lookup cannot move it, over a connection no other request shares, so no socket another request left open, to whatever address, carries it.
A provider whose `fetch` is its own, a subclass of `RuntimeFetchProvider` included, makes its own connections, and a runtime that resolves no name, such as a Cloudflare Worker or a browser, has no address to check, so their reads are held to the URL alone, and a verifier needs an egress control that refuses private addresses for a public name that points at one.
A runtime resolves no name only where `node:dns` does not load or its `lookup` says it is not implemented; any other failure of the lookup that asks, such as a resolver busy for a moment, leaves the read to resolve its own host, and to fail if that fails too, and is asked again on the next read.
Each fall back to the URL alone is logged once per process for each reason.
So is a request the runtime's `fetch` sends through a proxy: where Node's global dispatcher is undici's `ProxyAgent`, or its `EnvHttpProxyAgent`, which Node installs itself under `NODE_USE_ENV_PROXY=1`, for a URL it sends through the proxy set for the URL's scheme, `RuntimeFetchProvider` reads through that `fetch`, held to the URL alone, and warns once that the proxy must refuse private and local addresses itself.
A URL the `EnvHttpProxyAgent` sends straight to its host, because no proxy is set for its scheme or `NO_PROXY` names the host, is read pinned, and so is a request under any other dispatcher, such as undici's `Agent`, a subclass of it, a `RetryAgent` or a `MockAgent`: a dispatcher the provider cannot read never turns the check off.
Either proxy agent counts only where it dispatches as its class does: one composed with interceptors, which may resolve the host and connect on their own, is read as any other dispatcher.
Deciding makes no request and opens no connection.
An application whose own dispatcher sends requests through a proxy passes `transport: fetchTransport`, which makes each checked request through `fetch` by the host's name.
A lookup given to `RuntimeFetchProviderOptions` is still used, proxy or not.
A name that resolves to a private address is learned from the network, so the refusal tells the presenter only that the DID or the list could not be read, with the code and the `transient` a name that does not resolve gets, `did_unavailable` for a DID and `status_unavailable` for a list, both transient: a code that told the two apart would tell whoever chose the name which names the verifier's DNS answers with a private address.
The log says `host_refused` and names the host and the address.
The hosts the operator names are its own, and are read wherever they are, through the provider's own `fetch`: the did:web documents of the DIDs given as `trustedRootIssuers` to `DidWebResolverOptions` or `RuntimeFetchProviderOptions`, which the middleware passes on from its own, and the did:webvh log and witness file of each such DID given to `DidWebvhResolverOptions` or `RuntimeFetchProviderOptions`, at the two URLs derived from the DID and no other, and the status lists at the URLs and https origins `statusListIssuers` binds, given to `RuntimeFetchProviderOptions`.
A URL is the operator's only as the operator wrote it, byte for byte, as `statusListIssuers` binds a list's URL to its issuer (SPEC.md §6.6), so a presenter who writes a bound URL in another spelling that parses to the same URL, such as its host in upper case or a `/./` in its path, has that read held to the rule.
A redirect is matched as the URL parser writes the URL it resolves to, so a binding written in another form, such as `https://lists.example:443/list`, binds a status entry that names it so but no redirect.
A reader takes such a binding, as SPEC.md §6.6 does, and says once, when it is configured, which form a redirect reaches; it says once as well of a binding no read reaches, one that includes credentials or does not parse.
The provider reads those hosts through its own `fetch`, neither resolved nor pinned: the operator chose them, and that `fetch` carries what the application configures for its own hosts, such as client certificates or a proxy.
The scheme rule, the checked redirects, the byte caps and the deadlines still hold for them.
Each request of a read is decided on the URL it asks for, as `SafeFetch` decides its `allowOrigins`: a request for a URL the operator names is read wherever its host is, and a redirect from it to any URL the operator does not name, an open redirect on the operator's own host included, is held to the rule, resolved, checked and pinned.
Its status-list checker, `createRevocationChecker`, reads through `SafeFetch` instead, and reads as the operator's own, on any host and still pinned to the addresses it looked up, the lists at the URLs and origins its `statusListIssuers` binds and the list a pinned root's own credential names (SPEC.md §6.6, rule 3), the latter over https alone, since the root's credential names it and the operator does not, and only once that credential's proof has verified: once `evaluateDelegationChain` has verified every hop proof with `verifyHopProof`, `verifyRequestDelegation` or `requireDelegation` has verified them, or `verifyCard`'s accountability check has verified the Card's responsible party as that root.
It reads the root's list so only at the root's own host: the https origin, host and port, its did:web DID names, written as an origin binding is (SPEC.md §6.6).
A root's word reaches no further than its own host, so its list on any other private host, and every list of a root with no host of its own, such as a did:key root, is read as any URL a presenter names unless `statusListIssuers` binds it.
A pinned root is one the operator names, as the `resourceOwner` or in `trustedRootIssuers`, on every path: `verifyCard` takes its own `trustedRootIssuers`, since an accountability verifier that accepts any root, as `verifyRequestDelegation` does under `allowAnyRootIssuer`, lets the presenter be the root and choose the URL, and a root no pin names has its list read as any URL a presenter names.
Until then the presenter of the chain wrote that URL, so a credential that names the pinned root as its issuer, but whose proof did not verify or was not checked, has its list read as any URL a presenter names is.
It decides each request on its own URL, as `SafeFetch` decides its `allowOrigins`, so a redirect from one of those URLs to any URL that is not one of them is held as a URL a presenter named.
`development: true` is an option of `DidWebResolverOptions`, of `CheqdStatusListResolverOptions` and of the middleware's `KyaOsConfig`, which `withKyaOs` passes on, and on the middleware it holds for every resolver and reader the middleware builds, whatever its provider.
It admits non-public IP literals, local names and names that resolve to private addresses as `allowPrivateNetworkHosts: true` does, for a local deployment whose parties run on names such as `*.localhost`, and reads a status list over http from a private or local host, which `allowPrivateNetworkHosts: true` does not, and changes nothing else: the checked redirects, the byte caps and the deadlines all hold.
It is for development alone: set while `NODE_ENV` is `production`, it throws when what it is set on is built, naming the setting, so a deployment that must read a private host in production gives its provider `allowPrivateNetworkHosts: true` instead.
Each read asks its provider not to follow redirects (`redirect: "manual"`) and follows at most 3 itself, within the one deadline, holding each target to the same rule and refusing a step from https down to http.
A redirect to an origin other than the first carries only the CORS-safelisted request headers `Accept`, `Accept-Language` and `Content-Language`, when the Fetch standard safelists their values, and the request's cache directives `Cache-Control` and `Pragma`, which carry no credential, and drops every other header.
A provider that passes `redirect` on to its request keeps every request to hosts the rule admits.
A provider that drops it lets its runtime follow a redirect, making the request before the reader sees the response.
The reader then refuses, unread, a response that says it was redirected or names a URL other than the one requested; it cannot undo the request, nor detect a provider that reports neither.
In a browser, which hides where a redirect leads, every redirect is refused.

Before a verifier calls a resolver it checks the DID and key identifier limits, it waits at most 5 seconds, or the time the host set, for the resolver's promise, and it checks the document returned before it selects a key.
That check walks the document as plain JSON data: it refuses cycles, an accessor on an object member, enumerable or not, sparse arrays, enumerable symbol keys, objects other than arrays and plain objects of any realm, and values JSON cannot hold, and it never calls an object member's getter or `toJSON`.
It reads array elements as values, since a descriptor read for each index costs several times as much.
So a getter on an array index is not refused: it runs once, as the application code it is, like a Proxy trap, and the walk measures the value it returns, or refuses the document when it throws.
It skips an object member that is a data member but not enumerable, or whose value is `undefined`, as `JSON.stringify` does, and measures the document's compact JSON size in UTF-8 without serializing it.
A returned document, including one from a custom `FetchProvider.resolveDID`, must have an `id` that is a DID, a string that starts with `did:`, within the DID limit.
A document a built-in resolver parses is walked once, frozen and branded, so neither its cache nor a verifier walks it again and no caller can change it; a verifier knows it by that brand, whichever provider, subclass or wrapper returns it.
Any other document is walked on each resolution, and the walk copies what it measures, each own enumerable data member and each array element by index, read once, into plain objects and arrays that it freezes and brands as it does a parsed document.
A verifier reads that copy, and so does a caller of a `RuntimeFetchProvider` that returns it from a configured resolver, so what is read is what was measured, whatever the resolver's object inherits, answers a second time or becomes afterwards; the resolver's own object is neither frozen nor changed.
Concurrent resolutions of one DID by one built-in resolver share one fetch until the resolution deadline; a fetch still pending then is dropped, so the next resolution starts a fresh one.

A custom resolver remains responsible for bounding its own network, parsing and CPU work.
A promise deadline cannot interrupt synchronous JavaScript, or cancel a callback that ignores cancellation.
A hosting application must also bound incoming MCP request bodies and how many resolutions run at once.
These limits bound exposure; they do not make `JSON.parse` linear-time or bound the heap to 8 MiB in total.
Selecting a key from a document takes work linear in the document's size, within these limits or not.

## SPEC.md §6.2 Delegation credentials

Annotates [SPEC.md §6.2](./SPEC.md#62-delegationcredential-as-w3c-vc).

`@kya-os/mcp` checks a VC-JWT that carries no `kid` only with the method the first entry of `assertionMethod` names, and checks a SPEC.md §6.6 status list whose proof names no key the same way, so an issuer that omits the name is verified there only when its signing key is that first entry.
It holds a credential's `issuanceDate` with a clock tolerance of 120 seconds.
`createAndIssueDelegation` writes `parentCredentialDigest` when given the parent as `options.parent`.

`embeddedSignatureVerifier`, `DelegationCredentialVerifier`, and `CheqdStatusListResolver` verify both legacy `Ed25519Signature2020` proofs and W3C Data Integrity `eddsa-jcs-2022` proofs (`vc-di-eddsa` §3.3.2), refusing unsupported or mismatched `cryptosuite` values before DID resolution. Callers opting into `eddsa-jcs-2022` issuance can pass `createEddsaJcs2022SigningFunction` and `includeDataIntegrityContext: true`; existing issuance defaults and legacy verification are unchanged.

For a §6.2 delegation with an `eddsa-jcs-2022` proof, a stated `proof.@context` must equal the credential's `@context` in canonical JSON. This lets a child or an auditor reproduce the §7.8 digest from the credential the verifier accepted. The signer expands a key fragment such as `#key-1` to the issuer's full DID URL before signing. A cached cheqd status list can serve a status decision only while both the credential and its signing proof are valid.

## SPEC.md §6.4 Delegation graph

Annotates [SPEC.md §6.4](./SPEC.md#64-delegation-graph) and [§6.4.1](./SPEC.md#641-designation-invariant).

`@kya-os/mcp` takes a cap on how many credentials it verifies for one request as `maxChainLength`, unset by default.
What it bounds by default is the time of one check, since a chain of any length is then held by its time: 30 seconds for the chain's resolution, every credential's verification and every revocation answer together, unless the host sets another as `totalTimeoutMs` ([SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits)).

Each tool wrapped with `wrapWithDelegation` is registered with a fixed `scopeId`; invocations carry the wrapped tool's name, and the verifier requires the delegation's scopes to contain that exact `scopeId` before the handler runs.

### A root admitted by a wallet's entry note

SPEC.md §6.4 has every chain end at a Responsible Party, and which roots a verifier takes is the verifier's own policy.
`@kya-os/mcp` takes the roots its `delegation.trustedRootIssuers` option names, and, with `delegation.trustedRootWallets`, a root that a listed wallet's entry note admits.
The entry note, the `params._meta` key it rides under, its JOSE type and the DID service it reads are the library's own: no specification defines them, the normative conformance suite holds no implementation to them, and another implementation need not offer them.

`trustedRootWallets` lists the DIDs of wallets.
It pins no root: it admits any person whose DID document names a listed wallet as its list signer, for a grant that the wallet's note says is that person's own.
A note says nothing of what the person may do on the server.
The host decides that from the person's DID, which a tool handler is given as `context.principal.responsibleParty`.
The list does meet the gate's rule that a server names whose roots it takes, so `wrapWithDelegation` needs no `trustedRootIssuers` beside it, and `allowAnyRootIssuer: true` beside it throws a `TypeError`.

A call carries the note beside the credential it presents, in `params._meta` under `org.kya-os/entry-note`, or as the `_kyaos_entry_note` argument.
Where a call carries both, `params._meta` is read.

A note is a compact JWS of at most 8,192 characters, each of its three segments base64url as RFC 7515 writes it, with a signature of 64 bytes.
Its header is exactly `{ "alg": "EdDSA", "typ": "kya-entry-note+jwt", "kid": "<wallet>#entry-note" }`, where `<wallet>` is the payload's `iss`.
Its payload has exactly these members:

| Member | Value |
| --- | --- |
| `iss` | The wallet's DID, which `trustedRootWallets` lists, compared whole |
| `sub` | The `jti` of the presented VC-JWT |
| `iat` | When the wallet gave the note: a whole number of seconds since the epoch, 0 or more, which no check reads further |
| `grantIssuer` | The VC-JWT's `iss`, which is its credential's `issuer` |
| `grantSha256` | The SHA-256 of the VC-JWT exactly as presented, in base64url |
| `credentialStatus` | The credential's status entry, member for member: the two are equal in the canonical form of RFC 8785 |

The signature is Ed25519, over `header.payload`, by the key of the wallet's `#entry-note` verification method.
A note carries no audience and no end of its own: it names one credential by the SHA-256 of its exact JWT, and that credential's audience, its window and its status entry are checked as any credential's are.
So a root a note admits must state both itself: the server it is for, as `constraints.audience`, and an end, as the JWT's `exp`, the credential's `expirationDate` or its `constraints.notAfter`, each of which the gate refuses a grant past and keeps a grant until.
Without them, a grant by any person of a listed wallet would be one for every server that lists the wallet, for good.

A note admits only the credential the call presents, presented as a VC-JWT, a chain of one.
A root that `resolveDelegationChain` returns for a re-delegation is admitted only by `trustedRootIssuers`, so a re-delegated chain under a person's root is refused as `untrusted_root`.

For a root that `trustedRootIssuers` does not name, the gate makes these checks in order, before it verifies any credential's signature or reads any status list, and stops at the first that fails.
Before them, as for every root, it refuses as `chain_invalid` a credential whose stated audience leaves this server out: `constraints.audience`, or the `aud` of the VC-JWT.

1. With nothing read: the call carries a note, the credential was presented as a VC-JWT, the note is in the format above, its `iss` is a listed wallet, and it names the credential's `jti`, its issuer, its status entry and its SHA-256, asked in that order; then the credential states an audience and an end.
   A credential that states no status entry has none for a note to name, and is refused here.
   An audience that is absent or an empty string is none, and the refusal's reason says which of the two the credential does not state.
   A stated end that has passed is refused later, as `delegation_expired`.
2. The wallet's DID document resolves, and the note's signature verifies under the key of the `#entry-note` method that the document lists under `assertionMethod`.
   The middleware names the listed wallets to its resolvers with the roots it pins, so a wallet's document is read wherever its host is.
   A key of small order verifies no note.
3. The person's DID document, the root issuer's, resolves, and holds exactly one service whose `id` is `#list-signer`, relative or under the person's DID.
   That service is of type `KyaOsStatusListSigner`, and its `serviceEndpoint` is the wallet's DID.
   The person is no party the server named, so the document is read under the private-network rule ([SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits)), and one on a private or local host is refused outside development.

A note that fails a check is refused as `untrusted_root`.
One that cannot be checked because a DID document does not resolve is refused with the code of the resolution, `did_unavailable` or `deadline_exceeded` among them, each resolution within `dependencyTimeoutMs`.
Under `withKyaOs` and its defaults the caller is told `delegation_invalid` for all of these: the code named here is in the server's warning and, as `authorization.verificationCode`, in its `delegation.rejected` audit event.
The root is then verified as any root is, with a key of the person's own DID document.

The call must then carry the proof of the agent the grant was made to, as SPEC.md §11.8 has one made, whatever `delegation.holderBinding` says.
The agent is a did:key, and the proof names the grant, as under `requestBinding: 'require'`.
A call without one is refused as `holder_binding_failed`, and a grant the gate kept is not reused.
Each proof is taken once, so the middleware refuses to start with `trustedRootWallets` and a `nonceCache` that has no atomic `consume()`.

A grant the gate binds from a VC-JWT keeps the note as `Grant.entryNote`, and each reuse checks it again, reading both DID documents anew.
A person's document that no longer names the wallet as its list signer ends the grant's reuse.

The status list that the root's own status entry names, byte for byte, is kept by the note's wallet, which the person's DID document names as its list signer.
SPEC.md §6.6 lists no such keeper: the library asks it after the pinned root and before the credential's own issuer.
A list there that the wallet signed is read with no `statusListIssuers` entry, and must state that URL as its `id`; one that any other issuer signed, the person included, is refused.
A `statusListIssuers` binding of that URL, or of its origin, to the same wallet changes nothing, and one to another issuer refuses the call as `configuration_error`.

`validateDelegationChain` takes the same list as `trustedRootWallets`, and the note as `entryNote`: the note as the call carried it, the VC-JWT as presented, and the resolver to read both documents with.

### A grant request a server signs

SPEC.md §9.2 has a server answer a call that needs a grant with `needs_authorization` and a link.
The server's response proof covers that answer for the agent alone, so the agent, or a page between it and the person, could change what the person is asked.
On a server that sets `delegation.trustedRootWallets`, `@kya-os/mcp` also signs what it asks, and the person's wallet shows them that and nothing else.
The grant request, the wallet's service and the agent's two calls below are the library's own, as the entry note is: no specification defines them, and another implementation need not offer them.

#### The answer

Such a server adds three members to its `needs_authorization` answer:

| Member | Value |
| --- | --- |
| `audience` | The server's DID, which the agent addresses its holder proofs to |
| `wallets` | The DIDs of the first eight wallets `trustedRootWallets` lists |
| `signedRequest` | The grant request, where the call carried the agent's holder proof (SPEC.md §14) and it verified |

With `signedRequest`, the answer's `authorizationUrl` has `#request=` and the request as its fragment, unless it has a fragment of its own.
A browser sends a fragment to no server, so no server's log holds the request.

The server answers without `signedRequest`, and its log says why, in these cases:

- The server's DID is not a did:web or a did:webvh, so a person could be shown no host. The answer then has no `audience` and no `wallets` either.
- The tool's `scopeId` is not a scope the format takes.
- The request would have more characters than the format takes. It is never cut short.

`wrapWithDelegation` takes `maxGrantSeconds`, `assurance` and `returnTo` beside `scopeId`, and throws a `TypeError` as the tool is wrapped for a value the format does not take.
Its `consentUrl` may be left out where the first listed wallet is a did:web or a did:webvh: the link is then that wallet's sheet, or its host while its DID document names no sheet.
A server with a gate of its own adds the same members with `offerGrantRequest`, for the agent that `provenAgent` of `createPresentedGrantCheck` names, and `verifyOrHints` adds them where its `grantRequest` is set.

**What the person approves.** The wallet issues a reusable capability for the named agent, server, scope and lifetime. The collection code is single-use. A passkey touch authenticates the approval of that grant.
For a payment, check economic authority separately. If policy requires approval of a particular transaction, verify evidence for the exact intent, including the payer, payee, amount and currency. Reject changed terms and enforce idempotency at execution. A signed tool response records the call and its outcome. It cannot supply a missing approval.

A request has no member for a budget or an amount limit, so a person asked for a scope that has one would not be told of it.
The library does not see a limit that a server's own policy sets: a server that sets one on a scope answers for that scope from a gate of its own, and signs no request for it.

#### The format

A grant request is a compact JWS of at most 8,192 characters, each of its three segments base64url as RFC 7515 writes it, with a signature of 64 bytes.
Its header is exactly `{ "alg": "EdDSA", "typ": "kya-grant-request+jwt", "kid": "<server>#<method>" }`, where `<server>` is the payload's `iss`.
Its payload has exactly these members, each named once:

| Member | Value |
| --- | --- |
| `iss` | The server's DID, a did:web or a did:webvh. The grant's `constraints.audience` is this string |
| `aud` | 1 to 8 wallet DIDs, each once, with no path, query or fragment: the wallets whose entry note the server takes, in its order of preference |
| `sub` | The agent the grant is for, an Ed25519 did:key |
| `jti` | 18 random bytes, as 24 characters of base64url |
| `iat` | When the server signed, a whole number of seconds since the epoch |
| `exp` | When the request ends, after `iat` and at most 600 seconds after it. The library gives 300 |
| `scopes` | 1 to 16 scopes, in ascending order, each once |
| `maxGrantSeconds` | The longest the grant may last, a whole number of seconds from 1. The library's default is 2,592,000, 30 days |
| `assurance` | The words the approval must meet, each once, empty for none. `passkey:webauthn` is a passkey touch for this approval |
| `rules` | The name of the rules the server holds the grant to. `kya-person-grant-1` is below |
| `returnTo` | Optional. Where the wallet sends the person's browser once they answered: an https URL in the one spelling the URL Standard gives it, on the host and port `iss` names, with no user, password or fragment |
| `records` | Optional, and only `true`. The server sends call records for the grant to the wallet. A request that does not state it says nothing of them |

A name is at most 2,048 characters.
A scope is `resource:action`, with one colon, and each half is 1 to 128 of `A-Z`, `a-z`, `0-9`, `_`, `.` and `-`: the characters MCP allows in a tool's name, so `place_order:execute` is one.
It has no wildcard, and a grant for `a:b` covers neither `a:b.c` nor `A:b`.
`isGrantScope`, from `@kya-os/mcp/delegation`, says whether a text is a scope; a gateway, a runtime or a wallet that has to know calls it.
Scopes are ordered by the codes of their characters, each scope compared as one text: capitals come before small letters, and `a-b:c` before `a:b`.
A word of `assurance` is stricter: two names with one colon, each a lower-case letter followed by lower-case letters, digits and inner hyphens, at most 32 characters in all.
The name of the rules is one such name.

The signature is Ed25519, over `header.payload`, by the key of the method `kid` names, which the server's DID document lists under `assertionMethod`.
It is the server's identity key, the one its response proofs are signed with.
A member the format does not name refuses the request, because the wallet shows the person everything the server signed.
A later version that adds one has a `typ` of its own.
`records` is the one member added since: a reader of an earlier version refuses a request that has it, so a server states it only once the wallet it asks has a reader that takes it.
`signGrantRequest` states it only when asked to, with `records: true`, and `records: false` states nothing.

A server states `kya-person-grant-1` while its own configuration makes all of these true:

- it takes a person's grant only with an audience, an end and the entry note of a wallet it lists;
- every call under the grant carries the agent's own proof, and an atomic store takes each proof once;
- it reads the status list the grant names, and refuses the call where the list cannot be read.

#### The refusal suite

A server cannot show that it states `kya-person-grant-1` by reading its settings, so the package ships a fixed set of bad grants and runs them through the server's own check.
Each is a good grant with one defect: no entry note, a note of a wallet the server does not list, a note naming another grant, issuer, JWT or status entry, a note its wallet's key did not sign, a person whose DID does not name the wallet as its list signer, no audience, an audience of another server, no end, an end that has passed, no holder proof, a proof for another tool, server or agent, a proof used twice, a revoked entry, a list that cannot be read, a list another DID signed, and no status entry.
A twenty-third grant, the good one, is the control: if the server does not admit it, the run says nothing and is `unexercised`.

- Every key is made at run time with the server's own crypto provider and is never written down. Every DID of the suite is a did:web on `probe.invalid`, which no one can register or resolve, and which only the suite's own trust knows. No member of a trust object a caller sets, and nothing the package exports, can make a call a probe.
- It runs through the check the server already has, with its own settings. Three inputs are replaced for the probe's own DIDs: the wallet list is the probe's one wallet, the resolver has the probe's documents and lists in front of it, and the store of used proofs is a throwaway. A status list resolver of the host's own is asked as it is, for the probe's entries too: it is how a resolver that clears everything is found, and it must be able to answer the probe's list, `https://lists.wallet.probe.invalid/status/1`, where entry 7 is revoked and entry 3 is clear.
- It runs below where the gate writes its audit event and its warnings, and holds back the lines the check itself writes about the probe's DIDs. It reads and writes none of the server's caches and none of its store of used proofs. It does not try the server's real store of used proofs: the replay case runs on a throwaway, and the atomic store the profile asks for is checked as before, when the server is built.
- `delegation.refusalSuite` says what a server that sets `trustedRootWallets` does at its start. `"enforce"` is the default: the transport does not start, so `server.connect()` and `serveInProcess` reject with a `PersonGrantRefusalError` naming the cases, if a bad grant was admitted. A run that was `unexercised` or `unfinished` is logged once, with the code the control was refused with, and the server serves. `"strict"` refuses to serve in those cases too, `"warn"` only logs and `"off"` does not run it.
- The run happens once for a server DID and the settings it reads a grant by in a process, however many times the server is built, as a host that builds a server for each request does, and however many start at once. The key is made of named plain settings (strings, numbers, booleans, lists of strings) and says only "given" for a hook or anything else, which is never walked, so a client a hook holds, a BigInt or a counter that moves neither throws nor changes it. It cannot tell two different functions given as one hook apart, nor a hook that changes what it answers. A process remembers the last 64 such runs. A server whose DID is made anew for each request has a key of its own each time and runs the suite at every start, about 25 ms: set `"off"` there, and run it in a deploy test.
- Nothing the suite does can stop a server from starting, but a bad grant admitted (and `"strict"`). Any other failure of the run, of its key or of looking up the check is logged and the server serves. A run that is not done in 15 seconds is stopped: it asks no hook and writes no line after.
- It runs where the transport starts: for `withKyaOs`, and for `serveInProcess`, which both go through the KYA-OS transport. A server built with `createKyaOsMiddleware` over the low-level `Server`, with its own handlers, as `examples/consent-basic` and `examples/consent-full` are, never goes through that transport, so the suite does not run there by itself. Add one call at its start: `const report = await runPersonGrantRefusals(kyaos); if (report.status === 'failed') throw new PersonGrantRefusalError(report);`.
- A host with no start, such as a gateway or a Workers runtime, calls `runPersonGrantRefusals(check, server)` itself, in its deploy test or at its own start. It is not run on the first call, since a suite that took more CPU than the plan allows would kill that call with no word of why.
- The parties of the suite need no network: their DIDs and lists are answered in process. But the suite asks the hooks the host gave, as they are: its `operatorList`, its `revocationChecker`, its `resolveDelegationChain` and its status list resolver, and any of those may reach a network. A start can wait for them at most 15 seconds in all (each ask of a hook at most `delegation.dependencyTimeoutMs`, 5 seconds unless set); if they do not answer the run is `unfinished` or `unexercised`, logged, and the server serves. It took 25 to 30 ms and about the same CPU on a laptop after the first run, and about 70 ms in the first, for 22 cases and the control; the first run of a process also loads its modules. That is nothing on a long-running server and fits a paid Workers plan, but not the 10 ms of CPU of a free one: run it in the deploy test there.
- A status resolver the host gave that cannot read the probe's list makes the control fail, and the run is `unexercised` in one error line. Make the resolver answer it, or set `"off"` and run the suite in a deploy test against a resolver that does.

#### The wallet's service

A wallet names where it takes grant requests in its DID document, with exactly one service of the id `#grant-requests`, relative or under the wallet's DID:

```json
{
  "id": "#grant-requests",
  "type": "KyaOsGrantRequests",
  "serviceEndpoint": {
    "requests": "https://wallet.example/agent-requests",
    "sheet": "https://wallet.example/approve/"
  }
}
```

`requests` is where an agent hands in a request, and `sheet` is the page where the person answers it.
Both are https URLs of one origin, in the one spelling the URL Standard gives them, with no user, password, query or fragment.
Under `development: true` an address on a private or local host is taken too, over http or https; anywhere else it is not.

#### The agent's two calls

Each is a POST of JSON with the agent's proof of the call as `proof`: a holder proof as a tool call carries one, for the tool name and arguments below, stating no delegation (SPEC.md §7.8).
The proof's audience is the did:web of the origin the agent sends to, so a proof sent to one wallet is refused at any other.

| Call | Body, beside `proof` | The proof's tool name and arguments | Answer |
| --- | --- | --- | --- |
| `POST <requests>` | `request`, and `name` and `loopback` where the agent has them | `agent-request`, with the same members | 201, `{ id, created, expires, url }` |
| `POST <requests>/<id>/grant` | `agentDid`, and `code` once the person has it | `agent-request-collect`, with `requestId` and the same `code` | 200, `{ grant, entryNote }` |

`request` is the JWS as the server gave it.
`name` is the agent's own word for itself, which the wallet shows as that: 1 to 64 code points in NFC, with no space at either end and no control, format, private-use or surrogate character, and no space but U+0020. `asAgentName` makes one of any text.
`loopback` is `http://127.0.0.1:<port>/<path>` or `http://[::1]:<port>/<path>`, at most 512 characters, with no user, query or fragment.
`url` is the wallet's page for this request: its `sheet`, then a fragment.

The wallet gives the grant only for a one-time code, which the person gets on the sheet after they approved: 8 characters of Crockford's base32, sent in upper case.
The person types it into the agent, or the sheet sends their browser to `loopback` with `?request=<id>&code=<code>`.
Nothing is sent there when the person declines: the agent learns of it at its next collect.
So whoever approves holds the agent that asked, and a link sent to someone else gets its sender no grant.

A refusal is `{ error: { code, message } }`.
A request ends at its `exp` while the person has not answered.
Once they approved, the agent has 300 seconds from the approval to collect, even past `exp`: the server's signature covers the asking, and the grant has its own end.
To a collect the wallet answers the state of the request:

| Answer | State |
| --- | --- |
| 202 | The person has not answered |
| 403 `agent_code_required` | They approved, and the call carries no code |
| 403 `agent_code_wrong` | The code is wrong. The fifth ends the request |
| 410 `agent_request_declined`, `agent_request_expired` or `agent_request_ended` | The request is over. So it is with a 410 of any other code |
| 404 `agent_request_not_found` | The wallet has no such request of this agent |

#### What the agent checks

`createGrantAgent`, of `@kya-os/mcp/agent`, makes these checks, and any agent that shows a person a wallet's page needs them.
Text that a tool returns can be a stranger's, so an agent that skipped them could be given a request that names a stranger's wallet.

1. The server's DID is one whoever runs the agent named, or it names the host and port the agent called.
   The agent sends a server that fails this no proof: a server that names another server's DID could pass the proof, and the grant, on to it.
2. The request is in the format, its `iss` is that DID, its `sub` is the agent, and it has not ended.
3. The signature verifies by the server's DID document.
4. The wallet is the first of `aud` that the agent may go to, and its address is the one its DID document names.
5. The grant's subject is the agent, its audience is the request's `iss`, its scopes are exactly the request's, and its entry note names it and is by the wallet the agent asked.

A server whose transport refuses the call itself, such as a gateway that answers HTTP 401, carries the same members as `data.needs_authorization` of the JSON-RPC error, whose place says what it is, so it needs no `error` member.
Its answer to a request that names no tool, such as `tools/list`, has no `signedRequest`, since it knows no scope yet.
The agent reads that as an answer and not as a failure: it calls the tool it wants, and is asked then.

#### What the wallet checks

A wallet makes its checks in this order, so that it reads a DID document a stranger chose only for a request that has passed every other check:

1. The request is in the format and names the wallet in `aud`; its `iat` is at most 30 seconds ahead and its `exp` has not passed; and the wallet knows its `rules` and can meet every word of its `assurance` (`readGrantRequest`, then `grantRequestFault`).
2. The agent's proof verifies by the key of `sub` (`assertHolderBinding`).
3. The wallet has taken no request with this `iss` and `jti`.
4. The signature verifies by the server's DID document, read under the private-network rule ([SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits)) (`verifyGrantRequestSignature`).

A document that cannot be read in time is a transient refusal, and the same request may verify later.
Where the wallet keeps documents, it reads one anew before it refuses a signature, since the server may have replaced its key.
It may refuse without that read where its copy is recent, since anyone can send a request whose signature fails.

Neither the grant nor the entry note says that a passkey was touched, so a server that asks for `passkey:webauthn` takes the listed wallet's word that the approval met it.

#### Replacing the server's key

A reader may check a request with a copy of the server's DID document that it already has, and a copy made before the new key was listed does not have that key.
The library's did:web and did:webvh resolvers keep a document for `cacheTtl`, 300 seconds by default, and do not read it anew when a signature fails.
Another reader may keep its copy longer: the format sets no limit, and `cacheTtl` has none.

For readers that keep a document for at most five minutes:

1. List the new key under `assertionMethod` after the old one, with an `id` of its own, and go on signing with the old one for five more minutes.
   `buildDidWebDocument` takes both identities as an array.
2. Sign with the new key.
3. Keep the old key listed for ten more minutes, the longest a request it signed can be open.
   A did:web server keeps it listed for as long as anything else it signed may have to be verified, such as a response proof (SPEC.md §11.5).

A request signed with the new key before the second step is refused by a reader whose copy does not list that key.
A key that is no longer listed is still accepted by a reader whose copy lists it, so taking a stolen key out of the document stops it only once those copies have ended.

### A call record a server signs

A person sees what an agent did with a grant only if the server that took the call says so.
A call record is that server's signed word to the person's wallet: a call was made under a grant, or the business that runs the server has stopped the agent.
It is the library's own, as the grant request is: no specification defines it, and another implementation need not offer it.
This section is the format and what a wallet holds a record to.
How a server sends records, and the wallet's address for them, are defined with the code that does it.

A record says that a call was made and under which scope, never what it asked.
It has no tool name, no argument, no result, and no name or address of the person.

#### The format

A call record is a compact JWS of at most 4,096 characters, each of its three segments base64url as RFC 7515 writes it, with a signature of 64 bytes.
Its header is exactly `{ "alg": "EdDSA", "typ": "kya-call-record+jwt", "kid": "<server>#<method>" }`, where `<server>` is the payload's `iss`.
Its payload has these members, each named once, and `event` says which:

| Member | Value |
| --- | --- |
| `iss` | The audience's DID, a did:web or a did:webvh: the DID the grant names as its audience, and never another DID the server has |
| `aud` | The DID of the wallet the record is for, with no path, query or fragment |
| `jti` | For a call, 18 random bytes, as 24 characters of base64url. For `stopped`, the grant's: SHA-256 of `kya-os/call-record-stopped/v1`, a zero byte and the `grant`, as 43 characters of base64url |
| `iat` | When the call was made, or when the server learned of the stop: a whole number of seconds since the epoch |
| `grant` | The id of the grant's credential, exactly as it stands in the credential (SPEC.md §7.8 reads it). A UUID is `urn:uuid:` and the UUID. A UUID bare is refused |
| `agent` | The agent the grant is for, an Ed25519 did:key |
| `event` | `call`, or `stopped` |

A `call` has these members beside them:

| Member | Value |
| --- | --- |
| `scopes` | The scopes the call needed, as a grant request lists them: 1 to 16, in ascending order, each once, each `resource:action` (`isGrantScopeList`). A tool may need several, and a record that named one would name only part of what was used. A call that needed no scope has no record |
| `outcome` | `allowed`, or `refused` |
| `reason` | Only with `refused`: one of `delegation_expired`, `delegation_revoked`, `insufficient_scope`, `status_unavailable`, each a code of the refusal catalog |
| `args` | The keyed hash of the call's arguments, 32 bytes as 43 characters of base64url |

A server makes a `call` record, allowed or refused, only once the agent's proof of that call has verified.
A call whose proof failed is not the agent's, nor the person's, and a record names the agent, so it never says that the agent tried; and anyone who held a copy of a grant could otherwise fill the person's page and use up the grant's limit.
A server that answers a grant it finds ended or revoked before it looks at the proof checks the proof too, before it makes the record.
A `stopped` record has no more, and needs no proof of a call, since it speaks only of the business's own list.
A server learns that its operator stopped an agent where its `operatorList` denies a grant that verified, and `createPresentedGrantCheck` then answers the refusal (`stage: "grant"`, code `delegation_revoked`) with `verified`: the grant as a valid answer has it, without `expiresAt`, since the walk reports that only for a chain that passed.
The list is asked only once every signature, the root, the audience and the status held, so `verified` is never on another refusal, and a list that cannot answer, which refuses as `status_unavailable`, carries none.
It says that the operator's list, the server's own denials, now denies the grant (SPEC.md §6.5.3), and is sent once for a grant.
`jti` follows from the grant, so a server that restarted and sends it again sends a record with the same `jti`, though not the same `iat`, and a wallet that keeps one row for each grant and `jti` keeps one.

The signature is Ed25519, over `header.payload`, by the key of the method `kid` names, which the audience's DID document lists under `assertionMethod`.
It is the key the audience's grant requests are signed with.
Where a server has two DIDs, it signs as the one the grant names.

A reader ignores a payload member the format does not name, and does not read it.
A payload may have `crit`, a list of 1 or more names, each once and each a member of the payload, none of them one the format names.
A reader refuses a record whose `crit` names a member it does not understand, and this version understands none.
A record whose `event` is not one the format names is refused, that record only: a batch holds others, and one refused does not refuse them.
A member the format names for another event or outcome is refused, as a `reason` on an allowed call is.

#### The keyed hash

`args` is HMAC-SHA-256, under the record's key, of the RFC 8785 (JCS) form of the call's arguments, `{}` where the call had none.
The record's key is HKDF-SHA-256 of a 32-byte secret, with no salt, and as its info the SHA-256 of the label `kya-os/call-record-key/v1`, `iss`, `grant` and `jti`, each as 4 bytes of its length in UTF-8 bytes, big-endian, and then those bytes.
The info is a hash because OpenSSL takes at most 1,024 bytes of it, and a name may be 2,048 characters.
The key is 32 bytes.

The secret is the Ed25519 seed of the identity's private key where that is given as base64 raw key bytes.
An identity that gives only a signer, as a `CryptoKey` handle does, has no seed to derive from, and its author gives a secret of 32 bytes of their own.
Without one the server sends no record, and says so once in its log.
`callRecordSecretOf` is this rule.
A tag that nobody could check is never sent.

Only the server can check a tag.
It tells the wallet nothing of the arguments, and nothing of whether two calls had equal ones, since each record has a key of its own.
To show in a dispute which arguments a record stands for, the server reveals that record's key.
Anyone who holds the arguments then checks them with `callRecordArgsMatch`, and the key opens no other record.
The secret itself, and the key of any record not revealed, stay with the server, and a thief of the identity's private key can test guesses against every record it ever sent.

#### What the wallet holds a record to

The wallet reads the record's form (`readCallRecord`), then holds it to the grant and the time (`callRecordFault`), and only then reads the audience's DID document for the signature, since a stranger chose that address.
It refuses at the first of these, and stores nothing:

1. The record's `grant` is one the wallet holds, its `iss` is that grant's audience, and its `aud` is the wallet: else `unknown_grant`.
   A grant it does not hold, one held for another audience, and a record for another wallet get the same answer, so that a sender learns nothing of which grants exist.
2. `agent` is the grant's agent: else `wrong_agent`.
3. Every one of an allowed call's `scopes` is one the grant covers: else `scope_not_granted`.
   A scope is covered exactly, never as a prefix or a pattern: a grant made for a request has flat scopes alone, since a request's scopes have no wildcard, and the hosted wallet writes no other.
   A wallet that wrote a prefix or a pattern into a grant for a request would have to match as `scopeSatisfies` does, and this format does not allow it.
   A refused call may name a scope the grant lacks, which is why it was refused.
4. `iat` is at most 120 seconds ahead of the wallet's clock, at most 24 hours behind it, and at most 120 seconds before the grant was issued, so that a server whose clock is a little behind does not lose the first record of a grant: else `not_yet_valid`, `too_old` or `before_grant`.
5. The signature verifies, by the key `kid` names, which the DID document of `iss` lists under `assertionMethod`.
   A `kid` that the wallet's copy of the document does not list is looked up once more before the record is refused, so that a key change does not lose the records of the five minutes a copy may be kept.
6. One row for each grant and `jti`: a second record with the same pair is answered as kept, and stores nothing.

A call that was allowed after the grant ended or ran out is kept, and flagged, since it is the server's own word that it let the call through.
A sender stops retrying a record an hour before the wallet's 24 hours are out, so that its last try is never late.
The records of one request are held to these one by one, and the answer says which were refused.
#### Sending records

A server turns sending on by giving what it imports: `delegation.callRecords: createCallRecordSender()`, from `@kya-os/mcp/delegation`, or `callRecordSink(sink)` of a sink of its own.
A server that gives none carries none of the code behind it, and sends nothing to any wallet, since an open library does not send use data to another host unasked.
The gate knows only the `CallRecordGate` it is given, `take` and `stop`, and the work behind them is behind the import: taking the arguments' canonical bytes, catching what a sink throws, telling a stop once.
A runtime or a gateway writes a `CallRecordSink` of its own, `record` and `stopped`, and `callRecordSink` makes a gate of it, which does the same work.
A server that gives one states `records: true` in the grant requests it signs, unless its DID is not on the web.

The gate tells the sink after the call, without waiting for it, and a throw, a rejection or a sink that never answers changes nothing for the call.
It tells it of a call a listed wallet's grant allowed, once the tool has answered.
A tool that fails with its own error was still allowed, so the call is told all the same.
It takes the arguments' canonical bytes before the tool runs, since a tool may change the object it was given; arguments that cannot be canonicalized give no record, and one log line says so.
It tells a call it refused for its scope, as `insufficient_scope`, where the agent's proof of the call verified.
The refusals of an ended or revoked grant come before the gate reads the proof, so the gate tells none of them; a gateway or a runtime that checks the proof of such a call may tell it with `reason` as the format lists.
It tells a stop where `delegation.operatorList` denies a grant that verified: for a grant a call presents, and for each grant the server kept for the agent, when the agent calls with nothing to present, which is the usual way an agent calls.
An operator stops an agent, so every grant it holds is denied, and each is told, whether or not another grant then lets the call through.
A call examines the kept grants in the store's order until one resolves, so a denied grant that comes after a live one is not told until a call reaches it; an operator who stops an agent denies all its grants, so the first examined is denied then.
A stop is told again at the next call that finds it until the sink has kept it, and not after: a sink says it did not keep it by throwing, rejecting or answering `false`, and a second telling is harmless, since the record's `jti` follows from the grant.

The default sender signs a record once and keeps the signed text, so a record that stays is sent as the same text and never signed again.
Its store is a port, `CallRecordStore`: in memory by default, which a restart empties, or a runtime's own, with `autoFlush: false` and its own alarm calling `flush()`, which resolves to when the next record is due.
The store holds at most 10,000 records of each server by default, so that a gateway that serves every organisation from one store lets none push out another's, and drops the oldest calls first, and a stop only when no call of that server is left, since a stop is the one record whose loss the person cannot learn of.
A runtime that holds a signed record builds its store row with `callRecordRow`.
A server whose DID is not on the web (`callRecordServerOnWeb`: a local name, or a loopback or private address) queues none, and one log line says so, since no wallet can read its DID document.
An identity that is a `CryptoKey` handle needs `createCallRecordSender({ secret })`, or it sends none, and one log line says so.

The wallet takes records at the address of its `#call-records` service, of type `KyaOsCallRecords`, beside `#grant-requests`: `{ "records": "<an https address>" }`.
A sender reads it from the wallet's DID document, and drops the records of a wallet that names none.
One request carries records of one server and one wallet, at most 100 records and 262,144 bytes of body, and the sender stops at whichever comes first.
It is a POST of `{ "records": ["<record>", ...] }` and follows no redirect, waits at most ten seconds, and reads at most 64 KiB of the answer.

The answer is a 200 with `{ "results": [...] }`, one result for each record, in the request's order:

| Result | The sender |
| --- | --- |
| `{ "status": "kept" }` | ends the record |
| `{ "status": "refused", "fault": "<fault>" }` | ends it, and tells `onDrop` |
| `{ "status": "later", "retryAfter": <seconds> }` | keeps it for that long |
| a status it does not know, or a result that is missing | keeps it, as `later` |

The faults a wallet gives are those of `readCallRecord` and `callRecordFault`, and `not_signed`, `server_not_on_web` and `too_many`.
A 429 or a 503 keeps every record until `Retry-After`, in seconds or as a date, or for 30 seconds where the header is missing, and the rest of that wallet's queue is kept unsent.
A 400, a 413 or a 415 splits the batch in half and sends each half, and a single record that still gets one is dropped, with one log line.
Anything else, a request that gets no answer, and an answer that cannot be read, keep every record for a later try, and the rest of that wallet's queue unsent, after 30 seconds and then twice as long, at most an hour.
A sender keeps a record for 23 hours and then drops it, an hour before the wallet's 24 are out, so its last try is never late.

A record sent again, character for character, is answered `kept` without another signature check, so a sender that lost the answer sends the batch again.
A wallet answers a record that is ahead of its own clock by more than 120 seconds `later`, with `retryAfter` the seconds until it is within 120, since the call happened and only the clocks differ.
It answers `refused` as `not_yet_valid` only for a record more than 24 hours ahead, which no clock explains.
The sender logs a line for a `not_yet_valid` it is told, since the server's clock is the operator's to set right.

A wallet makes the checks of a request in this order: the form of each record; `unknown_grant`; a record already kept; the other faults, `wrong_agent`, `scope_not_granted` and the time; `server_not_on_web`; the signature; the server's count, which is `later`; and `too_many`.
A server whose DID names the host `localhost`, with or without a port, is on somebody's own computer.
The wallet cannot read its DID document, so it refuses its records as `server_not_on_web`, even for a grant it holds.
A sender's rule is wider, a local name or a loopback or private address, so such a record is never sent.

A server that replaces the key it signs records with publishes the new key before it signs with it, so that a record is never signed by a key a wallet's copy of the document does not list.
A wallet answers a record its copy of the document does not verify, whether the `kid` is not listed or its key is another, `later` while a read of the document that could show the key is still owed, and `not_signed` after it.
A read counts as late enough once it was made at least 120 seconds after the record's `iat`.
The old key stays listed until the records signed with it have been sent, or for 24 hours, since a record waits in a sender's queue for up to 23, and a record whose key was taken out of the document cannot be checked and is refused as `not_signed`.

`signCallRecord` writes a record and reads it back as a wallet will, so it throws a `TypeError` naming the member the format does not take.
It is given the 32-byte secret the keys derive from, and takes the arguments as their canonical bytes (`canonicalArgumentsOf`), which a server takes before the tool runs, since a tool may change the object it was given.
Arguments that cannot be canonicalized give no record.
`verifyCallRecordSignature` is steps 1 to 5 of the signature: it reads the record, then the DID document of `iss`, with the same refusals as for a grant request.
A `key_not_authorized` or an `invalid_proof` may come of a key the server has since replaced, so a wallet that keeps documents reads the document anew once, at a limited rate, before it refuses.
The vectors are `conformance/call-record/vectors.json`, written by `npm run conformance:generate:call-record`.

## SPEC.md §6.5.3 The verifier's own denials

Annotates [SPEC.md §6.5.3](./SPEC.md#653-the-verifiers-own-denials).

The delegation middleware takes the list as `delegation.operatorList` and `validateDelegationChain` takes it as `operatorList`.
After `revocationChecker`, each calls `isDenied({ grantId, agentDid })` for every credential in the verified chain, root first, for both presented delegations and reused grants.
`grantId` is the credential id from §7.8 step 1, before any hashing for the audit reference. `agentDid` is the DID that received the grant.
Only `false` lets the check continue. A denial returns `delegation_revoked`, and an answer other than a boolean returns `status_unavailable`.
A thrown `RefusalError` keeps its code. An expired dependency or chain deadline returns `deadline_exceeded`, a host refusal returns `host_refused`, and other errors return `status_unavailable`.
`verifyRequestDelegation`, the Entity Card path of SPEC-ENTITY-CARD.md §11.4, does not consult this list.

## SPEC.md §6.6 Status lists

Annotates [SPEC.md §6.6](./SPEC.md#66-status-list-revocation).

The readers of `@kya-os/mcp` read the list an entry names as the format the list is typed as, whatever the format of the entry.
Through 1.x they read each legacy form of `encodedList` SPEC.md §6.6 lists.

`StatusList2021Manager` writes a `StatusList2021Credential` and `StatusList2021Entry` entries through the 1.x line, and a `BitstringStatusListCredential` and `BitstringStatusListEntry` entries when its `format` option is `BitstringStatusList`, which 2.0.0 makes its default.
It keeps a stored list in the format the list was created in, and allocates no entry on a list of the other format.
It writes 131,072 entries unless its `defaultListSize` option sets another size; a size below 131,072 writes a `StatusList2021Credential` SPEC.md §6.6 forbids, and is refused, where the manager is built, for a `BitstringStatusListCredential`.
It states the end `validityPeriodMs` after it signs each version, when that option is set, and its `renewStatusList` signs a list again with a new end and the same bits.
Without the option its lists state no end, through the 1.x line.
Its `ttl` option is the `ttl` each `BitstringStatusListCredential` it signs states.
It refuses, where it is built, a `ttl` for a `StatusList2021Credential`, and a `ttl` longer than its validity period, which no reader could keep to.

The `verifyStatusList` seam is the proof check `@kya-os/mcp` plugs into its readers: it resolves `true` only when the list's proof verifies under a key the list's `issuer` lists under `assertionMethod`.
`DelegationCredentialVerifier` reads a credential's status only once the credential's proof verifies ([SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits)), and accepts the credential only when both checks pass.
`CheqdStatusListResolver` reads only a list that states its URL as its `id`.

`@kya-os/mcp` holds both bounds of a list's window with a tolerance of 120 seconds, the default skew of SPEC.md §11.3, which each status-list reader's `maxClockSkewMs` option sets, from 0 to 600,000 milliseconds.
Its readers do not read `ttl`: each keeps a list or a verdict no longer than its own configuration says.
Every status-list reader refuses a list outside its window with the transient code `status_unavailable`, since the issuer republishing the list ends it, and with a reason that names the bound and quotes the time the list states.
That reason reaches the presenter only once the list's proof verifies (SPEC.md §6.10), so a reader that checks no proof, as the checker without its `verifyStatusList` seam, gives it to the operator's log, and the reason says only that the list could not be read or checked.

The delegation middleware tells a `StatusListResolver` only the credential's own issuer, even when the verifier pins the chain's root.
On that path a list the root signed for a re-delegated credential is refused, which fails closed, unless the resolver's own configuration, a `statusListIssuers` map it passes to `statusListExpectationFor`, binds the list's URL or its origin to the root.
Even then the root's list is read only when it states its URL as its `id`.
`CheqdStatusListResolver` is an explicit global-pin exception to per-credential authority: its configured DID is the keeper of every URL it reads, for any hop, regardless of the chain root.
That comes from resolver configuration, not from the middleware discovering or authenticating a root.
`withStatusCache` separates entries by URL, index, purpose, size, credential issuer, root and the root's list URL; an omitted purpose and an explicit `null` have distinct keys.
Cached verdicts still obey the configured staleness window, and a cache keeps them when the trust configuration changes, so that change requires a new cache.
A cache keeps only a verdict read inside its list's window, and may serve it past the window's end for no longer than its staleness window.

## SPEC.md §6.10 Card-era delegation

Annotates [SPEC.md §6.10](./SPEC.md#610-card-era-profile-vc-20--zcap-ld-delegation).

`@kya-os/mcp` accepts the verifier of a hop's proof as `verifyHopProof` in the context of `evaluateDelegationChain`: it runs the local chain checks first, then verifies every hop root to leaf, stopping at the first failure, before it reads any status list (SPEC-ENTITY-CARD.md §11).
The option remains optional for compatibility until the next major version; omitting it keeps the legacy status walk and logs one warning per process.
Releases 1.22.0 to 1.25.0 wrote hop and status-list proofs without `proof.@context`, the shape SPEC.md §6.10 has a verifier accept during 1.x.

It checks `parentCredentialDigest` after the local chain rules and before any hop proof, since that check reads nothing from the network.
`signDelegationCredential` writes the member when given the parent as `options.parent`.
It returns the chain's caveats on its verdict, at their tightest, and its `caveatRefusal` helper holds a call to them.

It reads a hop's window and a status list's by one rule, with 120 seconds unless the `maxClockSkewMs` option of `validateDelegationChain`, `evaluateDelegationChain`, `verifyRequestDelegation` or `requireDelegation` sets it.
It refuses a hop past its end as `delegation_expired`, one before its start as `delegation_not_yet_valid`, and one whose date is malformed as `delegation_malformed`.

It takes the same `maxChainLength` option here, unset by default for a chain a request carries as for one it resolves, and exports `MAX_DELEGATION_DEPTH` (10) as a suggested value.
It gives one check of a chain 30 seconds unless the host sets another as `totalTimeoutMs`.
A verifying resource asserts its own identity as the expected resource through the `resource` context of `evaluateDelegationChain`.

It reads revocation behind a pluggable `RevocationChecker` seam, so status-list churn never reaches callers.
Its default checker, `createRevocationChecker`, verifies a list's proof when given its `verifyStatusList` seam (optional until 2.0), and `@kya-os/mcp` ships a verifier for `eddsa-jcs-2022` lists.
With that seam the checker also holds each hop's list to the keeper SPEC.md §6.6 names for the URL of the hop's entry: the issuer its `statusListIssuers` option binds the URL or its origin to, else the chain's root issuer when the verifier pins it with its trusted root issuers or the resource owner it asserts and the root hop's own entry names the same URL, else the hop's own issuer.
It reads a list without an `id` only when the hop's own issuer signed it and keeps the URL as that issuer, not by a binding, no other root is pinned and `statusListIssuers` names no other issuer; any other list it reads only when it states its URL as its `id`.
It asks a list's `issuer`, `id` and `statusPurpose` before its proof, so a list refused for one of them has the `reason` that says only that the list could not be read or checked, and the operator's log names the `statusListIssuers` configuration that would accept a list another DID signed.
It refuses a list outside its window, so every verdict it reads live reports `fresh` as `true`.

## SPEC.md §7.3 Hash generation

Annotates [SPEC.md §7.3](./SPEC.md#73-hash-generation).

The 1.x releases of `@kya-os/mcp` sign one of the legacy shapes for every proof over a tool call: response and outcome proofs (SPEC.md §7.4), the approval `requestHash` of a step-up challenge, and holder-of-key request proofs.
The envelope response-proof profile is the middleware configuration's `responseProofProfile`.

## SPEC.md §7.8 Delegation binding

Annotates [SPEC.md §7.8](./SPEC.md#78-delegation-binding).

`generateRequestProof` makes the delegation statement from the `delegation` it is given, which a call that carries its credential in `params._meta` (SPEC.md §14) passes, or else from the `_kyaos_delegation` argument a 1.x call sends, and `verifyDelegatedCallProof` holds a proof to the credential a call presented, which it takes as a required input.
The server accepts a proof that names no credential by default, with a warning, through 1.x (`delegation.requestBinding: 'prefer'`), refuses one under `'require'`, and refuses one by default from 2.0.0.

To sign any other detached proof, take `generateDetachedProof` where proofs are only made, as in a browser, and `ProofGenerator` where the same code also checks its own proofs with `verifyProof`, since a bundler keeps both methods of the class.

`requestProofDigest` computes the digest of either form, `ProofVerifier.verifyProof` holds a proof to the request proof a caller passes as `requestProof`, refusing it with `REQUEST_PROOF_BINDING_MISMATCH`, and `createResponseProofSigner` signs an Entity Card response proof.

The verifier checks all three members, `requestProofDigest`, `delegationRef` and `delegationChainDigest`, against the chain and the request proof it is given.
The server signs the three only when `bindResponseProofs` is `true`, on the session middleware and on the Entity Card response proof signer alike, and through 1.x the option is `false` by default: such a server sets none of the three, as earlier releases did, and its Entity Card response proof names the call's session.
From 2.0.0 the option is `true` by default.
Releases 1.11.0 to 1.25.0 accept a request proof that carries the delegation statement parameter, and refuse one whose header was changed after signing (UPGRADING.md).

## SPEC.md §8.1 Outbound headers

Annotates [SPEC.md §8.1](./SPEC.md#81-http-headers).

`@kya-os/mcp` sends as the session anchor `SHA-256(UTF8("org.kya-os.outbound.session-anchor.v1") || 0x00 || JCS([sessionId, host]))`, in the hash format of SPEC.md §7.3, where `host` is the target's host, the `aud` of SPEC.md §8.2.
`buildOutboundDelegationHeaders` throws for a delegation that is not in force for the forwarding server, and builds no header.

## SPEC.md §11.6 Confused deputy attacks

Annotates [SPEC.md §11.6](./SPEC.md#116-confused-deputy-attacks).

`@kya-os/mcp` enforces the designation invariant by requiring each tool's registered `scopeId` to be present in the delegation's authorized scopes before the handler runs.
Its audience-on-redelegation default is `true` as of v1.3.x; opt-out is available with a one-time per-process warning for legacy integrations.

## SPEC-ENTITY-CARD.md §3.3 Field naming

Annotates [SPEC-ENTITY-CARD.md §3.3](./SPEC-ENTITY-CARD.md#33-field-naming).

The Card's type field is named `entityType`, not `type`, so that it does not collide with the deployment-flavour field `AgentIdentity.type` (`development | production`) of `@kya-os/mcp`.

## SPEC-ENTITY-CARD.md §4 Card object

Annotates [SPEC-ENTITY-CARD.md §4](./SPEC-ENTITY-CARD.md#4-card-object-normative), [§4.2](./SPEC-ENTITY-CARD.md#42-claim-minimalism) and [Appendix A](./SPEC-ENTITY-CARD.md#appendix-a-json-schema).

`@kya-os/mcp/card` checks a Card at run time with the Zod schema `EntityCardSchema` (`src/card/schema.ts`), which mirrors the published JSON Schema `schemas/kya-os-card.schema.json`.
`buildCard` and the fluent `card()` builder omit `conformanceLevel` deliberately.

## SPEC-ENTITY-CARD.md §4.1.2 Attestations

Annotates [SPEC-ENTITY-CARD.md §4.1.2](./SPEC-ENTITY-CARD.md#412-attestations) and [§12.12](./SPEC-ENTITY-CARD.md#1212-credential-fan-out).
The specification lets a Verifier choose the order of its checks, and which code it reports where a credential breaks more than one rule, except where a rule says which.
This section gives the choices `@kya-os/mcp` makes, as `src/card/verify-claims.ts`, `src/card/credential-verifier.ts`, `src/card/data-integrity.ts`, `src/card/attestation-credential.ts`, `src/card/attestation-requirements.ts` and `src/card/once-per-copy.ts` implement them.
The reference suite, [`conformance/reference/`](./conformance/reference/), holds the library to them.

### Who checks what

`verifyCard` applies rules 1 to 4 itself, and asks its `attestationVerifier` about the credential's own subject, naming as trusted issuers those the requirements of its kind name for that subject.
`createAttestationVerifier` applies all seven, holding the credential to the subject `verifyCard` names in place of rule 3, and reads the window at its own clock, so one check reads one clock; it holds each bound of the window with a clock tolerance of 120 seconds.
`verifyCard` rejects a requirement it cannot take with a `TypeError` naming the requirement, and asks nothing.
Given an `attestationVerifier` and no requirement, it never asks the verifier, and warns once for the process, the first time that leaves an attestation of a kind this version defines unchecked.
It reports whether a met requirement speaks for the caller as `forCaller`.
`signCardCredential` writes the status context before the Data Integrity context on a VC Data Model 1.1 credential.

### Order of the checks

`verifyCard` checks the Card's capability credentials, its accountability (SPEC-ENTITY-CARD.md §11.1 step 3) and its own revocation (§11.1 step 4) before its attestations, and decides from the last two whether the Card binds its `responsibleParty`.
It then takes each attestation, in the Card's order, through these steps, and the first step that refuses it, or reports it not checked, gives its verdict:

1. An attestation of a kind it does not recognise, or of a kind no requirement names, is not checked, and its credential is not read.
2. Rule 1: the credential is read, and the first check of rule 1 it is found to break refuses it as `attestation_malformed`.
3. Rule 2: its own `type` lists the attestation's kind, then lists no other kind this version defines, then its `@context` lists the attestation context right after its base context, then its subject keeps the rule of its kind (`attestation_malformed`).
4. A credential about the Card's `id` or its `responsibleParty` that no requirement of its kind names for that party is not checked.
5. Rule 3: the credential is about a party the Card is bound to, and one its kind can be about (`attestation_subject_mismatch`, or the code the binding of the `responsibleParty` was left undecided with).
6. Rule 4: its issuer, spelled in normal form, is one a requirement of its kind names for its party (`untrusted_issuer`).
7. The limit of [Credential fan-out](#credential-fan-out): a credential past it is not checked.
8. The attestation verifier, which, as `createAttestationVerifier` builds it, holds the credential to rule 1, to rule 2, to the subject it is given (`attestation_subject_mismatch`) and to rule 4 against the issuers it is given, then to rule 5, rule 6 and rule 7, in that order.

So no credential that breaks rule 1, 2, 3 or 4 has its issuer resolved, and a credential is held to its window only once its proof has verified, so a credential its issuer did not sign is never reported as that issuer's credential gone out of date.

Rule 5, for a credential as a JWT, checks (f) its `alg`, (g) that its header states neither `crit` nor `b64`, (h) its `kid` and (i) the length of its signature, in that order, and only then resolves the issuer (j), and checks the key (k) and (l) and the signature (m).

Rule 5, for a credential as an object:

- It collects the `eddsa-jcs-2022` proofs rule 5(a) reads, leaving out each that is the same JSON as an earlier one, member order aside; `proof` that is neither an object nor an array of objects, and a set with no such proof, are `invalid_proof`.
- It holds every proof to the checks that need no DID document, and where more than one proof fails one, reports the check that comes first in this order, whatever the order of the set: a `previousProof` (`invalid_proof`), the `proofPurpose` (b), the `verificationMethod` (c), the `proofValue` (d), and the `created` (e).
- Only when every proof passes them does it resolve the issuer, once, by the DID the first proof's `verificationMethod` names, which rule 5(c) makes the issuer's (j).
- It holds every proof to (k) and then (l), and where more than one proof fails, a key not listed under `assertionMethod` (`key_not_authorized`) decides before an unusable key (`did_invalid`).
- Only then does it check the signatures, in the order of the set, and the first that does not verify refuses the credential (`invalid_proof`).

Rule 6 refuses a clock both past the end of the window and before its start as `attestation_expired`.
A clock that throws, or gives no time, is `configuration_error`.

Rule 7:

- It takes the entries in the credential's order, leaving out those (a) leaves unread, and holds each to (b) and then to (c) before it reads any list; the first check an entry fails gives the code.
- It then reads the entries one after another, in the credential's order, within what is left of the credential's wait.
  The first entry read with its bit set refuses the credential, `attestation_revoked` or `attestation_suspended` by its purpose, even where an entry before it could not be read.
  When no entry's bit is set, the first entry that could not be read gives the code.
- When the wait is spent before it reads an entry, it reads no later one, and refuses with the code of the first entry it could not read, or `deadline_exceeded` where there is none.
- A checker's refusal of an entry it does not read (`delegation_malformed`) is `attestation_malformed`, and every other code a checker gives, but a set bit, is kept.

So where a credential breaks more than one rule, or more than one check of a rule, `@kya-os/mcp` reports the code of the one the order above reaches first.

### The binding of the responsible party

Where both the accountability check and the revocation check could not decide whether the Card binds its `responsibleParty`, `@kya-os/mcp` reports the first of their codes, the accountability check's then the revocation check's, that is not transient, else the accountability check's, as SPEC-ENTITY-CARD.md §11.1 step 6 chooses a Card's code.

### The code of a requirement not met

Of the candidates for a requirement not met, `@kya-os/mcp` reports the code of the first in the Card's order whose code is transient; else of the first whose credential was read to be about the requirement's party, from one of its issuers, and, where the requirement names a `minLevel`, at that level or above; else of the first candidate.

### Credential fan-out

`@kya-os/mcp` does each thing SPEC-ENTITY-CARD.md §12.12 describes, whatever resolver and status checker the host gives it, each for the credentials it checks: it resolves only trusted issuers, reads a credential's status only once its proof has verified, `verifyCard` asks its attestation verifier once about each attestation however many times the Card carries it, the capability verifier checks a credential once for each capability it is listed for in one call, and each verifier checks each distinct proof of a credential once.
`verifyCard` checks a Card's capability credentials before its attestations, so an issuer trusted for both is resolved once by each verifier, unless the resolver caches, as the built-in `did:web` resolver does.
What remains is one signature check per distinct proof rule 5(a) reads of each distinct credential that a trusted issuer is named on, and one for the first proof whose signature does not verify, and one status read per revocation or suspension entry that credential states, read one after another within the one deadline it gives the check of a credential, which the Card's size bounds: a Card fetched through SafeFetch is at most its response-size cap, 1 MiB.

It passes at most 16 distinct attestation credentials of one kind on one Card (`MAX_ATTESTATIONS_CHECKED_PER_KIND`) to the checks of rules 5 to 7, the first the Card carries that reach them, and reports each later one of that kind as not checked, with no code.
A copy of a credential passed already does not count again, and neither does a credential refused before rule 5.
An honest Card carries one credential of a kind for each party and issuer a relying party may ask about, so the limit costs only a Card its holder has padded, and no conformance vector carries more than 16 credentials of one kind (CONFORMANCE.md).

On one core of an Apple M4 Max under Node.js 22, `verifyCard` spends about 190 ms of CPU on a 1 MiB Card of 1,139 distinct forged KYC credentials that name a trusted issuer when it checks every one, about 0.16 ms each, most of it the signature checks; about 30 ms under the limit above, most of it reading the credentials; about 50 ms on a Card of as many copies of one; and about 0.1 ms on a Card that carries none.

## SPEC-ENTITY-CARD.md §5.5 did:webvh resolution

Annotates [SPEC-ENTITY-CARD.md §5.5](./SPEC-ENTITY-CARD.md#55-didwebvh-resolution).

Where `resolveCard` reads a Card, `@kya-os/mcp` reads a did:webvh log through SafeFetch; where a DID resolver reads the log, through the private-network rule and the bounded reader every `did:web` read goes through ([SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits)).
Its bounds on the work a log can ask of it are in [SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits); they are defaults, and an operator can lower them, as `maxLogEntries` and `maxSignatureChecks`, where the logs it expects are short.
It allows a `versionTime` up to five minutes ahead of its clock.
It checks a witness's proofs from the latest version of the log down, keeps the first that verifies, and counts every proof it checks against the signatures a resolution may check.

It keeps the record of the versions seen in memory, one for each process, which every resolver, provider, delegation gate and `resolveCard` call of the process shares unless it is given another; an operator gives one backed by storage the processes share.
It asks the record within the resolution's deadline, and refuses the DID as unavailable when the record gives no answer by then.
That record keeps three kinds of DID apart, so that no kind pushes another out: the roots the operator pins, which it never forgets; up to 65,536 DIDs it has seen deactivated, forgetting the least recently held of them first; and up to 16,384 other DIDs, forgetting first the DIDs it has seen at version 1 alone, whose logs cannot be cut back, then the least recently held.
The operator can set other bounds.
So to have a deactivated DID resolve again from its log before the deactivation, an attacker must have the Verifier see more than 65,536 deactivated DIDs, deactivating each of its own (SPEC-ENTITY-CARD.md §12.8).

The record an operator gives over storage of its own, as `createWebvhVersionStore` makes one, has no such bounds.
It grows by one entry for each DID whose log passes the method's checks, whoever presented the DID and whatever the Verifier then decides of it, and it never shrinks, since a DID it forgot could be rolled back.
An entry is a DID and its last version's number, `versionId` and deactivation: about 130 bytes of data for a DID of 75 characters, and about 300 bytes kept in a Postgres table or a Redis hash, so a million DIDs take about 300 MB.
A DID costs its controller nothing to make, and the limits of [SPEC.md §4.4.2 Resource limits](#specmd-442-resource-limits) bound the work of one resolution, not how many DIDs are resolved over time.
So an operator who gives such a record watches how many DIDs it holds, and bounds who can have the Verifier resolve a DID, by authenticating or rate-limiting a caller before the Verifier resolves the DIDs it names.
`examples/webvh-version-store` has such records over Postgres, Redis and Durable Objects, and what an entry weighs in the first two.

A resolver remembers a refusal of a log for a short while, so the same log is not read and checked again at once, and never a failed read, a missed deadline or a record that failed, which may pass at once.

## SPEC-ENTITY-CARD.md §6.6 SafeFetch

Annotates [SPEC-ENTITY-CARD.md §6.6](./SPEC-ENTITY-CARD.md#66-safefetch-ssrf-hardening-mandatory).

SafeFetch of `@kya-os/mcp` (`src/utils/safe-fetch.ts`) defaults to a 1 MiB cap, a 5 s timeout, and at most 3 same-origin redirects.

## SPEC-ENTITY-CARD.md §8 Per-request proof

Annotates [SPEC-ENTITY-CARD.md §8.3](./SPEC-ENTITY-CARD.md#83-request-binding-requesthash-rfc-8785--rfc-9421), [§8.4](./SPEC-ENTITY-CARD.md#84-detached-jws-carrier-canonical) and [§8.9](./SPEC-ENTITY-CARD.md#89-the-servers-response-proof).

For the 1.x line, `@kya-os/mcp` signs the legacy form `{ method, params: {} }` for a call it is given with `params` that hold no member but `_meta`, as it did up to 1.26.0, so that Verifiers of 1.26.0 and earlier, which recompute that form for the call as it travels, keep accepting its proofs.
`buildCardProof` makes the delegation statement from the request it is given, with no further input.

`createResponseProofSigner` (`@kya-os/mcp/card`) signs the server's response proofs, beside `requireProof`, which checks the request proof on the way in.
A pass of `requireProof` carries the request proof it verified, and a response proof for an allowed call takes that pass, as `verified`, and no request proof read from the call; a refusal takes the request proof the call carried, as `requestProof`.

## SPEC-ENTITY-CARD.md §9 Conformance ladder

Annotates [SPEC-ENTITY-CARD.md §9.2](./SPEC-ENTITY-CARD.md#92-l2---did--vc-offline-verifiable), [§9.4](./SPEC-ENTITY-CARD.md#94-derivation-algorithm) and [§9.5](./SPEC-ENTITY-CARD.md#95-trusted-issuers).

`createCapabilityVerifier` checks each capability credential as SPEC-ENTITY-CARD.md §9.2 reads it.
`deriveConformanceLevel` takes `revocationFresh` as an optional third argument, so calls written with two arguments still compile.
The default trusted-issuer allowlist of `@kya-os/mcp` is `["did:web:example.com"]` (`DEFAULT_TRUSTED_ISSUERS`), which a caller overrides.

## SPEC-ENTITY-CARD.md §10 Delegation and accountability

Annotates [SPEC-ENTITY-CARD.md §10.3](./SPEC-ENTITY-CARD.md#103-revocation), [§10.5](./SPEC-ENTITY-CARD.md#105-carrying-the-chain-with-the-request) and [§11.4](./SPEC-ENTITY-CARD.md#114-request-delegation-verification-verifyrequestdelegation-exact-order).

The status-list checker, `createRevocationChecker`, holds both bounds of a list's window with 120 seconds unless its `maxClockSkewMs` option sets another, and reads the window of each delegation hop by the same rule (SPEC.md §6.10).
`verifyCard` reports a Card that declares `revocation`, where no checker is given, revoked and not fresh with the code `configuration_error`, as it reports an accountability that no verifier checks.
`@kya-os/mcp` gives the whole check of a carried chain 30 seconds, unless the host sets another as `totalTimeoutMs`, and takes a bound on its length as `maxChainLength`, unset by default.
It takes a proof that names no credential under `requestBinding: 'prefer'`, its default through 1.x, with one warning, and refuses it under `'require'`.

## SPEC-ENTITY-CARD.md §11.1 Card verification

Annotates [SPEC-ENTITY-CARD.md §11.1](./SPEC-ENTITY-CARD.md#111-card-verification-verifycard), step 6.

`verifyCard` gives a Card that is not `ok` the code of the first refusal that is not transient, else of the first, in the order step 3, step 4, then each requirement not met whose `required` is not `false`, in the relying party's order.
The `card-code-` vectors of the reference suite hold it to that order.

## SPEC-ENTITY-CARD.md §14.3 JSON-LD contexts

Annotates [SPEC-ENTITY-CARD.md §14.3](./SPEC-ENTITY-CARD.md#143-json-ld-contexts).

`@kya-os/mcp` exports the attestation context document as `ATTESTATION_CONTEXT_DOCUMENT` and the capability context document as `CAPABILITY_CONTEXT_DOCUMENT`, so a host that processes JSON-LD can load them without a fetch.

## SPEC-MCP-EXTENSION.md §5.1 Numeric code policy

Annotates [SPEC-MCP-EXTENSION.md §5.1](./SPEC-MCP-EXTENSION.md#51-numeric-code-policy).

`@kya-os/mcp` allocates `-31000` as the extension's default domain code, outside the JSON-RPC reserved range.

## SPEC-AUDIT-READ.md §5 Reference implementation

Annotates [SPEC-AUDIT-READ.md §5](./SPEC-AUDIT-READ.md#5-reference-implementation).

`@kya-os/mcp/audit` provides:

- `AuditReadService` and `LocalAuditReadService` - the operation contract over an `AuditJournalProvider` and optional checkpoint access.
- `read-contract` - the schema-tagged request/response types, Zod validators, parsers, and domain-to-envelope serializers.
- `createInMemoryReferenceRecorder` - a self-contained recorder that produces genuine signed entries and serves this contract, for conformance tests and local development.

## SPEC-WORKLOAD.md §3 Proving the workload

Annotates [SPEC-WORKLOAD.md §3](./SPEC-WORKLOAD.md#3-proving-the-workload).

`@kya-os/mcp/spiffe` verifies an X.509-SVID with `verifyX509Svid` and a JWT-SVID with `verifyJwtSvid`.
`@kya-os/mcp/wimse` verifies a WIT with its WPT, and every form under one rule with `createWorkloadIdentityVerifier`.
Trust bundles come from a `TrustBundleSource`: `workloadApiBundles`, over the SPIFFE Workload API, or `bundleDocumentSource`, over one trust domain's bundle document.
`WORKLOAD_CREDENTIAL_FORMS` lists the form names.
A `WorkloadIdentity` states its SPIFFE ID, when its credential ends, its form, its confirmation, the `tth` its WPT bound, and the SHA-256 digest of the compact JWT-SVID or WIT, or of the leaf certificate's DER, which a record keeps in place of a bearer token.

### Limits and defaults

| What | Default | Bound |
|------|---------|-------|
| Clock tolerance on every form (`clockToleranceSec`) | 5 seconds | 300 seconds (`MAX_CLOCK_TOLERANCE_SEC`) |
| JWT-SVID lifetime, from its `iat`, or from now where it states none, to its `exp` (`maxJwtSvidLifetimeSec`) | 3,600 seconds | 86,400 seconds |
| WIT lifetime, from its `nbf`, or from now where it states none, to its `exp` (`workloadProofs.maxWitLifetimeSec`) | 86,400 seconds | 604,800 seconds |
| WPT lifetime, from now to its `exp` (`workloadProofs.maxProofLifetimeSec`) | 300 seconds | 3,600 seconds |
| Wait for the bundle source and, for a WIT, the replay record after it, one allowance for both (`dependencyTimeoutMs`) | 5,000 milliseconds | |
| Length of a JWT-SVID or a WIT | | 16,384 characters |
| Length of a WPT | | 8,192 characters |
| Length of a WPT's `jti` | | 256 characters |
| Other tokens a WPT's request names | | 16 (`MAX_OTHER_TOKENS`) |
| Certificates of an X.509-SVID's chain | | 8 (`MAX_X509_CHAIN_LENGTH`), each of 16 KiB or less |
| Entries of a bundle read | | 256 (`MAX_BUNDLE_ENTRIES`) |
| Authorities tried for a JWT-SVID that names no `kid` | | the first 8 (`MAX_CANDIDATE_KEYS`) |

### Algorithms

`JWT_SVID_ALGORITHMS`, which `WIT_ALGORITHMS` equals, holds RS256, RS384, RS512, ES256, ES384, ES512, PS256, PS384 and PS512.
JWT-SVID §2.1 and WIT-SVID §2.3 also list ML-DSA-44, ML-DSA-65 and ML-DSA-87, which no runtime the package runs on verifies yet, so a token signed with one is refused as `algorithm` (`invalid_proof`).

### What each verifier refuses beyond the cited specifications

- A JWT-SVID, WIT or WPT whose header or claims name a member twice, or name `__proto__`, or whose `crit` names a header the verifier does not know, is refused as `malformed` (`workload_malformed`).
- A JWT-SVID that states a `typ` other than `JWT` or `JOSE` is refused as `malformed`, as JWT-SVID §2.3 reads.
- `verifyX509Svid` applies name constraints to URI names alone, and refuses a path through a name constraint of any other type as `chain` (`workload_chain_invalid`).
- A path through a CA, the trust anchor included, that states extended key usages without `id-kp-clientAuth` or `anyExtendedKeyUsage`, through a signing certificate whose SPIFFE ID has a path, or through an intermediate whose SPIFFE ID names another trust domain than the leaf's, reaches no trust anchor, and is refused as `trust-domain` (`key_not_authorized`).
- No CRL or OCSP response is read.
- A chain handed over as bytes is read only where `trustCallerSuppliedChain` is `true`, and is otherwise refused as `unauthenticated` (`configuration_error`).
- A resumed TLS session is refused as `resumed` (`configuration_error`), whatever the bundle holds, and the operator's log names the setting that ends it.
- The verdict of an X.509 path search is kept, up to 1,024 of them, by a digest of the chain, the trust anchors and the clock skew allowed, and given again only while the clock stands as it did against every certificate's window.

### Order of the checks

Each verifier reports the code of the first check that refuses: the token's or the chain's form first, then the authorities of its trust domain, then the clock, then the signature and the claims.
A WIT and its WPT are checked in the order WIMSE-WPT §2 gives: the WIT whole, then the WPT's form, its `alg`, its signature and its window, its lifetime, its audience, its `wth`, `tth`, `oth` and `htm`, and last whether its `jti` was accepted before.
The `jti` is recorded only then, through `WorkloadProofReplayStore.consume(jti, ttlSeconds, sender)`, with the sending workload's SPIFFE ID as `sender`, and held from now to the WPT's `exp` and twice the clock tolerance.
Once the record answers, the clock is read again, and a WIT or WPT that expired while the record was asked is refused as `expired` (`workload_expired`), its `jti` used up.

`workloadProofs.targets` are `https` origins with no path, query or fragment, to which the request's path is added as the request wrote it; `workloadProofs.aliases` are `https` URIs with no query, fragment or user, matched whole.

## SPEC-WORKLOAD.md §5 and §6 Deployment credentials

Annotates [SPEC-WORKLOAD.md §5](./SPEC-WORKLOAD.md#5-issuance-and-whose-word-is-believed) and [§6](./SPEC-WORKLOAD.md#6-verification).

`@kya-os/mcp/spiffe` issues a deployment credential with `issueAgentDeployment` and verifies one with `verifyAgentDeployment`, and exports its schema as `AgentDeploymentCredentialSchema`, its type as `AGENT_DEPLOYMENT_TYPE` and its context as `WORKLOAD_CONTEXT`.

### Issuing

`issueAgentDeployment` names the credential by a fresh `urn:uuid` unless given an `id`, starts it now unless given a `validFrom`, and dates its proof's `created` now, writing each date to the millisecond in UTC.
It writes `proof.@context`, and leaves `credentialStatus` and `registration` out when it is given no entries for them.
Before it signs anything it refuses input that would put a member in the credential that no verifier reads, such as one a status entry does not have, input with no canonical JSON form or naming a member `__proto__`, and a `validUntil` before the `validFrom`.
It reads the signed credential as its verifier will before it hands it back, and refuses one over the limits below, such as one whose `signer.kid` is long enough to take it over.

### Options

`accepted` and `deploymentIssuers` are `DeploymentTrust` lookups: given a trust domain, each answers at once with a list of DIDs, or with `undefined` or `null` for none.
A verifier compares each entry of the list with the issuer as a string, and reads the whole list.
A lookup that throws or answers anything else, a promise included, has failed, and the credential is refused as `unavailable` (`runtime_error`); an async or generator function is refused with a `TypeError` when the options are read.
`expect` names an `agent`, a `workload` and a `responsibleParty`, each optional.
The DID resolver is waited for `keyWaitMs`, 5,000 milliseconds unless set (`DEFAULT_DEPLOYMENT_KEY_WAIT_MS`).
`clockToleranceSec` is 5 seconds unless set, and at most 300.

### Limits

A credential weighs at most 65,536 (`MAX_DOCUMENT_WEIGHT`): the characters of its member names and its text, and one for each other value.
It nests at most 32 levels deep (`MAX_DOCUMENT_DEPTH`), and each list of status entries holds at most 8 (`MAX_STATUS_ENTRIES`), as the schema says.
A credential past them, one holding an integer above 2^53 - 1 or text that is not well-formed Unicode, and one naming a member `__proto__` at any depth, is refused as `malformed` (`deployment_malformed`).

### Order of the checks

`verifyAgentDeployment` reports the first check that refuses, in this order:

1. The credential is read once, within its limits, and held to its schema: `malformed` (`deployment_malformed`).
2. Whose word it is.
   Where `deploymentIssuers` is given and the `responsibleParty` expected is not the issuer, the issuer is looked for in `deploymentIssuers` alone.
   Otherwise it is looked for in `accepted`, and also in `deploymentIssuers` where that is given and no `responsibleParty` is expected, either one believing it being enough.
   An issuer not believed is refused as `deployment-issuer` where `deploymentIssuers` is given and no `responsibleParty`, or another than the issuer, is expected, and as `responsible-party` otherwise, both `untrusted_issuer`.
   A lookup that failed, where no other believed the issuer, decides nothing yet: it is reported at step 7.
3. What the proof is, which needs no DID document: one `eddsa-jcs-2022` proof whose `proofValue` is base58btc of 64 bytes, and whose `@context`, where it states one, the credential's opens with (`invalid_proof`), made for `assertionMethod` by a `verificationMethod` of the issuer's DID (`key_not_authorized`), each as `signature`.
4. The window, where the clock gives a time: `expired` (`deployment_expired`) or `not-yet-valid` (`deployment_not_yet_valid`).
5. The agent expected, then the workload expected: `agent` or `workload` (`deployment_mismatch`).
6. Where the issuer is not the `responsibleParty` expected: with no `deploymentIssuers`, `responsible-party` (`untrusted_issuer`); otherwise whether `accepted` accepts that party, else `responsible-party` (`untrusted_issuer`).
   `accepted` is read for that party only here, so a credential refused above never has it read.
7. A lookup of step 2 or step 6 that failed: `unavailable` (`runtime_error`).
8. The issuer's DID is resolved, and the proof checked against the key it lists: `signature` (`invalid_proof`, `key_not_authorized` or `did_invalid`), or `unavailable` (`host_refused`).
9. A clock that gave no time: `clock` (`runtime_error`).
10. A proof that could not be checked: `unavailable` (`did_unavailable`, `deadline_exceeded` or `runtime_error`).

So no issuer's DID is resolved unless the relying party believes the issuer and the credential breaks no rule that can be checked without the issuer's DID document, and a transient code is reported only where no check found a rule broken whose code is not transient.
A credential whose issuer's DID document cannot be read is refused as `did_unavailable` only when its window, its subject and whose word it is all hold, and one whose window or subject the verifier refuses has nothing fetched for it.

### The proof

The proof is checked as SPEC.md §6.10 checks a delegation's, but not in the 1.x legacy shape: a proof that states no `proof.@context` is checked with none, as the cryptosuite reads it.
It is checked by the Entity Card's `checkEddsaJcs2022Proof`, with the key read as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads it.
A proof that is not one `eddsa-jcs-2022` proof, a `proofValue` that is not base58btc of 64 bytes, and a signature that does not verify are `signature` (`invalid_proof`).
A proof made for another purpose than `assertionMethod`, a `verificationMethod` whose DID is not the issuer, and a key the issuer's DID document does not list under `assertionMethod` are `signature` (`key_not_authorized`).
A document that is not the DID's, as SPEC-ENTITY-CARD.md Appendix D.6 reads one, a `did:key` that does not decode, and a key that is no usable Ed25519 key, or one of small order, are `signature` (`did_invalid`).
`proof.created` is held to its form alone, and `proof.previousProof` is not read.
`proof.expires`, where the credential states it, is held to the form of a date and ends the window (below).

A resolver that throws, or does not answer within `keyWaitMs`, has the credential refused as `unavailable`: `did_unavailable`, or `deadline_exceeded` where the wait ran out.
A resolver that finds no document has it refused as `unavailable` with the code of the cause it reports through `lastFailure`, as the library's own resolvers do: a host that could not be reached or answered no document is `did_unavailable`, a host its own rules refused is `host_refused`, and a read that ran out of time is `deadline_exceeded`.
One that reports no cause is `did_unavailable`, since the verifier cannot tell a DID that has no document from one whose document could not be read just now.

### The window and the result

`validFrom`, `validUntil` and `proof.expires` are read to the millisecond, by the rounding an Entity Card attestation's window is read with: a finer fraction of a start rounded up, and of an end rounded down.
Each bound is inclusive, and the window ends at the earlier of `validUntil` and `proof.expires`, which is the result's `validUntil`.

A verified deployment is a `VerifiedAgentDeployment`: its `id`, `issuer`, `agent`, `workload` (the SPIFFE ID with its trust domain and path), `validUntil` in epoch milliseconds, `responsibleParty`, `status`, `registration`, and `digest`, `sha256:` and the lowercase hexadecimal SHA-256 of the credential's RFC 8785 form as received, its proof included.

### Status

`verifyAgentDeployment` reads no status list.
`createRevocationChecker` of `@kya-os/mcp/card` reads a deployment's entries, one checker for each `statusPurpose`, with the deployment's issuer as the credential's issuer.
It answers `revoked: true`, with `delegation_revoked`, for a set bit of either purpose, and fails closed with `status_unavailable` for a list it could not read, `status_signer_untrusted` for one that may not answer for the credential, and `delegation_malformed` for an entry no list could answer.
[src/integrations/spiffe/README.md](./src/integrations/spiffe/README.md) shows a deployment's entries read with it.

## SPEC-WORKLOAD.md §7 Carrying the credential

Annotates [SPEC-WORKLOAD.md §7](./SPEC-WORKLOAD.md#7-carrying-the-credential).

`KYA_OS_DEPLOYMENT_META_KEY` is `org.kya-os/deployment`.
No function of the library reads it from a request: the host reads it and hands the credential to `verifyAgentDeployment`.

`resolveAgentDeployments` asks an `AgentDeploymentDirectory` about one side, an agent or a workload, with the agent's `responsibleParty` where the caller names it, and returns the deployments that verify, each held to the side asked about.
A directory that fails, or does not answer within its wait, has answered nothing.

| What | Default | Bound |
|------|---------|-------|
| Wait for the directory (`directoryWaitMs`) | 5,000 milliseconds (`DEFAULT_DIRECTORY_WAIT_MS`) | |
| Answers checked for one question | | the first 64 (`MAX_DIRECTORY_ANSWERS`) |
| Waits of `keyWaitMs` the issuers of one question share | | 8 (`MAX_DIRECTORY_ISSUER_WAITS`) |

Answers are verified one at a time, in the directory's order, and each issuer's DID is resolved at most once for a question.
An answer that does not verify is dropped, and a credential answered twice, by its digest, is one deployment.
The host supplies the directory; one that answers over HTTP is to follow no redirect, as the package's own requests do not.

## SPEC-WORKLOAD.md §8 The enforcement point

Annotates [SPEC-WORKLOAD.md §8](./SPEC-WORKLOAD.md#8-the-enforcement-point).

No one function of `@kya-os/mcp` is an enforcement point.
A host makes one from `createWorkloadIdentityVerifier`, the request proof verifier of the Entity Card profile (`verifyCardProof` or `requireProof`), `verifyRequestDelegation`, `verifyAgentDeployment`, with `expect` naming the agent and the workload those verified and, as its `responsibleParty`, the chain's root issuer, and `createRevocationChecker`.
