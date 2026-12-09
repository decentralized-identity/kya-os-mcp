# KYA-OS reference implementation notes

Status: non-normative.
Applies to: `@kya-os/mcp`, the TypeScript reference implementation of the KYA-OS MCP binding, from the release after 1.27.0.

This document describes how `@kya-os/mcp` behaves where the specifications leave a choice to the implementation: the order it runs its checks in, which code it reports when one input breaks more than one rule, the limits and defaults it applies, and the options it offers.
It changes with the package, not with the specifications.

The specifications are normative and always take precedence: [SPEC.md](./SPEC.md), [SPEC-ENTITY-CARD.md](./SPEC-ENTITY-CARD.md), [SPEC-MCP-EXTENSION.md](./SPEC-MCP-EXTENSION.md) and [SPEC-AUDIT-READ.md](./SPEC-AUDIT-READ.md).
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
| did:webvh logs the process checks at once | 8, all its verifiers together, each from the read of its log to the end of its checks, holding none while a file is read; 256 more resolutions wait for one to end, each within its own deadline, and a resolution beyond them, or whose deadline passes while it waits, is refused as unavailable before it checks a signature, which is never remembered |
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
