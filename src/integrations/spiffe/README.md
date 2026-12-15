# SPIFFE workload identity

> Integration reference for `@kya-os/mcp/spiffe` and its Workload API client, `@kya-os/mcp/spiffe/workload-api`. See [Integrations](../../../README.md#integrations) in the main README.

`@kya-os/mcp/spiffe` reads which workload is calling, as SPIFFE says it, and joins that to the agent KYA-OS knows.
Its module documentation lists each part.
This page is the reference for how the library reads the SPIFFE Workload API, which it does with a client of its own, for the X.509-SVID chains `verifyX509Svid` takes, and for what a verified agent deployment does and does not tell a relying party.

## The Workload API client

`connectWorkloadApi` speaks the [SPIFFE Workload API](https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Workload_API.md) over Node's own `node:http2`, with no gRPC package.
It fills every call of the library's `WorkloadApiClient` seam, so its connection is what `workloadApiBundles` reads trust bundles through.

```typescript
import { verifyJwtSvid, workloadApiBundles } from '@kya-os/mcp/spiffe';
import { connectWorkloadApi } from '@kya-os/mcp/spiffe/workload-api';

// At SPIFFE_ENDPOINT_SOCKET, as the SPIRE agent's workloads are given it.
const workloadApi = connectWorkloadApi();

// The workload asks for its own JWT-SVID, by its SPIFFE ID, for the service it calls.
const { svids } = await workloadApi.fetchJwtSvid({
  audience: ['https://records.example'],
  spiffeId: 'spiffe://prod.example/ns/agents/sa/planner',
});

// A JWT-SVID is verified against the trust bundles the agent serves.
const result = await verifyJwtSvid(svids[0]?.svid, {
  bundles: workloadApiBundles(workloadApi),
  audience: 'https://records.example',
});

// A process that asks once and is then done lets go of the connection.
workloadApi.close();
```

An adopter who never imports `@kya-os/mcp/spiffe/workload-api` loads none of it, and the package installs nothing for it.
`examples/spiffe/spire/check.sh` reads a real SPIRE agent with it, through every RPC it fills, as a workload that installed the packed library and no gRPC package.

### Where it connects

`connectWorkloadApi({ address })` connects to `address`, or to `SPIFFE_ENDPOINT_SOCKET` where none is given, as the Workload API writes it: `unix:///path`, `unix:/path` or `tcp://ip:port`.
A TCP address is an IP address, as the Workload API asks; a host name is refused.
No address, or one of another shape, is a `TypeError` that says what to pass.

Nothing is opened until the first call.
Then one HTTP/2 connection serves every call.

### The calls

| Method | RPC | What it answers |
| --- | --- | --- |
| `fetchX509Svid()` | `FetchX509SVID`, a held stream | The stream's latest message: the process's X.509-SVIDs, their keys and their bundles. |
| `fetchX509Bundles()` | `FetchX509Bundles`, a held stream | The stream's latest message: the CA certificates of each trust domain. |
| `fetchJwtBundles()` | `FetchJWTBundles`, a held stream | The stream's latest message: the JWT authorities of each trust domain. |
| `fetchWitBundles()` | `FetchWITBundles`, a held stream | The stream's latest message: the WIT authorities of each trust domain. |
| `fetchWitSvid({ spiffeId? })` | `FetchWITSVID`, a held stream | The WIT-SVID of `spiffeId`, or every WIT-SVID where none is named. |
| `fetchJwtSvid({ audience, spiffeId? })` | `FetchJWTSVID`, unary | A JWT-SVID for `audience`, minted for this call. |

Each streaming RPC is opened at its first call and held open for as long as the connection lives, as the Workload API asks of its clients (§4.2).
A call on a held stream answers the stream's latest message, or the next one where none has come.
A stream that ends drops its message, so no call is answered from a stream that has stopped, and it is opened again.

`fetchJwtSvid` sends the request as it is written.
Named, it asks for that SPIFFE ID's JWT-SVID.
With no `spiffeId`, the agent mints one for every identity the process has, each a bearer token that anyone who holds it can present: name the workload.

`fetchWitSvid` asks for every WIT-SVID on one stream, with no name, and answers each call with what it named alone.
Of a WIT-SVID no call named, the client reads the SPIFFE ID and nothing else, and zeroes its token and key in the buffers they came in.
So a process whose uid has two entries is answered right when the one it asked for is synced late, and an entry for the wrong workload is still named.

`ValidateJWTSVID` is not there, since the library verifies a JWT-SVID itself, with `verifyJwtSvid`.

### How a call waits

Every call has one deadline: `connectWorkloadApi({ answerWithinMs })`, in milliseconds, or 10 seconds where the connection names none (`DEFAULT_ANSWER_WITHIN_MS`).
A held stream's call and the unary call alike wait through:

- an agent that cannot be reached, or that answers `UNAVAILABLE`;
- `PERMISSION_DENIED`, as SPIRE refuses a process it has issued no identity to, or none yet;
- an answer without what the call asked for.

SPIRE refuses an entry not yet synced exactly as it refuses one that is missing, so a call that failed at the first refusal would leave every caller to write a retry of its own at its start.
At its deadline a call fails, saying what it last saw.
Any other status of the agent fails a call at once, and so does a message the client does not read.
A call the agent answers `UNIMPLEMENTED` fails at once, as SPIRE answers a WIT where it serves none, and a held stream so answered is not opened again: each call on it after fails at once too.

What does not get through is tried again at the connection's one backoff: from 250 ms, each wait twice the one before, up to 8 seconds.
Its streams and its calls share it, and anything that gets through sets it back to its first step and wakes every call waiting on it at once.
A `fetchJwtSvid` the agent refuses, or answers without the JWT-SVID it asked for, is about the identity it names, so it waits on a backoff of its own instead, of the same steps.
No other call's answer wakes it or sets it back, and its tries move nothing of the connection's.
A unary call is sent at once, while the connection is down too, and a call that waits makes a last try 250 ms before its deadline.

A verifier given `workloadApiBundles(connection)` waits for it no longer than its own `dependencyTimeoutMs`, 5 seconds by default, and then refuses as `unavailable`, with the code `deadline_exceeded`.
A bundle source that fails, rather than runs late, is refused as `unavailable` with `bundle_unavailable`; both codes are transient, and say nothing against the credential.
With the defaults the two deadlines do not meet: a verifier refuses as `unavailable` at 5 seconds (`DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS`), while the call it waits on goes on to 10 seconds (`DEFAULT_ANSWER_WITHIN_MS`).
So at a start the refusal carries none of the client's words, and why the call waits is in the operator's log, in the connection's `[workload-api]` line, said within one second.
An adopter who wants the client's own words in the failure sets `answerWithinMs` under `dependencyTimeoutMs`.

### What the operator reads

While calls wait, the connection says what holds them up in one line, through the library's logger at warn, tagged `[workload-api]`.
It says the line again each time what it sees changes, never while it stays the same, and once when the agent answers again:

```text
[workload-api] the Workload API at unix:///run/spire/sockets/agent.sock holds up fetchX509Svid and fetchJwtBundles: the agent cannot be reached (connect ENOENT /run/spire/sockets/agent.sock)
[workload-api] the Workload API at unix:///run/spire/sockets/agent.sock holds up fetchJwtSvid of spiffe://prod.example/ns/agents/sa/planner for https://records.example: no JWT-SVID of spiffe://prod.example/ns/agents/sa/planner is issued to this process (PERMISSION_DENIED, "no identity issued"), which holds the identity of spiffe://prod.example/ns/agents/sa/runbook
[workload-api] the Workload API at unix:///run/spire/sockets/agent.sock answers again
```

The words say what is known and no more: the agent cannot be reached; no identity is issued yet; only the identities of others, naming them; or, for a JWT-SVID asked for by name, that none of that name is issued, with the identities a held stream already shows.
So a start with a wrong entry says the truth in milliseconds, and its calls fail at their deadline with the same words.
A call that has seen nothing at all, no answer and no refusal, is named after one second as one "the agent has not answered", whether the agent took the call and said nothing or the connection never opened.
So is a call whose try reached the agent and then saw nothing for one second, whatever the call saw before: an agent that comes up and holds a call is not left named as one that cannot be reached.
A stream the agent resets is said to be cut off, and no more, since Node's releases differ in what they say of a reset.
Anything the agent or the system says is cleaned before it is in a line or an error, a line break or a bidirectional control written as U+FFFD, and cut at 255 characters.

### How a call fails

A call fails with a `WorkloadApiError`, whose `code` is gRPC's status for what it last saw, and whose message names the address, what it saw, and the call:

| `code` | Where |
| --- | --- |
| 14, `UNAVAILABLE` | The agent could not be reached, did not answer, answered `UNAVAILABLE` or an HTTP status other than 200, ended the stream, or cut the call off. |
| 7, `PERMISSION_DENIED` | The agent issued no identity, or none of the SPIFFE ID asked for. |
| 5, `NOT_FOUND` | The agent answered without what was asked for. |
| 1, `CANCELLED` | The connection was closed. |
| 12, `UNIMPLEMENTED` | The agent does not serve the RPC. |
| 13, `INTERNAL` | The agent answered with a message the client does not read: compressed, over 4 MiB, or not what `workloadapi.proto` says. |
| Any other | The agent failed the call with that status. |

A request the client cannot send, such as an audience that is not a list of strings, is a `TypeError` that says what to pass, and nothing is asked.

### Its lifetime

A held stream keeps the process running until `close()`, as any open socket does.
So a script that asks once and is then done calls `close()`.
A connection whose agent is down holds nothing once its calls have failed.
`close()` fails each waiting call, and each call made after it, with `CANCELLED`.

### What it leaves out

- TLS, which the Workload API is not served over.
- Named pipes. On Windows, Node connects to no Unix socket by its path, so there the client reaches an agent at a `tcp://` address alone.
- Compressed messages, and messages over 4 MiB, the most gRPC reads by default: either fails the call with `INTERNAL`.
- `ValidateJWTSVID`, as above.
- Runtimes with no `node:http2`: there, an adopter fills `WorkloadApiClient` with a gRPC client of their platform, as before.

## X.509-SVID paths

`verifyX509Svid` takes a peer chain of at most 8 certificates (`MAX_X509_CHAIN_LENGTH`), and refuses every path from its leaf to a CA in the bundle of the leaf's trust domain that breaks one of these rules:

- Signatures are ECDSA with SHA-256, SHA-384 or SHA-512 by a P-256, P-384 or P-521 key; RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512 by an RSA key of 2,048 to 8,192 bits whose public exponent is odd and from 3 to 65537; or Ed25519, by a key not of small order.
  RSASSA-PSS, anything with SHA-1, and every other algorithm, curve or key size are refused, and the leaf's own key is held to the same list.
- The only extensions a certificate on the path may mark critical are basic constraints, key usage, extended key usage, subject alternative name, name constraints, and the subject and authority key identifiers.
  Any other critical extension refuses the path, since nothing else is applied: no certificate policy is processed.
- Name constraints are applied to URI names alone, by host: a host matches exactly, and a domain written with a leading `.` matches its subdomains.
  A CA that constrains any other type of name, or gives a subtree a minimum or a maximum, refuses every path through it.
- Every CA's `pathLenConstraint` is applied, the trust anchor's included, and a self-issued intermediate is not counted.
- An intermediate is a CA with `keyCertSign`, and a bundle entry is a CA with `keyCertSign` or with no key usage at all.
- A CA that states extended key usages states client authentication or `anyExtendedKeyUsage` among them, and so does a bundle entry.
  A CA limited to another usage, such as email protection or server authentication alone, issues no X.509-SVID: the path through it is refused as `trust-domain`.
  A CA that states none is not limited.
  X509-SVID §4.4 lets a signing certificate state the extension and notes that X.509 libraries differ on whether it limits what is issued below; this verifier applies the limit, as OpenSSL does and go-spiffe does not.
- A CA that carries a SPIFFE ID marks its key usage critical, and each SPIFFE ID it carries has no path and, on an intermediate, names the leaf's trust domain.
- An issuer is found by comparing the DER bytes of its subject with the issuer the certificate below states, not by RFC 5280's name comparison.
- No CRL or OCSP is read.

### How the path rules are tested

The rules above are held to two references the library shares no code with.

[x509-limbo](https://github.com/C2SP/x509-limbo) is C2SP's suite of certificate chains, each with the verdict a path validator should give it.
`npm run test:x509-limbo` fetches the suite at the commit and SHA-256 that `__tests__/x509-limbo.pin.json` names and reads all 9,807 cases with the verifier's parser, its key rules and its path search.
The suite's leaves are web server certificates with no SPIFFE ID, so the rules for an X.509-SVID leaf are not asked of them.
The run fails on a case where the verifier and the suite disagree and `__tests__/helpers/x509-limbo-scope.ts` gives no reason, and on a reason there that no longer explains any case.
Of the 9,807 cases the verifier agrees with the suite on 8,853.
It refuses 806 the suite accepts: 799 pass through a CA that constrains a type of name the verifier does not apply, 3 through a CA whose extended key usages leave out client authentication, 3 are signed with ML-DSA, and 1 is checked 5 ms after its leaf expires.
It accepts 148 the suite refuses: 82 are refused by the suite for the host name or address the leaf should carry, which the verifier does not match, and 66 turn on a rule the list above does not make, such as CRLs, certificate policies, key identifiers and the Web PKI's rules for server certificates.
The scope file gives the reason for each.
Four of the 148 are cases the suite ranks high: each turns on a CRL, one of them a revoked certificate, and the verifier reads no CRL.
It refuses every case the suite ranks critical, and every case the suite marks as a denial of service.
CI runs the suite as a job of its own.

`__tests__/x509-openssl-differential.test.ts` draws chains from a seed, each a chain a trust domain could issue with up to three changes made to it, and gives every one to `verifyX509Svid` and to the OpenSSL that Node is built with, through a TLS handshake in the test's process.
It fails on a chain the verifier accepts and OpenSSL refuses, on a chain with a fault that the verifier accepts, and on a valid chain that either refuses.
The verifier differs from OpenSSL in one way the test states: it takes `anyExtendedKeyUsage` on a leaf or a CA as allowing client authentication, as RFC 5280 §4.2.1.12 reads, and OpenSSL asks for `id-kp-clientAuth` itself.
A root rotated under its own name is drawn only with key identifiers: the verifier tries each issuer of a name, and OpenSSL tells two of one name apart by their key identifiers alone.
The test runs with the others, on each operating system and Node version CI builds on.

## Agent deployments

`verifyAgentDeployment` and `resolveAgentDeployments` say that an agent runs as a workload, and whose word that is.
They read no status list, so they do not say whether the deployment still stands.
A refusal carries a reason and a refusal code from SPEC-WORKLOAD.md Appendix A: `deployment_malformed`, `untrusted_issuer`, `deployment_expired`, `deployment_not_yet_valid` and `deployment_mismatch` are the profile's verdicts on the credential, and the proof's codes are those SPEC-ENTITY-CARD.md Appendix D.6 gives a credential's proof.

### Whose word it is

A relying party names the issuers it believes for each trust domain: `accepted`, its Responsible Parties, and `deploymentIssuers`, the parties that run its workloads for them.
Each is believed about any agent, unless the caller names the agent's Responsible Party, the root issuer of its delegation chain, in `expect.responsibleParty` or in the `responsibleParty` of a lookup's query.
Named, a credential is taken only from that party, or from a deployment issuer on that party's behalf, and the result carries the party as `responsibleParty`.
Not named, the result carries no `responsibleParty`: one tenant of a shared trust domain may have said it of another tenant's agent.

### Whether it still stands

A verified deployment carries two sets of W3C Bitstring Status List entries:

- `status` is the deployment's own, which its issuer keeps: suspended, the agent stops on this workload, and revoked, the pairing ends.
- `registration` is the agent's own lifecycle, which its Responsible Party keeps.
  It is read only from a credential that party issued, and only where the caller named the party: otherwise it is empty.

The library's `createRevocationChecker` reads them.
A checker answers for one `statusPurpose`, so each entry goes to the checker of its purpose, and each list is held to the deployment's issuer, which keeps both:

```typescript
import { createRevocationChecker, createSafeFetch, createStatusListProofVerifier } from '@kya-os/mcp/card';
import { resolveAgentDeployments, type VerifiedAgentDeployment } from '@kya-os/mcp/spiffe';

const fetch = createSafeFetch();
const verifyStatusList = createStatusListProofVerifier({ didResolver });
const checkers = {
  revocation: createRevocationChecker({ fetch, verifyStatusList, statusPurpose: 'revocation' }),
  suspension: createRevocationChecker({ fetch, verifyStatusList, statusPurpose: 'suspension' }),
};

// Whether no entry is set: a list that cannot be read, or whose proof does not verify, is not clear either.
async function stands(deployment: VerifiedAgentDeployment): Promise<boolean> {
  const verdicts = await Promise.all(
    [...deployment.status, ...deployment.registration].map((entry) =>
      checkers[entry.statusPurpose](entry, { credentialIssuer: deployment.issuer }),
    ),
  );
  return verdicts.every((verdict) => verdict.revoked === false);
}

// The agent's Responsible Party is named, so its registration entries are read as well.
const deployments = await resolveAgentDeployments(
  { agent: agentDid, responsibleParty: rootIssuerDid },
  directory,
  { didResolver, accepted },
);
const standing: VerifiedAgentDeployment[] = [];
for (const deployment of deployments) if (await stands(deployment)) standing.push(deployment);
```

The checker fails closed: a set bit, or a list it could not read or check, answers `revoked: true`, with the refusal code of why.
