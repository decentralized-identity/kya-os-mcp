/**
 * KYA-OS Conformance Harness — shared types and the implementation-agnostic
 * adapter contract.
 *
 * The harness is independent of the reference implementation: it reads versioned
 * JSON test vectors (`conformance/vectors/*.json`) and runs each one through a
 * {@link ConformanceAdapter}. A third party brings their OWN implementation by
 * implementing this single interface — every primitive a vector exercises maps to
 * one adapter method. The reference adapter
 * ({@link ./reference-adapter.ReferenceConformanceAdapter}) wires these methods to
 * `@kya-os/mcp`'s PUBLIC verify primitives and does not fork their logic.
 *
 * See CONFORMANCE.md § "Running the harness against your implementation".
 */

/**
 * Categories a vector can target. One adapter method per category.
 *
 * The first five exercise the LEGACY session-bound primitives (detached
 * `ProofMeta`, `DelegationCredential` + StatusList2021, the DID resolvers). The
 * Card categories exercise the Entity Card layer — the stateless
 * `org.kya-os/proof.v1` holder-of-key proof (`card-proof`) and the typed,
 * DID-anchored card (`entity-card`) — which is a distinct, orthogonal profile.
 * `negotiation` exercises the MCP extension admission gate
 * (`org.kya-os/decentralized-authority`, SPEC-MCP-EXTENSION.md §3-§5).
 * `did-webvh-resolution` (suite 1.16.0 or later) exercises a did:webvh DID
 * resolved from its log (SPEC-ENTITY-CARD.md §5.5). `agent-deployment` and
 * `workload-identity` (suite 1.18.0 or later) exercise the workload identity
 * profile (SPEC-WORKLOAD.md): an agent deployment credential (§4 to §6), and a
 * workload's proof of its SPIFFE ID (§3).
 */
export type VectorCategory =
  | 'signed-proof'
  | 'delegation-chain'
  | 'status-list'
  | 'did-key-resolution'
  | 'did-web-resolution'
  | 'did-webvh-resolution'
  | 'card-proof'
  | 'entity-card'
  | 'audit-integrity'
  | 'negotiation'
  | 'agent-deployment'
  | 'workload-identity';

/** The outcome a conformant implementation MUST produce for a vector. */
export type ExpectedOutcome = 'pass' | 'fail';

/**
 * Conformance suite tier selector:
 * - `core`: Tier A (KYA-OS Core Conformant) — all 86 baseline checks.
 * - `adversarial`: Tier B (Adversarial Hardening) — parser differentials, boundary/limit vectors,
 *   optional extensions (e.g. `did:webvh`), and exhaustive KYC/KYB attestation permutations.
 * - `all`: Full suite (Tier A + Tier B).
 */
export type VectorTier = 'core' | 'adversarial' | 'all';

/**
 * A single, self-contained conformance vector. `input` is category-specific and
 * carries fully-formed, pre-signed artifacts so the vector is reproducible
 * against ANY implementation without re-signing.
 */
export interface ConformanceVector {
  /** Stable, unique id (e.g. `signed-proof/valid-basic`). */
  id: string;
  /** Which adapter method verifies this vector. */
  category: VectorCategory;
  /** Human-readable description of what the vector exercises. */
  description: string;
  /** Whether a conformant verifier MUST accept (`pass`) or reject (`fail`). */
  expected: ExpectedOutcome;
  /** Why the expected outcome holds (the security property under test). */
  reason: string;
  /** Category-specific input. Validated structurally by the loader. */
  input: unknown;
  /**
   * OPTIONAL, for an `entity-card` vector (suite 1.17.0 or later): what the verifier must report of
   * the Card's attestations, requirements and capability credentials, and the code of a Card it
   * refuses. The runner holds the adapter's `report` to it and never gives it to the adapter, which
   * is given `input` alone. Present, the vector passes only when the adapter's outcome is
   * `expected` and its `report` is given and matches this in every member given, a refused Card's
   * included; an adapter that gives no `report` fails it. Where a credential or the Card breaks more
   * than one rule, a code here may be a list, of which the report may give any one
   * ({@link ExpectedCode}).
   *
   * For an `agent-deployment` or `workload-identity` vector (suite 1.18.0 or later), it is a
   * {@link WorkloadExpectation}, which every such vector states: the code a verifier refuses the
   * credential with, or what it states of one it verified.
   */
  expectedReport?: EntityCardExpectation | WorkloadExpectation;
  /**
   * Never stated in a file under `conformance/vectors/`: what the reference implementation reports
   * of the Card, which the loader's `loadReferenceVectors` reads from `conformance/reference/`, the
   * reference suite, which is not normative. Each code is the one REFERENCE-IMPLEMENTATION.md's
   * verifier gives, and `didResolutions` how many DIDs it resolves. Present, the runner holds the
   * adapter's `report` to it as well as to `expectedReport`. For an `agent-deployment` or
   * `workload-identity` vector it is a {@link WorkloadExpectation}, held to the adapter's result
   * as `expectedReport` is.
   */
  referenceReport?: EntityCardExpectation | WorkloadExpectation;
}

/**
 * A file of the reference suite, under `conformance/reference/`, which is not normative: for
 * vectors of the file under `conformance/vectors/` it names, the report the reference
 * implementation gives of each ({@link ConformanceVector.referenceReport}), and whole vectors that
 * hold only what the reference does where the specification leaves the Verifier a choice.
 */
export interface ReferenceFile {
  /**
   * The suite version of the file it overlays. The file itself changes with the reference
   * implementation, in any release of `@kya-os/mcp`, and `SUITE-MANIFEST.json` does not pin it.
   */
  version: string;
  /** Category of every vector `reports` names and every vector of `vectors`. */
  category: VectorCategory;
  /** The name of the file under `conformance/vectors/` whose vectors `reports` names. */
  overlays: string;
  /** For each vector named, the reference's report of it. */
  reports: { id: string; referenceReport: EntityCardExpectation | WorkloadExpectation }[];
  /** Vectors the normative suite does not hold, each `expectedReport` the reference's report. */
  vectors: ConformanceVector[];
}

/** A versioned file of vectors as stored on disk under `conformance/vectors/`. */
export interface VectorFile {
  /** Vector-format version (semver). Bump on a breaking input-shape change. */
  version: string;
  /** Category every vector in this file targets. */
  category: VectorCategory;
  vectors: ConformanceVector[];
}

/**
 * The result an adapter returns for a single vector. `pass`/`fail` mirrors the
 * vector's `expected`; the runner compares them.
 */
export interface AdapterResult {
  /** `pass` = the implementation ACCEPTED the artifact; `fail` = it REJECTED it. */
  outcome: ExpectedOutcome;
  /** Optional human-readable reason (especially useful on rejection). */
  detail?: string;
  /**
   * For an `entity-card` vector (suite 1.17.0 or later): what the implementation reports of the
   * Card, on either outcome. An `entity-card` vector that states `expectedReport` passes only
   * when this is given and matches it ({@link ConformanceVector.expectedReport}); others ignore it.
   */
  report?: EntityCardReport;
  /**
   * For an `agent-deployment` or `workload-identity` vector (suite 1.18.0 or later), on `fail`: the
   * refusal code the implementation gives (SPEC-WORKLOAD.md Appendix A). Every such vector the
   * adapter refuses is held to it.
   */
  code?: string;
  /** With `code`: whether it is transient, so the implementation could not decide (SPEC-WORKLOAD.md, Conformance). */
  transient?: boolean;
  /** For an `agent-deployment` vector, on `pass`: what the verified deployment states (SPEC-WORKLOAD.md §6.3). */
  deployment?: DeploymentReport;
  /** For a `workload-identity` vector, on `pass`: what the verified identity states (SPEC-WORKLOAD.md §3.6). */
  identity?: WorkloadIdentityReport;
}

// ── Category-specific input shapes ────────────────────────────────────────────
// These are the wire shapes embedded in the JSON vectors. They are intentionally
// minimal and JSON-serializable so any implementation can consume them.

export interface SignedProofInput {
  /** A DetachedProof: `{ jws, meta }`. */
  proof: unknown;
  /** The signer's Ed25519 public key in JWK form (`{ kty, crv, x, kid }`). */
  publicKeyJwk: { kty: string; crv: string; x: string; kid?: string };
  /** Reference epoch-seconds the verifier should treat as "now" (skew anchor). */
  now: number;
  /** Allowed timestamp skew in seconds for this vector. */
  skewSeconds: number;
  /**
   * OPTIONAL content binding (suite ≥ 1.1.0): the request/response the
   * verifier "received", to be re-hashed under the proof's response-proof
   * profile (the `prf` claim; absent ⇒ v1) and compared to the bound
   * `requestHash`/`responseHash`. Absent on pure signature/skew vectors.
   */
  expected?: {
    request: { method: string; params?: unknown };
    response?: { data: unknown };
    /**
     * OPTIONAL delegation chain (suite 1.5.0 or later): the chain the verifier holds,
     * root first, each credential an object (with its `proof`) or a compact
     * VC-JWT string. `null` is no chain. When present the proof MUST carry a
     * `delegationChainDigest` equal to the digest recomputed over it (SPEC.md
     * §7.8), and a proof that carries none MUST be rejected; its
     * `delegationRef` MUST be the reference of the chain's last credential, or
     * absent when that credential shows no id; and it MUST state the outcome
     * `outcome` requires.
     */
    delegationChain?: unknown[];
    /**
     * OPTIONAL outcome (suite 1.5.0 or later) the proof MUST state. A proof with no
     * `outcome` states `allowed`. Absent or `null`, the requirement is
     * `allowed` when `delegationChain` is present, and none otherwise.
     */
    outcome?: 'allowed' | 'denied' | 'step_up_required' | 'needs_authorization';
    /**
     * OPTIONAL (suite 1.15.0 or later): the request proof the caller sent with the call, as it
     * sent it, of the session form `{ jws, meta }` or the Entity Card form `org.kya-os/proof.v1`.
     * `null` is none. When present the proof MUST carry a `requestProofDigest` equal to the digest
     * of this request proof (SPEC.md §7.8), and a proof that carries none MUST be rejected, as
     * MUST every proof held to a request proof with no signed form. It is compared once the
     * request matches, before the outcome, the response and the chain.
     */
    requestProof?: unknown;
    /**
     * OPTIONAL (suite 1.13.0 or later). Present, the proof is a holder's request proof (SPEC.md
     * §7.8), signed by the key `publicKeyJwk` gives, and this is the delegation credential its call
     * presented, as received: an object (with its `proof`), a compact VC-JWT string, or `null` for
     * a call that presented none. The proof MUST be rejected when its protected header states,
     * under `org.kya-os/delegation`, another credential than this one, or a value that is neither a
     * credential digest nor `none`, and when a `delegationRef` it signs is not this credential's.
     */
    presentedDelegation?: unknown;
    /**
     * OPTIONAL (suite 1.13.0 or later), with `presentedDelegation`: `require` for a verifier that
     * refuses a proof that does not name the credential presented, as SPEC.md §7.8 says a verifier
     * SHOULD. Such a verifier MUST reject a proof that states nothing, and one that states `none`
     * beside a credential. Absent, the vector's verdict is the same whether or not it does.
     */
    requestBinding?: 'require';
  };
}

/** A signed proof whose key MUST be retrieved from the supplied signer's DID document. */
export interface SignedProofKeyInput extends Omit<SignedProofInput, 'publicKeyJwk'> {
  didDocuments: Record<string, unknown>;
  /** The retrieval argument, normally proof.meta.kid; absent tests first-assertion-entry selection. */
  keyId?: string;
}

export interface DelegationChainInput {
  /**
   * The leaf DelegationCredential: signed with an embedded proof, or, as a
   * string, a VC-JWT whose `vc` claim it is (suite ≥ 1.3.0).
   */
  leaf: unknown;
  /** Ancestors root→parent (signed), if the leaf is a re-delegation. */
  ancestors?: unknown[];
  /** The verifying server's DID; every credential's audience must include it. */
  serverDid: string;
  /** DID documents the verifier may resolve, keyed by DID. */
  didDocuments: Record<string, unknown>;
  /**
   * OPTIONAL did:webvh logs (suite 1.16.0 or later), keyed by DID: the text served at each DID's
   * `did.jsonl`, one entry per line. A did:webvh DID resolves from its log alone, verified whole
   * and read at its last entry (SPEC-ENTITY-CARD.md §5.5), never from `didDocuments`, and never
   * from the did:web DID of its location.
   */
  didLogs?: Record<string, string>;
}

export interface StatusListInput {
  /** The DelegationCredential carrying a `credentialStatus`. */
  credential: unknown;
  /**
   * The signed status list the entry points at, keyed by the
   * `statusListCredential` URL that serves it: a StatusList2021Credential, or
   * a BitstringStatusListCredential for a `BitstringStatusListEntry`. Its
   * proof is checked like a delegation credential's (SPEC.md §6.2) before any
   * bit is read (suite ≥ 1.2.0), and it must be a list SPEC.md §6.6 accepts
   * for the credential: its `issuer`, its `statusPurpose` and its `id`, which
   * must be its key (suite ≥ 1.4.0).
   */
  statusLists: Record<string, unknown>;
  /** DID documents for signature verification, keyed by DID. */
  didDocuments: Record<string, unknown>;
  /** The verifying server's DID. */
  serverDid: string;
  /**
   * The root issuer of the credential's delegation chain, which the verifier
   * pins (SPEC.md §6.6). It keeps the status-list URL `trustedRootStatusList`
   * names, and the URLs `statusListIssuers` binds to it.
   * Already-authorized per-credential context at this category's boundary;
   * this input supplies no chain and does not test root admission.
   * Omitted, the verifier pins no root (suite ≥ 1.4.0); any value but a
   * non-empty string makes the loader refuse the vector.
   */
  trustedRootIssuer?: string;
  /**
   * The `statusListCredential` URL that the status entry of the root's own
   * credential names (SPEC.md §6.6): a credential whose entry names the same
   * URL, byte for byte, has its status on the pinned root's list. It counts
   * only beside `trustedRootIssuer`. Like that member it is context the
   * verifier already holds, from a root credential whose proof it verified.
   * Any value but a non-empty string makes the loader refuse the vector.
   */
  trustedRootStatusList?: string;
  /**
   * The status-list URLs, or whole `https:` origins, each status-list issuer
   * keeps, keyed by that issuer's DID (SPEC.md §6.6). A list at a bound URL
   * is read only from the issuer it is bound to. Omitted, nothing is bound
   * (suite ≥ 1.4.0); a value that is not an object of arrays of `https://`
   * or `http://` strings, or that binds one string to two issuers, makes the
   * loader refuse the vector.
   */
  statusListIssuers?: Record<string, string[]>;
}

export interface DidResolutionInput {
  /** The DID to resolve. */
  did: string;
  /**
   * For did:web: the JSON the resolver's fetch should return for the DID's
   * well-known URL. Omitted for did:key (resolution is offline).
   */
  didDocument?: unknown;
}

/**
 * Input for a did:webvh resolution (SPEC-ENTITY-CARD.md §5.5, suite 1.16.0 or later). The verifier
 * reads the DID's log at the URL did:webvh v1.0 maps the DID to (`https://`, the location's host
 * and path, then `/did.jsonl`, or `/.well-known/did.jsonl` for a bare host), and the witness file
 * `did-witness.json` beside it when an entry names witnesses. Any other URL answers 404. The vector
 * passes when the DID resolves and the document it resolves to lists `key` under `assertionMethod`.
 */
export interface DidWebvhResolutionInput {
  /** The did:webvh DID to resolve. */
  did: string;
  /** The text served as the DID's log, one JSON entry per line. Absent, the log answers 404. */
  log?: string;
  /** The JSON served as the DID's witness file. Absent, it answers 404. */
  witness?: unknown;
  /**
   * The JSON served as the did:web document of the DID's location (`did.json` there). A verifier
   * never reads it in place of the log: a did:webvh DID and the did:web DID of its location are two
   * DIDs, and `alsoKnownAs` joins nothing.
   */
  didWebDocument?: unknown;
  /** An Ed25519 public key as a Multikey (`z6Mk...`): the resolved document must list it under `assertionMethod`. */
  key: string;
  /**
   * When the evidence being verified was signed, as an RFC 3339 date-time in UTC that the verifier
   * trusts: the DID resolves to the entry of its log in force then. Absent, it resolves as a live
   * request does, to the log's last entry.
   */
  signedAt?: string;
  /** The verifier requires witnesses by policy: a DID whose entry in force names none is refused. */
  requireWitnesses?: boolean;
  /**
   * A log the verifier read earlier, from the same URL, whose checks of the method hold, whether or
   * not the DID then resolved: its last entry may deactivate the DID. The DID is then refused if
   * `log` ends before that log's last version, or holds another entry at it.
   */
  previousLog?: string;
}

/** An Ed25519 public key in JWK form, as embedded in a vector's resolver material. */
export interface Ed25519PublicJwkLike {
  kty: string;
  crv: string;
  x: string;
  kid?: string;
  use?: string;
}

/**
 * Input for the stateless Entity Card holder-of-key proof (`org.kya-os/proof.v1`).
 * Carries the full, pre-signed proof plus the resolver material a verifier needs
 * to recompute every binding — the DID-keyed JWKS (the signer's public JWK[s]),
 * the recipient `expectedAudience`, and a pinned `now`/`skew` window. All fields
 * are JSON-serializable so the vector reproduces against any implementation.
 */
export interface CardProofInput {
  /**
   * The `org.kya-os/proof.v1` proof object: `{ prf, alg, did, kid, audience,
   * nonce, created, expires, requestHash, cnf?, jws, httpSig? }`.
   */
  proof: unknown;
  /** The request the proof binds (`{ method, params? }`); `requestHash` MUST recompute to it. */
  request: { method: string; params?: unknown };
  /**
   * The DID-keyed JWKS the proof verifies against. `resolveKey` selects by `kid`;
   * `resolveDidKeys` (the RFC 7638 membership proof) selects every key the `did`
   * publishes (those whose `kid` DID-part equals the proof's `did`).
   */
  jwks: { keys: Ed25519PublicJwkLike[] };
  /** The verifier's own DID — the proof's `audience` MUST equal this (anti-relay). */
  expectedAudience: string;
  /** Reference epoch-MILLISECONDS the verifier treats as "now" (the freshness anchor). */
  nowMs: number;
  /** Accepted clock skew in seconds for the created/expires window. */
  skewSeconds: number;
  /** OPTIONAL access-token RFC 9449 `cnf.jkt` enabling the L3 fusion; omit for L3-minus. */
  tokenCnfJkt?: string;
  /**
   * When true, the verifier is invoked WITHOUT a replay (nonce) seam. A conformant verifier MUST
   * then fail closed (`nonce_seam_missing`) rather than skip the replay check — this catches an
   * implementation that silently omits the atomic nonce consumer.
   */
  omitNonceSeam?: boolean;
}

/** The delegation context a card with `responsibleParty` recomputes its accountability edge over. */
export interface EntityCardAccountabilityInput {
  /** Asserted issuer of the ROOT VC (the accountable resource owner). */
  resourceOwner: string;
  /** Asserted `invocationTarget` of the ROOT VC (the delegated resource). */
  resource?: string;
  /** The signed DelegationCredential chain, root → leaf. */
  chain: unknown[];
  /** The proof's `did` a verifier asserts equals the recomputed leaf invoker (the JOIN). */
  proofDid?: string;
  /** Epoch-ms the chain is verified at — pins the wall-clock expiry gate (deterministic vectors). */
  now?: number;
}

/**
 * Input for the typed, DID-anchored Entity Card. The card is `parseCard`-validated
 * (fail-closed on a malformed card) then `verifyCard`-recomputed. When the card
 * carries `responsibleParty`, `accountability` supplies the delegation chain +
 * context the accountability seam recomputes; `trustedIssuers`/`cimdKeyProven`
 * are the remaining serializable verify deps.
 */
export interface EntityCardInput {
  /**
   * The EntityCard to parse + verify. A string (suite 1.17.0 or later) is the Card's JSON text, which
   * the verifier parses as SPEC-ENTITY-CARD.md §4.1.2 reads one: of the members of one object that
   * share a name, the lexically last.
   */
  card: unknown;
  /**
   * Trusted issuer allowlist (default: the implementation's own default). It is the issuers trusted
   * for capability credentials (SPEC-ENTITY-CARD.md §9.5), never for an attestation.
   */
  trustedIssuers?: string[];
  /**
   * For a card carrying `responsibleParty`: the delegation chain + context to recompute. Absent, the
   * verifier has no means to check the `responsibleParty`, so its accountability check refuses it as
   * `configuration_error`.
   */
  accountability?: EntityCardAccountabilityInput;
  /**
   * OPTIONAL (suite 1.17.0 or later): `true` when the verifier's accountability check gets no
   * answer, as when what it reads the Card's delegation chain from does not answer in time. The
   * check then cannot decide for now, and refuses the Card's `responsibleParty` with a transient
   * code, whatever `accountability` gives; the reference's accountability verifier does not answer
   * within its deadline (`deadline_exceeded`).
   */
  accountabilityUnanswered?: boolean;
  /** Echoes the caller's CIMD L1 key-possession evidence. */
  cimdKeyProven?: boolean;
  /**
   * OPTIONAL (suite 1.17.0 or later): the relying party's requirements of attestations
   * (SPEC-ENTITY-CARD.md §4.1.2, "Required kinds"), in order. Absent, the verifier checks no
   * attestation, and none refuses the Card.
   */
  requireAttestations?: EntityCardRequirement[];
  /**
   * OPTIONAL (suite 1.17.0 or later): the status-list credentials the verifier reads, keyed by
   * the URL each is served at; a URL not given answers 404, so its status cannot be read
   * (`status_unavailable`). A list given as a string, such as one secured as a compact JWT, is
   * served as that text, and any other as its JSON. Present, the verifier reads every entry of the
   * purpose `revocation` or `suspension` (§4.1.2 rule 7), and the Card's own `revocation` entry,
   * from these, holding each list to its proof and its keeper (SPEC.md §6.6). Absent, it has no
   * status-list checker, so a credential or a Card that states such an entry is refused as
   * `configuration_error`.
   */
  statusLists?: Record<string, unknown>;
  /**
   * OPTIONAL (suite 1.17.0 or later): the DID documents the vector serves, keyed by DID. The runner
   * never hands them to the adapter: it serves them through {@link resolveDid}, which counts each
   * request. A did:key resolves from the DID itself; any other DID this does not list resolves to
   * nothing, so a credential from it is refused as `did_unavailable`.
   */
  didDocuments?: Record<string, unknown>;
  /**
   * Given by the runner (suite 1.17.0 or later) in place of `didDocuments`: the document the vector
   * serves for `did`, a copy of its own, or `null` for a DID it serves none for. The adapter's
   * verifier resolves every DID but a did:key through it, a status list's issuer included, and a
   * did:key from the DID itself. The runner counts each call, and holds the adapter to that count
   * where a vector states `didResolutions` ({@link EntityCardExpectation}).
   */
  resolveDid?: (did: string) => Promise<Record<string, unknown> | null>;
  /**
   * OPTIONAL (suite 1.17.0 or later): the verifier's clock, in epoch milliseconds, which a
   * credential's window and a status list's are read against.
   */
  nowMs?: number;
  /**
   * OPTIONAL (suite 1.17.0 or later): the caller's per-request proof, held as a `card-proof`
   * vector holds one. A met requirement speaks for the caller only when this proof verifies and its
   * DID is the Card's `id` (§4.1.2).
   */
  callerProof?: CardProofInput;
}

/**
 * A relying party's requirement of an attestation (SPEC-ENTITY-CARD.md §4.1.2, "Required kinds"),
 * suite 1.17.0 or later.
 */
export interface EntityCardRequirement {
  /** The kind required: `KYCCredential` or `KYBCredential`. */
  type: string;
  /** Whose credential: the Entity's, or the Card's `responsibleParty`'s. */
  subject: 'entity' | 'responsibleParty';
  /** The DIDs of the issuers trusted for this kind and this party, at least one. */
  issuers: string[];
  /** For a `KYCCredential`, the lowest `verificationLevel` it takes: `IAL1`, `IAL2` or `IAL3`. */
  minLevel?: string;
  /** Whether the Card must meet it to be accepted; `true` when left out. */
  required?: boolean;
}

/**
 * What a verifier reports of a Card (SPEC-ENTITY-CARD.md §4.1.2, "Refusing the Card" and "Deciding
 * a requirement"; §9.2; §11.1), suite 1.17.0 or later: plain JSON, which an adapter builds from its
 * implementation's own result and returns as {@link AdapterResult.report}, on either outcome.
 */
export interface EntityCardReport {
  /** One entry per attestation on the Card, in the Card's order. */
  attestations: EntityCardAttestationReport[];
  /** One entry per requirement the verifier was given, in their order; given when it was given any. */
  requiredAttestations?: EntityCardRequirementReport[];
  /** The names of the capabilities whose credentials verified (§9.2), in the Card's order. */
  verifiedCapabilities: string[];
  /** The code a refused Card carries (§11.1); absent for a Card the verifier accepts. */
  code?: string;
  /** For a refused Card, whether its code is transient, so the verifier could not decide (§4.1.2). */
  transient?: boolean;
}

/**
 * What an `entity-card` vector says a verifier reports of its Card. The runner compares
 * `attestations`, `requiredAttestations` and `code` always, an absent `requiredAttestations`
 * meaning the report lists no requirement and an absent `code` that it has none, each
 * attestation's `checked`, `verified` and `code` always, its `recognized` where the report states
 * it and its `transient` when it is given, and `verifiedCapabilities`, each name in its place, and `transient` when they are
 * given; and `didResolutions`, when it is given, with how many times the adapter called the
 * runner's `resolveDid`, which the runner counts itself. A code given as a list is met by any code
 * it lists. Beside a list that holds both transient codes and codes that are not, the vector gives
 * no `transient`, and the report's `transient` must say whether the code it gives is transient.
 */
export interface EntityCardExpectation {
  /** One entry per attestation on the Card, in the Card's order. */
  attestations: EntityCardAttestationExpectation[];
  /**
   * One entry per requirement of `requireAttestations`, in its order; given when it is, and where
   * it is not, the report lists no requirement.
   */
  requiredAttestations?: EntityCardRequirementExpectation[];
  /**
   * The names of the capabilities whose credentials verified (§9.2), in the Card's order; given
   * where the vector checks them.
   */
  verifiedCapabilities?: string[];
  /** The code a refused Card carries (§11.1), or the codes it may carry; absent for a Card the verifier accepts. */
  code?: ExpectedCode;
  /** For a refused Card, whether its code is transient; given where `code` is, but beside a list of both kinds. */
  transient?: boolean;
  /**
   * How many times the verifier may call the runner's `resolveDid` while it verifies the Card, which
   * the runner counts, never the adapter; given only as `0`, and only in the reference suite
   * (`conformance/reference/`), where the reference refuses or skips every credential before its
   * issuer is resolved. When a Verifier resolves an issuer is not normative.
   */
  didResolutions?: number;
}

/**
 * A code a vector expects: the one code a report must give, or, where a credential or the Card
 * breaks more than one rule and SPEC-ENTITY-CARD.md leaves to the Verifier which of their codes it
 * reports, the codes it may give, in code-point order, of which a report gives any one.
 */
export type ExpectedCode = string | readonly string[];

/** What a vector says a verifier reports of one attestation: {@link EntityCardAttestationReport}, its code an {@link ExpectedCode}. */
export type EntityCardAttestationExpectation = Omit<EntityCardAttestationReport, 'code'> & { code?: ExpectedCode };

/** What a vector says a verifier reports of one requirement: {@link EntityCardRequirementReport}, its code an {@link ExpectedCode}. */
export type EntityCardRequirementExpectation =
  | { met: true; forCaller: boolean }
  | { met: false; code: ExpectedCode; transient?: boolean };

/** What a verifier reports of one attestation on the Card. */
export interface EntityCardAttestationReport {
  /**
   * Whether its kind is one this version defines (§4.1.2): `false` for any other, which is not
   * checked, has no code and has nothing resolved for it. Every vector states it; a report may
   * leave it out, since §4.1.2 lets a verifier report a kind it does not recognise as unrecognised
   * and does not require it, and the runner compares it only where the report states it.
   */
  recognized?: boolean;
  /** Whether the verifier checked it: `false` for one no requirement asks for, which has no code. */
  checked: boolean;
  /** Whether it verified. */
  verified: boolean;
  /** For one checked that did not verify, the code of a rule of §4.1.2 its credential broke. */
  code?: string;
  /** For one with a code, whether that code is transient, so the verifier could not decide. */
  transient?: boolean;
}

/**
 * How a verifier decides one requirement: met, with whether it speaks for the caller, or not met,
 * with the code the first step of "Deciding a requirement" that applies gives it and whether that
 * code is transient.
 */
export type EntityCardRequirementReport = { met: true; forCaller: boolean } | { met: false; code: string; transient?: boolean };

/**
 * Input for an agent deployment credential (SPEC-WORKLOAD.md §4 to §6), suite 1.18.0 or later: the
 * credential, and what the relying party names and expects. A verifier verifies it as §6.1 says,
 * believing its issuer only as §5.2 says.
 */
export interface AgentDeploymentInput {
  /** The credential as the verifier received it. */
  credential: unknown;
  /**
   * The Responsible Parties the relying party accepts for each trust domain (§5.2), keyed by trust
   * domain, each named by its DID. A trust domain it does not list has none accepted.
   */
  accepted: Record<string, string[]>;
  /**
   * OPTIONAL: the deployment issuers the relying party believes for each trust domain (§5.2), keyed
   * by trust domain. Absent, it names none.
   */
  deploymentIssuers?: Record<string, string[]>;
  /**
   * OPTIONAL: `true` when the configuration that names whom the relying party accepts and believes
   * fails to answer, so the verifier cannot learn it (§5.2, `runtime_error`), whatever `accepted`
   * and `deploymentIssuers` give.
   */
  issuersUnanswered?: boolean;
  /**
   * OPTIONAL: what the relying party expects (§6.1 rule 5, §5.2): the agent's DID, the workload's
   * SPIFFE ID, and the agent's Responsible Party. A member left out is not expected.
   */
  expect?: { agent?: string; workload?: string; responsibleParty?: string };
  /**
   * OPTIONAL: the DID documents the vector serves, keyed by DID. The runner never hands them to the
   * adapter: it serves them through {@link resolveDid}, which counts each request. A did:key
   * resolves from the DID itself; any other DID this does not list resolves to nothing, so a
   * credential from it is refused as `did_unavailable`.
   */
  didDocuments?: Record<string, unknown>;
  /**
   * Given by the runner in place of `didDocuments`: the document the vector serves for `did`, a
   * copy of its own, or `null` for a DID it serves none for. The adapter's verifier resolves every
   * DID but a did:key through it, and a did:key from the DID itself. The runner counts each call.
   */
  resolveDid?: (did: string) => Promise<Record<string, unknown> | null>;
  /** The verifier's clock, in epoch milliseconds. */
  nowMs: number;
  /** OPTIONAL: `true` when the verifier's clock gives no time (§6.1 rule 4, `runtime_error`), whatever `nowMs` gives. */
  clockFails?: boolean;
}

/**
 * Input for a workload's proof of its identity (SPEC-WORKLOAD.md §3), suite 1.18.0 or later: what
 * one presentation holds, and how the relying party is set up. Every chain, token and bundle is
 * given as data, and stands for what the relying party read: an X.509-SVID's chain for the one its
 * TLS stack read from the mutual TLS handshake the request arrived on (§3.3 rule 1).
 */
export interface WorkloadIdentityInput {
  /**
   * What the presentation holds, each form under its own member (§3.1): `svid`, a JWT-SVID as its
   * compact text; `x509Svid`, the certificate chain the handshake authenticated, leaf first, each
   * certificate its DER in standard base64; or `wit`, `proof` and `request` together, a WIT, the WPT
   * of its `Authorization: WPT` header field and the request they arrived with. A presentation that
   * holds none of the forms, or more than one, is refused as `workload_malformed` (§3.2 rule 1).
   */
  presented: unknown;
  /**
   * OPTIONAL: presentations the same relying party verified before this one, in order, each of the
   * form of `presented`. The adapter verifies each, with the verifier and the replay record it then
   * verifies `presented` with, and reports only `presented`. The vector holds no earlier outcome.
   */
  earlier?: unknown[];
  /**
   * The trust bundles the relying party holds, keyed by trust domain: each a list of JWKs, each
   * with its `use`, `x509-svid`, `jwt-svid` or `wit-svid` (SPIFFE Trust Domain and Bundle §4). A
   * trust domain it does not list has no bundle.
   */
  bundles: Record<string, unknown[]>;
  /** OPTIONAL: the trust domains whose bundle could not be read (§3.2 rule 5, `bundle_unavailable`). */
  unreadableBundles?: string[];
  /** OPTIONAL: the trust domains whose bundle is not read in time (§3.2 rule 5, `deadline_exceeded`). */
  unansweredBundles?: string[];
  /** The audience a JWT-SVID must name: the relying party (JWT-SVID §3.2). */
  audience: string;
  /**
   * OPTIONAL: how the relying party accepts a WIT and its WPT (§3.5 rule 3): the origins it is
   * addressed at, `targets`, and the URIs that stand for it, `aliases`. Absent, it is not set up to
   * accept WITs, and refuses one as `configuration_error` (§3.5 rule 1).
   */
  workloadProofs?: { targets?: string[]; aliases?: string[] };
  /**
   * OPTIONAL: how the record of the `jti`s accepted (§3.5 rule 4) fails: `fails`, a write that
   * fails (`runtime_error`), or `unanswered`, one not made in time (`deadline_exceeded`).
   */
  replayRecord?: 'fails' | 'unanswered';
  /** The verifier's clock, in epoch milliseconds. */
  nowMs: number;
  /** OPTIONAL: `true` when the verifier's clock gives no time (§3.2 rule 6, `runtime_error`), whatever `nowMs` gives. */
  clockFails?: boolean;
}

/**
 * What a verified deployment states (SPEC-WORKLOAD.md §6.3), suite 1.18.0 or later: plain JSON,
 * which an adapter builds from its implementation's own result.
 */
export interface DeploymentReport {
  /** The credential's `id`. */
  id: string;
  /** The credential's `issuer`. */
  issuer: string;
  /** The agent's DID. */
  agent: string;
  /** The workload's SPIFFE ID. */
  workload: string;
  /** The workload's trust domain. */
  trustDomain: string;
  /** The end of the deployment, the earliest end §6.1 rule 4 reads, in epoch milliseconds; absent where the credential states none. */
  validUntil?: number;
  /** The agent's Responsible Party: only where the relying party named it. */
  responsibleParty?: string;
  /** The deployment's status entries, its `credentialStatus`, as the credential states them; none where it states none. */
  status: unknown[];
  /** The agent's registration entries, only where §5.2 lets them be read, and none otherwise. */
  registration: unknown[];
}

/**
 * What a verified workload identity states (SPEC-WORKLOAD.md §3.6), suite 1.18.0 or later: plain
 * JSON, which an adapter builds from its implementation's own result.
 */
export interface WorkloadIdentityReport {
  /** The workload's SPIFFE ID. */
  spiffeId: string;
  /** When the credential that attests it ends, in epoch milliseconds. */
  expiresAt: number;
  /** Its form (§3.1). */
  form: 'x509-svid' | 'wit' | 'jwt-svid';
  /**
   * The confirmation of the key the caller proved it holds (§3.1): `{ "x5t#S256": ... }` for an
   * X.509-SVID, `{ jkt: ... }` for a WIT, and absent for a JWT-SVID, which proves no key.
   */
  confirmation?: Record<string, string>;
}

/**
 * What an `agent-deployment` or `workload-identity` vector says a verifier reports, suite 1.18.0 or
 * later. A vector expected to `fail` gives the `code` it is refused with, or, where its input
 * breaks more than one rule, the codes a verifier may choose among ({@link ExpectedCode}), and
 * `transient` beside a code or a list whose codes are all one kind. A vector expected to `pass`
 * gives no code, and gives `deployment` or `identity`, what the verified credential states. The
 * runner compares each member given with the adapter's result ({@link AdapterResult}), and an absent
 * `code` with a result that gives none.
 */
export interface WorkloadExpectation {
  /** The code a refused credential carries, or the codes it may carry; absent for one the verifier accepts. */
  code?: ExpectedCode;
  /** Whether that code is transient; given where `code` is, but beside a list of both kinds. */
  transient?: boolean;
  /** For an `agent-deployment` vector expected to pass: what the verified deployment states. */
  deployment?: DeploymentReport;
  /** For a `workload-identity` vector expected to pass: what the verified identity states. */
  identity?: WorkloadIdentityReport;
  /**
   * How many times the verifier may call the runner's `resolveDid`, which the runner counts; given
   * only as `0`, and only in the reference suite, for an `agent-deployment` vector the reference
   * refuses before it would resolve the issuer (SPEC-WORKLOAD.md §6.1 rule 2 SHOULD). When a
   * verifier resolves an issuer is not normative.
   */
  didResolutions?: number;
}

export interface AuditIntegrityInput {
  event: unknown;
  eventCanonical: string;
  eventDigest: `sha256:${string}`;
  /**
   * Optional free-form payload exercising the full admitted RFC 8785 value
   * space (fractional numbers, exponent boundaries, non-BMP object keys with
   * UTF-16 code-unit key ordering). Implementations must reproduce
   * `canonical` byte-for-byte from `value`.
   */
  canonicalization?: {
    value: unknown;
    canonical: string;
  };
  leaves: `sha256:${string}`[];
  root: `sha256:${string}`;
  inclusion: {
    leafIndex: number;
    auditPath: `sha256:${string}`[];
  };
  consistency: {
    oldSize: number;
    oldRoot: `sha256:${string}`;
    auditPath: `sha256:${string}`[];
  };
}

/**
 * Input for the MCP extension admission gate (`org.kya-os/decentralized-authority`,
 * SPEC-MCP-EXTENSION.md §3-§5): given the server's declared settings and an
 * inbound request, the implementation either ADMITS the request (`pass` - the
 * extension is active, or an optional server gracefully degrades to core MCP)
 * or REJECTS it (`fail` - `-32021` MissingRequiredClientCapability). A
 * malformed client declaration MUST be treated as absent (fail closed).
 */
export interface NegotiationInput {
  /** The server's `capabilities.extensions["org.kya-os/decentralized-authority"]` settings object. */
  serverSettings: unknown;
  /** The inbound JSON-RPC request; `params._meta` may carry the stateless declaration. */
  request: { method: string; params?: unknown };
  /** Initialize-era `ClientCapabilities` (2025-11-25 carriage), when the declaration rode initialize. */
  initializeCapabilities?: unknown;
}

/**
 * A role of SPEC-WORKLOAD.md 1.0.0 that suite 1.18.0 holds in a category of its own: `deployment-verifier`
 * (`agent-deployment`, {@link ConformanceAdapter.verifyAgentDeployment}) and `workload-verifier`
 * (`workload-identity`, {@link ConformanceAdapter.verifyWorkloadIdentity}).
 */
export type WorkloadRole = 'deployment-verifier' | 'workload-verifier';

/**
 * The contract a third party implements to run the KYA-OS conformance vectors
 * against their own implementation.
 *
 * Each method takes a vector's `input` and returns whether the implementation
 * ACCEPTED (`pass`) or REJECTED (`fail`) the artifact. Methods MUST be
 * fail-closed: any error, malformed input, or unmet security property maps to
 * `{ outcome: 'fail' }` — they MUST NOT throw. The runner treats a thrown error
 * as a harness failure, not a rejection.
 */
export interface ConformanceAdapter {
  /** Implementation name, surfaced in the runner report. */
  readonly name: string;

  /**
   * OPTIONAL (suite 1.18.0 or later): the roles of SPEC-WORKLOAD.md the implementation claims. The
   * runner runs the category of a declared role, and reports each of its vectors as failed when the
   * adapter has no method for it, so a role whose method did not land is not read as a role the
   * implementation does not play. Without `roles`, the runner reads a missing method as no role, as
   * suite 1.18.0 first did, and says so in each skipped vector's `detail`. The runner checks `roles`
   * as it runs, since the type does not hold a JavaScript adapter or a bridge: where it is anything
   * but a list of these roles (an entry of another name, a string), the report says how in
   * `rolesError`, and a vector of either category whose method is missing fails, not skipped.
   */
  readonly roles?: readonly WorkloadRole[];

  /** Verify a signed detached proof (signature + nonce + timestamp skew). */
  verifySignedProof(input: SignedProofInput | SignedProofKeyInput): Promise<AdapterResult>;

  /** Verify a delegation credential and its full chain to the root. */
  verifyDelegationChain(input: DelegationChainInput): Promise<AdapterResult>;

  /**
   * Verify a credential's StatusList2021 revocation status, rejecting it when
   * the list's own proof does not verify, or the list is not one that may
   * speak for the credential (SPEC.md §6.6).
   */
  verifyStatusList(input: StatusListInput): Promise<AdapterResult>;

  /** Resolve a did:key DID to a usable Ed25519 verification method. */
  resolveDidKey(input: DidResolutionInput): Promise<AdapterResult>;

  /** Resolve a did:web DID to a usable Ed25519 verification method. */
  resolveDidWeb(input: DidResolutionInput): Promise<AdapterResult>;

  /**
   * Resolve a did:webvh DID from its log (SPEC-ENTITY-CARD.md §5.5): check its SCID, every entry's
   * hash chain and proof against the update keys then in force, its witnesses and deactivation,
   * and accept only a document of the entry in force that lists the vector's `key` under
   * `assertionMethod` (suite 1.16.0 or later).
   */
  resolveDidWebvh(input: DidWebvhResolutionInput): Promise<AdapterResult>;

  /**
   * Verify a stateless `org.kya-os/proof.v1` holder-of-key proof: recompute the
   * signature, `requestHash`, `audience`, nonce freshness, `created`/`expires`
   * window, the `kid`⇄`did` binding, and the DID-key membership.
   */
  verifyCardProof(input: CardProofInput): Promise<AdapterResult>;

  /**
   * Parse + verify a typed Entity Card: reject a malformed card, then recompute
   * accountability / attestations / revocation and the conformance level.
   */
  verifyEntityCard(input: EntityCardInput): Promise<AdapterResult>;

  /** Verify RFC 9162 audit root, inclusion, and consistency proof vectors. */
  verifyAuditIntegrity(input: AuditIntegrityInput): Promise<AdapterResult>;

  /**
   * Evaluate MCP extension negotiation: `pass` = the request is admitted
   * (declared, or gracefully degraded on an optional server); `fail` = the
   * server rejects it (`-32021`, required extension not declared).
   */
  evaluateNegotiation(input: NegotiationInput): Promise<AdapterResult>;

  /**
   * OPTIONAL (suite 1.18.0 or later): verify an agent deployment credential as SPEC-WORKLOAD.md §6
   * says, believing its issuer only as §5.2 says: `pass` with what the verified deployment states
   * (`deployment`), or `fail` with the refusal `code` and whether it is `transient`. An adapter for
   * an implementation that is no deployment verifier leaves it out, and the runner skips the
   * vectors of its category.
   */
  verifyAgentDeployment?(input: AgentDeploymentInput): Promise<AdapterResult>;

  /**
   * OPTIONAL (suite 1.18.0 or later): verify a workload's identity, in the form its presentation
   * holds, as SPEC-WORKLOAD.md §3 says: `pass` with what the verified identity states
   * (`identity`), or `fail` with the refusal `code` and whether it is `transient`. An adapter for an
   * implementation that is no workload verifier leaves it out, and the runner skips the vectors of
   * its category.
   */
  verifyWorkloadIdentity?(input: WorkloadIdentityInput): Promise<AdapterResult>;
}

/**
 * For a capability selection, supply a name and the methods it needs.
 * An omitted method prevents a complete pass if its vectors are selected.
 * A declared workload role still requires its method.
 */
export type PartialConformanceAdapter = Pick<ConformanceAdapter, 'name'> & Partial<Omit<ConformanceAdapter, 'name'>>;
