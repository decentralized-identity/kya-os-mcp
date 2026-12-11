/**
 * Refusal codes: why a verifier refused, as a stable value code can branch on.
 *
 * Every refusal the library returns, of a delegation credential, a delegation chain, an Entity Card,
 * the delegation a request carries, a credential's status, a workload's identity or an agent
 * deployment credential, carries one of these codes beside its `reason`, with `transient`. A reason
 * is text for people, and its wording may change from one release to the next; a code does not, so
 * a caller branches on the code and shows the reason. The names are those of `KYA_OS_ERROR_CODES`
 * where the meaning is the same, and new names only where none is. The codes of a workload's
 * identity and of a deployment credential are those SPEC-WORKLOAD.md Appendix A defines or cites. A
 * code is not part of any wire format: what a client receives is unchanged.
 *
 * A transient code says that the verifier could not decide, because something it depends on failed:
 * a deadline passed, a host could not be reached or failed, a status list or a trust bundle could
 * not be read, or a dependency the host supplies threw. The same request may succeed later. Every other code is a
 * verdict, about the credential, its chain or the verifier's own configuration, which asking again
 * does not change. Whether a code is transient is fixed by the code ({@link isTransientRefusal}).
 */

/** Every refusal code, each the string it names. */
export const REFUSAL_CODES = Object.freeze({
  /**
   * The credential, or a value that stands for one, is not a well-formed delegation credential: it
   * fails the schema, its issuer is not a URL, its delegation names no issuer or subject or states no
   * status the verifier knows, its subject carries other members, it has no proof, a VC-JWT does not
   * parse, has claims that are not well formed or names another issuer than its `iss`, a time it
   * states is not a date, or it is not plain data, nests too deep or holds a value that cannot be
   * encoded. Also a caveat of a known type in a form its rule cannot read, such as a `MaxAmount`
   * whose `limit` is not a plain non-negative decimal, or a caveat of any type that nests deeper than
   * a credential may. Also a status entry no
   * checker of the verifier reads: one that states another `statusPurpose` than the checker's, a
   * `statusSize` other than 1, an index that is not a non-negative decimal string, or an index past
   * the end of its status list. To `DelegationGraphManager`, also a status entry a delegation may
   * not be registered with: one not allocated to it, or one another delegation is registered with;
   * and to `StatusList2021Manager.updateStatus`, an entry that names its list by an id other than
   * the one the stored list was created with.
   */
  delegation_malformed: 'delegation_malformed',
  /**
   * The credential, a VC-JWT's `exp`, or a credential of the chain is past its expiry, or its
   * delegation's `status` is `expired`; or a `ValidUntil` a passing verdict carries has passed when
   * `caveatRefusal` holds a call to it.
   */
  delegation_expired: 'delegation_expired',
  /** The credential, a VC-JWT's `nbf`, or a credential of the chain is not yet valid. */
  delegation_not_yet_valid: 'delegation_not_yet_valid',
  /**
   * The credential, a credential of its chain, or an Entity Card is revoked: its status bit is set,
   * the revocation checker answered that it is, or its delegation's `status` is `revoked`.
   */
  delegation_revoked: 'delegation_revoked',
  /**
   * The verifier the host gives a chain walk for each credential refused one and gave no code, so the
   * library cannot say which rule it broke.
   */
  delegation_invalid: 'delegation_invalid',
  /**
   * A signature does not verify: the credential's proof or VC-JWT envelope does not hold under the
   * issuer's key, its `proofValue` is not one signature, its proof type is not one the verifier
   * checks, the signature verifier the host supplies refused it, or a hop's proof did not verify.
   * Of a workload's identity (SPEC-WORKLOAD.md §3), also a JWT-SVID or a WIT signed with an
   * algorithm its form does not allow, or a WPT whose `alg` is not that of the key its WIT confirms,
   * or whose signature does not verify under that key.
   */
  invalid_proof: 'invalid_proof',
  /**
   * The proof names a key the issuer's DID document does not list under `assertionMethod` as the
   * issuer's own, names no key and the document lists none to take, or states a `proofPurpose` other
   * than `assertionMethod`. Of a workload's identity (SPEC-WORKLOAD.md §3.2 rule 4), also a
   * credential no authority of its kind in its trust domain's bundle vouches for, whatever the
   * cause: no bundle for the trust domain, no authority of the kind or of the `kid` it names, or no
   * path to an authority, or signature by one, that holds.
   */
  key_not_authorized: 'key_not_authorized',
  /**
   * The DID of a credential's issuer or of a status list's signer, or the document resolved for it,
   * is not valid: the DID or the key id is over its length limit, the DID is a did:key whose public
   * key does not decode, a did:web DID that names no URL or a DID of a method none of the delegation
   * gate's resolvers serves, the document is over a limit, its byte limit included, is not plain
   * JSON data or is not a document of that DID, or the key it lists for the proof is not a usable
   * Ed25519 public key. The issuer of an agent deployment credential is held to the same rule.
   */
  did_invalid: 'did_invalid',
  /**
   * The reader's own rules refused the host of a DID document or a status list, on its URL or on a
   * redirect: a private or local host, a scheme the reader does not read, or a redirect it does not
   * follow. In local development, `development: true` admits private and local hosts. A name that
   * resolves to a private address is not refused with this code: the lookup decided that, so it is
   * refused as a name that does not resolve is, and the log says `host_refused`. Not transient, it
   * still says the verifier could not decide, by its own policy, so `verifyCard` never takes it to
   * decide that a Card does not bind its `responsibleParty` (SPEC-ENTITY-CARD.md §4.1.2).
   */
  host_refused: 'host_refused',
  /** The chain's root is issued by a DID that `trustedRootIssuers` does not list, or that is not the `resourceOwner` the verifier pins. */
  untrusted_root: 'untrusted_root',
  /**
   * The credentials do not make one line of authority valid here: one does not descend from the one
   * before it, the chain repeats a credential, is empty, is incomplete or does not end at the
   * presented credential, a re-delegation is wider than its parent, a credential's audience does not
   * name this server or a re-delegation names none, the root does not name this resource, or the
   * chain is longer than `maxChainLength`.
   */
  chain_invalid: 'chain_invalid',
  /**
   * The chain is valid, but does not grant the action the call exercises, or, as `caveatRefusal`
   * finds it, a call outside a caveat the chain grants under, such as an amount over a `MaxAmount`
   * or in another currency than the one it names.
   */
  insufficient_scope: 'insufficient_scope',
  /**
   * No delegation was presented for a call that needs one: the request carries no chain and the
   * verifier has no by-reference resolver, or the resolver found none. The caller must obtain
   * authority, for example through a consent step, before it calls again.
   */
  needs_authorization: 'needs_authorization',
  /** The chain's leaf delegate is not the DID the request proof verified for. */
  holder_binding_failed: 'holder_binding_failed',
  /**
   * A status list was read, but it may not answer for the credential (SPEC.md §6.6): its issuer is
   * not the one keeper of the list's URL, or it names none, its proof does not verify under its
   * issuer's key, it states as its `id` another URL than the one it was read from, or its
   * `statusPurpose` does not include the entry's.
   */
  status_signer_untrusted: 'status_signer_untrusted',
  /**
   * An Entity Card's accountability, or one of its attestations, did not verify: the verifier the
   * host supplies for it answered no, and gave no other code.
   */
  claim_unverified: 'claim_unverified',
  /**
   * An Entity Card attestation's credential, or a capability credential, is not one of the kind its
   * `type` names, or a status entry it states cannot be read (SPEC-ENTITY-CARD.md §4.1.2 rules 1, 2
   * and 7, Appendix D.6): it is not a credential the verifier reads, as an object or a compact JWT,
   * its own `type` does not list the attestation's or lists another attestation kind too, its
   * `@context` does not list a base context first and the attestation context, it names no issuer
   * DID or not exactly one subject with an `id`, it carries no proof, a time it states is not a
   * date, a member its kind requires is missing or not one the kind allows, or a status entry it
   * states states no `type`, or is a `BitstringStatusListEntry` with no string `statusPurpose`; or
   * the checker cannot read an entry it states, whose `statusListIndex` is not a string of ASCII
   * digits or names a bit past 2^53 - 1, whose `statusListCredential` is not an absolute URL, whose
   * `statusSize` is not 1, or whose `id` is the URL of its list (rule 7(c)); or an entry's index is
   * at or past the end of the list it reads (rule 7(e)). An entry of a type or purpose the verifier
   * has no checker for is `configuration_error`, not this.
   */
  attestation_malformed: 'attestation_malformed',
  /**
   * An Entity Card attestation's credential is about a party the Card is not bound to: neither the
   * Entity itself, the Card's `id`, where its kind may be about an Entity of the Card's
   * `entityType`, nor the Card's `responsibleParty` once the accountability check has verified it
   * and while the Card's credential is not revoked. A credential copied from another Card is refused
   * with this code. One about a responsible party whose binding a check could not decide carries
   * that check's code instead.
   */
  attestation_subject_mismatch: 'attestation_subject_mismatch',
  /** An Entity Card attestation's credential, or a capability's, is past an end it states. */
  attestation_expired: 'attestation_expired',
  /** An Entity Card attestation's credential, or a capability's, is before a start it states. */
  attestation_not_yet_valid: 'attestation_not_yet_valid',
  /**
   * An Entity Card attestation's credential, or a capability's, is revoked: the bit of a status
   * entry of purpose `revocation` is set.
   */
  attestation_revoked: 'attestation_revoked',
  /**
   * An Entity Card attestation's credential, or a capability's, is suspended: the bit of a status
   * entry of purpose `suspension` is set. Its issuer may lift a suspension, so the credential may
   * verify again once that bit is clear.
   */
  attestation_suspended: 'attestation_suspended',
  /**
   * An Entity Card attestation's credential, or a capability's, is issued by a DID the verifier does
   * not trust, or by one it trusts but spelled otherwise than `didNormalForm` writes it. A capability
   * credential's issuers are the verifier's `trustedIssuers`; an attestation's are those the
   * relying party's requirements of its kind name for the party it is about. An attestation no
   * requirement asks for is not checked, and carries no code. Also an agent deployment credential
   * whose issuer the relying party does not believe for the workload's trust domain, or not for the
   * agent's Responsible Party it named (SPEC-WORKLOAD.md §5.2).
   */
  untrusted_issuer: 'untrusted_issuer',
  /**
   * An Entity Card lacks an attestation its relying party requires (`requireAttestations`): it
   * carries none of the kind required about the party required from an issuer the requirement
   * names at the identity assurance level required, verified or not. A requirement that an
   * attestation would have met had it verified is refused with the code of one of those instead.
   */
  attestation_required: 'attestation_required',
  /**
   * A workload's identity is not one SPEC-WORKLOAD.md §3 reads: what was presented holds no form,
   * or more than one; a JWT-SVID, an X.509-SVID, a WIT or a WPT is not of its form, or lacks a
   * claim or a member its form requires; it names no workload, its SPIFFE ID written otherwise than
   * the one spelling read; an X.509-SVID's leaf is a CA or may sign certificates or revocation
   * lists; a WIT came with no WPT; it is valid for longer than the verifier accepts; or the request
   * a WPT came with is not one a WPT can be checked against, such as one whose path holds a dot
   * segment.
   */
  workload_malformed: 'workload_malformed',
  /**
   * An X.509-SVID's path reaches an authority of its trust domain's bundle, each signature on it
   * verified, but breaks a path length or name constraint, or holds a critical extension, or a name
   * constraint of a type, the verifier does not process.
   */
  workload_chain_invalid: 'workload_chain_invalid',
  /** A JWT-SVID, or a WPT, names no audience that is the verifier: no target URI or alias its own configuration names. */
  audience_mismatch: 'audience_mismatch',
  /** A JWT-SVID, an X.509-SVID, a WIT or a WPT is past its end, or a certificate on an X.509-SVID's path is. */
  workload_expired: 'workload_expired',
  /**
   * A JWT-SVID, an X.509-SVID, a WIT or a WPT is before its start, a JWT-SVID whose `iat` is ahead of
   * the clock included, or a certificate on an X.509-SVID's path is.
   */
  workload_not_yet_valid: 'workload_not_yet_valid',
  /**
   * A WPT is not bound to what it came with: its `wth` is not the hash of the WIT presented with it,
   * its `tth` not that of the request's transaction token, its `oth` not that of the other tokens the
   * request carries, or its `htm` not the request's method.
   */
  workload_proof_unbound: 'workload_proof_unbound',
  /** A WPT whose `jti` the verifier accepted before from the same workload. */
  workload_replayed: 'workload_replayed',
  /**
   * An agent deployment credential is not one SPEC-WORKLOAD.md §4 defines: it fails the schema, has
   * no canonical JSON form, is larger or nests deeper than the verifier reads, or names a member
   * `__proto__`.
   */
  deployment_malformed: 'deployment_malformed',
  /** An agent deployment credential is past the end of its window. */
  deployment_expired: 'deployment_expired',
  /** An agent deployment credential is before the start of its window. */
  deployment_not_yet_valid: 'deployment_not_yet_valid',
  /**
   * An agent deployment credential names another agent, or another workload, than the one the
   * relying party expected: it is bound to someone else.
   */
  deployment_mismatch: 'deployment_mismatch',
  /**
   * The verifier is not set up to decide: it has no DID resolver or signature verifier, no status list
   * resolver for a credential that has a status, no `resolveDelegationChain` for a re-delegated
   * credential, no verifier for an Entity Card's accountability or attestations, or no status list
   * checker for an Entity Card that declares a revocation entry; an option such as `trustedRootIssuers`, `maxChainLength` or `dependencyTimeoutMs` has
   * a value it cannot use; a checker that wraps a library checker passed on neither the context
   * nor the entry it was given; or a status list checker with `verifyStatusList` whose fetch answers
   * no `text()`, for a body that is not JSON, which it cannot tell from a list secured as a compact JWT. For `caveatRefusal`, also a verdict that carries no `caveats` and
   * `unknownCaveats` to hold the call to, or a caveat the library does not interpret that the host
   * does not enforce. Of a workload's identity, also an X.509-SVID's chain handed over as bytes to a
   * verifier not set to trust a handshake for it, a TLS session resumed without the peer's chain,
   * or a WIT presented to a verifier set up to accept none.
   */
  configuration_error: 'configuration_error',
  /**
   * Transient. The DID document of a credential's issuer or of a status list's signer could not be
   * read: its host could not be reached or answered with something other than a document, the
   * resolver found none and gave no cause, or it threw.
   */
  did_unavailable: 'did_unavailable',
  /**
   * Transient. The trust bundle of a workload credential's trust domain could not be read: the
   * bundle source threw or answered something that is not a bundle. Or a JWT-SVID that names no
   * `kid` was checked against an authority the source chose that can verify no signature, and no
   * other authority verified it: the bundle, not the token, is at fault.
   */
  bundle_unavailable: 'bundle_unavailable',
  /**
   * Transient. The credential's status could not be read: the status list could not be fetched or
   * decoded, or the status list resolver or revocation checker threw or gave an answer that is not
   * one it may give.
   */
  status_unavailable: 'status_unavailable',
  /**
   * Transient. A dependency did not answer within its deadline, `dependencyTimeoutMs`, 5 seconds by
   * default: a DID resolver, a status list read, resolver or checker, a chain resolver, a revocation
   * checker, a trust bundle source, the record of the WPTs accepted, or a verifier the host
   * supplies. Or a check of a delegation chain did not finish within the time it has in all,
   * `totalTimeoutMs`, 30 seconds by default.
   */
  deadline_exceeded: 'deadline_exceeded',
  /**
   * Transient. A dependency the host supplies, such as a signature verifier, a chain resolver or a hop
   * proof verifier, threw or gave an answer that is not one it may give, or the verification itself
   * faulted, so no verdict was reached. Of a workload's identity or a deployment credential, also a
   * clock that threw or gave no instant, a record of the WPTs accepted that failed, or a lookup of
   * whom the relying party believes that failed.
   */
  runtime_error: 'runtime_error',
} as const);

/** A refusal code: one of {@link REFUSAL_CODES}. */
export type RefusalCode = (typeof REFUSAL_CODES)[keyof typeof REFUSAL_CODES];

/** The codes that say the verifier could not decide, rather than refused. */
const TRANSIENT: ReadonlySet<string> = new Set<RefusalCode>([
  'did_unavailable',
  'bundle_unavailable',
  'status_unavailable',
  'deadline_exceeded',
  'runtime_error',
]);

const CODES: ReadonlySet<string> = new Set<string>(Object.values(REFUSAL_CODES));

/** Whether `value` is one of the {@link REFUSAL_CODES}. */
export function isRefusalCode(value: unknown): value is RefusalCode {
  return typeof value === 'string' && CODES.has(value);
}

/**
 * Whether `code` is a transient refusal code: the verifier could not decide because something it
 * depends on failed, and the same request may succeed later. `false` for every other code, and for
 * a value that is not a refusal code.
 */
export function isTransientRefusal(code: unknown): boolean {
  return typeof code === 'string' && TRANSIENT.has(code);
}
