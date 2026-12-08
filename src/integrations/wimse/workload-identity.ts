/**
 * One identity rule for every form a workload presents: a JWT-SVID, an X.509-SVID from the TLS
 * layer, or a WIT with the WPT that proves its holder. Each is verified as its own specification
 * says, into one {@link WorkloadIdentity}, so whatever reads the identity afterwards, a deployment
 * check, a policy, a contract, reads the SPIFFE ID and when its attestation ends, and need not know
 * or care which form it came from.
 *
 * Every form names exactly one workload by one SPIFFE ID (draft-ietf-wimse-workload-creds-03 §4,
 * SPIFFE X509-SVID §2, JWT-SVID §3.1, WIT-SVID §3.1), in the one spelling every SPIFFE ID here is
 * compared in, and every form is checked against the bundle of the trust domain that ID names, the
 * authorities of its own kind alone.
 */

import { audienceOption } from '../../utils/audience.js';
import { booleanOption } from '../../utils/boolean-option.js';
import { clockToleranceOption } from '../../utils/clock-tolerance.js';
import { dependencyTimeout } from '../../utils/deadline.js';
import type { Sha256Digest } from '../../utils/digest.js';
import { functionOption } from '../../utils/function-option.js';
import { isRecord } from '../../utils/guards.js';
import { numberOption } from '../../utils/number-option.js';
import { coded, type Coded } from '../../utils/refusal.js';
import {
  DEFAULT_CLOCK_TOLERANCE_SEC,
  DEFAULT_MAX_JWT_SVID_LIFETIME_SEC,
  DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS,
  MAX_JWT_SVID_LIFETIME_SEC,
  verifyJwtSvid,
  verifyX509Svid,
  type JwtSvidRejection,
  type TlsPeer,
  type TrustBundleSource,
  type X509SvidRejection,
} from '../spiffe/index.js';
import {
  checkWorkloadProof,
  workloadProofSettings,
  type PresentedWorkloadProof,
  type WorkloadProofOptions,
  type WorkloadProofRejection,
  type WorkloadProofSettings,
} from './workload-proof.js';
import type { WorkloadCredentialForm } from '../../utils/workload-credential-forms.js';

/**
 * What a workload presents to say who it is:
 * - `{ svid }`: a JWT-SVID for this verifier's audience, a bearer token;
 * - `{ x509Svid }`: the socket of the mutual TLS connection the call arrived on (`TlsPeer`, as a
 *   Node request's `socket` is), from which the verifier reads the peer's chain itself, as the
 *   handshake authenticated it. A chain as bytes, leaf first, is taken only by a verifier whose
 *   `trustCallerSuppliedChain` says the host vouches for them, and never one a caller sent as data;
 * - `{ wit, proof, request }`: a WIT, its WPT and the request they arrived with (`readWorkloadProof`).
 */
export type PresentedWorkload = { svid: string } | { x509Svid: TlsPeer | readonly Uint8Array[] } | PresentedWorkloadProof;

export { WORKLOAD_CREDENTIAL_FORMS, type WorkloadCredentialForm } from '../../utils/workload-credential-forms.js';

/** A workload identity that verified, whatever form it was presented in. */
export interface WorkloadIdentity {
  /** The workload's SPIFFE ID, in its one accepted spelling. */
  spiffeId: string;
  /** When the credential that attests it ends, in epoch milliseconds. */
  expiresAt: number;
  /**
   * The form it was presented in, which an enforcement point states in its record. A JWT-SVID
   * proves no key: it is a bearer token, and where one is enough to prove its caller is the
   * enforcement point's to decide.
   */
  form: WorkloadCredentialForm;
  /** SHA-256 of the credential: the compact JWT-SVID or WIT, or the leaf certificate's DER. */
  digest: Sha256Digest;
  /**
   * The key the caller proved it holds, as a `cnf` claim names one: the leaf certificate's
   * `x5t#S256` for an X.509-SVID (RFC 8705), the WIT's key's `jkt` for a WIT (RFC 7638). A JWT-SVID
   * is a bearer token, and proves no key.
   */
  confirmation?: { 'x5t#S256': string } | { jkt: string };
  /** The `tth` a WPT bound the request's transaction token by, when the request carries one. */
  transactionToken?: string;
}

/**
 * Why a workload identity was refused: the form's own reason after its prefix, `svid-` for a
 * JWT-SVID, `x509-` for an X.509-SVID, `wit-` or `proof-` for a WIT and its WPT; `wit-unaccepted`
 * for a WIT presented to a verifier configured to accept none; and `form` for what is none of the
 * forms, or more than one of them, an attestation of a host's own counted among them.
 */
export type WorkloadIdentityRejection = `svid-${JwtSvidRejection}` | `x509-${X509SvidRejection}` | WorkloadProofRejection | 'wit-unaccepted' | 'form';

/** The outcome of {@link WorkloadIdentityVerifier.verify}. */
export type WorkloadIdentityResult = { ok: true; identity: WorkloadIdentity } | ({ ok: false; reason: WorkloadIdentityRejection; detail?: string } & Coded);

/** Options for {@link createWorkloadIdentityVerifier}. */
export interface WorkloadIdentityOptions {
  /** The trust bundles of the trust domains whose workloads may call: one source for every form. */
  bundles: TrustBundleSource;
  /** This verifier's name: the audience a JWT-SVID must name. */
  audience: string;
  /** How WITs and their proofs are accepted. Without it, a WIT is refused, and never taken without its proof. */
  workloadProofs?: WorkloadProofOptions;
  /** Clock in epoch milliseconds (default `Date.now`). */
  now?: () => number;
  /** Clock skew allowed on every form, in seconds (default `DEFAULT_CLOCK_TOLERANCE_SEC`, at most `MAX_CLOCK_TOLERANCE_SEC`). */
  clockToleranceSec?: number;
  /** Longest JWT-SVID lifetime accepted, in seconds (default `DEFAULT_MAX_JWT_SVID_LIFETIME_SEC`, at most `MAX_JWT_SVID_LIFETIME_SEC`). */
  maxJwtSvidLifetimeSec?: number;
  /**
   * How long one verification may wait on its dependencies, in milliseconds (default
   * `DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS`): the bundle source, and for a WIT the replay store after
   * it, within one allowance between them, so no form waits longer than this in all.
   */
  dependencyTimeoutMs?: number;
  /**
   * Take an X.509-SVID's chain handed over as bytes, on the host's word that a TLS handshake it
   * trusts authenticated them (default `false`). Left out, `x509Svid` is the socket of the TLS
   * connection, and bytes are refused as `x509-unauthenticated`: a chain is public, and one read
   * from a header a caller can set names whoever the caller likes (`X509SvidVerifyOptions`).
   */
  trustCallerSuppliedChain?: boolean;
}

/** Verifies a workload's identity, whatever form it is presented in. */
export interface WorkloadIdentityVerifier {
  /** Verify what a workload presents. Nothing about it makes this throw, and nothing a dependency does. */
  verify(presented: unknown): Promise<WorkloadIdentityResult>;
}

/**
 * Create the one verifier of workload identity, its options checked once.
 *
 * @throws {TypeError} when `bundles` or `now` is not a function, `audience` is not a name,
 *   `dependencyTimeoutMs` is not a wait a timer can keep, `trustCallerSuppliedChain` is neither
 *   `true` nor `false`, or `workloadProofs` is given and is not what {@link workloadProofSettings}
 *   takes.
 * @throws {RangeError} when a clock skew or a lifetime is not one within its bound.
 */
export function createWorkloadIdentityVerifier(options: WorkloadIdentityOptions): WorkloadIdentityVerifier {
  functionOption('bundles', options.bundles);
  functionOption('now', options.now, { optional: true });
  const audience = audienceOption('audience', options.audience);
  const clockToleranceSec = clockToleranceOption(options.clockToleranceSec, DEFAULT_CLOCK_TOLERANCE_SEC);
  const maxLifetimeSec = numberOption('maxJwtSvidLifetimeSec', options.maxJwtSvidLifetimeSec, DEFAULT_MAX_JWT_SVID_LIFETIME_SEC, {
    least: 1,
    most: MAX_JWT_SVID_LIFETIME_SEC,
  });
  const dependencyTimeoutMs = dependencyTimeout(options.dependencyTimeoutMs, '', DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS);
  const trustCallerSuppliedChain = booleanOption('trustCallerSuppliedChain', options.trustCallerSuppliedChain, false);
  const { bundles } = options;
  const now = options.now ?? Date.now;
  const proofs: WorkloadProofSettings | undefined =
    options.workloadProofs === undefined
      ? undefined
      : workloadProofSettings(options.workloadProofs, { bundles, toleranceSec: clockToleranceSec, timeoutMs: dependencyTimeoutMs });
  const shared = { bundles, now, clockToleranceSec, dependencyTimeoutMs };

  return {
    async verify(presented) {
      const read = formOf(presented);
      if (read === undefined) return { ok: false, reason: 'form', ...coded('delegation_malformed') };
      if (read.form === 'jwt-svid') {
        const svid = await verifyJwtSvid(read.svid, { ...shared, audience, maxLifetimeSec });
        if (!svid.ok) return { ...svid, reason: `svid-${svid.reason}` };
        const { spiffeId, expiresAt, digest } = svid.svid;
        return verified({ spiffeId: spiffeId.id, expiresAt: expiresAt * 1000, form: 'jwt-svid', digest });
      }
      if (read.form === 'x509-svid') {
        const x509 = await verifyX509Svid(read.peer, { ...shared, trustCallerSuppliedChain });
        if (!x509.ok) return { ...x509, reason: `x509-${x509.reason}` };
        const { spiffeId, expiresAt, digest, thumbprint } = x509.svid;
        return verified({ spiffeId: spiffeId.id, expiresAt: expiresAt * 1000, form: 'x509-svid', digest, confirmation: { 'x5t#S256': thumbprint } });
      }
      if (proofs === undefined) return { ok: false, reason: 'wit-unaccepted', ...coded('configuration_error') };
      const proof = await checkWorkloadProof(read.presented, proofs, now);
      if (!proof.ok) return proof;
      const { spiffeId, expiresAt, digest, keyThumbprint, transactionToken } = proof.verified;
      return verified({
        spiffeId: spiffeId.id,
        expiresAt: expiresAt * 1000,
        form: 'wit',
        digest,
        confirmation: { jkt: keyThumbprint },
        ...(transactionToken !== undefined ? { transactionToken } : {}),
      });
    },
  };
}

/** What a workload presented, read once, as the one form it is in. */
type ReadForm =
  | { form: 'jwt-svid'; svid: unknown }
  | { form: 'x509-svid'; peer: TlsPeer | readonly Uint8Array[] }
  | { form: 'wit'; presented: PresentedWorkloadProof };

/**
 * The member that names each form a workload is described in: the credential of each form a
 * workload presents, and `attestation`, what a host attested of the workload itself. A host's
 * attestation is no credential, and no verifier is presented one, but it is a form all the same:
 * the rule that a workload is described in exactly one form counts it, so that the rule is kept
 * here and nowhere else.
 */
const FORM_MEMBERS = ['svid', 'x509Svid', 'wit', 'attestation'] as const;

/** A member that names a form ({@link FORM_MEMBERS}). */
export type WorkloadFormMember = (typeof FORM_MEMBERS)[number];

/** The one form `described` names, by its member: `undefined` when it names none, or more than one. */
function oneFormOf(described: object): WorkloadFormMember | undefined {
  const named = FORM_MEMBERS.filter((member) => member in described);
  return named.length === 1 ? named[0] : undefined;
}

/**
 * Whether `described` names the form of `member` and no other, by the one rule the verifier reads
 * a form by. It is for a reader that takes one form itself, as an enforcement point takes what its
 * host attested: an attestation beside a credential is not an attestation alone, and what is
 * handed to the verifier instead is refused as `form`, whatever either of the two says.
 */
export function presentsOnly<M extends WorkloadFormMember>(described: object, member: M): described is Record<M, unknown> {
  return oneFormOf(described) === member;
}

/**
 * What `presented` is, read once and copied: `undefined` when it is no object, names no form or
 * more than one, names what a host attested, which is no credential, or throws when it is read.
 * The checks after this read the copy alone, so what says one thing when it is checked and another
 * when it is used is held to what it said first.
 */
function formOf(presented: unknown): ReadForm | undefined {
  try {
    if (!isRecord(presented)) return undefined;
    const named = oneFormOf(presented);
    if (named === 'svid') return { form: 'jwt-svid', svid: presented.svid };
    // The socket, or the bytes, as they were handed over: the X.509 verifier reads either once, and copies what it reads, before it awaits.
    if (named === 'x509Svid') return { form: 'x509-svid', peer: presented.x509Svid as TlsPeer | readonly Uint8Array[] };
    if (named !== 'wit') return undefined;
    return { form: 'wit', presented: { wit: presented.wit, proof: presented.proof, request: requestOf(presented.request) } as PresentedWorkloadProof };
  } catch {
    return undefined;
  }
}

/** A copy of the request a WIT arrived with: its members, and its other tokens, as they read now. */
function requestOf(request: unknown): unknown {
  if (!isRecord(request)) return request;
  const { method, path, transactionToken, otherTokens } = request;
  return {
    method,
    path,
    ...(transactionToken !== undefined ? { transactionToken } : {}),
    ...(otherTokens !== undefined ? { otherTokens: isRecord(otherTokens) ? Object.fromEntries(Object.entries(otherTokens)) : otherTokens } : {}),
  };
}

const verified = (identity: WorkloadIdentity): WorkloadIdentityResult => ({ ok: true, identity });
