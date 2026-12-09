/**
 * X.509-SVID verification (SPIFFE X509-SVID §5, RFC 5280 §6, WIMSE mutual TLS §3).
 *
 * An X.509-SVID is a certificate chain that names one workload, by the one URI SAN of its leaf.
 * A chain proves nothing by itself: it is public, and anyone who has seen one can send it. It
 * names its caller only as the peer chain of the TLS connection the call arrived on, whose
 * handshake proved possession of the leaf's private key. So {@link verifyX509Svid} is handed that
 * connection's socket ({@link TlsPeer}), and reads the chain from it itself. A chain handed over as
 * bytes is refused, unless the host says by `trustCallerSuppliedChain` that a TLS handshake it
 * trusts authenticated them: never set that for a chain a caller sent as data in a header or a
 * body, which only a proxy that strips and sets the header on every request makes anything else.
 *
 * The leaf's trust domain alone selects the bundle the chain is checked against: the bundle source
 * is asked for that trust domain, with no key ID, and its `x509-svid` entries are the trust
 * anchors (SPIFFE Trust Domain and Bundle §4.2.1). The path must end at one of them. A CA of
 * another trust domain, however valid, is not one, and nor is a CA of this trust domain that the
 * bundle no longer holds.
 *
 * Two trust domains whose bundles hold one upstream root, as two SPIRE servers under one upstream
 * CA publish it, share that root as an anchor. A path through it is refused when an intermediate on
 * it carries a SPIFFE ID of another trust domain than the leaf's (X509-SVID §3.2), as every
 * intermediate a SPIRE server holds carries its own: one trust domain's SPIRE server cannot vouch
 * for a workload of the other. That is all a verifier can tell from the chain. An intermediate
 * with no SPIFFE ID still passes, and so does one that a compromised server, or anyone else the
 * upstream CA signs for, obtained naming the leaf's trust domain. Only URI name constraints the
 * upstream CA sets bind those, and they are applied when they are there (§4.2).
 *
 * Beyond RFC 5280, every rule X509-SVID states for a verifier holds: a leaf states basic
 * constraints with `cA` FALSE and a critical key usage (§4.1, §4.3, §5.2), and holds a key the
 * verifier would take from a signer; a signing certificate with a SPIFFE ID is an SVID, so its key
 * usage is critical (§4.3) and its SPIFFE ID has no path (§3.2). The path is searched as
 * `./x509-path.ts` says: each certificate's signature is checked at most once against each key,
 * however many paths reach it, and an RSA key's exponent is held to 65537 at most before it is
 * used, so a chain costs what its length does, not what its sender chooses. The verdict on a chain
 * is kept by what decides it, the chain, the anchors and the skew, and given again while every
 * certificate's window stands as it did (`./x509-verdicts.ts`), so a kept-alive connection, of
 * HTTP/1.1 or HTTP/2, or a pool of them presenting one chain, pays for its search once. What each
 * certificate of the chain, and each entry of the bundle, reads as is kept by a digest of its bytes
 * (`./x509-parses.ts`), and an object identifier costs what it is long (`./der.ts`), so judging the
 * chain again costs a digest of what it and the bundle hold, whatever their senders wrote into them.
 *
 * A resumed TLS session carries the peer's leaf alone ({@link TlsPeer}). A leaf an anchor signed
 * itself still verifies on one. A leaf that needs an intermediate cannot, and is refused as
 * `resumed`, not as a chain with no path: it is the server's setup, which the operator's log
 * names. A server for workloads whose SVIDs come through an intermediate, as under a SPIRE
 * upstream authority, is created with `secureOptions: crypto.constants.SSL_OP_NO_TICKET`, and keeps
 * no session store (no `newSession` or `resumeSession` handler), so that it resumes no session.
 *
 * Revocation is not checked: no CRL and no OCSP. SPIRE issues no CRLs by default, and the WIMSE
 * workload credentials draft (§9.4.1) relies on short certificate lifetimes, not revocation lists.
 * A compromised leaf stays admissible until its `notAfter`, and a compromised CA until the bundle
 * drops it.
 */

import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { booleanOption } from '../../utils/boolean-option.js';
import { clockToleranceOption } from '../../utils/clock-tolerance.js';
import { dependencyTimeout } from '../../utils/deadline.js';
import { sha256, sha256Digest, type Sha256Digest } from '../../utils/digest.js';
import { functionOption } from '../../utils/function-option.js';
import { readClock } from '../../utils/instant.js';
import { keyLookupCode } from '../../utils/key-lookup.js';
import { sanitizeForMessage } from '../../utils/message-text.js';
import { coded, type Coded, type RefusalCode } from '../../utils/refusal.js';
import { parseWorkloadId, type SpiffeId } from '../../utils/spiffe-id.js';
import { noAuthorityCode, type NoAuthorityCause, type TrustBundleSource } from '../../utils/trust-bundle.js';
import { DerError, sameBytes } from './der.js';
import { DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS } from './jwt-svid.js';
import { DEFAULT_CLOCK_TOLERANCE_SEC } from './signed-document.js';
import { derRuleBroken, tellPassedOver, x509Authorities } from './x509-anchors.js';
import { EXTENSION_OID, type ParsedCertificate } from './x509-certificate.js';
import { parsedCertificate } from './x509-parses.js';
import { findPath, isCritical, type PathFailure, type Unreached } from './x509-path.js';
import { UNAUTHENTICATED_CHAIN_DETAIL, firstAskOf, presentedChain, resumedSession, type TlsPeer } from './x509-peer.js';
import { tellMalformed, tellResumed } from './x509-told.js';
import { isAcceptedKey } from './x509-signature.js';
import { keepVerdict, keptVerdict, verdictKey, type VerdictGrounds } from './x509-verdicts.js';

/** The tag the operator's log names this verifier by. */
const LOG_TAG = '[x509-svid]';
/** Extended key usages a client's leaf may state (RFC 5280 §4.2.1.12). */
const CLIENT_AUTH = '1.3.6.1.5.5.7.3.2';
const ANY_EXTENDED_KEY_USAGE = '2.5.29.37.0';
/** What the operator's log says of a leaf refused as `resumed`, and how the server ends it. */
const RESUMED_CAUSE =
  'its TLS session was resumed, and a resumed session carries the leaf alone, with no intermediate to reach a trust anchor by. ' +
  'Set secureOptions: crypto.constants.SSL_OP_NO_TICKET on the TLS server, and keep no session store on it, no newSession or resumeSession handler, ' +
  'so that it resumes no session: sessionTimeout: 0 does not stop a TLS 1.3 ticket, and SSL_OP_NO_TICKET does not stop a TLS 1.2 session resumed from a store';

/** Options for {@link verifyX509Svid}. */
export interface X509SvidVerifyOptions {
  /**
   * Where trust bundles come from. It is asked for the leaf's trust domain, with no key ID and the
   * use `x509-svid`. Its entries whose `use` is `x509-svid` and whose first `x5c` value, standard
   * base64 DER, is a CA certificate are the trust anchors; every other entry is passed over, and
   * the operator's log says why, once for each (`./x509-anchors.ts`). The first 256 are read.
   */
  bundles: TrustBundleSource;
  /** Clock in epoch milliseconds (default `Date.now`). One that throws, or gives no instant, refuses the chain as `clock`. */
  now?: () => number;
  /** Clock skew allowed, in seconds (default `DEFAULT_CLOCK_TOLERANCE_SEC`, at most `MAX_CLOCK_TOLERANCE_SEC`). */
  clockToleranceSec?: number;
  /** How long `bundles` is waited for, in milliseconds (default {@link DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS}). */
  dependencyTimeoutMs?: number;
  /**
   * Take a chain handed over as bytes, on the host's word that a TLS handshake it trusts
   * authenticated them (default `false`). Left out, only the socket of a TLS connection is taken,
   * and its peer chain is read from the handshake itself.
   *
   * A chain is public, and anyone who has seen one can send it: bytes alone say nothing of who
   * sent them. Set this only where the bytes cannot have come from the caller as data. That holds
   * behind a proxy that terminates mutual TLS and overwrites the header it forwards the client
   * certificate in on every request, with no other way in to this host, and in a runtime whose TLS
   * layer hands the chain over as bytes. It never holds for a header a caller can set.
   */
  trustCallerSuppliedChain?: boolean;
}

/** An X.509-SVID that verified. */
export interface VerifiedX509Svid {
  /** The workload the leaf names. */
  spiffeId: SpiffeId;
  /** When the first certificate on the path expires, the trust anchor included, in epoch seconds. */
  expiresAt: number;
  /** SHA-256 of the leaf's DER: what evidence refers to. */
  digest: Sha256Digest;
  /** The leaf's `x5t#S256` (RFC 8705 §3.1): base64url SHA-256 of its DER, what a token bound to it confirms. */
  thumbprint: string;
}

/**
 * Why an X.509-SVID was refused.
 *
 * - `malformed`: no chain of one to eight DER certificates of 16 KiB or less: the TLS peer
 *   presented none, or what was handed over is neither a TLS connection's socket nor such a list;
 *   or one of the certificates does not parse, or is one RFC 5280 has no CA issue. The operator's
 *   log names the certificate and the rule it broke, once for each connection, and at most once a
 *   minute for each rule and whether the leaf broke it, the rest told as a count when the minute
 *   ends.
 * - `unauthenticated`: a chain handed over as bytes, to a verifier not told to take them
 *   (`trustCallerSuppliedChain`). Nothing says a TLS handshake proved the leaf's key, so nothing of
 *   the chain is read. The host's wiring is at fault, and a `detail` says what to pass.
 * - `subject`: the leaf does not hold exactly one URI SAN, or that URI is not the SPIFFE ID of a workload.
 * - `leaf`: the leaf is a CA, states no basic constraints, states no key usage, one that is not
 *   critical, or one without `digitalSignature` or with `keyCertSign` or `cRLSign`, states
 *   extended key usages without client authentication, or holds a key of a type, curve or size the
 *   verifier would not take from a signer.
 * - `resumed`: the socket's TLS session was resumed, and the peer chain is its leaf alone, which no
 *   trust anchor signed. A resumed session carries no intermediate, so no path can be built: the
 *   server resumed a session it should not have, and nothing is known against the chain. Its peer
 *   is told so whatever the bundle holds, as `trust-domain` is told on a full session: of a trust
 *   domain the source does not know too. The operator's log names the setting that ends it where
 *   the bundle holds X.509 authorities, once for each connection, and for each trust domain at most
 *   once a minute, the rest told as a count when the minute ends; and the cause, as for
 *   `trust-domain`, where it holds none.
 * - `trust-domain`: no X.509 authority vouches for the chain. There is no bundle for the leaf's
 *   trust domain, or no usable X.509 authority in it, or no path from the leaf reaches one: none is
 *   named as an issuer, one named may not issue for the leaf, or no issuer named verifies a
 *   signature, or verifies one by an algorithm or a key this verifier takes. The presenter is told
 *   the same of each, since the bundle decides between them and the chain alone does not, and the
 *   operator's log says which, and apart from them a bundle whose every X.509 authority was passed
 *   over for how it is written.
 * - `unavailable`: the bundle could not be read: the source threw, answered with something that is
 *   not a list, or did not answer in time. Nothing is known against the chain.
 * - `chain`: the first path that reached a trust anchor, each signature on it verified, breaks a
 *   path length or URI name constraint, carries a critical extension this verifier does not know,
 *   or crosses name constraints of a type it does not apply. A path through a signing certificate
 *   whose SPIFFE ID has a path, or whose key usage is absent or not critical though it has a SPIFFE
 *   ID, or through an intermediate whose SPIFFE ID names another trust domain than the leaf's,
 *   reaches no trust anchor, and is `trust-domain`.
 * - `algorithm` / `signature`: no longer given; a chain whose signatures do not verify, or are by an
 *   algorithm or a key this verifier does not take, reaches no trust anchor, and is `trust-domain`.
 *   Kept so that code that names them still compiles (DEPRECATIONS.md).
 * - `expired` / `not-yet-valid`: a certificate on the path, the trust anchor included, is outside its validity.
 * - `clock`: the verifier's clock threw or gave no instant.
 */
export type X509SvidRejection =
  | 'malformed'
  | 'unauthenticated'
  | 'subject'
  | 'leaf'
  | 'resumed'
  | 'trust-domain'
  | 'unavailable'
  | 'chain'
  | 'algorithm'
  | 'signature'
  | 'expired'
  | 'not-yet-valid'
  | 'clock';

/**
 * The outcome of {@link verifyX509Svid}. A refusal carries its refusal code: `trust-domain` is
 * `key_not_authorized`, for a trust domain the source does not know, for one whose bundle holds no
 * X.509 authority, and for a chain no authority of it vouches for, so that no presenter can map
 * which trust domains the verifier federates with; the operator's log says which it was. `unavailable` is `deadline_exceeded` when
 * the source did not answer in time and `did_unavailable` otherwise. `unauthenticated` is
 * `configuration_error`, with a `detail` in the verifier's words, and so is `resumed`, which a
 * presenter may be told: it knows its own session.
 */
export type X509SvidResult = { ok: true; svid: VerifiedX509Svid } | ({ ok: false; reason: X509SvidRejection; detail?: string } & Coded);

const PATH_CODES: Record<PathFailure, RefusalCode> = {
  chain: 'chain_invalid',
  expired: 'delegation_expired',
  'not-yet-valid': 'delegation_not_yet_valid',
};

/** Why no path reached a trust anchor, as the operator's log says it. */
const UNREACHED_CAUSES: Record<Unreached, NoAuthorityCause> = {
  'no-issuer': 'its chain names no authority of its bundle as an issuer',
  'may-not-issue': 'a signing certificate its chain names may not issue for it',
  signature: 'no issuer its chain names verifies a signature of it',
  algorithm: 'a signature of its chain is by an algorithm or a key the verifier does not take',
};

/** What a path search says of a chain, as it is kept: the verifier's verdict, or why no path reached a trust anchor. */
type PathVerdict = X509SvidResult | { readonly unreached: Unreached };

const rejected = (reason: X509SvidRejection, code: RefusalCode, detail?: string): X509SvidResult => ({
  ok: false,
  reason,
  ...coded(code),
  ...(detail !== undefined ? { detail } : {}),
});

/**
 * Verify the certificate chain of the peer of a TLS connection, read from the connection's socket:
 * leaf first, then its intermediates in any order, the root among them or not. A chain handed
 * over as bytes instead is verified the same way, and only when `trustCallerSuppliedChain` says
 * the host vouches for them. Nothing about the peer or its chain makes it throw, and nothing the
 * bundle source or the clock does: every failure is a refusal with its reason, and the source is
 * waited for no longer than `dependencyTimeoutMs`. The chain is read from the socket, and copied,
 * before anything awaits.
 *
 * @throws {TypeError} when `bundles` is not a function, `now` is given and is not one,
 *   `dependencyTimeoutMs` is not a number of milliseconds within its bound, or
 *   `trustCallerSuppliedChain` is given and is neither `true` nor `false`.
 * @throws {RangeError} when `clockToleranceSec` is not a length of time within its bound.
 */
export async function verifyX509Svid(peer: TlsPeer | readonly Uint8Array[], options: X509SvidVerifyOptions): Promise<X509SvidResult> {
  functionOption('bundles', options.bundles);
  functionOption('now', options.now, { optional: true });
  const toleranceMs = clockToleranceOption(options.clockToleranceSec, DEFAULT_CLOCK_TOLERANCE_SEC) * 1000;
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs, '', DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS);
  const presented = presentedChain(peer, booleanOption('trustCallerSuppliedChain', options.trustCallerSuppliedChain, false));
  const resumed = resumedSession(peer);
  if (presented === 'unauthenticated') return rejected('unauthenticated', 'configuration_error', UNAUTHENTICATED_CHAIN_DETAIL);
  if (presented === 'malformed') return rejected('malformed', 'delegation_malformed');
  const certificates: ParsedCertificate[] = [];
  for (const [index, der] of presented.entries()) {
    try {
      certificates.push(await parsedCertificate(der));
    } catch (error) {
      // The presenter is told it is malformed; the operator, which rule it broke, once for the connection, at the pace of the
      // path, by the rule and whether the leaf broke it. Nothing of a chain that does not parse was checked, so the trust domain
      // its leaf names, or an OID the rule's words name, is the presenter's choice, and no key of the pace.
      const line = `${LOG_TAG} refused a peer chain as malformed: its ${index === 0 ? 'leaf' : `certificate ${index + 1}`} is ${sanitizeForMessage(derRuleBroken(error), 255)}`;
      if (firstAskOf(peer as TlsPeer)) tellMalformed(error instanceof DerError ? error.rule : undefined, index === 0, line);
      return rejected('malformed', 'delegation_malformed');
    }
  }
  const [leaf, ...rest] = certificates;
  if (leaf === undefined) return rejected('malformed', 'delegation_malformed');
  // X509-SVID §2: exactly one URI SAN, and it is the SPIFFE ID.
  const spiffeId = leaf.uris.length === 1 ? parseWorkloadId(leaf.uris[0]) : undefined;
  if (spiffeId === undefined) return rejected('subject', 'delegation_malformed');
  if (!isClientLeaf(leaf) || !(await isAcceptedKey(leaf))) return rejected('leaf', 'delegation_malformed');

  const { trustDomain } = spiffeId;
  const looked = await x509Authorities(options.bundles, trustDomain, timeoutMs);
  if (!looked.ok && looked.reason === 'unavailable') return rejected('unavailable', keyLookupCode(looked));
  // From here on, what no authority of the bundle vouches for is refused alike, whatever the bundle holds.
  const unvouched: Unvouched = { peer, trustDomain, leafAlone: resumed && rest.length === 0, anchored: false };
  if (!looked.ok) return refuseUnvouched(unvouched, 'the bundle source knows no such trust domain');
  const { anchors, passedOver } = looked.key;
  tellPassedOver(LOG_TAG, trustDomain, passedOver);
  if (anchors.length === 0) {
    const cause = passedOver.length === 0 ? 'its bundle holds no authority of this kind' : 'each authority of this kind its bundle holds was passed over, for the cause logged when it was first read';
    return refuseUnvouched(unvouched, cause);
  }
  const nowMs = readClock(options.now ?? Date.now);
  if (nowMs === undefined) return rejected('clock', 'runtime_error');

  // The verdict is kept by what decides it, and given again while the clock stands as it did.
  const grounds: VerdictGrounds = { chain: certificates, anchors, nowMs, toleranceMs };
  const key = await verdictKey(grounds);
  let verdict = keptVerdict<PathVerdict>(key, grounds);
  if (verdict === undefined) {
    verdict = await pathVerdict(spiffeId, grounds);
    keepVerdict(key, grounds, verdict);
  }
  // Refused as the session and the cause say, on each request: one chain is kept alike for a resumed session and a full one.
  return 'unreached' in verdict ? refuseUnvouched({ ...unvouched, anchored: true }, UNREACHED_CAUSES[verdict.unreached]) : verdict;
}

/** What refusing a chain no authority vouches for rests on: whose it is, whether its session carries the leaf alone, and whether the bundle holds X.509 authorities. */
interface Unvouched {
  readonly peer: TlsPeer | readonly Uint8Array[];
  readonly trustDomain: string;
  readonly leafAlone: boolean;
  readonly anchored: boolean;
}

/**
 * The refusal of a chain no authority of its trust domain's bundle vouches for, given alike
 * whatever the bundle holds, so that a presenter cannot tell a trust domain this verifier
 * federates with from one it does not, nor what its bundle holds: `resumed` on a session that
 * carries the leaf alone, which its peer knows and which decides it alone, and `trust-domain`
 * otherwise. The operator's log says why: the resumed session, where the bundle holds authorities
 * a full handshake's intermediates may reach, once for the connection and for its trust domain at
 * the pace of the path; `cause` otherwise ({@link noAuthorityCode}).
 */
function refuseUnvouched({ peer, trustDomain, leafAlone, anchored }: Unvouched, cause: NoAuthorityCause): X509SvidResult {
  if (!leafAlone) return rejected('trust-domain', noAuthorityCode(LOG_TAG, trustDomain, 'x509-svid', cause));
  if (!anchored) noAuthorityCode(LOG_TAG, trustDomain, 'x509-svid', cause);
  else if (firstAskOf(peer as TlsPeer)) tellResumed(trustDomain, `${LOG_TAG} refused an X.509-SVID of ${sanitizeForMessage(trustDomain, 255)}: ${RESUMED_CAUSE}`);
  return rejected('resumed', 'configuration_error');
}

/** What a path from the leaf, through the chain's intermediates, to one of the anchors says of the chain. */
async function pathVerdict(spiffeId: SpiffeId, { chain, anchors, nowMs, toleranceMs }: VerdictGrounds): Promise<PathVerdict> {
  const [leaf, ...rest] = chain as [ParsedCertificate, ...ParsedCertificate[]];
  // A presented certificate that is a trust anchor is the anchor, never an intermediate; one presented twice is one intermediate.
  const intermediates = rest.filter(
    (certificate, index) => !anchors.some((anchor) => sameBytes(anchor.der, certificate.der)) && rest.findIndex((other) => sameBytes(other.der, certificate.der)) === index,
  );
  const found = await findPath(leaf, { trustDomain: spiffeId.trustDomain, anchors, intermediates, nowMs, toleranceMs });
  if ('unreached' in found) return found;
  if ('failure' in found) return rejected(found.failure, PATH_CODES[found.failure]);
  const { path } = found;
  return {
    ok: true,
    svid: {
      spiffeId,
      expiresAt: Math.floor(Math.min(...path.map((certificate) => certificate.notAfter)) / 1000),
      digest: await sha256Digest(leaf.der),
      thumbprint: base64urlEncodeFromBytes(await sha256(leaf.der)),
    },
  };
}

/**
 * Whether a leaf may authenticate a TLS client (X509-SVID §4.1, §4.3, §4.4, §5.2): it states basic
 * constraints, and they say it is no CA, since one that states none does not say so; and its key
 * usage is critical, with `digitalSignature` and with neither `keyCertSign` nor `cRLSign`.
 */
function isClientLeaf(leaf: ParsedCertificate): boolean {
  const usage = leaf.keyUsage;
  if (leaf.basicConstraints === undefined || leaf.basicConstraints.ca || usage === undefined || !isCritical(leaf, EXTENSION_OID.keyUsage)) return false;
  if (!usage.has('digitalSignature') || usage.has('keyCertSign') || usage.has('cRLSign')) return false;
  const extended = leaf.extKeyUsage;
  return extended === undefined || extended.includes(CLIENT_AUTH) || extended.includes(ANY_EXTENDED_KEY_USAGE);
}
