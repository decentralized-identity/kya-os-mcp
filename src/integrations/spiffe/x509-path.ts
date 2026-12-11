/**
 * The path search of an X.509-SVID verifier (RFC 5280 §6, X509-SVID §3.2, §4.3, §5): a path from a
 * leaf, through the intermediates its peer presented, to a trust anchor of the leaf's trust domain,
 * and why none holds when none does.
 *
 * Every candidate issuer is tried, so a CA rotated out of the bundle, or a bad intermediate beside a
 * good one, does not hide a path that holds. Each certificate's signature is checked at most once
 * against each key, however many paths reach it, and the search tries no more than
 * {@link MAX_PATH_STEPS} issuers, so a chain costs what its length does, not what its sender chooses.
 */

import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { parseSpiffeId } from '../../utils/spiffe-id.js';
import { sameBytes } from './der.js';
import { EXTENSION_OID, allowsClientAuth, isSelfIssued, type ParsedCertificate, type UriNameConstraints } from './x509-certificate.js';
import { MAX_X509_CHAIN_LENGTH } from './x509-peer.js';
import { verifyCertificateSignature } from './x509-signature.js';

/**
 * The most issuers one chain's path search may try: a chain of eight across a rotation or two
 * tries a dozen. No signature is checked twice against one key, so it checks no more than that.
 */
export const MAX_PATH_STEPS = 64;
/** A URI of the `spiffe` scheme, in any case: one a signing certificate holds is taken as its SPIFFE ID. */
const SPIFFE_SCHEME = /^spiffe:/i;
/** The extensions a certificate on the path may mark critical: the ones this verifier applies or may pass over. */
const KNOWN_CRITICAL: ReadonlySet<string> = new Set(Object.values(EXTENSION_OID));

/**
 * Why a path that reaches a trust anchor, each signature on it verified, does not hold: it breaks
 * a constraint (`chain`), or a certificate on it is outside its window.
 */
export type PathFailure = 'chain' | 'expired' | 'not-yet-valid';

/**
 * Why no path reaches a trust anchor: no issuer of the name a certificate states (`no-issuer`),
 * a signing certificate that may not issue for the leaf, a signature its issuer's key does not
 * verify, or one by an algorithm or a key the verifier does not take.
 */
export type Unreached = 'no-issuer' | 'may-not-issue' | 'signature' | 'algorithm';

/** What a path is searched among, and the clock it is held to. */
export interface PathQuestion {
  /** The leaf's trust domain. */
  readonly trustDomain: string;
  readonly anchors: readonly ParsedCertificate[];
  /** The presented intermediates, none of them an anchor and none twice. */
  readonly intermediates: readonly ParsedCertificate[];
  readonly nowMs: number;
  readonly toleranceMs: number;
}

/**
 * What a path search finds: a path that holds, leaf first and trust anchor last; why the first path
 * that reached a trust anchor does not hold; or why none reached one.
 */
export type PathFound = { readonly path: ParsedCertificate[] } | { readonly failure: PathFailure } | { readonly unreached: Unreached };

/**
 * A path from `leaf` to a trust anchor that holds, or why none does: why the first path that
 * reached a trust anchor was refused; else why none reached one, `may-not-issue` when a signing
 * certificate that may not issue for the leaf was passed over, `signature` when an issuer's key did
 * not verify, `algorithm` when one could not be used, and `no-issuer` when no issuer was found. Only
 * a path that reached a trust anchor says anything a trust anchor did not decide alone; the
 * verifier refuses every other as it refuses a trust domain it holds no bundle for.
 */
export async function findPath(leaf: ParsedCertificate, question: PathQuestion): Promise<PathFound> {
  const search: PathSearch = { ...question, steps: 0, checked: new Map(), keys: new Map(), signature: false, algorithm: false, mayNotIssue: false };
  const path = await extendPath([leaf], search);
  if (path !== undefined) return { path };
  if (search.failure !== undefined) return { failure: search.failure };
  return { unreached: search.mayNotIssue ? 'may-not-issue' : search.signature ? 'signature' : search.algorithm ? 'algorithm' : 'no-issuer' };
}

/**
 * Whether a certificate may sign others (X509-SVID §3.2, §4.3): a CA, with `keyCertSign` among its
 * key usages. A trust anchor that states no key usage is taken, as RFC 5280 §6.2 lets an anchor be.
 */
export function isSigning(certificate: ParsedCertificate, anchor: boolean): boolean {
  if (certificate.basicConstraints?.ca !== true) return false;
  return certificate.keyUsage === undefined ? anchor : certificate.keyUsage.has('keyCertSign');
}

/**
 * Whether a signing certificate may stand on a path to a leaf of `trustDomain` as X509-SVID has
 * one stand. One with a SPIFFE ID is an SVID: its key usage is critical (§4.3), and each SPIFFE ID
 * it carries is a trust domain's alone, with no path (§3.2). An intermediate's names the leaf's
 * trust domain (§3.2's SHOULD, which every SPIRE server's intermediate keeps); a trust anchor's
 * may name another, as the bundle's owner chose to hold it. A URI of the `spiffe` scheme that is
 * no SPIFFE ID in its one spelling names no trust domain, and is refused. A certificate with no
 * SPIFFE ID, as an upstream CA's, is held to none of this.
 *
 * And one that states extended key usages, a trust anchor too, states client authentication, or
 * any usage, among them. RFC 5280 gives the extension no meaning on a CA; a CA is limited by it in
 * practice, to email or to servers alone, OpenSSL holds what a CA issues to the usages it states,
 * and the BetterTLS path building suite expects a verifier to. X509-SVID §4.4 lets a signing
 * certificate state the extension and notes that validators differ on whether it binds what is
 * issued below: this one holds that it does. An X.509-SVID authenticates a TLS client, so a CA
 * limited to anything else issues none.
 */
function mayIssueFor(certificate: ParsedCertificate, trustDomain: string, anchor: boolean): boolean {
  if (!allowsClientAuth(certificate)) return false;
  const ids = certificate.uris.filter((uri) => SPIFFE_SCHEME.test(uri));
  if (ids.length === 0) return true;
  if (!isCritical(certificate, EXTENSION_OID.keyUsage)) return false;
  return ids.every((uri) => {
    const id = parseSpiffeId(uri);
    return id !== undefined && id.path === '' && (anchor || id.trustDomain === trustDomain);
  });
}

/** Whether `certificate` holds the extension of `oid`, marked critical. */
export function isCritical(certificate: ParsedCertificate, oid: string): boolean {
  return certificate.extensions.some((extension) => extension.oid === oid && extension.critical);
}

/** A search for a path, and what it has found against the chain so far. */
interface PathSearch extends PathQuestion {
  /** How many issuers it has tried. */
  steps: number;
  /** Each certificate's signature checks so far: whether it verified, by the issuer key that was checked. */
  readonly checked: Map<ParsedCertificate, Map<string, boolean>>;
  /** Each issuer's key, as text to look a check up by. */
  readonly keys: Map<ParsedCertificate, string>;
  signature: boolean;
  algorithm: boolean;
  /** Whether a signing certificate that may not issue for the leaf was passed over. */
  mayNotIssue: boolean;
  /** Why the first path that reached a trust anchor was refused. */
  failure?: PathFailure;
}

/**
 * A path from the leaf to a trust anchor that holds, built from `path` upwards: each issuer is a
 * trust anchor, or a presented signing certificate not on the path yet, whose subject is the name
 * the certificate below states as its issuer and whose key verifies its signature. Every
 * candidate is tried, so a CA rotated out of the bundle, or a bad intermediate beside a good one,
 * does not hide a path that holds; one that may not issue for the leaf's trust domain
 * ({@link mayIssueFor}) is passed over before its signature is checked. The search ends after
 * {@link MAX_PATH_STEPS}.
 */
async function extendPath(path: ParsedCertificate[], search: PathSearch): Promise<ParsedCertificate[] | undefined> {
  const child = path[path.length - 1];
  if (child === undefined) return undefined;
  for (const anchor of search.anchors) {
    if (!sameBytes(anchor.subject, child.issuer) || !mayIssue(anchor, search, true) || !(await signedBy(child, anchor, search))) continue;
    const complete = [...path, anchor];
    const failure = pathFailure(complete, search);
    if (failure === undefined) return complete;
    search.failure ??= failure;
  }
  if (path.length >= MAX_X509_CHAIN_LENGTH) return undefined;
  for (const candidate of search.intermediates) {
    if (path.includes(candidate) || !sameBytes(candidate.subject, child.issuer) || !isSigning(candidate, false)) continue;
    if (!mayIssue(candidate, search, false) || !(await signedBy(child, candidate, search))) continue;
    const found = await extendPath([...path, candidate], search);
    if (found !== undefined) return found;
  }
  return undefined;
}

/** Whether a signing certificate may issue for the leaf; one that may not is passed over, and the search notes it. */
function mayIssue(certificate: ParsedCertificate, search: PathSearch, anchor: boolean): boolean {
  if (mayIssueFor(certificate, search.trustDomain, anchor)) return true;
  search.mayNotIssue = true;
  return false;
}

/**
 * Whether `issuer`'s key signed `child`, checked once whichever path asks: an issuer is asked only
 * when its subject is the name `child` states, so its key alone tells two issuers apart.
 */
async function signedBy(child: ParsedCertificate, issuer: ParsedCertificate, search: PathSearch): Promise<boolean> {
  if (search.steps >= MAX_PATH_STEPS) return false;
  search.steps += 1;
  let key = search.keys.get(issuer);
  if (key === undefined) {
    key = base64urlEncodeFromBytes(issuer.spki);
    search.keys.set(issuer, key);
  }
  let checks = search.checked.get(child);
  if (checks === undefined) {
    checks = new Map();
    search.checked.set(child, checks);
  }
  const known = checks.get(key);
  if (known !== undefined) return known;
  const check = await verifyCertificateSignature(child, issuer);
  if (check === 'signature') search.signature = true;
  if (check === 'algorithm') search.algorithm = true;
  checks.set(key, check === 'verified');
  return check === 'verified';
}

/** Why a complete path, leaf first and trust anchor last, does not hold; `undefined` when it does. */
function pathFailure(path: readonly ParsedCertificate[], clock: { nowMs: number; toleranceMs: number }): PathFailure | undefined {
  if (path.some((certificate) => certificate.extensions.some((extension) => extension.critical && !KNOWN_CRITICAL.has(extension.oid)))) return 'chain';
  if (!withinPathLengths(path) || !withinNameConstraints(path)) return 'chain';
  for (const certificate of path) {
    const breach = windowBreach(certificate, clock);
    if (breach !== undefined) return breach;
  }
  return undefined;
}

/**
 * Where `clock` stands against a certificate's window, the skew allowed on either side: past its
 * end, before its start, or within it (`undefined`). The one reading of a window the search makes,
 * and the one a kept verdict is held to (`./x509-verdicts.ts`).
 */
export function windowBreach(certificate: Pick<ParsedCertificate, 'notBefore' | 'notAfter'>, clock: { nowMs: number; toleranceMs: number }): 'expired' | 'not-yet-valid' | undefined {
  if (clock.nowMs > certificate.notAfter + clock.toleranceMs) return 'expired';
  if (clock.nowMs < certificate.notBefore - clock.toleranceMs) return 'not-yet-valid';
  return undefined;
}

/**
 * Whether every CA on the path, the trust anchor included, has no more intermediates below it
 * than its `pathLenConstraint` allows. A self-issued intermediate is not counted (RFC 5280 §6.1.4).
 */
function withinPathLengths(path: readonly ParsedCertificate[]): boolean {
  let below = 0;
  for (const ca of path.slice(1)) {
    const pathLen = ca.basicConstraints?.pathLen;
    if (pathLen !== undefined && below > pathLen) return false;
    if (!isSelfIssued(ca)) below += 1;
  }
  return true;
}

/**
 * Whether every URI SAN below each CA that states name constraints, the trust anchor included, is
 * within them: the leaf's always, an intermediate's unless it is self-issued (RFC 5280 §6.1.3).
 * A CA with a constraint of any other kind refuses the path: it is not applied, so not met.
 */
function withinNameConstraints(path: readonly ParsedCertificate[]): boolean {
  return path.every((ca, index) => {
    const constraints = ca.nameConstraints;
    if (index === 0 || constraints === undefined) return true;
    if (constraints.other) return false;
    return path
      .slice(0, index)
      .filter((below, at) => at === 0 || !isSelfIssued(below))
      .every((below) => below.uris.every((uri) => isUriWithin(uri, constraints)));
  });
}

/**
 * Whether a URI's host is within URI name constraints (RFC 5280 §4.2.1.10): a constraint is a
 * host, matched exactly, or a domain with a leading `.`, matched by a host with more labels. A
 * URI with no host is within none.
 */
function isUriWithin(uri: string, { permitted, excluded }: UriNameConstraints): boolean {
  const host = /^[a-z][a-z0-9+.-]*:\/\/(?:[^/?#@]*@)?([^/?#:[\]]+)(?::\d*)?(?:[/?#]|$)/i.exec(uri)?.[1]?.toLowerCase();
  if (host === undefined) return false;
  const matches = (constraint: string): boolean => {
    const name = constraint.toLowerCase();
    return name.startsWith('.') ? host.length > name.length && host.endsWith(name) : host === name;
  };
  return (permitted.length === 0 || permitted.some(matches)) && !excluded.some(matches);
}
