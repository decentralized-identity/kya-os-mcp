/**
 * SPIFFE IDs (SPIFFE-ID §2): `spiffe://<trust domain>/<path>`.
 *
 * Every SPIFFE ID in this package is compared by string equality: against the `sub` of an SVID,
 * against the workload a deployment credential names, against the workload a contract names. One
 * workload therefore has to have exactly one spelling, and this parser accepts only that one. The
 * scheme is lowercase, the trust domain is lowercase, nothing is percent-decoded, and there is no
 * port, userinfo, query or fragment, which is the grammar the specification gives and the one
 * go-spiffe enforces. A string a looser URL parser would normalize into a valid ID is refused here.
 */

/** A parsed SPIFFE ID. */
export interface SpiffeId {
  /** The identifier as written, which is its only accepted spelling. */
  readonly id: string;
  /** The trust domain name: the authority that issues this workload's SVIDs. */
  readonly trustDomain: string;
  /** The path with its leading slash, or `''` for the trust domain's own identifier. */
  readonly path: string;
}

import { isTextWithin, MAX_NAME_LENGTH } from './guards.js';

const SCHEME = 'spiffe://';
/** SPIFFE-ID §2.3: an ID is at most 2048 bytes (`MAX_NAME_LENGTH`), a trust domain name at most 255. */
const MAX_TRUST_DOMAIN_LENGTH = 255;
/** SPIFFE-ID §2.1: lowercase letters, digits, dots, dashes and underscores. */
const TRUST_DOMAIN = /^[a-z0-9._-]+$/;
/** SPIFFE-ID §2.2: letters, digits, dots, dashes and underscores. */
const PATH_SEGMENT = /^[A-Za-z0-9._-]+$/;

/**
 * Parse a SPIFFE ID, or return `undefined` for anything that is not one.
 *
 * Both character classes are ASCII, so the length checks, made in characters, are the byte limits
 * the specification states.
 */
export function parseSpiffeId(value: unknown): SpiffeId | undefined {
  if (!isTextWithin(value, MAX_NAME_LENGTH) || !value.startsWith(SCHEME)) {
    return undefined;
  }
  const rest = value.slice(SCHEME.length);
  const slash = rest.indexOf('/');
  const trustDomain = slash === -1 ? rest : rest.slice(0, slash);
  const path = slash === -1 ? '' : rest.slice(slash);
  if (trustDomain.length > MAX_TRUST_DOMAIN_LENGTH || !TRUST_DOMAIN.test(trustDomain)) {
    return undefined;
  }
  // An empty segment is a doubled or trailing slash; the class admits `.` and `..`, the path may not.
  const segments = path === '' ? [] : path.slice(1).split('/');
  if (!segments.every((segment) => PATH_SEGMENT.test(segment) && segment !== '.' && segment !== '..')) {
    return undefined;
  }
  return { id: value, trustDomain, path };
}

/**
 * Parse the SPIFFE ID of a workload: one with a path. The bare trust domain identifier names the
 * trust domain itself, which is never the subject of an SVID (X509-SVID §2, JWT-SVID §3.1).
 */
export function parseWorkloadId(value: unknown): SpiffeId | undefined {
  const parsed = parseSpiffeId(value);
  return parsed !== undefined && parsed.path !== '' ? parsed : undefined;
}
