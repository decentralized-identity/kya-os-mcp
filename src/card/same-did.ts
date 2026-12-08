/**
 * How the Entity Card compares two DIDs: as `resolveCard` binds a fetched Card to the DID it was
 * resolved for, as `verifyCard` ties a live proof to the Card it lifts and a credential to the party
 * it is about, and as a credential's issuer is trusted (SPEC-ENTITY-CARD §4.1.2 rule 4).
 * `didNormalForm` and `sameDid` are exported from `@kya-os/mcp/card`, so a relying party compares
 * two DIDs as `verifyCard` does. The package root's `normalizeDid` only trims whitespace.
 */

import { describeValue } from '../utils/describe-value.js';

/**
 * Canonicalize a DID for identity comparison. For `did:web` the DNS host is case-INsensitive in its
 * ASCII letters alone (RFC 4343), so those are lowercased and any other character is kept, and every `:`-separated segment is percent-decoded and RE-encoded, so two spellings
 * of one DID (`%3a` vs `%3A`, a needlessly escaped letter) compare equal. The re-encode is what keeps
 * distinct DIDs distinct: a decoded `:` inside a segment (the port of `did:web:host%3A8443`, or a
 * user named `alice:agent`) goes back to `%3A`, so it never collapses into a segment separator and
 * `did:web:host:users:alice%3Aagent` stays a different DID from `did:web:host:users:alice:agent`.
 * A `did:webvh` DID keeps its SCID as written, case-sensitive base58, and its location after the
 * SCID is read as a `did:web` DID's is. The method name is kept, so a `did:webvh` DID never equals
 * the `did:web` DID of its location. Other DID methods (e.g. `did:key`, case-sensitive base58)
 * compare verbatim. Throws a `URIError` for a `did:web` or `did:webvh` segment whose
 * percent-encoding is malformed, and for a `did:webvh` DID with no location after its SCID, which
 * did:webvh v1.0 does not allow: neither has a normal form (SPEC-ENTITY-CARD.md §4.1.2 rule 4).
 */
export function didNormalForm(did: string): string {
  if (did.startsWith('did:webvh:')) {
    const [scid = '', ...location] = did.slice('did:webvh:'.length).split(':');
    if (location.length === 0) throw new URIError(`${describeValue(did)} names no location after its SCID`);
    return `did:webvh:${[scid, ...normalizedLocation(location)].join(':')}`;
  }
  if (!did.startsWith('did:web:')) return did;
  return `did:web:${normalizedLocation(did.slice('did:web:'.length).split(':')).join(':')}`;
}

/**
 * A location's `:`-separated segments, its host's ASCII letters lowercased and each segment decoded
 * and written again as {@link encodeIdchars} writes it. Only ASCII letters are lowercased: a DNS name
 * is case-insensitive in those alone (RFC 4343 §2), and Unicode case mapping would make one DID of
 * hosts DNS reads as two, such as `K` (U+212A KELVIN SIGN), which `toLowerCase` writes as `k`.
 */
function normalizedLocation(segments: readonly string[]): string[] {
  const [host = '', ...path] = segments.map(decodeURIComponent);
  return [lowerAscii(host), ...path].map(encodeIdchars);
}

/** `text` with each ASCII upper-case letter lowercased and every other character as it is. */
function lowerAscii(text: string): string {
  return text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());
}

/**
 * `segment` written as DID syntax writes the characters of a method-specific id (W3C DID Core
 * §3.1): ASCII letters, digits, `.`, `-` and `_` as they are, and every other character as `%` and
 * two upper-case hexadecimal digits per UTF-8 byte. `encodeURIComponent` leaves `!`, `'`, `(`,
 * `)`, `*` and `~` as they are, which a DID may not, so they are encoded too, and a normal form is
 * always a DID.
 */
function encodeIdchars(segment: string): string {
  return encodeURIComponent(segment).replace(/[!'()*~]/g, (character) => `%${character.charCodeAt(0).toString(16).toUpperCase()}`);
}

/**
 * Whether `a` and `b` are one DID, compared as {@link didNormalForm} writes them. A DID whose
 * percent-encoding is malformed is no DID's equal, so the comparison never throws.
 */
export function sameDid(a: string, b: string): boolean {
  try {
    return didNormalForm(a) === didNormalForm(b);
  } catch {
    return false;
  }
}

/**
 * Whether `trusted`, a list of DIDs, trusts `issuer`, a credential's issuer as the credential
 * spells it: `trusted` when `issuer` is the same DID as an entry ({@link sameDid}) and is spelled as
 * {@link didNormalForm} writes it; `misspelt` when it is the same DID as an entry spelled another
 * way; and `untrusted` otherwise, and for a `trusted` that is not an array. One did:web DID has many
 * spellings that compare equal, its host in any case or its letters percent-encoded, and a resolver
 * reads each as a DID of its own, so a Verifier that trusted every spelling could be made to
 * resolve one trusted DID once per spelling. Trusting one spelling only, a Verifier resolves each
 * DID it trusts at most once, however many spellings a Card's credentials use. An entry of
 * `trusted` may be spelled any way.
 */
export function issuerTrust(trusted: unknown, issuer: string): 'trusted' | 'misspelt' | 'untrusted' {
  if (!Array.isArray(trusted) || !trusted.some((entry) => typeof entry === 'string' && sameDid(entry, issuer))) return 'untrusted';
  return didNormalForm(issuer) === issuer ? 'trusted' : 'misspelt';
}

/**
 * Why `issuer`, a credential's issuer as it spells it, is not one `trusted` trusts, as
 * {@link issuerTrust} decides, or `undefined` when it is: `listed` says what lists the issuers
 * trusted, as in "is not one trustedIssuers lists".
 */
export function untrustedIssuerReason(trusted: unknown, issuer: string, listed: string): string | undefined {
  const trust = issuerTrust(trusted, issuer);
  if (trust === 'trusted') return undefined;
  return trust === 'misspelt'
    ? `the credential spells its issuer ${describeValue(issuer)}, and an issuer is trusted only as ${describeValue(didNormalForm(issuer))}`
    : `the credential's issuer ${describeValue(issuer)} is not one ${listed}`;
}
