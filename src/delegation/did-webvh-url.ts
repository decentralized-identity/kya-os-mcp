/**
 * A did:webvh DID as its method writes one (did:webvh v1.0): `did:webvh:`, its SCID, the
 * self-certifying identifier that its log's first entry hashes to, and the location its log is
 * served from, a host and an optional path, written as a did:web DID writes them after `did:web:`.
 *
 * This module reads the syntax alone, with no network and no dependency: the SCID's characters and
 * the location, held to the did:web method's rules for a host and its path segments
 * (`./did-web-url`), so that a did:webvh DID names a host and nothing more. Whether the SCID is the
 * one the log hashes to is for the resolver to check (`./did-webvh-log`).
 *
 * A did:webvh DID and the did:web DID of the same location are two DIDs. Nothing here maps one to
 * the other: a verifier never reads one in place of the other (SPEC-ENTITY-CARD.md §5.5).
 *
 * @see https://identity.foundation/didwebvh/v1.0/
 */

import { parseDidWeb } from './did-web-url.js';

/** What every did:webvh DID starts with. */
export const DID_WEBVH_PREFIX = 'did:webvh:';

/**
 * A SCID's characters: base58btc, the alphabet without `0`, `O`, `I` and `l`. did:webvh v1.0 writes
 * a SCID as the base58btc of a SHA-256 multihash, 46 characters; the resolver checks its value.
 */
const SCID_CHARACTERS = /^[1-9A-HJ-NP-Za-km-z]+$/;

/** A did:webvh DID read into its SCID and its location. */
export interface ParsedDidWebvh {
  /** The SCID, as written. */
  readonly scid: string;
  /** The location's host, percent-decoded, with its port when it writes one. */
  readonly domain: string;
  /** The location's path segments, each percent-decoded; empty for a bare host. */
  readonly path: readonly string[];
}

/** Whether `did` is written as a did:webvh DID, by its prefix alone. */
export function isDidWebvh(did: string): boolean {
  return did.startsWith(DID_WEBVH_PREFIX);
}

/**
 * `did` read into its SCID and its location, or `null` when it is no did:webvh DID that names one:
 * a SCID that is empty or holds a character base58btc does not, no location after it, or a
 * location whose host or path segments the did:web method refuses.
 */
export function parseDidWebvh(did: string): ParsedDidWebvh | null {
  if (!isDidWebvh(did)) return null;
  const rest = did.slice(DID_WEBVH_PREFIX.length);
  const separator = rest.indexOf(':');
  if (separator === -1) return null;
  const scid = rest.slice(0, separator);
  if (!SCID_CHARACTERS.test(scid)) return null;
  const location = parseDidWeb(`did:web:${rest.slice(separator + 1)}`);
  return location === null ? null : { scid, domain: location.domain, path: location.path };
}

/**
 * The HTTPS URL of `did`'s location, `https://`, its host and its path joined by `/`, as the
 * location a did:web DID writes names it: `did:webvh:{SCID}:host:a:b` -> `https://host/a/b`, and
 * `did:webvh:{SCID}:host` -> `https://host`. It is the URL a CIMD `client_id` names for the DID
 * (SPEC-ENTITY-CARD.md §7.1), and never where the log is read: the resolver reads the log at
 * `did.jsonl` under that URL, or under `/.well-known` for a bare host. `null` when `did` names no
 * location ({@link parseDidWebvh}).
 */
export function didWebvhLocationUrl(did: string): string | null {
  const parsed = parseDidWebvh(did);
  if (parsed === null) return null;
  const path = parsed.path.length > 0 ? `/${parsed.path.join('/')}` : '';
  return `https://${parsed.domain}${path}`;
}
