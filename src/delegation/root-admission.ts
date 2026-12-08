/**
 * Admission of a delegation chain's root by the issuer it names. The chain walk asks before it
 * verifies any credential, so a root whose issuer is not trusted costs no DID, signature or status
 * resolution. Admission is not authentication: verifying the root afterwards checks its proof with
 * a key from the document of this same issuer, so an admitted root is signed by a trusted issuer.
 *
 * A root is admitted by `trustedRootIssuers`, which names DIDs, or by `trustedRootHosts`, which
 * names the hosts whose did:webvh DIDs may grant authority. A DID the hosts admit is admitted, not
 * pinned: the resolvers read its log under the private-network rule, as any DID's that no one
 * named, and nothing that trusts a pinned root's word trusts it.
 */

import { extractDelegationFromVC, type DelegationCredential } from '../types/protocol.js';
import { describeValue } from '../utils/describe-value.js';
import { refusal, type Refusal } from '../utils/refusal.js';
import { presentedReason } from './chain-reasons.js';
import { credentialIssuerDid, credentialIssuerRefusal } from './credential-issuer.js';
import { parseDidWebvh } from './did-webvh-url.js';

/**
 * Why `root` is refused under `trustedRootIssuers` and `trustedRootHosts`, or `undefined` when it is
 * admitted or neither list is set. With either set, a root is admitted when the first names its
 * issuer or the second the host of its issuer's did:webvh DID ({@link admitsRootHost}), and refused
 * otherwise. A list that {@link trustedRootIssuersRefusal} or {@link trustedRootHostsRefusal}
 * refuses refuses every root. The issuer is the credential's own `issuer`
 * ({@link credentialIssuerDid}), never the `issuerDid` its delegation claims, and the reason quotes
 * it as {@link describeValue} does, since nothing has authenticated it yet; a root naming no issuer
 * string gets the verifier's basic-stage reason, as it would when verified. A list that is not one
 * is `configuration_error`, a root naming no issuer `delegation_malformed`, and one whose issuer
 * neither list admits `untrusted_root`.
 */
export function rootAdmissionRefusal(
  root: DelegationCredential,
  trustedRootIssuers: readonly string[] | undefined,
  trustedRootHosts?: readonly string[],
): (Refusal & { readonly reason: string }) | undefined {
  if (trustedRootIssuers === undefined && trustedRootHosts === undefined) return undefined;
  const invalidList =
    (trustedRootIssuers === undefined ? undefined : trustedRootIssuersRefusal(trustedRootIssuers)) ??
    (trustedRootHosts === undefined ? undefined : trustedRootHostsRefusal(trustedRootHosts));
  if (invalidList !== undefined) return refusal('configuration_error', invalidList);
  const issuer = credentialIssuerDid(root);
  const id = root.credentialSubject.delegation.id;
  if (issuer === undefined) return refusal('delegation_malformed', `Delegation ${id} invalid: ${credentialIssuerRefusal(root)}`);
  if ((trustedRootIssuers !== undefined && admitsRootIssuer(trustedRootIssuers, issuer)) || admitsRootHost(trustedRootHosts, issuer)) {
    return undefined;
  }
  return refusal('untrusted_root', `Root delegation ${id} is issued by ${describeValue(issuer)}, which is not a trusted root issuer`);
}

/**
 * Whether `trustedRootHosts`, a list {@link trustedRootHostsRefusal} accepts, admits a root issued
 * by `issuer`: only when `issuer` is a did:webvh DID whose location's host, as the URL its log is
 * read from names it, with any port dropped, is one of the list's entries, compared whole. No list
 * admits none, a did:web DID at a listed host is not admitted, and neither is a DID at a host the
 * list names only a suffix, a parent or a child of.
 */
export function admitsRootHost(trustedRootHosts: readonly string[] | undefined, issuer: string): boolean {
  if (trustedRootHosts === undefined) return false;
  const host = webvhHostOf(issuer);
  return host !== undefined && trustedRootHosts.includes(host);
}

/** The host name the log of `did`, a did:webvh DID, is read from, with no port, or `undefined` for any other DID. */
function webvhHostOf(did: string): string | undefined {
  const parsed = parseDidWebvh(did);
  return parsed === null ? undefined : hostNameOf(parsed.domain);
}

/** `host`, which may hold a port, as the URL parser writes its name: in lower case, with no port. `undefined` when it is no host. */
function hostNameOf(host: string): string | undefined {
  try {
    return new URL(`https://${host}`).hostname;
  } catch {
    return undefined;
  }
}

/**
 * Whether `trustedRootIssuers`, a list {@link trustedRootIssuersRefusal} accepts, admits a root
 * issued by `issuer`: no list admits every issuer, and a list only one of its entries, compared
 * whole. The gate's chain walk and the Card's request check both decide by it; the walk also
 * admits a root by its host ({@link admitsRootHost}).
 */
export function admitsRootIssuer(trustedRootIssuers: readonly string[] | undefined, issuer: string): boolean {
  return trustedRootIssuers === undefined || trustedRootIssuers.includes(issuer);
}

/**
 * Why `value` cannot be a `trustedRootIssuers` list, or `undefined` when it is one: an array of
 * DIDs, each a string that starts with `did:` and has no white space around it, compared whole
 * against a root's issuer. `null` and a string are refused, not read as "no list" or as text to
 * search, so a configuration mistake never admits a root; an entry that could never equal an
 * issuer, such as one with a trailing space, is refused too, so it never refuses every root unseen.
 */
export function trustedRootIssuersRefusal(value: unknown): string | undefined {
  const got = listDefect(value, isListedDid);
  if (got === undefined) return undefined;
  return `trustedRootIssuers must be an array of DIDs, each a string that starts with "did:" and has no white space around it (got ${got})`;
}

/**
 * Throw a `TypeError` naming the option, as `[kya-os] <path>trustedRootIssuers ...`, for a value
 * {@link trustedRootIssuersRefusal} refuses, where an API receives the option. `undefined` sets no
 * list and passes.
 */
export function assertTrustedRootIssuers(value: unknown, path = ''): void {
  const refusal = value === undefined ? undefined : trustedRootIssuersRefusal(value);
  if (refusal !== undefined) throw new TypeError(`[kya-os] ${path}${refusal}`);
}

/** What `value` is instead of an array whose every entry `listed` accepts, or `undefined` when it is one. */
function listDefect(value: unknown, listed: (entry: unknown) => boolean): string | undefined {
  if (typeof value === 'string') return 'a string';
  if (!Array.isArray(value)) return `a value ${describeValue(value)}`;
  for (const entry of value as unknown[]) {
    if (!listed(entry)) return `an array with an entry ${describeValue(entry)}`;
  }
  return undefined;
}

/** Whether `entry` names a DID as a list must: a string that starts with `did:`, with no white space around it. */
function isListedDid(entry: unknown): boolean {
  return typeof entry === 'string' && entry.startsWith('did:') && entry.trim() === entry;
}

/**
 * Why the root of `chain` is not admitted under `trustedRootIssuers` and `trustedRootHosts`
 * ({@link rootAdmissionRefusal}), or `undefined`. A root the chain resolver returned, which its
 * presenter did not write, is named only in the operator's log: the presenter is told, under the
 * same code, that the presented credential descends from a root that is not admitted.
 */
export function chainRootRefusal(
  chain: readonly DelegationCredential[],
  trustedRootIssuers: readonly string[] | undefined,
  trustedRootHosts?: readonly string[],
): Refusal | undefined {
  const refused = rootAdmissionRefusal(chain[0]!, trustedRootIssuers, trustedRootHosts);
  if (refused === undefined || chain.length === 1 || refused.code === 'configuration_error') return refused;
  const leafId = extractDelegationFromVC(chain[chain.length - 1]!).id;
  const said = refused.code === 'untrusted_root'
    ? `Delegation ${describeValue(leafId)} descends from a root whose issuer is not a trusted root issuer`
    : `Delegation ${describeValue(leafId)} descends from a root whose credential names no issuer`;
  return refusal(refused.code, presentedReason(said, refused.reason));
}

/**
 * Why `value` cannot be a `trustedRootHosts` list, or `undefined` when it is one: an array of host
 * names, each as the URL parser writes the name of a host, in lower case, with no scheme, port,
 * path or wildcard, such as `wallet.example.com`, `localhost` or a punycode name. `null` and a
 * string are refused, not read as "no list" or as a host, so a configuration mistake never admits a
 * root; an entry that could never equal a host, such as one with a port or a trailing dot, is
 * refused too, so it never refuses every root unseen.
 */
export function trustedRootHostsRefusal(value: unknown): string | undefined {
  const got = listDefect(value, isListedHost);
  if (got === undefined) return undefined;
  return `trustedRootHosts must be an array of host names, each in lower case with no scheme, port, path or wildcard (got ${got})`;
}

/**
 * Throw a `TypeError` naming the option, as `[kya-os] <path>trustedRootHosts ...`, for a value
 * {@link trustedRootHostsRefusal} refuses, where an API receives the option. `undefined` sets no
 * list and passes.
 */
export function assertTrustedRootHosts(value: unknown, path = ''): void {
  const refusal = value === undefined ? undefined : trustedRootHostsRefusal(value);
  if (refusal !== undefined) throw new TypeError(`[kya-os] ${path}${refusal}`);
}

/** A host name: dot-separated labels of lower-case letters, digits and inner hyphens, each at most 63 long, 253 in all. */
const HOST_NAME = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

/** Whether `entry` names a host as a list must: a {@link HOST_NAME} the URL parser writes as it is, so `0x7f.1`, which it reads as `127.0.0.1`, is not one. */
function isListedHost(entry: unknown): boolean {
  return typeof entry === 'string' && HOST_NAME.test(entry) && hostNameOf(entry) === entry;
}
