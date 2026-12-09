/**
 * The trust bundle of a trust domain, as every verifier of this package reads it (SPIFFE Trust
 * Domain and Bundle §4).
 *
 * One bundle holds the authorities of every kind of SVID its trust domain issues, each JWK told
 * apart by its `use`: `jwt-svid` for the keys that sign JWT-SVIDs, `x509-svid` for the CA
 * certificates that sign X.509-SVIDs, and `wit-svid` for the keys that sign WIT-SVIDs. A verifier
 * reads only the entries of its own use, and an entry of no use or of another is ignored
 * (§4.2.2), so one source configured once serves all three and an operator has one trust anchor,
 * and one rotation, for each trust domain.
 */

import type { JWK } from 'jose';
import type { RefusalCode } from '../refusal-codes.js';
import { lookUpKey, type KeyLookup, type LookupWait } from './key-lookup.js';
import { tellPaced } from './log-pace.js';
import { sanitizeForMessage } from './message-text.js';
import { jwkOf } from './verification-key.js';

/** The kinds of SVID authority a bundle holds, each the `use` of its entries. */
export type BundleUse = 'jwt-svid' | 'x509-svid' | 'wit-svid';

/**
 * The bundle of a trust domain: its JWKs, or `undefined` (or `null`) when the trust domain is not
 * one this verifier accepts. A source that throws, or answers anything but a list, or a list with
 * an entry that throws when it is read, has not said the trust domain is unknown: it has failed,
 * and the credential is refused as `unavailable`. An entry of the list that is not a key object is
 * passed over, and so is a key of another `use` than the verifier reads (§4.2.2: a key with no
 * `use`, or one not known, is ignored). A JWKS that leaves `use` out, as an OIDC discovery endpoint
 * may, is a bundle only once its keys say what they are authorities of. Only the first 256 entries
 * of a bundle are read.
 *
 * It is handed the `kid` the credential names, or `undefined` for one that names none, and the
 * `use` of the authorities the verifier reads, so a source that fetches each kind of bundle on its
 * own, as the Workload API serves them, fetches only that one. A source may ignore both and answer
 * the whole bundle. SPIRE publishes a JWT or WIT authority in the bundle before it signs with it, so
 * a source that keeps a copy fetches the bundle again, no more than once in a while, before it
 * answers a copy without that `kid`. A credential whose `kid` the bundle does not hold, or holds as
 * a key that cannot verify any signature, is refused as `trust-domain`, and not as `unavailable`: a
 * forger chooses the `kid`, and a forgery is no outage.
 */
export type TrustBundleSource = (
  trustDomain: string,
  kid?: string,
  use?: BundleUse,
) => readonly JWK[] | undefined | null | Promise<readonly JWK[] | undefined | null>;

/**
 * The most authorities of a trust domain a token is checked against, the first of its bundle
 * ({@link authoritiesFor}). A token whose header names its `kid` is checked against the authorities
 * of that `kid` alone, so
 * this bounds the signature checks of one that names none: signed by a ninth authority, it is
 * refused as one no authority vouches for. SPIRE names the `kid` of every JWT-SVID and WIT-SVID it
 * signs.
 */
export const MAX_CANDIDATE_KEYS = 8;
/**
 * The most entries of a bundle read. A trust domain's bundle holds its X.509, JWT and WIT
 * authorities through a rotation or two, a handful of keys: one past this is not read, however it
 * answers.
 */
export const MAX_BUNDLE_ENTRIES = 256;

/**
 * Each entry of a bundle, from its first 256, read once as a key ({@link jwkOf}), whose `use` is
 * `use`: the copies are what is checked and imported. Throws whatever reading an entry throws.
 */
export function entriesOf(bundle: readonly unknown[], use: BundleUse): JWK[] {
  const found: JWK[] = [];
  const entries = Math.min(bundle.length, MAX_BUNDLE_ENTRIES);
  for (let index = 0; index < entries; index += 1) {
    const jwk = jwkOf(bundle[index]);
    if (jwk !== undefined && jwk.use === use) found.push(jwk);
  }
  return found;
}

/**
 * The bundle of `trustDomain` that `bundles` answers within `wait`, read as `read` reads it, as
 * every key lookup answers ({@link lookUpKey}): a trust domain the source does not know is
 * `issuer`, and a source that throws, answers with something that is not a list, does not answer
 * in time, or answers with an entry that throws when it is read, is `unavailable`.
 */
export function lookUpBundle<K>(
  bundles: TrustBundleSource,
  trustDomain: string,
  kid: string | undefined,
  use: BundleUse,
  wait: LookupWait,
  read: (bundle: readonly unknown[]) => K,
): Promise<KeyLookup<K>> {
  return lookUpKey(
    () => bundles(trustDomain, kid, use),
    wait,
    (bundle) => (Array.isArray(bundle) ? read(bundle) : undefined),
  );
}

/**
 * Why no authority of a trust domain's bundle vouches for a credential, as the operator's log says
 * it: the bundle holds none for it, or none it holds signed it. A JWT authority of the bundle did
 * not sign a token; or no path from a chain reaches an X.509 authority of the bundle, since none is
 * named as the issuer of a certificate of the chain, one named may not issue for its leaf, or no
 * issuer named verifies a signature, or verifies one by an algorithm or a key the verifier takes.
 */
export type NoAuthorityCause =
  | 'the bundle source knows no such trust domain'
  | 'its bundle holds no authority of this kind'
  | 'each authority of this kind its bundle holds was passed over, for the cause logged when it was first read'
  | 'its bundle holds no authority with the key ID the credential names'
  | 'the authority the credential names by its key ID cannot verify any signature'
  | 'no authority of this kind its bundle holds verifies its signature'
  | 'its chain names no authority of its bundle as an issuer'
  | 'a signing certificate its chain names may not issue for it'
  | 'no issuer its chain names verifies a signature of it'
  | 'a signature of its chain is by an algorithm or a key the verifier does not take';

/**
 * The refusal code of a credential no authority of its trust domain's bundle vouches for, whatever
 * the cause: always `key_not_authorized`, which is not transient. A presenter is told no more than
 * that, by one reason and one code, since what it is told is only what the presented string
 * decides: a verifier that told an unknown trust domain from one with no authority of the kind,
 * with no usable key of the ID named, or with authorities none of which signed the credential,
 * would let anyone map which trust domains it federates with and which issue WITs, one forged
 * credential at a time. The cause goes to the operator's log, as
 * `<tag> refused a credential of <trust domain> (<use>): <cause>`, at the pace of the path
 * (`./log-pace.ts`). A trust domain the source does not know is the presenter's choice, so those
 * refusals are paced under one key for each use; any other cause, by the trust domain the source
 * answered for.
 */
export function noAuthorityCode(tag: string, trustDomain: string, use: BundleUse, cause: NoAuthorityCause): RefusalCode {
  const named = sanitizeForMessage(trustDomain, 255);
  const line = `${tag} refused a credential of ${named} (${use}): ${cause}`;
  if (cause === 'the bundle source knows no such trust domain') {
    tellPaced({ key: `${tag} no authority\n${use}`, tag, line, counted: `credentials (${use}) of a trust domain the bundle source does not know` });
  } else {
    tellPaced({ key: `${tag} no authority\n${use}\n${cause}\n${trustDomain}`, tag, line, counted: `credentials of ${named} (${use}) refused as ${cause}` });
  }
  return 'key_not_authorized';
}
