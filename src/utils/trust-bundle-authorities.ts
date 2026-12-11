/**
 * A token checked against the JWT authorities of its trust domain: the one rule the JWT-SVID and
 * the WIT verifiers share for which authorities a token is checked against, which of them signed
 * it, and whose fault it is when none did.
 *
 * A token no authority of its trust domain vouches for is refused one way, whatever the cause: the
 * source does not know the trust domain, its bundle holds no authority of the kind, or none of the
 * key ID the token names, or none of the authorities it was checked against signed it. Which it was
 * is the bundle's to decide, not the token's, and goes to the operator's log alone
 * ({@link noAuthorityCode}).
 *
 * A signature that does not verify under one authority may verify under the next. An authority
 * that cannot verify any token, a key of a type, a curve or a named `alg` no signature algorithm
 * takes together, with `key_ops` that leave out `verify`, carrying a private part, or that does not
 * import, is at fault itself, and whose fault that is depends on who chose it
 * ({@link keyChosenBy}). A token that names no `kid` left the choice to the source: the source is
 * at fault, and the token is `unavailable`. A token that names its `kid` chose the key: it is
 * refused as one no authority vouches for, since a forger names whatever key a bundle serves
 * wrongly, and a forgery is no outage. A claim refused once the signature held, and a token that
 * is no JWS, is refused at once: no other authority would change either.
 */

import { jwtVerify, type JWK, type JWTPayload, type JWTVerifyOptions } from 'jose';
import { keyLookupCode, type LookupWait } from './key-lookup.js';
import { coded, type Coded } from './refusal.js';
import { entriesOf, lookUpBundle, MAX_CANDIDATE_KEYS, noAuthorityCode, type NoAuthorityCause, type TrustBundleSource } from './trust-bundle.js';
import { keyChosenBy, VERIFICATION_FAILURE_CODES, verificationFailure, verificationKey, type VerificationFailure } from './verification-key.js';

/** The token a verifier asks a trust domain's authorities about. */
export interface AuthorityQuestion {
  /** How the operator's log names the verifier that asks, e.g. `[jwt-svid]`. */
  tag: string;
  /** The trust domain the token says issued it. */
  trustDomain: string;
  /** The `kid` its header names, or `undefined` for a token that names none. */
  kid: string | undefined;
  /** The kind of authority that signs such a token. */
  use: 'jwt-svid' | 'wit-svid';
}

/** The refusal of a token no authority of its trust domain vouches for: `trust-domain`, with the one code of every cause. */
type NoAuthority = { ok: false; reason: 'trust-domain' } & Coded;

/**
 * The authorities a token is checked against, one or more, or why there are none: `trust-domain`
 * when the trust domain has none for it, and `unavailable` when its bundle could not be read, with
 * `deadline_exceeded` when the source did not answer in time and `bundle_unavailable` otherwise.
 */
export type AuthoritiesLookup = { ok: true; authorities: JWK[] } | NoAuthority | ({ ok: false; reason: 'unavailable' } & Coded);

/**
 * Why no authority took a token: `unavailable` when an authority the source chose cannot verify
 * any token and no other verified it, `trust-domain` when the authority the token names by its
 * `kid` cannot, or each was usable and none signed it, or what verifying it under the authority
 * that signed it refused.
 */
export type AuthorityRejection = 'trust-domain' | 'unavailable' | Exclude<VerificationFailure, 'key' | 'signature'>;

/** The claims of a token one of the authorities signed, or why none did, with its refusal code. */
export type SignedByAuthority = { ok: true; claims: JWTPayload } | ({ ok: false; reason: AuthorityRejection } & Coded);

/** Refuse the token `asked` describes as one its trust domain has no authority for, and log `cause`. */
function noAuthority({ tag, trustDomain, use }: AuthorityQuestion, cause: NoAuthorityCause): NoAuthority {
  return { ok: false, reason: 'trust-domain', ...coded(noAuthorityCode(tag, trustDomain, use, cause)) };
}

/**
 * The authorities of its trust domain the token `asked` describes may be checked against, from the
 * bundle `bundles` answers within `wait`: those of its `kid` when it names one, else the first
 * eight, of the first 256 entries of the bundle. Never rejects.
 */
export async function authoritiesFor(bundles: TrustBundleSource, asked: AuthorityQuestion, wait: LookupWait): Promise<AuthoritiesLookup> {
  const { trustDomain, kid, use } = asked;
  const looked = await lookUpBundle(bundles, trustDomain, kid, use, wait, (bundle) => entriesOf(bundle, use));
  if (!looked.ok && looked.reason === 'unavailable') return { ok: false, reason: 'unavailable', ...coded(keyLookupCode(looked)) };
  if (!looked.ok) return noAuthority(asked, 'the bundle source knows no such trust domain');
  if (looked.key.length === 0) return noAuthority(asked, 'its bundle holds no authority of this kind');
  const authorities = looked.key.filter((jwk) => kid === undefined || jwk.kid === kid).slice(0, MAX_CANDIDATE_KEYS);
  if (authorities.length === 0) return noAuthority(asked, 'its bundle holds no authority with the key ID the credential names');
  return { ok: true, authorities };
}

/**
 * Verify `token`, signed with `alg`, under each of `authorities` in turn, as authorities of the
 * use `asked` names, and hold its claims to `options` under the one that signed it. Never rejects.
 */
export async function signedByAuthority(
  token: string,
  authorities: readonly JWK[],
  alg: string,
  asked: AuthorityQuestion,
  options: Omit<JWTVerifyOptions, 'algorithms'>,
): Promise<SignedByAuthority> {
  // Whether an authority the token was checked against is at fault: that one may be its signer.
  let unusable = false;
  for (const jwk of authorities) {
    const key = await verificationKey(jwk, alg, asked.use);
    if (key === 'algorithm') continue;
    if (key === 'key') {
      unusable = true;
      continue;
    }
    try {
      const { payload } = await jwtVerify(token, key, { ...options, algorithms: [alg] });
      return { ok: true, claims: payload };
    } catch (error) {
      const failure = verificationFailure(error);
      if (failure === 'signature') continue;
      if (failure === 'key') {
        unusable = true;
        continue;
      }
      return { ok: false, reason: failure, ...coded(VERIFICATION_FAILURE_CODES[failure]) };
    }
  }
  if (!unusable) return noAuthority(asked, 'no authority of this kind its bundle holds verifies its signature');
  if (keyChosenBy(asked.kid) === 'source') return { ok: false, reason: 'unavailable', ...coded('bundle_unavailable') };
  return noAuthority(asked, 'the authority the credential names by its key ID cannot verify any signature');
}
