/**
 * JWT-SVID verification (SPIFFE JWT-SVID §2 to §5).
 *
 * A JWT-SVID is the platform's statement that the bearer is a given workload: SPIRE attested the
 * process and signed its SPIFFE ID into `sub`. This module checks that statement and nothing else.
 * It is a bearer token, so `aud` is what keeps one audience's SVID from being replayed at another,
 * and the verifier here always requires its own audience.
 *
 * Keys come from the trust bundle of the trust domain the token claims to belong to, through an
 * injected {@link TrustBundleSource}: the Workload API, a federation endpoint, or a static bundle.
 * A token cannot pick the keys it is checked against beyond naming that trust domain, and a trust
 * domain with no JWT authority for the token is refused, one way whatever the cause: a presenter
 * is not told which trust domains this verifier federates with, and the operator's log is. A
 * source that fails is not a trust domain it does not know: the token is refused as `unavailable`,
 * which the same token may outlive. So is a token that names no `kid`, checked against a JWT
 * authority that cannot verify any token: a key of a type, a curve or a named `alg` no signature
 * algorithm takes together, with `key_ops` that leave out `verify`, carrying a private part, or
 * that does not import. The source chose that key. A token that names such a key by its `kid`
 * chose it, and is refused with it: a forger names whatever key a bundle serves wrongly. A
 * signature that no usable authority it was checked against verifies is the token's fault, and a
 * usable authority of another type, curve or named `alg` than the token's `alg` takes is one that
 * did not sign it.
 *
 * A token is read as every compact token in this package is: a header or claims that name a member
 * twice are refused as `malformed`, since one reader takes the first and another the last of the
 * two (RFC 7519 §4).
 */

import { audienceOption, audiencesOf } from '../../utils/audience.js';
import { compactTokenDigest, readCompactToken } from '../../utils/compact-token.js';
import { dependencyTimeout } from '../../utils/deadline.js';
import type { Sha256Digest } from '../../utils/digest.js';
import { clockToleranceOption } from '../../utils/clock-tolerance.js';
import { functionOption } from '../../utils/function-option.js';
import { isListOf, isName, isOneOf, isTextWithin } from '../../utils/guards.js';
import { readClock } from '../../utils/instant.js';
import { issuedAhead, outlives } from '../../utils/issued-at.js';
import { isKeyId } from '../../utils/key-lookup.js';
import { isJoseType } from '../../utils/media-type.js';
import { numberOption } from '../../utils/number-option.js';
import { PROTO_MEMBER_REFUSAL, ProtoMemberError } from '../../utils/proto-member.js';
import { coded, type Coded, type RefusalCode } from '../../utils/refusal.js';
import { parseWorkloadId, type SpiffeId } from '../../utils/spiffe-id.js';
import { authoritiesFor, signedByAuthority, type AuthorityQuestion } from '../../utils/trust-bundle-authorities.js';
import type { TrustBundleSource } from '../../utils/trust-bundle.js';
import { DEFAULT_CLOCK_TOLERANCE_SEC } from './signed-document.js';

export type { BundleUse, TrustBundleSource } from '../../utils/trust-bundle.js';

/**
 * The signature algorithms a JWT-SVID may use (JWT-SVID §2.1). The list is closed: `none`, the
 * HMAC family and EdDSA are not in it.
 */
export const JWT_SVID_ALGORITHMS = [
  'RS256',
  'RS384',
  'RS512',
  'ES256',
  'ES384',
  'ES512',
  'PS256',
  'PS384',
  'PS512',
] as const;

/**
 * Longest JWT-SVID lifetime accepted unless the caller sets another: an hour, twelve times SPIRE's
 * default JWT-SVID lifetime of five minutes, so an SVID from a server set to issue longer ones is
 * still taken.
 */
export const DEFAULT_MAX_JWT_SVID_LIFETIME_SEC = 3600;
/** The longest JWT-SVID lifetime a verifier may be told to accept, in seconds: a day. */
export const MAX_JWT_SVID_LIFETIME_SEC = 86_400;

/**
 * How long the trust bundle source is waited for unless the caller sets another, in milliseconds:
 * the default `dependencyTimeoutMs` of every SVID verifier of this package.
 */
export const DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS = 5_000;

/** A compact JWT longer than this is not parsed. */
const MAX_TOKEN_LENGTH = 16_384;
/** The tag the operator's log names this verifier by. */
const LOG_TAG = '[jwt-svid]';

/** Options for {@link verifyJwtSvid}. */
export interface JwtSvidVerifyOptions {
  /** Where trust bundles come from: the JWT authorities of each, the keys whose `use` is `jwt-svid`. */
  bundles: TrustBundleSource;
  /**
   * How long `bundles` is waited for, in milliseconds, greater than 0 (default
   * {@link DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS}). A source that has not answered by then has failed,
   * and the SVID is refused as `unavailable`.
   */
  dependencyTimeoutMs?: number;
  /**
   * The audience this verifier answers to: a name, text of 1 to 2,048 characters, not blank. The
   * SVID must name it (JWT-SVID §3.2).
   */
  audience: string;
  /**
   * Clock in epoch milliseconds (default `Date.now`). One that throws, or gives no instant,
   * refuses the token as `clock`.
   */
  now?: () => number;
  /** Clock skew allowed, in seconds (default `DEFAULT_CLOCK_TOLERANCE_SEC`, at most `MAX_CLOCK_TOLERANCE_SEC`). */
  clockToleranceSec?: number;
  /**
   * Longest lifetime accepted, in seconds, one or more (default {@link DEFAULT_MAX_JWT_SVID_LIFETIME_SEC},
   * at most {@link MAX_JWT_SVID_LIFETIME_SEC}): from the `iat` the SVID states to its `exp`, or from
   * now when it states no `iat`. A lifetime of nothing would accept no SVID.
   */
  maxLifetimeSec?: number;
}

/** A JWT-SVID that verified. */
export interface VerifiedJwtSvid {
  /** The workload the SVID names. */
  spiffeId: SpiffeId;
  /** Every audience the SVID names, this verifier's among them. */
  audience: string[];
  /** `exp`, in epoch seconds. */
  expiresAt: number;
  /** `iat`, in epoch seconds, when the SVID states it. */
  issuedAt?: number;
  /** SHA-256 of the compact token as its issuer wrote it, however its signature is spelled: what evidence refers to instead of the bearer token itself. */
  digest: Sha256Digest;
}

/**
 * Why a JWT-SVID was refused.
 *
 * - `malformed`: not a compact JWT, a header or claims that name a member twice, or name one
 *   `__proto__` at any depth, a critical header (`crit`) this verifier does not know or that is not
 *   there, a required claim missing or of the wrong type, or an `aud` that is not a name, or a list
 *   of one or more names.
 * - `algorithm`: `alg` is not one a JWT-SVID may use.
 * - `subject`: `sub` is not the SPIFFE ID of a workload.
 * - `trust-domain`: no JWT authority vouches for this token. The source knows no bundle for the
 *   trust domain, or the bundle holds no key whose `use` is `jwt-svid` (SPIFFE Trust Domain and
 *   Bundle §4.2.2), or none of the `kid` the token names, or the key of that `kid` cannot verify
 *   any token, or no authority it was checked against signed it, each of them a usable one: those
 *   of its `kid`, or for a token that names none, the first eight of the bundle. A usable authority
 *   of another type, curve or named `alg` than the token's `alg` takes did not sign it either. The
 *   five are refused alike, so that a forged token tells its presenter nothing of the bundle, and
 *   the operator's log says which it was.
 * - `unavailable`: the trust domain's bundle could not be read: the source threw, answered with
 *   something that is not a list, or did not answer in time. Or the token names no `kid`, and an
 *   authority it was checked against cannot verify any token, or imported and still could not
 *   verify it, and no other verified it. Nothing is known against the token, and it may be
 *   presented again.
 * - `signature`: no longer given; a token no authority signed is `trust-domain`. Kept so that code
 *   that names it still compiles (DEPRECATIONS.md).
 * - `audience`: it does not name this verifier.
 * - `expired` / `not-yet-valid`: outside its validity window.
 * - `lifetime`: valid for longer than this verifier accepts.
 * - `clock`: the verifier's clock threw or gave no instant, so no window could be confirmed. That is
 *   the clock's fault, and says nothing of the token.
 */
export type JwtSvidRejection =
  | 'malformed'
  | 'algorithm'
  | 'subject'
  | 'trust-domain'
  | 'unavailable'
  | 'signature'
  | 'audience'
  | 'expired'
  | 'not-yet-valid'
  | 'lifetime'
  | 'clock';

/**
 * The outcome of {@link verifyJwtSvid}. A refusal carries the refusal code of what refused it, with
 * `transient`: `trust-domain` is `key_not_authorized` whatever its cause, so a presenter cannot
 * tell a trust domain this verifier federates with from one it does not, and `unavailable` is
 * `deadline_exceeded` when the source did not answer in time and `did_unavailable` otherwise. A
 * `malformed` token that names a member `__proto__` has a `detail` that says so, in the verifier's
 * words and none of the token's.
 */
export type JwtSvidResult = { ok: true; svid: VerifiedJwtSvid } | ({ ok: false; reason: JwtSvidRejection; detail?: string } & Coded);

const rejected = (reason: JwtSvidRejection, code: RefusalCode, detail?: string): JwtSvidResult => ({
  ok: false,
  reason,
  ...coded(code),
  ...(detail !== undefined ? { detail } : {}),
});

/**
 * Verify a JWT-SVID for this verifier's audience. Nothing about the token makes it throw, and
 * nothing the bundle source or the clock does: every failure is a refusal with its reason, and the
 * source is waited for no longer than `dependencyTimeoutMs`.
 *
 * @throws {TypeError} when `audience` is not a name, text of 1 to 2,048 characters, not blank,
 *   `bundles` is not a function, `now` is given and is not one, or `dependencyTimeoutMs` is given
 *   and is not a wait greater than 0 a timer can keep. No token is read: a verifier with no
 *   audience would accept an SVID made for anyone.
 * @throws {RangeError} when `clockToleranceSec` or `maxLifetimeSec` is not a length of time within
 *   its bound.
 */
export async function verifyJwtSvid(token: unknown, options: JwtSvidVerifyOptions): Promise<JwtSvidResult> {
  const audience = audienceOption('audience', options.audience);
  functionOption('bundles', options.bundles);
  functionOption('now', options.now, { optional: true });
  const tolerance = clockToleranceOption(options.clockToleranceSec, DEFAULT_CLOCK_TOLERANCE_SEC);
  const maxLifetime = numberOption('maxLifetimeSec', options.maxLifetimeSec, DEFAULT_MAX_JWT_SVID_LIFETIME_SEC, { least: 1, most: MAX_JWT_SVID_LIFETIME_SEC });
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs, '', DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS);
  if (!isTextWithin(token, MAX_TOKEN_LENGTH)) return rejected('malformed', 'delegation_malformed');
  let alg: unknown;
  let kid: unknown;
  let typ: unknown;
  let subject: unknown;
  let audiences: unknown;
  try {
    const { header, claims } = readCompactToken(token);
    ({ alg, kid, typ } = header);
    ({ sub: subject, aud: audiences } = claims);
  } catch (error) {
    return rejected('malformed', 'delegation_malformed', error instanceof ProtoMemberError ? PROTO_MEMBER_REFUSAL : undefined);
  }
  if (!isOneOf(JWT_SVID_ALGORITHMS, alg)) return rejected('algorithm', 'invalid_proof');
  // JWT-SVID §2.3: `typ` is optional, and `JWT` or `JOSE` when present, a media type as every `typ` is.
  if (typ !== undefined && !isJoseType(typ, 'JWT') && !isJoseType(typ, 'JOSE')) return rejected('malformed', 'delegation_malformed');
  if (!isKeyId(kid)) return rejected('malformed', 'delegation_malformed');
  const spiffeId = parseWorkloadId(subject);
  if (spiffeId === undefined) return rejected('subject', 'delegation_malformed');
  // JWT-SVID §3.2: `aud` is required, and has at least one value.
  if (!isName(audiences) && !(isListOf(audiences, isName) && audiences.length > 0)) return rejected('malformed', 'delegation_malformed');

  const asked: AuthorityQuestion = { tag: LOG_TAG, trustDomain: spiffeId.trustDomain, kid, use: 'jwt-svid' };
  const looked = await authoritiesFor(options.bundles, asked, timeoutMs);
  if (!looked.ok) return rejected(looked.reason, looked.code);

  const nowMs = readClock(options.now ?? Date.now);
  if (nowMs === undefined) return rejected('clock', 'runtime_error');
  const signed = await signedByAuthority(token, looked.authorities, alg, asked, {
    audience,
    currentDate: new Date(nowMs),
    clockTolerance: tolerance,
    requiredClaims: ['sub', 'aud', 'exp'],
  });
  if (!signed.ok) return rejected(signed.reason, signed.code);
  const expiresAt = signed.claims.exp as number;
  const issuedAt = signed.claims.iat;
  if (issuedAt !== undefined && issuedAhead(issuedAt, nowMs, tolerance)) return rejected('not-yet-valid', 'delegation_not_yet_valid');
  if (outlives(expiresAt, issuedAt, nowMs, maxLifetime)) return rejected('lifetime', 'delegation_malformed');
  return {
    ok: true,
    svid: {
      spiffeId,
      audience: audiencesOf(audiences),
      expiresAt,
      ...(issuedAt !== undefined ? { issuedAt } : {}),
      digest: await compactTokenDigest(token),
    },
  };
}
