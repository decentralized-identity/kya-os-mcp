/**
 * The workload identity token, WIT (draft-ietf-wimse-workload-creds-03 §5.1), as SPIFFE profiles
 * it, the WIT-SVID (spiffe/spiffe at 88f6cddc4a, WIT-SVID.md, Incubating): the platform's
 * statement that the holder of a key is a workload. SPIRE 1.16.0 issues them with
 * `enable_wit_svids` set.
 *
 * A WIT proves nothing by itself: it confirms a key, and only a proof signed with that key says the
 * one presenting it holds it. So this check is not exported from the package, and a WIT is
 * accepted only through a workload proof token's check (WIT-SVID §4.2: a validator MUST NOT accept
 * a WIT-SVID without proof of possession).
 *
 * Its signer is an authority of the trust domain its own `sub` names, a key of that trust domain's
 * bundle whose `use` is `wit-svid` (WIT-SVID §6.2), chosen by the `kid` every WIT-SVID names. A
 * token cannot pick the keys it is checked against beyond naming that trust domain
 * (workload-creds §3), and the JWT-SVID authorities of the same bundle are never tried.
 */

import { calculateJwkThumbprint, type JWK } from 'jose';
import { compactTokenDigest, readCompactToken } from '../../utils/compact-token.js';
import type { Sha256Digest } from '../../utils/digest.js';
import { isRecord, isOneOf, isTextWithin } from '../../utils/guards.js';
import { outlives } from '../../utils/issued-at.js';
import { readClock } from '../../utils/instant.js';
import type { LookupWait } from '../../utils/key-lookup.js';
import { isJoseType } from '../../utils/media-type.js';
import { PROTO_MEMBER_REFUSAL, ProtoMemberError } from '../../utils/proto-member.js';
import { coded, type Coded, type RefusalCode } from '../../utils/refusal.js';
import { parseWorkloadId, type SpiffeId } from '../../utils/spiffe-id.js';
import { authoritiesFor, signedByAuthority, type AuthorityQuestion } from '../../utils/trust-bundle-authorities.js';
import type { TrustBundleSource } from '../../utils/trust-bundle.js';
import { jwkOf, verificationKey } from '../../utils/verification-key.js';
import { JWT_SVID_ALGORITHMS } from '../spiffe/index.js';

/**
 * The signature algorithms a WIT-SVID, and the key it confirms, may use (WIT-SVID §2.3, §3.2): those
 * a JWT-SVID may. SPIFFE also lists ML-DSA-44, -65 and -87, which no runtime this package runs on
 * verifies yet; a WIT signed with one is refused as `algorithm`.
 */
export const WIT_ALGORITHMS = JWT_SVID_ALGORITHMS;

/** An algorithm of {@link WIT_ALGORITHMS}. */
export type WitAlgorithm = (typeof WIT_ALGORITHMS)[number];

/**
 * Longest WIT lifetime accepted unless the operator sets another: a day, twenty-four times SPIRE's
 * `default_wit_svid_ttl` of an hour. A WIT is no bearer token, so it may live as long as an
 * X.509-SVID (WIT-SVID appendix B).
 */
export const DEFAULT_MAX_WIT_LIFETIME_SEC = 86_400;
/** The longest WIT lifetime a verifier may be told to accept, in seconds: a week. */
export const MAX_WIT_LIFETIME_SEC = 604_800;

/** A compact WIT longer than this is not parsed: it carries one public key, and an RSA one fits. */
export const MAX_WIT_LENGTH = 16_384;
/** The tag the operator's log names this verifier by. */
const LOG_TAG = '[wit]';

/** How a WIT is held, as the verifier that checks it was configured. */
export interface WitSettings {
  /** Where trust bundles come from. */
  bundles: TrustBundleSource;
  /** Clock skew allowed, in seconds. */
  toleranceSec: number;
  /** Longest lifetime accepted, in seconds. */
  maxLifetimeSec: number;
}

/** When a WIT is checked: how long its bundle may be waited for, and the clock it is then held to. */
export interface WitMoment {
  /** How long `bundles` is waited for: milliseconds of its own, or what is left of the allowance of the path it is checked on. */
  wait: LookupWait;
  /** The verifier's clock, in epoch milliseconds. It is read once the bundle has answered, so no WIT is held to a time from before the wait. */
  now: () => unknown;
}

/** A WIT that verified. */
export interface CheckedWit {
  /** The workload it names. */
  spiffeId: SpiffeId;
  /** `exp`, in epoch seconds. */
  expiresAt: number;
  /** The algorithm the key it confirms signs with, `cnf.jwk.alg`. */
  alg: WitAlgorithm;
  /** The key it confirms, imported to verify the workload's proofs. */
  key: CryptoKey;
  /** The RFC 7638 SHA-256 thumbprint of the key it confirms, as a `cnf` names a key by (`jkt`). */
  keyThumbprint: string;
  /** SHA-256 of the compact token as its issuer wrote it, however its signature is spelled: what evidence refers to instead of the token itself. */
  digest: Sha256Digest;
}

/**
 * Why a WIT was refused.
 *
 * - `malformed`: not a compact JWT; a header or claims that name a member twice, or one
 *   `__proto__`; a `typ` that is not `wit+jwt`; no `kid`, which every WIT-SVID names (WIT-SVID
 *   §2.1); an `aud`, which no WIT-SVID has (§3.8); a required claim missing or of the wrong type; or
 *   a critical header this verifier does not know.
 * - `algorithm`: `alg` is not one a WIT-SVID may use.
 * - `subject`: `sub` is not the SPIFFE ID of a workload. A WIMSE identifier of another scheme is
 *   not one this verifier accepts.
 * - `confirmation`: `cnf` holds no `jwk`, or one with no `alg` a WIT-SVID may use, or one that is no
 *   public key of that algorithm. The trust domain signed a key no proof can be checked with.
 * - `trust-domain`, `unavailable`, `signature`: as for a JWT-SVID, with the WIT authorities of the
 *   bundle, the keys whose `use` is `wit-svid`. A trust domain the source does not know, one that
 *   issues no WITs, one with no usable WIT authority of the `kid`, and one whose authorities did not
 *   sign the WIT are refused alike, as `trust-domain` with `key_not_authorized`: a presenter is not
 *   told which trust domains this verifier federates with, or which of them issue WITs, and the
 *   operator's log is. So `signature` is no longer given, and is kept so that code that names it
 *   still compiles (DEPRECATIONS.md).
 * - `expired` / `not-yet-valid`: outside its validity window, from `nbf` to `exp`. Its `iat` limits
 *   nothing (WIT-SVID §3.6).
 * - `lifetime`: valid for longer than this verifier accepts, from `nbf`, or from now when it states
 *   none, to `exp`.
 * - `clock`: the verifier's clock threw or gave no instant, so no window could be confirmed. That is
 *   the clock's fault, and says nothing of the token.
 */
export type WitRejection =
  | 'malformed'
  | 'algorithm'
  | 'subject'
  | 'confirmation'
  | 'trust-domain'
  | 'unavailable'
  | 'signature'
  | 'expired'
  | 'not-yet-valid'
  | 'lifetime'
  | 'clock';

/**
 * The outcome of {@link checkWit}: the WIT and the instant it was checked at, in epoch
 * milliseconds, read after the wait for its bundle, or a refusal with its refusal code.
 */
export type WitResult = { ok: true; wit: CheckedWit; nowMs: number } | ({ ok: false; reason: WitRejection; detail?: string } & Coded);

const rejected = (reason: WitRejection, code: RefusalCode, detail?: string): WitResult => ({
  ok: false,
  reason,
  ...coded(code),
  ...(detail !== undefined ? { detail } : {}),
});

/** What a WIT says before anything of it is verified: the members its check reads. */
interface WitParts {
  alg: unknown;
  kid: unknown;
  typ: unknown;
  sub: unknown;
  aud: unknown;
  cnf: unknown;
}

/**
 * Check a WIT under the trust bundle of the trust domain it names, at the instant the clock reads
 * once that bundle has answered. Nothing about the token makes it throw, and nothing the bundle
 * source or the clock does.
 */
export async function checkWit(token: unknown, settings: WitSettings, moment: WitMoment): Promise<WitResult> {
  if (!isTextWithin(token, MAX_WIT_LENGTH)) return rejected('malformed', 'delegation_malformed');
  let parts: WitParts;
  try {
    const { header, claims } = readCompactToken(token);
    parts = { alg: header.alg, kid: header.kid, typ: header.typ, sub: claims.sub, aud: claims.aud, cnf: claims.cnf };
  } catch (error) {
    return rejected('malformed', 'delegation_malformed', error instanceof ProtoMemberError ? PROTO_MEMBER_REFUSAL : undefined);
  }
  const { alg, kid, typ, sub, aud, cnf } = parts;
  if (!isJoseType(typ, 'wit+jwt')) return rejected('malformed', 'delegation_malformed');
  if (!isOneOf(WIT_ALGORITHMS, alg)) return rejected('algorithm', 'invalid_proof');
  if (typeof kid !== 'string' || aud !== undefined) return rejected('malformed', 'delegation_malformed');
  const spiffeId = parseWorkloadId(sub);
  if (spiffeId === undefined) return rejected('subject', 'delegation_malformed');
  const confirmed = confirmedKeyOf(cnf);
  if (confirmed === undefined) return rejected('confirmation', 'delegation_malformed');

  const asked: AuthorityQuestion = { tag: LOG_TAG, trustDomain: spiffeId.trustDomain, kid, use: 'wit-svid' };
  const looked = await authoritiesFor(settings.bundles, asked, moment.wait);
  if (!looked.ok) return rejected(looked.reason, looked.code);

  const nowMs = readClock(moment.now);
  if (nowMs === undefined) return rejected('clock', 'runtime_error');
  const signed = await signedByAuthority(token, looked.authorities, alg, asked, {
    currentDate: new Date(nowMs),
    clockTolerance: settings.toleranceSec,
    requiredClaims: ['sub', 'exp', 'cnf'],
  });
  // No audience is asked of `jose`: one it refuses is a WIT that is no JWT it reads.
  if (!signed.ok) return signed.reason === 'audience' ? rejected('malformed', 'delegation_malformed') : rejected(signed.reason, signed.code);
  const expiresAt = signed.claims.exp as number;
  if (outlives(expiresAt, signed.claims.nbf, nowMs, settings.maxLifetimeSec)) return rejected('lifetime', 'delegation_malformed');
  // The trust domain signed it: a key it confirms that no proof can be checked with is its fault, and refuses the WIT.
  const key = await verificationKey(confirmed, confirmed.alg, 'sig');
  if (typeof key === 'string') return rejected('confirmation', 'delegation_malformed');
  return {
    ok: true,
    wit: {
      spiffeId,
      expiresAt,
      alg: confirmed.alg,
      key,
      keyThumbprint: await calculateJwkThumbprint(confirmed, 'sha256'),
      digest: await compactTokenDigest(token),
    },
    nowMs,
  };
}

/**
 * The key a WIT's `cnf` confirms, read once ({@link jwkOf}), when it is a JWK with an `alg` a
 * WIT-SVID may use (workload-creds §5.1, WIT-SVID §3.2). Whether it is a public key of that
 * algorithm is checked once the WIT's signature holds. A workload that holds the WIT reads it here too.
 */
export function confirmedKeyOf(cnf: unknown): (JWK & { alg: WitAlgorithm }) | undefined {
  if (!isRecord(cnf)) return undefined;
  const jwk = jwkOf(cnf.jwk);
  if (jwk === undefined || !isOneOf(WIT_ALGORITHMS, jwk.alg)) return undefined;
  return jwk as JWK & { alg: WitAlgorithm };
}
