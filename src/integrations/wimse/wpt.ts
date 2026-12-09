/**
 * The workload proof token, WPT (draft-ietf-wimse-wpt-02 §2): the workload's own signature, with
 * the key its WIT confirms, over the request it is making. It is what turns a WIT into proof that
 * the one presenting it is the workload it names.
 *
 * A WPT is checked against the request as it arrived, and every binding the draft defines is held:
 * - its `alg` is the one the WIT's `cnf.jwk` names, string for string, and it verifies under that key;
 * - its `typ` is `wpt+jwt`;
 * - its `aud` is the target URI of this request, without query or fragment: an origin the operator
 *   configured, and never one read from `Host` or a forwarding header (workload-creds-03 §5.2), with
 *   the path the request arrived on, each compared as it was written. No path is normalized, on
 *   either side, so a proof made for one path is never folded into one for another. Or it is an
 *   alias the operator configured, the same characters and nothing less (wpt §2: "an acceptable
 *   alias");
 * - its `exp` has not passed, and is not further ahead than the verifier accepts;
 * - its `wth` is the hash of the WIT it rides with;
 * - its `tth` is the hash of the request's `Txn-Token` when the request carries one, and it states
 *   none when the request carries none;
 * - its `oth` names only tokens the host handed over, each with its hash, and names every one of
 *   them: a token not covered is not used to authorize the request, so a request carrying one is
 *   refused here;
 * - its `htm`, when it states one, is the request's method. The draft defines no method binding;
 *   `htm` is the claim RFC 9449 registered for one, and a WPT that states it is held to it.
 * Whether its `jti` was presented before is the replay store's to say, once all of these have held.
 */

import { jwtVerify, type JWTPayload } from 'jose';
import { readCompactToken } from '../../utils/compact-token.js';
import { isRecord, isTextWithin } from '../../utils/guards.js';
import { outlives } from '../../utils/issued-at.js';
import { isJoseType } from '../../utils/media-type.js';
import { PROTO_MEMBER_REFUSAL, ProtoMemberError } from '../../utils/proto-member.js';
import { coded, type Coded, type RefusalCode } from '../../utils/refusal.js';
import { VERIFICATION_FAILURE_CODES, verificationFailure } from '../../utils/verification-key.js';
import { hasDotSegment, namesTarget, type ProofTargets } from './proof-target.js';
import { tokenHash } from './token-hash.js';
import { trimFieldWhitespace } from '../../utils/field-whitespace.js';
import type { CheckedWit } from './wit.js';

/** Longest WPT lifetime accepted unless the operator sets another, from now to its `exp`: five minutes. */
export const DEFAULT_MAX_PROOF_LIFETIME_SEC = 300;
/** The longest WPT lifetime a verifier may be told to accept, in seconds: an hour. */
export const MAX_PROOF_LIFETIME_SEC = 3600;
/** The most other tokens one request may carry, each bound by a member of `oth`. */
export const MAX_OTHER_TOKENS = 16;

/** A compact WPT longer than this is not parsed. */
export const MAX_PROOF_LENGTH = 8192;
/** A `jti` longer than this is no identifier a sender chose at random. */
const MAX_JTI_LENGTH = 256;
/** A token, a path or a header field value longer than this is not read. */
const MAX_FIELD_LENGTH = 16_384;
/** An HTTP method, or a header field name: a token of RFC 9110 §5.6.2. */
const TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/** The request a WPT is checked against, as it arrived. */
export interface WorkloadProofRequest {
  /** The request's method, as it arrived, e.g. `POST`. */
  method: string;
  /**
   * The path of the request's target URI, as it arrived and before anything normalizes it, from its
   * leading `/`: Node's `req.url`, not the `pathname` of a URL parsed from it. A query or fragment
   * after it is not part of what a WPT names, and is read past. A path with a dot segment, `.` or
   * `..`, written out or percent-encoded, is refused: what it names depends on who reads it.
   */
  path: string;
  /** The value of the request's `Txn-Token` header field, when it carries one. */
  transactionToken?: string;
  /**
   * Every other token the host takes into account to authorize the request, by the lowercased
   * name of the header field it arrived in, with that field's value as it arrived. A WPT must bind
   * each, and nothing else, in its `oth`.
   */
  otherTokens?: Readonly<Record<string, string>>;
}

/** How a WPT is held, as the verifier that checks it was configured: what it is addressed by, and for how long a proof holds. */
export interface ProofSettings extends ProofTargets {
  /** Clock skew allowed, in seconds. */
  toleranceSec: number;
  /** Longest lifetime accepted, from now to its `exp`, in seconds. */
  maxLifetimeSec: number;
}

/** A WPT that verified, and bound this request. */
export interface CheckedProof {
  /** Its `jti`, which may be accepted once. */
  jti: string;
  /** `exp`, in epoch seconds. */
  expiresAt: number;
  /** The `tth` it was bound to the request's transaction token by, when the request carries one. */
  transactionToken?: string;
}

/**
 * Why a WPT was refused.
 *
 * - `request`: the request the host handed over is not one a WPT can be checked against: a method
 *   that is no token, a path with no leading `/` or with a dot segment, a token that is not text,
 *   or more than {@link MAX_OTHER_TOKENS} other tokens, or one named by no lowercased header field
 *   name.
 * - `malformed`: not a compact JWT; a header or claims that name a member twice, or one
 *   `__proto__`; a `typ` that is not `wpt+jwt`; a required claim (`aud`, `exp`, `jti`, `wth`)
 *   missing or of the wrong type; a `tth`, `oth` or `htm` of the wrong type; or a critical header
 *   this verifier does not know.
 * - `algorithm`: its `alg` is not the one the WIT confirms a key for.
 * - `signature`: it does not verify under the key the WIT confirms.
 * - `expired` / `not-yet-valid`: outside its validity window.
 * - `lifetime`: it ends further ahead than this verifier accepts.
 * - `audience`: it names no target this verifier is addressed at with this request's path, as the
 *   request wrote it, and no alias the operator configured.
 * - `identity-token`: its `wth` is not the hash of the WIT it was presented with.
 * - `transaction-token`: its `tth` is not the hash of the request's transaction token, or it states
 *   one for a request that carries none.
 * - `other-tokens`: its `oth` names a token the request does not carry, or with another hash, or
 *   leaves out one the request carries.
 * - `method`: it states a method, and not this request's.
 */
export type ProofRejection =
  | 'request'
  | 'malformed'
  | 'algorithm'
  | 'signature'
  | 'expired'
  | 'not-yet-valid'
  | 'lifetime'
  | 'audience'
  | 'identity-token'
  | 'transaction-token'
  | 'other-tokens'
  | 'method';

/** The outcome of {@link checkProof}, a refusal with its refusal code. */
export type ProofResult = { ok: true; proof: CheckedProof } | ({ ok: false; reason: ProofRejection; detail?: string } & Coded);

const rejected = (reason: ProofRejection, code: RefusalCode, detail?: string): ProofResult => ({
  ok: false,
  reason,
  ...coded(code),
  ...(detail !== undefined ? { detail } : {}),
});

/** The WIT a proof rides with: as it was presented, and as it checked. */
export interface ProvenWit {
  token: string;
  checked: CheckedWit;
}

/**
 * Check a WPT, at `nowMs` (epoch milliseconds), as the proof that the request it arrived with is
 * made by the holder of the key `wit` confirms. Nothing about the token or the request makes it throw.
 */
export async function checkProof(proof: unknown, wit: ProvenWit, request: unknown, settings: ProofSettings, nowMs: number): Promise<ProofResult> {
  if (!isProofRequest(request)) return rejected('request', 'delegation_malformed');
  if (!isTextWithin(proof, MAX_PROOF_LENGTH)) return rejected('malformed', 'delegation_malformed');
  let header: Record<string, unknown>;
  try {
    ({ header } = readCompactToken(proof));
  } catch (error) {
    return rejected('malformed', 'delegation_malformed', error instanceof ProtoMemberError ? PROTO_MEMBER_REFUSAL : undefined);
  }
  if (!isJoseType(header.typ, 'wpt+jwt')) return rejected('malformed', 'delegation_malformed');
  // wpt §2: the algorithm string-equals the one the WIT's `cnf.jwk` names.
  if (header.alg !== wit.checked.alg) return rejected('algorithm', 'invalid_proof');

  let claims: JWTPayload;
  try {
    ({ payload: claims } = await jwtVerify(proof, wit.checked.key, {
      algorithms: [wit.checked.alg],
      currentDate: new Date(nowMs),
      clockTolerance: settings.toleranceSec,
      requiredClaims: ['aud', 'exp', 'jti', 'wth'],
    }));
  } catch (error) {
    const failure = verificationFailure(error);
    // A key the WIT confirms that cannot verify this algorithm's signatures verifies no proof of its holder's.
    if (failure === 'key' || failure === 'signature') return rejected('signature', 'invalid_proof');
    // No audience is asked of `jose`, so one it refuses is one the proof leaves out.
    if (failure === 'audience') return rejected('malformed', 'delegation_malformed');
    return rejected(failure, VERIFICATION_FAILURE_CODES[failure]);
  }
  const { aud, exp, jti, wth, tth, oth, htm } = claims;
  if (!isTextWithin(jti, MAX_JTI_LENGTH) || jti.length === 0 || typeof wth !== 'string') return rejected('malformed', 'delegation_malformed');
  if ((tth !== undefined && typeof tth !== 'string') || (htm !== undefined && typeof htm !== 'string')) return rejected('malformed', 'delegation_malformed');
  if (oth !== undefined && !isOtherTokenHashes(oth)) return rejected('malformed', 'delegation_malformed');
  const expiresAt = exp as number;
  if (outlives(expiresAt, undefined, nowMs, settings.maxLifetimeSec)) return rejected('lifetime', 'delegation_malformed');

  if (!namesTarget(aud, settings, request.path)) return rejected('audience', 'chain_invalid');
  if (wth !== (await tokenHash(wit.token))) return rejected('identity-token', 'holder_binding_failed');
  const transactionToken = request.transactionToken === undefined ? undefined : await tokenHash(request.transactionToken);
  if (tth !== transactionToken) return rejected('transaction-token', 'holder_binding_failed');
  if (!(await coversOtherTokens(oth, request.otherTokens ?? {}))) return rejected('other-tokens', 'holder_binding_failed');
  if (htm !== undefined && htm !== request.method) return rejected('method', 'holder_binding_failed');
  return { ok: true, proof: { jti, expiresAt, ...(transactionToken !== undefined ? { transactionToken } : {}) } };
}

/** Whether `request` is one a WPT can be checked against: see {@link ProofRejection} `request`. */
function isProofRequest(request: unknown): request is WorkloadProofRequest {
  if (!isRecord(request)) return false;
  const { method, path, transactionToken, otherTokens } = request;
  if (!isTextWithin(method, MAX_FIELD_LENGTH) || !TOKEN.test(method)) return false;
  if (!isTextWithin(path, MAX_FIELD_LENGTH) || !path.startsWith('/') || hasDotSegment(path)) return false;
  if (transactionToken !== undefined && !isTextWithin(transactionToken, MAX_FIELD_LENGTH)) return false;
  if (otherTokens === undefined) return true;
  if (!isRecord(otherTokens)) return false;
  const named = Object.entries(otherTokens);
  return named.length <= MAX_OTHER_TOKENS && named.every(([name, value]) => isFieldName(name) && isTextWithin(value, MAX_FIELD_LENGTH));
}

/** Whether `name` is a header field name, lowercased, as `oth` names a token by its field. */
const isFieldName = (name: string): boolean => TOKEN.test(name) && name === name.toLowerCase();

/** Whether `oth` is what the draft says it is: an object of hashes, by lowercased header field name. */
function isOtherTokenHashes(oth: unknown): oth is Record<string, string> {
  if (!isRecord(oth)) return false;
  const named = Object.entries(oth);
  return named.length <= MAX_OTHER_TOKENS && named.every(([name, hash]) => isFieldName(name) && typeof hash === 'string');
}

/**
 * Whether `oth` binds exactly the tokens the host handed over: each it names is one of them, with
 * its hash, and each of them is named. A member naming a token the host did not hand over is one
 * this verifier does not understand, and the draft has the WPT refused for it.
 */
async function coversOtherTokens(oth: Record<string, string> | undefined, carried: Readonly<Record<string, string>>): Promise<boolean> {
  const bound = oth ?? {};
  const names = Object.keys(carried);
  if (Object.keys(bound).length !== names.length) return false;
  for (const name of names) {
    if (!Object.hasOwn(bound, name)) return false;
    if (bound[name] !== (await tokenHash(trimFieldWhitespace(carried[name] as string)))) return false;
  }
  return true;
}
