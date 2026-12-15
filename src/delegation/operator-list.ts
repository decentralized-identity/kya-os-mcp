/**
 * The operator's list: the server's own denials of a grant, by the grant's id or by the agent it
 * was granted to, read beside the status list the grant's issuer keeps. Either list refuses a call.
 * The chain walk asks the list about every credential of a verified chain, root first, after the
 * revocation checker; see {@link operatorListRefusal}.
 */

import { extractDelegationFromVC, type DelegationCredential } from '../types/protocol.js';
import type { Ask } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { refusal, refusalCodeOf, type Refusal } from '../utils/refusal.js';
import { thrownReason } from '../utils/thrown-words.js';
import { delegationCredentialId } from './delegation-ref.js';

/** What the operator's list is asked about one credential of a chain. */
export interface OperatorListEntry {
  /**
   * The grant's id, as SPEC §7.8 reads it from the form the credential came in, the id a call it
   * authorized is recorded by: a VC-JWT's `vc.id`, else its `jti`; a credential object's `id`; and
   * else its delegation's id.
   */
  readonly grantId: string;
  /** The DID the grant was made to: its delegation's `subjectDid`. */
  readonly agentDid: string;
}

/** The operator's list, as a point check. */
export interface OperatorList {
  /**
   * Whether the list denies `entry`: `true` or `false`, or a throw when the list cannot answer, as
   * when it has not been read for longer than it may serve from what it last read.
   */
  isDenied(entry: OperatorListEntry): Promise<boolean>;
}

/** Who the walk names when the list fails or is late. */
const THE_LIST = "the operator's list";

/**
 * Why `chain`, whose last credential is the one presented, is refused by `operatorList`, or
 * `undefined` when the list lets every credential of it pass. Each is asked about in turn, root
 * first, through `ask`, which gives each answer the walk's deadline, and only a literal `false`
 * lets the walk go on to the next: `true` refuses the chain as `delegation_revoked`, with `operatorDenied: true`, through the
 * credential denied when it is not the presented one; an answer that is neither `true` nor `false`
 * as `status_unavailable`; a throw as `status_unavailable`, or with the code of a `RefusalError` it
 * throws; and no answer within the deadline as `deadline_exceeded`. So a list that cannot be read
 * refuses, and no answer makes this throw.
 */
export async function operatorListRefusal(
  chain: readonly DelegationCredential[],
  operatorList: OperatorList,
  ask: Ask,
): Promise<(Refusal & { readonly operatorDenied?: true }) | undefined> {
  const leafId = extractDelegationFromVC(chain[chain.length - 1]!).id;
  for (const credential of chain) {
    const delegation = extractDelegationFromVC(credential);
    const entry: OperatorListEntry = { grantId: grantIdOf(credential, delegation.id), agentDid: delegation.subjectDid };
    let answer: unknown;
    try {
      answer = await ask(THE_LIST, () => operatorList.isDenied(entry));
    } catch (error) {
      return refusal(refusalCodeOf(error, 'status_unavailable'), checkFailure(delegation.id, error));
    }
    if (answer === false) continue;
    // Only an answer of `true` is a denial: a list that cannot answer refuses too, and says nothing of the grant.
    if (answer === true) return { ...refusal('delegation_revoked', deniedReason(leafId, delegation.id)), operatorDenied: true };
    return refusal('status_unavailable', `${opening(delegation.id)}: its answer (${describeValue(answer)}) is neither true nor false`);
  }
  return undefined;
}

/**
 * Throw a `TypeError` naming the option, as `[kya-os] <path>operatorList ...`, for a value that is
 * not an object or function with an `isDenied` function, where an API receives the option.
 * `undefined` sets no list and passes.
 */
export function assertOperatorList(value: unknown, path = ''): void {
  if (value === undefined) return;
  const isObject = (typeof value === 'object' && value !== null) || typeof value === 'function';
  const isDenied = isObject ? (value as { isDenied?: unknown }).isDenied : undefined;
  if (typeof isDenied === 'function') return;
  const got = isObject ? `an isDenied ${describeValue(isDenied)}` : `a value ${describeValue(value)}`;
  throw new TypeError(`[kya-os] ${path}operatorList must be an object with an isDenied function (got ${got})`);
}

/**
 * The id `credential` shows in the form it came in ({@link delegationCredentialId}): a VC-JWT's,
 * when the credential carries the compact JWT it was read from, as the middleware's credential for
 * a VC-JWT does, and its own otherwise, else `delegationId`.
 */
export function grantIdOf(credential: DelegationCredential, delegationId: string): string {
  const jwt = carriedJwt(credential);
  return (jwt === undefined ? undefined : delegationCredentialId(jwt)) ?? delegationCredentialId(credential) ?? delegationId;
}

/** The compact JWT `credential`'s `JwtProof2020` proof carries, or `undefined`. It never throws. */
function carriedJwt(credential: DelegationCredential): string | undefined {
  try {
    const proof = credential.proof as { readonly type?: unknown; readonly jwt?: unknown } | undefined;
    return proof?.type === 'JwtProof2020' && typeof proof.jwt === 'string' ? proof.jwt : undefined;
  } catch {
    return undefined;
  }
}

/** How each reason about the list's answer on the delegation `delegationId` opens. */
function opening(delegationId: string): string {
  return `Operator's list check failed for delegation ${describeValue(delegationId)}`;
}

/** Why the list's `error` on `delegationId` refuses the chain: its words where they may be shown, as a late answer's are. */
function checkFailure(delegationId: string, error: unknown): string {
  return thrownReason(error, {
    withheld: `${opening(delegationId)}: ${THE_LIST} failed`,
    shown: (words) => `${opening(delegationId)}: ${words}`,
    tag: '[kya-os]',
  });
}

/** Why the chain of `leafId` is refused when the list denies `deniedId`, one of its credentials. */
function deniedReason(leafId: string, deniedId: string): string {
  const leaf = describeValue(leafId);
  return deniedId === leafId
    ? `Delegation ${leaf} is denied by the operator's list`
    : `Delegation ${leaf} is denied by the operator's list via ancestor ${describeValue(deniedId)}`;
}
