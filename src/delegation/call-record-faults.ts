/**
 * What a wallet holds a call record to once {@link readCallRecord} read it, and before it reads the
 * server's DID document for the signature: the grant the record names, and the time. Both are pure: a
 * wallet looks the grant up by the record's `grant`, and passes what it holds.
 */

import {
  CALL_RECORD_MAX_AGE_SECONDS,
  CALL_RECORD_SKEW_SECONDS,
  type CallRecord,
} from './call-record.js';

/** What a wallet holds of the grant a record names. */
export interface CallRecordGrant {
  /** The credential's id, which the record's `grant` is. */
  readonly id: string;
  /** The audience the grant names: the DID the record's `iss` must be. */
  readonly audience: string;
  /** The agent the grant is for. */
  readonly agent: string;
  /** The scopes the grant covers. */
  readonly scopes: readonly string[];
  /** When the grant was issued, in whole seconds since the epoch. */
  readonly issued: number;
}

/**
 * Why a wallet does not keep a record, whatever the signature: `unknown_grant` for a record whose
 * `grant` the wallet does not hold, whose `iss` is not the grant's audience, or whose `aud` is not the
 * wallet, all three answered alike so that a sender learns nothing of which grants exist;
 * `wrong_agent`; `scope_not_granted`; and for time `not_yet_valid` (an `iat` ahead of the wallet's
 * clock by more than 120 seconds), `too_old` (more than 24 hours behind it) and `before_grant` (more than 120 seconds before the grant was issued).
 */
export type CallRecordHoldFault = 'unknown_grant' | 'wrong_agent' | 'scope_not_granted' | 'not_yet_valid' | 'too_old' | 'before_grant';

/**
 * Why the wallet `wallet` does not keep `record`, which names the grant `grant`, or `undefined` when
 * it may. An allowed call must name only scopes the grant covers, each exactly: a wallet's grant has no
 * wildcard or prefix, since a grant request asks for none. A refused call may name a scope the
 * grant lacks, which is the reason it was refused. The first fault is the one named.
 */
export function callRecordFault(
  record: CallRecord,
  held: { readonly wallet: string; readonly grant: CallRecordGrant | undefined; readonly now: number },
): CallRecordHoldFault | undefined {
  const { grant, wallet, now } = held;
  if (grant === undefined || record.grant !== grant.id || record.iss !== grant.audience || record.aud !== wallet) return 'unknown_grant';
  if (record.agent !== grant.agent) return 'wrong_agent';
  if (record.event === 'call' && record.outcome === 'allowed' && !record.scopes.every((scope) => grant.scopes.includes(scope))) return 'scope_not_granted';
  if (record.iat > now + CALL_RECORD_SKEW_SECONDS) return 'not_yet_valid';
  if (record.iat < now - CALL_RECORD_MAX_AGE_SECONDS) return 'too_old';
  // The same skew as for the future: a server whose clock is a little behind makes the first record of a grant.
  return record.iat < grant.issued - CALL_RECORD_SKEW_SECONDS ? 'before_grant' : undefined;
}
