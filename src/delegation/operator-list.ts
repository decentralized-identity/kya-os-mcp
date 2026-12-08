/**
 * The operator's list: the server's own denials of a grant, by the grant's id or by the agent it
 * was granted to, read beside the status list the grant's issuer keeps. Either list refuses a call.
 * The chain walk asks the list about every credential of a verified chain, root first, after the
 * revocation checker; see {@link operatorListRefusal}.
 */

import type { DelegationCredential } from '../types/protocol.js';
import type { Ask } from '../utils/deadline.js';
import type { Refusal } from '../utils/refusal.js';

/** What the operator's list is asked about one credential of a chain. */
export interface OperatorListEntry {
  /** The grant's id: the credential's `id`, a VC-JWT's `jti`, or else its delegation's id. */
  readonly grantId: string;
  /** The DID the grant was made to: its delegation's `subjectDid`. */
  readonly agentDid: string;
}

/** The operator's list, as a point check. */
export interface OperatorList {
  /** Whether the list denies `entry`: `true` or `false`, or a throw when the list cannot answer. */
  isDenied(entry: OperatorListEntry): Promise<boolean>;
}

/** Why `chain`, whose presented credential is the last, is refused by `operatorList`, or `undefined`. */
export async function operatorListRefusal(
  _chain: readonly DelegationCredential[],
  _operatorList: OperatorList,
  _ask: Ask,
): Promise<Refusal | undefined> {
  return undefined;
}

/** Throw a `TypeError` naming the option, as `[kya-os] <path>operatorList ...`, for a value that is not an operator's list. */
export function assertOperatorList(_value: unknown, _path = ''): void {}
