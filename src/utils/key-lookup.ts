/**
 * A verifier's lookup of the key a token names, answered the same way whatever the token is.
 *
 * Only no answer, `undefined` or `null`, says the issuer, or its key, is not accepted. A lookup
 * that throws, answers late, or answers with something that is not a key, or that throws when it
 * is read, has failed: that says nothing about the token, and the token is to be presented again.
 */

import type { RefusalCode } from '../refusal-codes.js';
import { within, type Budget } from './bounded-wait.js';
import { DeadlineExceededError } from './deadline.js';

/**
 * Whether a token header's `kid` is one a lookup can be asked for: text, as RFC 7515 §4.1.4 has
 * every key ID, or nothing at all. A header that names its key by anything else is malformed, and
 * a lookup is never handed it: the lookup's own type says it is handed text, and one that writes
 * what it is handed into a name of its own would otherwise throw at a token's say-so.
 */
export function isKeyId(kid: unknown): kid is string | undefined {
  return kid === undefined || typeof kid === 'string';
}

/**
 * What a key lookup found: the key, or why there is none. `issuer` says the lookup answered that
 * it knows no such issuer or key; `unavailable` says it did not answer, and `late` whether that is
 * because a deadline passed: the wait's own, or one the lookup threw.
 */
export type KeyLookup<K> = { ok: true; key: K } | { ok: false; reason: 'issuer' } | { ok: false; reason: 'unavailable'; late: boolean };

/**
 * The refusal code of a token whose key lookup found none: `untrusted_root` for an issuer the
 * lookup does not accept, and for a lookup that did not answer, `deadline_exceeded` when a
 * deadline passed and `did_unavailable` otherwise, both transient.
 */
export function keyLookupCode(looked: Exclude<KeyLookup<unknown>, { ok: true }>): RefusalCode {
  if (looked.reason === 'issuer') return 'untrusted_root';
  return looked.late ? 'deadline_exceeded' : 'did_unavailable';
}

/**
 * How long a lookup is waited for: a number of milliseconds of its own, or what is left of an
 * allowance it shares with the other waits of one path ({@link Budget}).
 */
export type LookupWait = number | Pick<Budget, 'within'>;

/**
 * Whether a dependency that threw `error` ran out of time: a lookup, or any other wait of a
 * verifier. An error that throws when it is asked what it is did not say so.
 */
export function passedDeadline(error: unknown): boolean {
  try {
    return error instanceof DeadlineExceededError;
  } catch {
    return false;
  }
}

/**
 * The key `lookup` answers within `wait`, as `keyOf` reads it. `keyOf` answers `undefined` for an
 * answer that is not a key, and is run inside the wait's own handling, so an answer that throws
 * when it is read is a lookup that failed.
 */
export async function lookUpKey<K>(lookup: () => unknown, wait: LookupWait, keyOf: (answer: unknown) => K | undefined): Promise<KeyLookup<K>> {
  try {
    const answer: unknown = await (typeof wait === 'number' ? within(lookup, wait) : wait.within(lookup));
    if (answer === undefined || answer === null) return { ok: false, reason: 'issuer' };
    const key = keyOf(answer);
    return key === undefined ? { ok: false, reason: 'unavailable', late: false } : { ok: true, key };
  } catch (error) {
    return { ok: false, reason: 'unavailable', late: passedDeadline(error) };
  }
}
