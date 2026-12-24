/**
 * How the library builds a refusal: from a code of the catalog (`../refusal-codes.ts`), with the
 * `transient` that code fixes, so no refusal is built without both. The verifiers' internal result
 * types require the pair on every refusal, and a step that refuses by throwing, as a status-list
 * read does, throws a {@link RefusalError} that carries its code to whoever turns the throw into a
 * refusal. The code is chosen where the refusal is decided, never read back out of its reason.
 */

import { isRefusalCode, type RefusalCode } from '../refusal-codes.js';
import { DeadlineExceededError } from './deadline.js';
import { readFailureKind } from './read-failure.js';
import { isTransientRefusal } from './transient-refusal.js';

/** The catalog's code type, for the modules that build a refusal with {@link coded}. */
export type { RefusalCode } from '../refusal-codes.js';

/** A refusal's code, and whether it is transient, as every refusal carries them. */
export interface Coded {
  readonly code: RefusalCode;
  readonly transient: boolean;
}

/** The {@link Coded} pair of `code`. */
export function coded(code: RefusalCode): Coded {
  return { code, transient: isTransientRefusal(code) };
}

/**
 * Whether a refusal says only that the check could not be made, as against made and failed. It is set
 * where the reason is worded, and only where the reason says as much: its detail was withheld from the
 * presenter (`WITHHELD_SUFFIX` of `./thrown-words.ts`), or a deadline passed. So it tells a presenter
 * nothing the words do not, which `transient` would: that differs between two refusals that read alike.
 */
export interface MaybeUnchecked {
  readonly unchecked?: true;
}

/** The {@link MaybeUnchecked} member of a refusal of code `code`, whose reason says that its detail was withheld where `withheld` is true. */
export function uncheckedWhere(code: RefusalCode, withheld: boolean | undefined): MaybeUnchecked {
  return withheld === true || code === 'deadline_exceeded' ? { unchecked: true } : {};
}

/**
 * A refusal as a verifier's `{ valid, reason }` result states it, with its code. Its `reason` is
 * absent only where a dependency of the host's refused and gave none.
 */
export interface Refusal extends Coded, MaybeUnchecked {
  readonly valid: false;
  readonly reason?: string;
}

/** A check that passed. */
export interface Passed {
  readonly valid: true;
}

/** What a check comes to: it passed, or it refused with a code. */
export type Checked = Passed | Refusal;

/** The refusal of code `code` for the reason `reason`. */
export function refusal(code: RefusalCode, reason: string): Refusal & { readonly reason: string } {
  return { valid: false, reason, ...coded(code) };
}

/**
 * An error a step throws in its own words when it refuses, with the {@link RefusalCode} it refuses
 * with. The code is not enumerable, so the error compares, prints and serialises as a plain `Error`
 * with the same message does, and a reason taken from its message reads as it did.
 *
 * A dependency the host gives the library (a status-list resolver, a revocation checker, a DID
 * resolver, a chain resolver, a proof or signature verifier) throws one to refuse with that code and
 * have its message reach the reason, which goes back to whoever presented the request: write it for
 * that party. Any other error such a dependency throws is refused as that dependency's failure, its
 * message logged for the operator and never shown, since it may be a transport's words about the
 * verifier's network.
 */
export class RefusalError extends Error {
  declare readonly code: RefusalCode;

  constructor(code: RefusalCode, message: string) {
    super(message);
    Object.defineProperty(this, 'code', { value: code, enumerable: false, writable: false, configurable: false });
  }
}

/**
 * The code a refusal for the thrown `error` carries: a {@link RefusalError}'s own code;
 * `deadline_exceeded` for a deadline that passed, the verifier's own or a read's; `host_refused`
 * for a read whose own rules refused its host; and `otherwise` for any other error, a read that
 * failed in its own words included, since what such a failure means depends on what was read.
 */
export function refusalCodeOf(error: unknown, otherwise: RefusalCode): RefusalCode {
  if (error instanceof RefusalError) return isRefusalCode(error.code) ? error.code : otherwise;
  if (error instanceof DeadlineExceededError) return 'deadline_exceeded';
  const kind = readFailureKind(error);
  return kind === 'host_refused' || kind === 'deadline_exceeded' ? kind : otherwise;
}

/**
 * The refusal that speaks for a verdict refused for several reasons at once: the first that is not
 * transient, since asking again cannot lift it, else the first. `undefined` when there is none.
 */
export function decidingRefusal(refusals: readonly Coded[]): Coded | undefined {
  return refusals.find((refused) => !refused.transient) ?? refusals[0];
}
