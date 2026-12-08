/**
 * The instant a clock gives: epoch milliseconds a `Date` can hold, a finite number no further than
 * 8.64e15 from the epoch either way (ECMA-262 §21.4.1.1). A clock that throws, or answers anything
 * else, gives none, and whatever was to be dated by it is not. A number past that range is no
 * moment a token's times can be held to: a `Date` made of it is invalid, and every check made
 * against it fails for the clock's sake, not the token's.
 */

/** The furthest an instant lies from the epoch, either way, in milliseconds: the range of a `Date`. */
const FURTHEST_INSTANT_MS = 8.64e15;

/** Whether a value is an instant: a finite number of epoch milliseconds a `Date` can hold. */
export function isInstant(value: unknown): value is number {
  return typeof value === 'number' && Math.abs(value) <= FURTHEST_INSTANT_MS;
}

/**
 * Read a clock, held to giving an instant.
 *
 * @throws what `failed` makes of what the clock threw, or of what it answered when that is not an
 *   instant ({@link isInstant}).
 */
export function instantOf(clock: () => unknown, failed: (answered: unknown) => Error): number {
  let at: unknown;
  try {
    at = clock();
  } catch (error) {
    throw failed(error);
  }
  if (!isInstant(at)) throw failed(at);
  return at;
}

/**
 * Read a clock where one that fails is an answer of its own: the instant it gives, or `undefined`
 * when it throws or gives none ({@link isInstant}). A verifier refuses what it cannot hold to a
 * time for the clock's sake, and says so, rather than for anything in what it was verifying.
 */
export function readClock(clock: () => unknown): number | undefined {
  try {
    const at: unknown = clock();
    return isInstant(at) ? at : undefined;
  } catch {
    return undefined;
  }
}

/**
 * What a clock that gives no instant did, for the error that says so: in words, to follow the
 * clock's name, and as the options of that error. What it threw is the error's `cause`; what it
 * answered in place of an instant is named, as a number or by its type.
 */
export function clockFault(answered: unknown): { says: string; options: ErrorOptions | undefined } {
  if (answered instanceof Error) return { says: `failed: ${answered.message}`, options: { cause: answered } };
  return { says: `gives no instant: got ${typeof answered === 'number' ? String(answered) : typeof answered}`, options: undefined };
}

/**
 * Read the clock `dated` is dated by, where what is made by its reading cannot be made without it:
 * a credential issued, a change mapped. A verifier refuses instead ({@link readClock}).
 *
 * @throws {RangeError} that says what the clock did ({@link clockFault}), with what it threw as the
 *   `cause`, when it throws or gives no instant.
 */
export function datingInstant(clock: () => unknown, dated: string): number {
  return instantOf(clock, (answered) => {
    const { says, options } = clockFault(answered);
    return new RangeError(`The clock ${dated} is dated by ${says}`, options);
  });
}
