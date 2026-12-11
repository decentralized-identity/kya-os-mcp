/**
 * Numbers an option gives: a clock tolerance, a lifetime, a wait.
 *
 * `NaN` compares false with everything, so a window held to it never closes and a cap set to it
 * caps nothing. A number read from configuration that turns out not to be one is a mistake in that
 * configuration, and it is thrown as one before anything is checked against it.
 */

/** What a number has to be before it is used. */
export interface NumberBounds {
  /** The least it may be (default `0`). */
  least?: number;
  /** The most it may be (default: no limit). */
  most?: number;
  /** Whether it has to be a whole number (default `false`). */
  whole?: boolean;
}

/** Whether `value` is a finite number inside `bounds`. */
export function isNumberWithin(value: unknown, bounds: NumberBounds = {}): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    value >= (bounds.least ?? 0) &&
    value <= (bounds.most ?? Number.POSITIVE_INFINITY) &&
    (bounds.whole !== true || Number.isInteger(value))
  );
}

/**
 * The number an option gives, or `fallback` when it gives none.
 *
 * @throws {RangeError} when it gives something that is not a finite number inside `bounds`.
 */
export function numberOption(name: string, value: unknown, fallback: number, bounds: NumberBounds = {}): number {
  if (value === undefined) return fallback;
  if (!isNumberWithin(value, bounds)) {
    const { least = 0, most, whole } = bounds;
    const range = most === undefined ? `${least} or more` : `from ${least} to ${most}`;
    throw new RangeError(`${name} must be a ${whole === true ? 'whole' : 'finite'} number, ${range}: got ${String(value)}`);
  }
  return value;
}
