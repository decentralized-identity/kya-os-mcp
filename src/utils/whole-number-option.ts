/**
 * An option that counts something, such as the entries a cache keeps or the signatures a
 * resolution checks: checked once, where what it bounds is built, so a mistyped value fails there.
 * Nothing is converted, so `null` and a numeric string are refused, not read as the default or as
 * a number, and `NaN`, which never bounds anything, is refused too.
 */

import { describeOptionValue } from './describe-value.js';

/**
 * `value` as the option `option`: a whole number greater than 0, or `undefined` when it is left
 * out. Throws a `TypeError` naming the option for any other value.
 */
export function wholeNumberOption(value: unknown, option: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value === 'number' && Number.isInteger(value) && value > 0) return value;
  throw new TypeError(`[kya-os] ${option} must be a whole number greater than 0 (got ${describeOptionValue(value)})`);
}
