/**
 * The clock skew a card proof's window is held with (SPEC-ENTITY-CARD §8.2), as the `skewSec` option
 * gives it.
 */

import { describeOptionValue } from '../../utils/describe-value.js';
import { isNumberWithin } from '../../utils/number-option.js';
import { DEFAULT_SKEW_SEC, MAX_SKEW_SEC } from './types.js';

/**
 * `skewSec` in seconds, {@link DEFAULT_SKEW_SEC} when it is left out. Throws a `TypeError` naming the
 * option for anything but a number from 0 to {@link MAX_SKEW_SEC}, so a mistyped skew fails where the
 * guard is built. Unchecked, `NaN` would hold no window at all: no time is before it or past it.
 */
export function skewOption(skewSec: unknown): number {
  if (skewSec === undefined) return DEFAULT_SKEW_SEC;
  if (isNumberWithin(skewSec, { most: MAX_SKEW_SEC })) return skewSec;
  throw new TypeError(`[kya-os] skewSec must be a number of seconds from 0 to ${MAX_SKEW_SEC} (got ${describeOptionValue(skewSec)})`);
}
