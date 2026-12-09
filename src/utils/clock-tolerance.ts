/**
 * The clock tolerance a verifier of this package allows: one bound, and one reading of the option,
 * for every verifier that takes one.
 */

import { numberOption } from './number-option.js';
import { LONGEST_TOKEN_CLOCK_SKEW_MS } from './validity-window.js';

/**
 * The most clock skew any token verifier of this package may be told to allow, in seconds: five
 * minutes, {@link LONGEST_TOKEN_CLOCK_SKEW_MS} (`./validity-window.ts`), which says why it is
 * stricter than the tolerance a window of a status list or a hop takes.
 */
export const MAX_CLOCK_TOLERANCE_SEC = LONGEST_TOKEN_CLOCK_SKEW_MS / 1000;

/**
 * The clock skew an option allows, in seconds, or `fallback` when it is not given.
 *
 * @throws {RangeError} when it is given and is not a number from 0 to {@link MAX_CLOCK_TOLERANCE_SEC}.
 */
export function clockToleranceOption(value: unknown, fallback: number, name = 'clockToleranceSec'): number {
  return numberOption(name, value, fallback, { most: MAX_CLOCK_TOLERANCE_SEC });
}
