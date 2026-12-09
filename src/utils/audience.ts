/**
 * Audiences: whom a verifier answers to.
 *
 * A JWT library checks `aud` only when it is told what to expect. Told nothing, it checks nothing,
 * and a token minted for any other service is accepted. A verifier without an audience is a
 * mistake in its configuration, so it is thrown as one before any token is read.
 */

import { A_NAME, isName } from './guards.js';

/**
 * What an option gave instead of an audience, as an error names it: by the kind of thing it is,
 * never by its contents, which can read like an audience, or cannot be read as text at all.
 */
function described(value: unknown): string {
  if (value === undefined || value === null) return String(value);
  if (typeof value === 'string') return value === '' ? '""' : value.trim() === '' ? 'blank text' : `text of ${value.length} characters`;
  if (Array.isArray(value)) return 'a list';
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`;
}

/**
 * The audience an option gives, as it is written: an audience is compared exactly.
 *
 * @throws {TypeError} when it gives anything but a name with something in it besides blanks,
 *   `undefined` among them. Blank text names no service.
 */
export function audienceOption(name: string, value: unknown): string {
  if (!isName(value) || value.trim() === '') throw new TypeError(`${name} must be ${A_NAME}, not blank: got ${described(value)}`);
  return value;
}

/** The audiences an `aud` claim names, as a list of their own: one, several, or none. */
export function audiencesOf(aud: string | readonly string[] | undefined): string[] {
  return aud === undefined ? [] : typeof aud === 'string' ? [aud] : [...aud];
}
