/**
 * A choice an option gives: `true` or `false`.
 *
 * Anything else is a mistake in the configuration, and is thrown as one when the configuration is
 * read. A choice that widens what a verifier takes is never read from a value that is only truthy:
 * text, a number or an object says nothing a reviewer can hold the configuration to.
 */

/**
 * The choice an option gives, or `fallback` when it gives none.
 *
 * @throws {TypeError} naming `name` when it gives anything but `true` or `false`.
 */
export function booleanOption(name: string, value: unknown, fallback: boolean): boolean {
  if (value === undefined) return fallback;
  if (typeof value !== 'boolean') throw new TypeError(`${name} must be true or false`);
  return value;
}
