/**
 * How a log line quotes text another party chose, such as the alg a JWS header names, without the
 * table of unseen code points `describeValue` carries, so a page that checks a JWS loads none. Every
 * code point outside printable ASCII is named as `U+` and its hexadecimal digits, so the text can
 * neither break the line, reorder it nor hide a character; so is the quote mark, so the text cannot
 * end its own quote, and the plus sign, so a `U+` in a quote is always a name. `base58Decode` names
 * the character it refuses as {@link codePointName} does, written out where it throws, so a page that
 * reads keys carries no other module of the package; a case holds the two alike.
 */

/** How many code points of a string {@link quoteText} quotes. */
const QUOTED_TEXT_LENGTH = 64;

/** `codePoint` named as `U+` and its hexadecimal digits, lower case, at least four: `U+001b`, `U+1f600`. */
export function codePointName(codePoint: number): string {
  return `U+${codePoint.toString(16).padStart(4, '0')}`;
}

/**
 * `value` as a log line quotes it. A string is quoted between quote marks, at most its first 64 code
 * points, with `...` after the closing quote when it was cut, so the cut never splits a surrogate
 * pair. Printable ASCII stands as itself but for the quote mark and the plus sign; every other code
 * point, a lone surrogate among them, is named by {@link codePointName}: `"EdDSA"`, `"U+000aU+001b[2J"`.
 * Anything else is named by its JSON type alone, as `of type object`, and is never converted:
 * converting a parsed object calls its `toString` member, which its author may have made a string,
 * and that throws.
 */
export function quoteText(value: unknown): string {
  if (typeof value !== 'string') {
    return `of type ${value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value}`;
  }
  let quoted = '';
  let kept = 0;
  for (const character of value) {
    if (kept === QUOTED_TEXT_LENGTH) return `"${quoted}"...`;
    // Printable ASCII but the quote mark (U+0022) and the plus sign (U+002b).
    quoted += /[ !#-*,-~]/.test(character) ? character : codePointName(character.codePointAt(0)!);
    kept += 1;
  }
  return `"${quoted}"`;
}
