/**
 * Media types, compared as their specifications compare them: the type and the subtype in any
 * case (RFC 9110 §8.3.1).
 */

/** A media type as it is compared: its type and subtype lowercased. */
const compared = (type: string): string => type.toLowerCase();

/**
 * The `typ` of a JOSE object, compared as the media type it is (RFC 7515 §4.1.9): case does not
 * matter, and a value with no `/` in it has had `application/` left off. `secevent+jwt`,
 * `application/secevent+jwt` and `SecEvent+JWT` are one type; `text/secevent+jwt` is another.
 */
export function isJoseType(typ: unknown, expected: string): boolean {
  if (typeof typ !== 'string') return false;
  const whole = (value: string): string => compared(value.includes('/') ? value : `application/${value}`);
  return whole(typ) === whole(expected);
}
