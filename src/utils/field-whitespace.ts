/**
 * The optional white space around an HTTP field value (RFC 9110 §5.5, §5.6.3): spaces and tabs.
 *
 * It is found by index from each end, so reading a value costs what the value is long, whatever
 * its sender put in it. A regular expression anchored at the end, such as `/[ \t]+$/`, tries every
 * space of a run as the start of the end and costs the square of the run, which a caller with no
 * credential can make long.
 */

const isFieldWhitespace = (code: number): boolean => code === 0x20 || code === 0x09;

/** `value` with the spaces and tabs at its start and its end removed, and none inside it. */
export function trimFieldWhitespace(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && isFieldWhitespace(value.charCodeAt(start))) start += 1;
  while (end > start && isFieldWhitespace(value.charCodeAt(end - 1))) end -= 1;
  return value.slice(start, end);
}
