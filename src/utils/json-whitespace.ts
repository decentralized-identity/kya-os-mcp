/**
 * `text` without the JSON whitespace (RFC 8259 §2: space, tab, line feed and carriage return)
 * before and after it, found by one scan from each end, so its time is linear in the length of
 * `text` whatever it holds. A served body is counterparty data: a regular expression that tries an
 * end-anchored run from every position takes time quadratic in a run of whitespace inside it.
 * Not exported from the package.
 */
export function trimJsonWhitespace(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && isJsonWhitespace(text.charCodeAt(start))) start += 1;
  while (end > start && isJsonWhitespace(text.charCodeAt(end - 1))) end -= 1;
  return start === 0 && end === text.length ? text : text.slice(start, end);
}

/** Whether `code` is one of the four code units RFC 8259 §2 names as whitespace. */
function isJsonWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}
