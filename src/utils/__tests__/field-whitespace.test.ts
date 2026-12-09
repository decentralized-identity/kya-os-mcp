import { describe, expect, it } from 'vitest';
import { trimFieldWhitespace } from '../field-whitespace.js';

/** Four times Node's default limit on all of a request's headers, which a host can raise. */
const RUN = 64_000;
/**
 * Far above what reading `RUN` characters once costs, and far below the seconds a regular
 * expression anchored at the end takes, since it tries every space of the run as the start of the end.
 */
const BOUND_MS = 250;

describe('trimFieldWhitespace', () => {
  it.each<[string, string]>([
    ['', ''],
    ['   ', ''],
    ['\t \t', ''],
    ['a', 'a'],
    ['  a  ', 'a'],
    ['\ta b\t', 'a b'],
    [' \t WPT a.b.c \t ', 'WPT a.b.c'],
    ['a \t b', 'a \t b'],
  ])('removes the spaces and tabs around %j, and none inside it', (value, trimmed) => {
    expect(trimFieldWhitespace(value)).toBe(trimmed);
  });

  it.each<[string, string]>([
    ['line feed', '\na\n'],
    ['carriage return', '\ra\r'],
    ['no-break space', ' a '],
    ['vertical tab', '\u000ba\u000b'],
  ])('keeps a %s, which is not optional white space in a field', (_name, value) => {
    expect(trimFieldWhitespace(value)).toBe(value);
  });

  it('costs what the value is long, whatever it holds: a long run of spaces between two letters', () => {
    const hostile = `a${' '.repeat(RUN)}b`;
    const started = performance.now();
    expect(trimFieldWhitespace(hostile)).toBe(hostile);
    expect(trimFieldWhitespace(`WPT ${hostile}`)).toBe(`WPT ${hostile}`);
    expect(performance.now() - started).toBeLessThan(BOUND_MS);
  });
});
