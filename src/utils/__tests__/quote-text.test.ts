/**
 * How a log line quotes text another party chose, as `CryptoService` quotes a JWS header's alg:
 * printable ASCII as itself, every other code point, and the quote mark and plus sign, named as `U+`
 * and lower-case hex, at most 64 code points, and anything not a string by its JSON type alone.
 */

import { describe, expect, it } from 'vitest';
import { codePointName, quoteText } from '../quote-text.js';

describe('codePointName', () => {
  it('writes U+ and the code point in lower-case hex, at least four digits', () => {
    expect([0x0, 0x1b, 0xe9, 0x200b, 0xd800, 0x1f600, 0x10ffff].map((codePoint) => codePointName(codePoint))).toEqual([
      'U+0000',
      'U+001b',
      'U+00e9',
      'U+200b',
      'U+d800',
      'U+1f600',
      'U+10ffff',
    ]);
  });
});

describe('quoteText', () => {
  it('keeps every printable ASCII character as itself between quote marks, but the quote mark and the plus sign, which it names', () => {
    const named: string[] = [];
    for (let unit = 0x20; unit < 0x7f; unit += 1) {
      const character = String.fromCharCode(unit);
      if (quoteText(character) !== `"${character}"`) named.push(quoteText(character));
    }
    expect(named).toEqual(['"U+0022"', '"U+002b"']);
    expect(['EdDSA', 'Ed DSA', 'a\\b', ''].map((value) => quoteText(value))).toEqual(['"EdDSA"', '"Ed DSA"', '"a\\b"', '""']);
  });

  it('so a value can neither end its own quote nor pass for a name', () => {
    expect(['EdDSA", expected EdDSA', 'U+001b'].map((value) => quoteText(value))).toEqual(['"EdDSAU+0022, expected EdDSA"', '"UU+002b001b"']);
  });

  it('names every code point outside printable ASCII, a surrogate pair as one and a lone surrogate as itself', () => {
    const values = ['\n\u001b[2J', '\u007f', '\u00e9', '\u200b\u202e', '\u{1F600}', 'a\ud800b\udfff'];
    expect(values.map((value) => quoteText(value))).toEqual(['"U+000aU+001b[2J"', '"U+007f"', '"U+00e9"', '"U+200bU+202e"', '"U+1f600"', '"aU+d800bU+dfff"']);
  });

  it('writes nothing outside printable ASCII, whatever the code point', () => {
    const unprintable: number[] = [];
    for (let codePoint = 0; codePoint <= 0x10ffff; codePoint += 1) {
      if (!/^[ -~]*$/.test(quoteText(String.fromCodePoint(codePoint)))) unprintable.push(codePoint);
    }
    expect({ count: unprintable.length, first: unprintable.slice(0, 5) }).toEqual({ count: 0, first: [] });
  });

  it('quotes at most the first 64 code points, with ... after the closing quote when it cut, never splitting a pair', () => {
    expect(quoteText('a'.repeat(64))).toBe(`"${'a'.repeat(64)}"`);
    expect(quoteText('a'.repeat(65))).toBe(`"${'a'.repeat(64)}"...`);
    expect(quoteText('\u{1F600}'.repeat(65))).toBe(`"${'U+1f600'.repeat(64)}"...`);
  });

  it('names anything not a string by its JSON type alone, never converting it', () => {
    const values: unknown[] = [null, ['EdDSA'], { toString: 'EdDSA' }, 5, true, undefined];
    expect(values.map((value) => quoteText(value))).toEqual([
      'of type null',
      'of type array',
      'of type object',
      'of type number',
      'of type boolean',
      'of type undefined',
    ]);
  });
});
