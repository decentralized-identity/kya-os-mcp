import { describe, expect, it } from 'vitest';
import { trimJsonWhitespace } from '../json-whitespace.js';

describe('trimJsonWhitespace: the JSON whitespace of RFC 8259 §2 around a text, and nothing else', () => {
  it.each([
    [' \t\n\r{"a":1}\r\n\t ', '{"a":1}'],
    ['{"a":1}', '{"a":1}'],
    ['  ', ''],
    ['', ''],
    ['x', 'x'],
    [' a b ', 'a b'],
  ])('reads %j as %j', (text, trimmed) => {
    expect(trimJsonWhitespace(text)).toBe(trimmed);
  });

  it.each([' ', '﻿', ' ', '\u000b', '\u000c', '　'])('leaves %j, which is no JSON whitespace, in place', (other) => {
    expect(trimJsonWhitespace(`${other}{"a":1} ${other}`)).toBe(`${other}{"a":1} ${other}`);
  });

  it('reads a run of whitespace inside a text, or a text of whitespace alone, in time comparable to a text of none', () => {
    const length = 192 * 1024;
    const timed = (text: string): number => {
      const start = performance.now();
      trimJsonWhitespace(text);
      return performance.now() - start;
    };
    const plain = `\n{"a":"${'x'.repeat(length)}"}\n`;
    const inside = `{"a":${' '.repeat(length)}1}`;
    expect(trimJsonWhitespace(`\n${inside}\n`)).toBe(inside);
    expect(trimJsonWhitespace(' \t'.repeat(length))).toBe('');
    timed(plain); // warm up
    const baseline = timed(plain);
    // Generous: a regular expression that tries an end-anchored run from every position took seconds here.
    expect(timed(`\n${inside}\n`)).toBeLessThan(10 * baseline + 100);
    expect(timed(' \t'.repeat(length))).toBeLessThan(10 * baseline + 100);
  });
});
