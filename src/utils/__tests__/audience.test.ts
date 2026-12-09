import { describe, expect, it } from 'vitest';
import { audienceOption } from '../audience.js';

describe('the audience an option gives', () => {
  it('is the string given', () => {
    expect(audienceOption('audience', 'spiffe://prod.example/gateway')).toBe('spiffe://prod.example/gateway');
    expect(audienceOption('audience', 'a')).toBe('a');
  });

  it.each([undefined, null, '', [], [''], ['spiffe://prod.example/gateway'], 7, {}])('is not %o', (value) => {
    expect(() => audienceOption('audience', value)).toThrow(TypeError);
  });

  it('says what it was given', () => {
    expect(() => audienceOption('contracts.audience', undefined)).toThrow('contracts.audience must be a name: text of 1 to 2048 characters, not blank: got undefined');
    expect(() => audienceOption('audience', '')).toThrow('audience must be a name: text of 1 to 2048 characters, not blank: got ""');
    expect(() => audienceOption('audience', null)).toThrow('audience must be a name: text of 1 to 2048 characters, not blank: got null');
  });

  it.each<[unknown, string]>([
    [[], 'a list'],
    [[''], 'a list'],
    [['spiffe://prod.example/gateway'], 'a list'],
    [{}, 'an object'],
    [Object.create(null), 'an object'],
    [7, 'a number'],
    [() => 'spiffe://prod.example/gateway', 'a function'],
  ])('says what kind of thing it was given in %o, and never reads it as text', (value, kind) => {
    expect(() => audienceOption('audience', value)).toThrow(new TypeError(`audience must be a name: text of 1 to 2048 characters, not blank: got ${kind}`));
  });

  it.each([' ', '   ', '\t', '\n', ' \r\n ', '\u00a0', '\u2003', '\ufeff'])('is not blank text such as %j, which names nobody', (value) => {
    expect(() => audienceOption('audience', value)).toThrow(new TypeError('audience must be a name: text of 1 to 2048 characters, not blank: got blank text'));
  });

  it('is no longer than a name may be, and says how long the text it was given is, never what it says', () => {
    expect(audienceOption('audience', 'a'.repeat(2048))).toBe('a'.repeat(2048));
    expect(() => audienceOption('audience', 'a'.repeat(2049))).toThrow(
      new TypeError('audience must be a name: text of 1 to 2048 characters, not blank: got text of 2049 characters'),
    );
  });

  it('is text with blanks around a name, as given: an audience is compared as it is written', () => {
    expect(audienceOption('audience', ' kya ')).toBe(' kya ');
  });
});
