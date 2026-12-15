/** The one-time code as a person types it. */
import { describe, expect, it } from 'vitest';
import { readGrantCode } from '../grant-code.js';

describe('readGrantCode', () => {
  it.each<[string, string]>([
    ['K7M2X9QD', 'K7M2X9QD'],
    ['k7m2-x9qd', 'K7M2X9QD'],
    [' K7M2 X9QD \n', 'K7M2X9QD'],
    ['oOiIlL00', '00111100'],
    ['K7M2\u2013X9QD', 'K7M2X9QD'],
  ])('reads %j as the code it is', (typed, code) => {
    expect(readGrantCode(typed)).toBe(code);
  });

  it.each<[string, unknown]>([
    ['seven characters', 'K7M2X9Q'],
    ['nine', 'K7M2X9QDA'],
    ['a U, which the alphabet has not', 'K7M2X9QU'],
    ['another character', 'K7M2X9Q!'],
    ['a letter of another script', 'K7M2X9Q\u0410'],
    ['nothing', ''],
    ['no text', 12345678],
  ])('reads none from %s', (_what, typed) => {
    expect(readGrantCode(typed)).toBeUndefined();
  });
});
