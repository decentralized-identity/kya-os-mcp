import { describe, expect, it } from 'vitest';
import { isJoseType } from '../media-type.js';

describe('isJoseType', () => {
  it.each(['secevent+jwt', 'application/secevent+jwt', 'SecEvent+JWT', 'APPLICATION/SECEVENT+JWT'])('takes %s for secevent+jwt', (typ) => {
    expect(isJoseType(typ, 'secevent+jwt')).toBe(true);
    expect(isJoseType(typ, 'application/secevent+jwt')).toBe(true);
  });

  it.each([
    'JWT',
    'secevent',
    'text/secevent+jwt',
    'application/application/secevent+jwt',
    'application/secevent+jwt/',
    ' secevent+jwt',
    '',
    undefined,
    null,
    42,
    ['secevent+jwt'],
  ])('does not take %j for secevent+jwt', (typ) => {
    expect(isJoseType(typ, 'secevent+jwt')).toBe(false);
  });
});
