/** A choice an option gives is `true`, `false` or nothing, and never a value that is only truthy. */
import { describe, expect, it } from 'vitest';
import { booleanOption } from '../boolean-option.js';

describe('a choice an option gives', () => {
  it('is the choice, or the fallback when it gives none', () => {
    expect(booleanOption('strict', true, false)).toBe(true);
    expect(booleanOption('strict', false, true)).toBe(false);
    expect(booleanOption('strict', undefined, false)).toBe(false);
    expect(booleanOption('strict', undefined, true)).toBe(true);
  });

  it.each(['true', 1, 0, null, {}, []])('is not %j: the option is named in what is thrown', (value) => {
    expect(() => booleanOption('svids.trustCallerSuppliedChain', value, false)).toThrow(new TypeError('svids.trustCallerSuppliedChain must be true or false'));
  });
});
