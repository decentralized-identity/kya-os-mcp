import { describe, expect, it } from 'vitest';
import { isUri } from '../uri-syntax.js';

describe('isUri: the URI of RFC 3986 §3', () => {
  it.each([
    'https://kyb.example/credentials/status/3',
    'HTTPS://KYB.example/credentials/status/3',
    'https://kyb.example:443/status',
    'https://kyb.example:99999/status',
    'https://kyb.example:/status',
    'https://user:pass@kyb.example/status',
    'https://kyb.example/status?list=3#entry',
    'https://kyb.example/a%20b',
    'https://kyb.example',
    'https://',
    'https:kyb.example/status',
    'https:/status',
    'urn:example:status',
    'did:web:kyb.example',
    'about:',
    'https://999.1.1.1/status',
    'https://192.0.2.1/status',
    'https://xn--a/status',
    'https://[::1]/status',
    'https://[2001:db8::7]/status',
    'https://[::ffff:192.0.2.1]/status',
    'https://[1:2:3:4:5:6:7:8]/status',
    'https://[v1.x]/status',
    "https://kyb.example/!$&'()*+,;=:@-._~",
  ])('reads %j as a URI', (value) => {
    expect(isUri(value)).toBe(true);
  });

  it.each([
    '',
    'kyb.example/status',
    '/credentials/status/3',
    '//kyb.example/status',
    '#status',
    '3https://kyb.example/status',
    '-scheme:x',
    ' https://kyb.example/status',
    'https://kyb.example/status ',
    'https://kyb.example/status\n',
    'https://kyb.example/cred\tentials',
    'https://kyb.example/a b',
    'https://kyb.example/%zz',
    'https://kyb.example/%4',
    'https://exämple.com/status',
    'https://kyb.example/stätus',
    'https://kyb.example\\status',
    'https://kyb.example/{status}',
    'https://kyb.example/status#a#b',
    'https://kyb.example:80a/status',
    'https://a:b:c/status',
    'https://[::1/status',
    'https://[g::1]/status',
    'https://[1:2:3:4:5:6:7:8:9]/status',
    'https://[1::2::3]/status',
    'https://[::256.0.0.1]/status',
    'https://[v.x]/status',
    'https://kyb.example/\u0000',
  ])('refuses %j', (value) => {
    expect(isUri(value)).toBe(false);
  });

  it('reads a long URI, and one long URI that fails at its last character, without backtracking past the test timeout', () => {
    const long = `https://kyb.example/${'a/'.repeat(50_000)}${'%41'.repeat(50_000)}`;
    expect(isUri(long)).toBe(true);
    expect(isUri(`${long} `)).toBe(false);
    expect(isUri(`https://${'a'.repeat(100_000)}:${'1'.repeat(1_000)}x`)).toBe(false);
  });
});
