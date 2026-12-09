/**
 * The one SPIFFE ID rule of the package, which the SPIFFE module, the Shared Signals events and the
 * trust core's contracts all read workloads by.
 */
import { describe, expect, it } from 'vitest';
import { parseSpiffeId, parseWorkloadId } from '../spiffe-id.js';

describe('parseSpiffeId', () => {
  it('reads the trust domain and the path of a workload ID', () => {
    expect(parseSpiffeId('spiffe://prod.example/ns/agents/sa/planner')).toEqual({
      id: 'spiffe://prod.example/ns/agents/sa/planner',
      trustDomain: 'prod.example',
      path: '/ns/agents/sa/planner',
    });
  });

  it('reads a bare trust domain as an ID with no path, which names no workload', () => {
    expect(parseSpiffeId('spiffe://prod.example')).toEqual({
      id: 'spiffe://prod.example',
      trustDomain: 'prod.example',
      path: '',
    });
    expect(parseWorkloadId('spiffe://prod.example')).toBeUndefined();
    expect(parseWorkloadId('spiffe://prod.example/a')?.path).toBe('/a');
  });

  // Each of these is a second spelling, or a neighbour, of an ID a looser parser would accept.
  it.each([
    ['an upper-case scheme', 'SPIFFE://prod.example/a'],
    ['an upper-case trust domain', 'spiffe://Prod.example/a'],
    ['a port', 'spiffe://prod.example:8443/a'],
    ['userinfo', 'spiffe://user@prod.example/a'],
    ['a query', 'spiffe://prod.example/a?x=1'],
    ['a fragment', 'spiffe://prod.example/a#x'],
    ['a trailing slash', 'spiffe://prod.example/a/'],
    ['a bare trailing slash', 'spiffe://prod.example/'],
    ['an empty segment', 'spiffe://prod.example/a//b'],
    ['a dot segment', 'spiffe://prod.example/a/./b'],
    ['a dot-dot segment', 'spiffe://prod.example/a/../b'],
    ['a percent-encoded character', 'spiffe://prod.example/a%2Fb'],
    ['a non-ASCII trust domain', 'spiffe://pröd.example/a'],
    ['an empty trust domain', 'spiffe:///a'],
    ['another scheme', 'https://prod.example/a'],
    ['leading whitespace', ' spiffe://prod.example/a'],
    ['an ID over 2048 bytes', `spiffe://prod.example/${'a'.repeat(2048)}`],
    ['a trust domain over 255 bytes', `spiffe://${'a'.repeat(256)}/a`],
  ])('refuses %s', (_name, value) => {
    expect(parseSpiffeId(value)).toBeUndefined();
  });

  it.each([[undefined], [null], [42], [{ id: 'spiffe://prod.example/a' }]])('refuses the non-string %j', (value) => {
    expect(parseSpiffeId(value)).toBeUndefined();
  });

  it('accepts the longest ID and trust domain the specification allows', () => {
    const trustDomain = 'a'.repeat(255);
    expect(parseSpiffeId(`spiffe://${trustDomain}/a`)?.trustDomain).toBe(trustDomain);
    const longest = `spiffe://prod.example/${'a'.repeat(2048 - 'spiffe://prod.example/'.length)}`;
    expect(longest).toHaveLength(2048);
    expect(parseSpiffeId(longest)?.id).toBe(longest);
    // One byte more is past the bound.
    expect(parseSpiffeId(`${longest}a`)).toBeUndefined();
  });
});
