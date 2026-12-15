/**
 * The scopes `wrapDelegationAsVC` writes when it is given some. A verifier
 * adds `delegation.scopes` and `constraints.scopes` together, so the scopes
 * asked for are all the credential may state in either one.
 */

import { describe, expect, it } from 'vitest';
import { delegationRecord } from '../../__tests__/utils/delegation-credentials.js';
import { wrapDelegationAsVC, type DelegationCredential, type DelegationRecord } from '../../types/protocol.js';
import { scopeSatisfies } from '../scope-matcher.js';

const ACME = 'did:web:acme.example';

const recordOf = (constraints: DelegationRecord['constraints']): DelegationRecord => delegationRecord(ACME, { constraints });

/** Which of `asked` a verifier finds granted in `delegation`, wrapped with `scopes` if any are given. */
function granted(delegation: DelegationRecord, scopes: string[] | undefined, asked: string[]): string[] {
  const credential = wrapDelegationAsVC(delegation, { scopes }) as DelegationCredential;
  return asked.filter((scope) => scopeSatisfies(scope, credential).satisfied);
}

describe('a credential wrapped with scopes of its own', () => {
  const both = recordOf({ scopes: ['orders:read', 'orders:place'] });

  it('grants those and none of the others its record states', () => {
    expect(granted(both, ['orders:read'], ['orders:read', 'orders:place'])).toEqual(['orders:read']);
    expect(granted(both, ['orders:refund'], ['orders:read', 'orders:place', 'orders:refund'])).toEqual(['orders:refund']);
  });

  it('grants none where none is asked for', () => {
    expect(granted(both, [], ['orders:read', 'orders:place'])).toEqual([]);
  });

  it('leaves the record it was given as it was', () => {
    const record = recordOf({ scopes: ['orders:read', 'orders:place'] });
    wrapDelegationAsVC(record, { scopes: ['orders:read'] });
    expect(record.constraints).toEqual({ scopes: ['orders:read', 'orders:place'] });
  });

  it('states no scopes in constraints that had none', () => {
    const { delegation } = wrapDelegationAsVC(recordOf({ notAfter: 4_102_444_800 }), { scopes: ['orders:read'] }).credentialSubject;
    expect(delegation.scopes).toEqual(['orders:read']);
    expect(delegation.constraints).toEqual({ notAfter: 4_102_444_800 });
  });

  it("carries the record's crisp matchers as they are, beside the scopes", () => {
    const crisp = { scopes: [{ resource: 'orders/', matcher: 'prefix' as const }] };
    const { delegation } = wrapDelegationAsVC(recordOf({ scopes: ['orders:read'], crisp }), { scopes: ['orders:place'] }).credentialSubject;
    expect(delegation.constraints).toEqual({ scopes: ['orders:place'], crisp });
  });
});

it('a credential wrapped with no scopes given grants what its record states', () => {
  const record = recordOf({ scopes: ['orders:read', 'orders:place'] });
  expect(granted(record, undefined, ['orders:read', 'orders:place'])).toEqual(['orders:read', 'orders:place']);
});
