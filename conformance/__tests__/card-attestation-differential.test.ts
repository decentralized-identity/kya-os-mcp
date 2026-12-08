import { describe, expect, it } from 'vitest';
import { differentialVectorFile, runAttestationCodes } from '../card-attestation-differential.js';
import type { ConformanceVector, EntityCardExpectation } from '../types.js';
import { PYTHON_TEST_TIMEOUT_MS, requirePython } from './python.js';

const reportOf = (vector: ConformanceVector): EntityCardExpectation => vector.expectedReport as EntityCardExpectation;

describe('the differential check of the attestation rules', () => {
  it('draws the same Cards from a seed on every run, and others from another seed', async () => {
    const [first, again, other] = await Promise.all([differentialVectorFile(7, 30), differentialVectorFile(7, 30), differentialVectorFile(8, 30)]);
    expect(JSON.stringify(again)).toBe(JSON.stringify(first));
    expect(JSON.stringify(other)).not.toBe(JSON.stringify(first));
  });

  it('draws Cards of both outcomes that reach the codes of every rule, several attestations to a Card, and credentials signed for the draw', async () => {
    const { vectors } = await differentialVectorFile(1, 300);
    const codes = new Set(vectors.flatMap((vector) => reportOf(vector).attestations.map(({ code }) => code)));
    for (const code of ['attestation_malformed', 'untrusted_issuer', 'attestation_subject_mismatch', 'invalid_proof', 'key_not_authorized', 'did_invalid', 'attestation_expired', 'attestation_revoked', 'status_unavailable', 'configuration_error']) {
      expect(codes, code).toContain(code);
    }
    expect(vectors.filter(({ expected }) => expected === 'fail').length).toBeGreaterThan(50);
    expect(vectors.filter(({ expected }) => expected === 'pass').length).toBeGreaterThan(50);
    expect(vectors.filter((vector) => reportOf(vector).attestations.length > 1).length).toBeGreaterThan(50);
    expect(vectors.filter(({ description }) => description.startsWith('A KYB credential signed for the draw')).length).toBe(100);
  });

  it('finds that attestation_codes.py gives the reference\'s report for each Card', { timeout: PYTHON_TEST_TIMEOUT_MS * 2 }, async (context) => {
    const python = requirePython(context);
    const { status, output } = runAttestationCodes(await differentialVectorFile(1, 300), python);
    expect(output).toContain('300 of 300 vectors match');
    expect(status).toBe(0);
  });

  it('fails, naming it, a Card whose report the reference gives otherwise than attestation_codes.py', { timeout: PYTHON_TEST_TIMEOUT_MS }, async (context) => {
    const python = requirePython(context);
    const file = await differentialVectorFile(1, 30);
    const changed = file.vectors[4]!;
    reportOf(changed).code = 'claim_unverified';
    const { status, output } = runAttestationCodes(file, python);
    expect(output).toContain(`${changed.id}: code expected`);
    expect(output).toContain('29 of 30 vectors match');
    expect(status).toBe(1);
  });
});
