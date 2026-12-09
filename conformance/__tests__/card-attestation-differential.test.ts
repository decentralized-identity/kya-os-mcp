import { beforeAll, describe, expect, it } from 'vitest';
import { differentialVectorFile, runAttestationCodes } from '../card-attestation-differential.js';
import type { ConformanceVector, EntityCardExpectation, EntityCardInput, VectorFile } from '../types.js';
import { PYTHON_TEST_TIMEOUT_MS, requirePython } from './python.js';

const reportOf = (vector: ConformanceVector): EntityCardExpectation => vector.expectedReport as EntityCardExpectation;
const inputOf = (vector: ConformanceVector): EntityCardInput => vector.input as EntityCardInput;

describe('the differential check of the attestation rules', () => {
  // Drawn once and shared, so the file adds little load to the workers running beside it.
  let drawn: VectorFile;
  beforeAll(async () => {
    drawn = await differentialVectorFile(1, 600);
  }, 60_000);

  it('draws the same Cards from a seed on every run, and others from another seed', async () => {
    const [first, again, other] = [await differentialVectorFile(7, 20), await differentialVectorFile(7, 20), await differentialVectorFile(8, 20)];
    expect(JSON.stringify(again)).toBe(JSON.stringify(first));
    expect(JSON.stringify(other)).not.toBe(JSON.stringify(first));
  });

  it('draws Cards of both outcomes that reach the codes of every rule, several attestations to a Card, and credentials signed for the draw', async () => {
    const { vectors } = drawn;
    const codes = new Set(vectors.flatMap((vector) => reportOf(vector).attestations.map(({ code }) => code)));
    for (const code of ['attestation_malformed', 'untrusted_issuer', 'attestation_subject_mismatch', 'invalid_proof', 'key_not_authorized', 'did_invalid', 'attestation_expired', 'attestation_revoked', 'status_unavailable', 'configuration_error']) {
      expect(codes, code).toContain(code);
    }
    expect(vectors.filter(({ expected }) => expected === 'fail').length).toBeGreaterThan(50);
    expect(vectors.filter(({ expected }) => expected === 'pass').length).toBeGreaterThan(50);
    expect(vectors.filter((vector) => reportOf(vector).attestations.length > 1).length).toBeGreaterThan(50);
    expect(vectors.filter(({ description }) => description.startsWith('A KYB credential signed for the draw')).length).toBe(200);
  });

  it('draws issuer and subject spellings no vector holds, reaching every code a spelling decides, and credentials that verify', () => {
    const spelled = drawn.vectors.filter(({ description }) => description.startsWith('A KYB credential from the drawn issuer'));
    expect(spelled).toHaveLength(200);
    const reports = spelled.map((vector) => reportOf(vector).attestations[0]!);
    for (const code of ['attestation_malformed', 'attestation_subject_mismatch', 'untrusted_issuer', 'did_invalid', 'did_unavailable']) {
      expect(reports.filter((report) => report.code === code).length, code).toBeGreaterThan(0);
    }
    expect(reports.filter(({ verified }) => verified).length).toBeGreaterThan(0);
    const issuers = spelled.map((vector) => (inputOf(vector).requireAttestations as { issuers: string[] }[])[0]!.issuers[0]!);
    for (const method of ['did:key:', 'did:web:', 'did:webvh:']) expect(issuers.some((did) => did.startsWith(method)), method).toBe(true);
  });

  it('finds that attestation_codes.py gives the reference\'s report for each Card', { timeout: PYTHON_TEST_TIMEOUT_MS * 2 }, async (context) => {
    const python = requirePython(context);
    const { status, output } = runAttestationCodes(drawn, python);
    expect(output).toContain('600 of 600 vectors match');
    expect(status).toBe(0);
  });

  it('fails, naming it, a Card whose report the reference gives otherwise than attestation_codes.py', { timeout: PYTHON_TEST_TIMEOUT_MS }, async (context) => {
    const python = requirePython(context);
    const file: VectorFile = structuredClone({ ...drawn, vectors: drawn.vectors.slice(0, 30) });
    const changed = file.vectors[4]!;
    reportOf(changed).code = 'claim_unverified';
    const { status, output } = runAttestationCodes(file, python);
    expect(output).toContain(`${changed.id}: code expected`);
    expect(output).toContain('29 of 30 vectors match');
    expect(status).toBe(1);
  });
});
