import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadVectors } from '../loader.js';
import { ReferenceConformanceAdapter } from '../reference-adapter.js';
import { formatReport, runConformance, type ConformanceReport } from '../runner.js';
import type { ConformanceAdapter } from '../types.js';

const vectors = loadVectors();
const optional = vectors.filter(v => v.category === 'agent-deployment' || v.category === 'workload-identity');
const required = vectors.find(v => v.category === 'negotiation')!;
const adapter: ConformanceAdapter = new ReferenceConformanceAdapter();
adapter.verifyAgentDeployment = undefined;
adapter.verifyWorkloadIdentity = undefined;

describe('reporting the checks an adapter ran', () => {
  it('distinguishes a complete selection from a matching subset', async () => {
    const full = await runConformance(adapter, [required]);
    expect(full).toMatchObject({ status: 'pass', allMatched: true, allSelectedPassed: true, executed: 1, skipped: 0 });
    const partial = await runConformance(adapter, [required, ...optional]);
    expect(partial).toMatchObject({
      status: 'pass_with_skips', allMatched: true, allSelectedPassed: false, executed: 1,
      passed: 1, failed: 0, skipped: optional.length, skippedCategories: ['agent-deployment', 'workload-identity'],
    });
    expect(formatReport(partial)).toContain('RESULT: PASS WITH SKIPS');
  });

  it('never reports success when all selected checks are skipped or the selection is empty', async () => {
    for (const selection of [optional, []]) {
      const report = await runConformance(adapter, selection);
      expect(report).toMatchObject({
        status: 'no_checks_run', executed: 0, skipped: selection.length, allMatched: false, allSelectedPassed: false,
      });
      expect(formatReport(report)).toContain('RESULT: NO CHECKS RUN');
    }
  });

  it('keeps failures decisive alongside skips', async () => {
    const broken: ConformanceAdapter = new ReferenceConformanceAdapter();
    broken.verifyAgentDeployment = undefined;
    broken.verifyWorkloadIdentity = undefined;
    broken.evaluateNegotiation = async () => { throw new Error('adapter error'); };
    const report = await runConformance(broken, [...optional, required]);
    expect(report).toMatchObject({ status: 'fail', failed: 1, executed: 1, allMatched: false, allSelectedPassed: false });
    expect(formatReport(report)).toContain('RESULT: FAIL');
  });

  it('delivers every selected result through a pipe before exiting', () => {
    const stdout = execFileSync(process.execPath, ['--import', 'tsx', 'conformance/bin.ts', '--json'], {
      cwd: fileURLToPath(new URL('../../', import.meta.url)), encoding: 'utf8', maxBuffer: 8 * 1024 * 1024,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const report: ConformanceReport = JSON.parse(stdout);
    expect(report).toMatchObject({
      status: 'pass', allSelectedPassed: true, selection: { tier: 'all', category: null, reference: false },
    });
    expect(report.results.map(r => r.id)).toEqual(vectors.map(v => v.id));
  }, 60_000);
});
