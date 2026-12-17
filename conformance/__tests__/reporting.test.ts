import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadVectors } from '../loader.js';
import { ReferenceConformanceAdapter } from '../reference-adapter.js';
import { formatReport, runConformance, type ConformanceReport } from '../runner.js';
import type { ConformanceAdapter, WorkloadRole } from '../types.js';

const vectors = loadVectors();
const optional = vectors.filter(v => v.category === 'agent-deployment' || v.category === 'workload-identity');
const required = vectors.find(v => v.category === 'negotiation')!;
/** The reference adapter with neither workload method, declaring `roles`: none by default. */
function withoutWorkloadMethods(roles?: readonly WorkloadRole[]): ConformanceAdapter {
  const reference = new ReferenceConformanceAdapter();
  const methods = reference as unknown as Record<string, (input: unknown) => unknown>;
  return {
    ...Object.fromEntries(Object.getOwnPropertyNames(ReferenceConformanceAdapter.prototype)
      .filter((name) => name !== 'constructor')
      .map((name) => [name, methods[name]!.bind(reference)])),
    name: reference.name,
    verifyAgentDeployment: undefined,
    verifyWorkloadIdentity: undefined,
    ...(roles === undefined ? {} : { roles }),
  } as ConformanceAdapter;
}
const adapter = withoutWorkloadMethods();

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
    const broken = withoutWorkloadMethods();
    broken.evaluateNegotiation = async () => { throw new Error('adapter error'); };
    const report = await runConformance(broken, [...optional, required]);
    expect(report).toMatchObject({ status: 'fail', failed: 1, executed: 1, allMatched: false, allSelectedPassed: false });
    expect(formatReport(report)).toContain('RESULT: FAIL');
  });

  it('says why each vector was skipped: no method, and no role declared', async () => {
    const report = await runConformance(adapter, [required, ...optional]);
    expect(report.declaredRoles).toEqual([]);
    const deployment = report.results.filter((r) => r.category === 'agent-deployment');
    expect(new Set(deployment.map((r) => r.detail))).toEqual(new Set(['no verifyAgentDeployment, and the adapter declares no deployment-verifier role']));
    const deploymentCount = optional.filter((v) => v.category === 'agent-deployment').length;
    expect(formatReport(report)).toContain(`Skipped agent-deployment (${deploymentCount}): no verifyAgentDeployment, and the adapter declares no deployment-verifier role`);
  });

  it('fails a declared role whose method did not land, rather than skipping it', async () => {
    const claimed = withoutWorkloadMethods(['deployment-verifier']);
    const report = await runConformance(claimed, [required, ...optional]);
    const deployment = report.results.filter((r) => r.category === 'agent-deployment');
    const workload = report.results.filter((r) => r.category === 'workload-identity');
    expect(deployment.every((r) => r.actual === 'error' && !r.ok && r.detail === 'the adapter declares the role deployment-verifier and has no verifyAgentDeployment')).toBe(true);
    expect(workload.every((r) => r.actual === 'skipped')).toBe(true);
    expect(report).toMatchObject({
      status: 'fail', allMatched: false, allSelectedPassed: false, failed: deployment.length,
      skipped: workload.length, skippedCategories: ['workload-identity'], declaredRoles: ['deployment-verifier'],
    });
    expect(formatReport(report)).toContain('RESULT: FAIL');
  });

  it('runs a declared role whose method is there, as before', async () => {
    const report = await runConformance(new ReferenceConformanceAdapter(), [required, ...optional]);
    expect(report).toMatchObject({
      status: 'pass', skipped: 0, failed: 0, declaredRoles: ['deployment-verifier', 'workload-verifier'],
    });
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
