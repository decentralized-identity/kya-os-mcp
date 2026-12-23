import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, expectTypeOf, it } from 'vitest';
import { filterVectorsByTier, loadCoreVectorIds, loadVectors } from '../loader.js';
import { PROFILES, selectCapability, selectProfiles } from '../profiles.mjs';
import { ReferenceConformanceAdapter } from '../reference-adapter.js';
import { formatReport, runConformance } from '../runner.js';
import type { ConformanceAdapter, ConformanceVector, PartialConformanceAdapter, VectorTier } from '../types.js';

const inventory = loadVectors();
const ids = (vectors: readonly ConformanceVector[]) => vectors.map(v => v.id).sort();
const select = (profile: string, tier?: VectorTier, role?: string) =>
  selectProfiles(inventory, { profile, tier, role }).vectors;

describe('versioned profile selections', () => {
  it('preserves both published tiers independently of the four profiles and the identity filter', () => {
    const all = Object.keys(PROFILES).join(',');
    const identity = selectCapability(inventory, 'identity');
    const combined = select(all);
    const capabilities = new Set(ids([...combined, ...identity]));
    expect([...capabilities].sort()).toEqual(ids(inventory.filter(v => v.category !== 'negotiation')));
    expect(combined).toHaveLength(443);
    const core = select('mcp,card,audit', 'core');
    const adversarial = select(all, 'adversarial');
    expect([core.length, adversarial.length]).toEqual([26, 417]);
    expect(ids(core)).toEqual(ids(filterVectorsByTier(combined, 'core')));
    expect(ids(adversarial)).toEqual(ids(filterVectorsByTier(combined, 'adversarial')));
    expect(ids([...core, ...adversarial])).toEqual(ids(combined));
    expect(() => select(all, 'core')).toThrow(/No profile vectors for workload/);
    expect([inventory.length, loadCoreVectorIds().size]).toEqual([667, 86]);
  });

  it('keeps off-tier cases, including all mandatory workload checks and cross-category webvh cases', () => {
    expect(select('workload')).toHaveLength(122);
    expect(ids(select('workload', 'all', 'workload-verifier')))
      .toEqual(ids(inventory.filter(v => v.category === 'workload-identity')));
    expect(select('workload', 'adversarial', 'deployment-verifier')).toHaveLength(51);
    expect(selectCapability(inventory, 'identity').filter(v => v.category === 'did-webvh-resolution')).toHaveLength(31);
    expect(select('audit')).toHaveLength(7);
    expect(select('audit', 'core')).toHaveLength(6);
    expect(select('audit', 'adversarial')).toHaveLength(1);
  });

  it('rejects ambiguous roles or intersections that drop a profile', () => {
    expect(() => select('card,workload', 'all', 'workload-verifier')).toThrow(/single profile|one profile/);
    expect(() => select('workload', 'all', 'issuer')).toThrow();
    expect(() => select('workload', 'core')).toThrow();
  });

  it('retains the full adapter contract while allowing a named subset', () => {
    type RequiredMethods = Omit<ConformanceAdapter, 'roles' | 'verifyAgentDeployment' | 'verifyWorkloadIdentity'>;
    expectTypeOf<ConformanceAdapter>().toMatchTypeOf<Required<RequiredMethods>>();
    expectTypeOf<{ name: string }>().toMatchTypeOf<PartialConformanceAdapter>();
    expectTypeOf<{}>().not.toMatchTypeOf<PartialConformanceAdapter>();
  });

  it('scores the same outcome it validates for a getter-backed adapter', async () => {
    const vector = inventory.find(v => v.category === 'signed-proof')!;
    let reads = 0;
    const adapter: PartialConformanceAdapter = {
      name: 'bridge',
      async verifySignedProof() {
        return {
          get outcome() {
            if (++reads > 1) throw new Error('second read');
            return vector.expected;
          },
        };
      },
    };
    expect(await runConformance(adapter, [vector])).toMatchObject({ passed: 1, skipped: 0 });
    expect(reads).toBe(1);
  });

  it('distinguishes omitted methods from broken methods and invalid outcomes', async () => {
    const vector = inventory.find(v => v.category === 'signed-proof')!;
    const absent = await runConformance({ name: 'partial' }, [vector]);
    expect(formatReport(absent)).toContain('Skipped signed-proof (1): no verifySignedProof');
    for (const verifySignedProof of [null, async () => undefined, async () => ({ outcome: 'skipped' }), async () => { throw new Error('broken'); }]) {
      const broken = { name: 'broken', verifySignedProof } as unknown as PartialConformanceAdapter;
      expect(await runConformance(broken, [vector])).toMatchObject({
        failed: 1, skipped: 0, results: [{ actual: 'error' }], allSelectedPassed: false,
      });
    }
  });

  it('counts unsupported Core tests as skips even when all identity checks pass', async () => {
    const ref = new ReferenceConformanceAdapter();
    const adapter: PartialConformanceAdapter = {
      name: 'Identity verifier',
      verifySignedProof: ref.verifySignedProof.bind(ref),
      verifyDelegationChain: ref.verifyDelegationChain.bind(ref),
      verifyStatusList: ref.verifyStatusList.bind(ref),
      resolveDidKey: ref.resolveDidKey.bind(ref),
      resolveDidWeb: ref.resolveDidWeb.bind(ref),
      resolveDidWebvh: ref.resolveDidWebvh.bind(ref),
    };
    const identity = selectCapability(inventory, 'identity');
    expect(await runConformance(adapter, identity)).toMatchObject({
      status: 'pass', passed: identity.length, skipped: 0, allSelectedPassed: true,
    });
    expect(await runConformance(adapter, filterVectorsByTier(inventory, 'core'))).toMatchObject({
      status: 'pass_with_skips', passed: 55, skipped: 31, allSelectedPassed: false,
      skippedCategories: ['audit-integrity', 'card-proof', 'entity-card', 'negotiation'],
    });
    const withoutCardOrAudit = { ...adapter, evaluateNegotiation: ref.evaluateNegotiation.bind(ref) };
    const core = filterVectorsByTier(inventory, 'core');
    expect(await runConformance(withoutCardOrAudit, core)).toMatchObject({
      status: 'pass_with_skips', passed: 63, skipped: 23, allSelectedPassed: false,
      skippedCategories: ['audit-integrity', 'card-proof', 'entity-card'],
    });
    expect(await runConformance({ name: 'Empty adapter' }, inventory)).toMatchObject({
      status: 'no_checks_run', executed: 0, skipped: 667, allSelectedPassed: false,
    });
  }, 60_000);
});

function cli(...args: string[]) {
  return spawnSync(process.execPath, ['--import', 'tsx', 'conformance/bin.ts', ...args], {
    cwd: fileURLToPath(new URL('../../', import.meta.url)), encoding: 'utf8',
  });
}

describe('conformance --profile', () => {
  it('lists exact selectors and their roles in CLI help', () => {
    const run = cli('--help');
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).not.toMatch(/--internal|mcp-extension|proof@|webvh@|core@|identity@|--profile (?:core|identity)\b/);
    expect(run.stdout).toMatch(/--tier core .*KYA-OS Core Conformant.*86/);
    expect(run.stdout).toMatch(/--tier all .*KYA-OS Adversarially Hardened.*667/);
    expect(run.stdout).toMatch(/--tier adversarial .*581/);
    for (const [id, p] of Object.entries(PROFILES)) {
      expect(run.stdout).toContain(`${id}@${p.version}   ${p.count}   ${p.roles.join(', ')}`);
    }
  }, 30_000);

  it('pins the profile version, role, mapping and original suite independently', () => {
    const run = cli('--profile', 'workload@1.0.0', '--role', 'workload-verifier', '--json');
    expect(run.status, run.stderr).toBe(0);
    const report = JSON.parse(run.stdout);
    expect(report.selection).toEqual({
      tier: 'all', profiles: [{ id: 'workload', version: '1.0.0' }], role: 'workload-verifier',
      profileMapVersion: expect.any(String), profileMapHash: expect.stringMatching(/^sha256:[a-f0-9]{64}$/),
      category: null, reference: false,
    });
    expect(report.manifest).toMatchObject({
      suiteVersion: '1.18.0', coreVectorSetHash: expect.stringMatching(/^sha256:/), fullVectorSetHash: expect.stringMatching(/^sha256:/),
    });
    expect(report.passed).toBe(71);
    expect(ids(report.results)).toEqual(ids(select('workload', 'all', 'workload-verifier')));
  }, 60_000);

  it('resolves a versioned union once in canonical order and keeps the historical tier report unchanged', () => {
    const union = cli('--profile', 'mcp,card@1.1', '--json');
    expect(union.status, union.stderr).toBe(0);
    const report = JSON.parse(union.stdout);
    expect(report.selection.profiles).toEqual([{ id: 'card', version: '1.1' }, { id: 'mcp', version: '1.0.0' }]);
    expect(report.selection.role).toBeNull();
    const combined = selectProfiles(inventory, { profile: 'card,mcp' });
    expect(ids(report.results)).toEqual(ids(combined.vectors));
    expect(report.selection).not.toHaveProperty('binding');
    expect(report).toMatchObject({ total: 314, passed: 314, skipped: 0, allSelectedPassed: true });
    const historical = cli('--tier', 'core', '--json');
    expect(historical.status, historical.stderr).toBe(0);
    const legacy = JSON.parse(historical.stdout);
    expect(legacy).toMatchObject({ total: 86, passed: 86, skipped: 0, allSelectedPassed: true });
    expect(legacy.selection).toEqual({ tier: 'core', category: null, reference: false });
    expect(ids(legacy.results)).toEqual([...loadCoreVectorIds()].sort());
  }, 60_000);

  it('labels an intersection with the historical tier explicitly', () => {
    const run = cli('--tier', 'core', '--profile', 'audit');
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain('Profiles: audit@');
    expect(run.stdout).toContain('tier core');
    expect(run.stdout).toContain('Total: 6  Passed: 6');
  }, 60_000);

  it.each([
    ['core', /--tier core/],
    ['core@1.0.0', /--tier core/],
    ['mcp,core', /--tier core/],
    ['identity', /capability filter/],
    ['identity@1.0.0', /capability filter/],
    ['card,identity', /capability filter/],
  ] as const)('offers a correction for --profile %s without producing a report', (name, hint) => {
    const run = cli('--profile', name, '--json');
    expect(run.status).toBe(2);
    expect(run.stderr).toMatch(hint);
    expect(run.stdout).toBe('');
  }, 30_000);

  it.each([
    ['--profile', 'unknown'],
    ['--profile', 'mcp', '--role', 'client'],
    ['--profile', 'audit', '--role', 'verifier', '--role', 'verifier'],
    ['--profile', 'mcp', '--tier', 'core', '--tier', 'all'],
    ['--profile', 'mcp-extension'],
    ['--profile', 'card,proof'],
    ['--profile', 'webvh@1.1'],
    ['--profile', 'mcp@99.0.0'],
    ['--profile', 'workload', '--tier', 'core'],
    ['--profile', 'mcp', '--profile', 'card'],
    ['--role', 'verifier'],
    ['--profile', 'audit', '--role', 'issuer'],
    ['--profile', 'mcp', '--category', 'signed-proof'],
    ['--profile', 'card', '--reference'],
  ])('rejects ambiguous or invalid requests %j', (...args) => {
    const run = cli(...args);
    expect(run.status).toBe(2);
    expect(run.stderr).toMatch(/profile|role|tier/i);
    expect(run.stdout).toBe('');
  }, 30_000);
});
