#!/usr/bin/env node
/**
 * KYA-OS conformance harness CLI.
 *
 * Loads the bundled vectors, runs them through the reference adapter (or a
 * filtered subset), prints the report, and exits non-zero on ANY mismatch — so a
 * single tampered proof that the implementation fails to reject breaks CI.
 *
 * Usage:
 *   tsx conformance/bin.ts                 # run all vectors (reference adapter)
 *   tsx conformance/bin.ts --tier core          # run the 86 baseline vectors
 *   tsx conformance/bin.ts --profile workload@1.0.0 --role workload-verifier
 *   tsx conformance/bin.ts --category signed-proof
 *   tsx conformance/bin.ts --json          # machine-readable report
 *   tsx conformance/bin.ts --reference     # also the reference suite (conformance/reference/)
 *
 * Each report covers its selected vectors. A profile can have further requirements outside
 * this harness. The --reference suite also exercises implementation choices.
 *
 * Third parties: import { runConformance } from './runner.js' and pass your own
 * ConformanceAdapter. See CONFORMANCE.md.
 */

import { readFileSync } from 'node:fs';
import { Command } from 'commander';
import { filterVectorsByTier, loadReferenceVectors, loadVectors } from './loader.js';
import { PROFILE_MAP, PROFILES, selectProfiles } from './profiles.mjs';
import { computeSuite } from './suite-hash.mjs';
import { runConformance, formatReport } from './runner.js';
import type { VectorCategory, VectorTier } from './types.js';

const VALID_TIERS: readonly VectorTier[] = ['core', 'adversarial', 'all'];
const program = new Command();

// Repeated selectors would otherwise silently discard the first request.
function once(value: string, previous?: string): string {
  if (previous !== undefined) throw new Error('Supply each profile, role or tier selector at most once. Separate profile IDs with commas.');
  return value;
}

program
  .name('kya-os-conformance')
  .description('Run the KYA-OS protocol conformance vectors against the reference implementation')
  .option('-c, --category <category>', 'only run vectors in this category')
  .option('-t, --tier <tier>', 'published tier: core | adversarial | all (default: all). Intersects --profile.', once)
  .option('--profile <ids>', 'filter vectors by comma-separated profile IDs with optional @version', once)
  .option('--role <role>', 'select one supported role within a single profile', once)
  .option('--json', 'emit a machine-readable JSON report')
  .option('--reference', 'also hold the implementation to the reference suite, which is not normative')
  .addHelpText('after', [
    '',
    'Profile filters (name@version, published vectors, roles):',
    ...Object.entries(PROFILES).map(([id, p]) => `  ${id}@${p.version}   ${p.count}   ${p.roles.join(', ')}`),
    '',
    'Run --tier core for KYA-OS Core Conformant (86 tests).',
    'Run --tier all for KYA-OS Adversarially Hardened (667 tests).',
    'Use --tier adversarial for just the 581 additional tests. Profiles filter across both tiers.',
  ].join('\n'))
  .action(async (opts: {
    category?: string; tier?: string; profile?: string; role?: string; json?: boolean; reference?: boolean;
  }) => {
    const { profile, role } = opts;
    const tier = (opts.tier ?? 'all') as VectorTier;
    if (role !== undefined && profile === undefined) throw new Error('--role requires --profile');
    if (profile !== undefined && (opts.category !== undefined || opts.reference)) {
      throw new Error('--profile cannot be combined with --category or --reference');
    }
    if (!VALID_TIERS.includes(tier)) {
      console.error(`Invalid tier "${String(opts.tier)}" (expected core, adversarial, or all)`);
      process.exitCode = 2;
      return;
    }

    const { suiteVersion, vectorSetHash, fullVectorSetHash, coreVectorSetHash } = JSON.parse(
      readFileSync(new URL('./SUITE-MANIFEST.json', import.meta.url), 'utf8'),
    );
    if (profile !== undefined) {
      // An ID and expected decision alone cannot detect a changed fixture.
      const computed = computeSuite();
      if (suiteVersion !== PROFILE_MAP.suiteVersion || vectorSetHash !== PROFILE_MAP.vectorSetHash ||
          fullVectorSetHash !== vectorSetHash ||
          coreVectorSetHash !== PROFILE_MAP.coreVectorSetHash || computed.suiteVersion !== suiteVersion ||
          computed.fullVectorSetHash !== fullVectorSetHash || computed.coreVectorSetHash !== coreVectorSetHash) {
        throw new Error('Profile map, suite manifest and vector files must agree');
      }
    }
    const inventory = opts.reference ? loadReferenceVectors() : loadVectors();
    const selected = profile === undefined ? undefined : selectProfiles(inventory, { profile, tier, role });
    let vectors = selected?.vectors ?? filterVectorsByTier(inventory, tier);
    if (opts.category) {
      vectors = vectors.filter((v) => v.category === (opts.category as VectorCategory));
      if (vectors.length === 0) {
        console.error(`No vectors found for category "${opts.category}" in tier "${tier}"`);
        process.exitCode = 2;
        return;
      }
    }

    const { ReferenceConformanceAdapter } = await import('./reference-adapter.js');
    const report = await runConformance(new ReferenceConformanceAdapter(), vectors);
    if (opts.json) {
      console.log(JSON.stringify({
        ...report,
        selection: { ...selected?.selection, tier, category: opts.category ?? null, reference: opts.reference === true },
        manifest: { suiteVersion, fullVectorSetHash, coreVectorSetHash },
      }, null, 2));
    } else {
      if (selected) {
        const names = selected.selection.profiles.map(({ id, version }) => `${id}@${version}`).join(', ');
        console.log(`Profiles: ${names}${role ? ` [${role}]` : ''} (suite ${suiteVersion}, tier ${tier})`);
      }
      console.log(formatReport(report));
    }

    // The reference adapter implements every category. Let stdout drain even when a CI pipe is slow.
    process.exitCode = report.allSelectedPassed ? 0 : 1;
  });

program.parseAsync(process.argv).catch((error) => {
  console.error(`Conformance runner error: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 2;
});
