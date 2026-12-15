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
 *   tsx conformance/bin.ts --category signed-proof
 *   tsx conformance/bin.ts --json          # machine-readable report
 *   tsx conformance/bin.ts --reference     # also the reference suite (conformance/reference/)
 *
 * The vectors of conformance/vectors/ are the normative suite, and an implementation conforms
 * when it passes them. With --reference it is also held to the reference suite, which is not
 * normative: what the reference implementation does where the specification leaves a choice.
 *
 * Third parties: import { runConformance } from './runner.js' and pass your own
 * ConformanceAdapter. See CONFORMANCE.md.
 */

import { readFileSync } from 'node:fs';
import { Command } from 'commander';
import { filterVectorsByTier, loadReferenceVectors, loadVectors } from './loader.js';
import { runConformance, formatReport } from './runner.js';
import { ReferenceConformanceAdapter } from './reference-adapter.js';
import type { VectorCategory, VectorTier } from './types.js';

const VALID_TIERS: readonly VectorTier[] = ['core', 'adversarial', 'all'];
const program = new Command();

program
  .name('kya-os-conformance')
  .description('Run the KYA-OS protocol conformance vectors against the reference implementation')
  .option('-c, --category <category>', 'only run vectors in this category')
  .option('-t, --tier <tier>', 'conformance tier to run: core | adversarial | all', 'all')
  .option('--json', 'emit a machine-readable JSON report')
  .option('--reference', 'also hold the implementation to the reference suite, which is not normative')
  .action(async (opts: { category?: string; tier?: string; json?: boolean; reference?: boolean }) => {
    const tier = (opts.tier ?? 'all') as VectorTier;
    if (!VALID_TIERS.includes(tier)) {
      console.error(`Invalid tier "${String(opts.tier)}" (expected core, adversarial, or all)`);
      process.exitCode = 2;
      return;
    }

    let vectors = opts.reference === true ? loadReferenceVectors() : loadVectors();
    vectors = filterVectorsByTier(vectors, tier);
    if (opts.category) {
      vectors = vectors.filter((v) => v.category === (opts.category as VectorCategory));
      if (vectors.length === 0) {
        console.error(`No vectors found for category "${opts.category}" in tier "${tier}"`);
        process.exitCode = 2;
        return;
      }
    }

    const report = await runConformance(new ReferenceConformanceAdapter(), vectors);

    if (opts.json) {
      const { suiteVersion, fullVectorSetHash, coreVectorSetHash } = JSON.parse(
        readFileSync(new URL('./SUITE-MANIFEST.json', import.meta.url), 'utf8'),
      );
      console.log(JSON.stringify({
        ...report,
        selection: { tier, category: opts.category ?? null, reference: opts.reference === true },
        manifest: { suiteVersion, fullVectorSetHash, coreVectorSetHash },
      }, null, 2));
    } else {
      console.log(formatReport(report));
    }

    // The reference adapter implements every category. Let stdout drain even when a CI pipe is slow.
    process.exitCode = report.allSelectedPassed ? 0 : 1;
  });

program.parseAsync(process.argv).catch((error) => {
  console.error(`Conformance runner error: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 2;
});
