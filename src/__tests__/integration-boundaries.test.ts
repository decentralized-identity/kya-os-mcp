/**
 * Module boundary & package-extraction invariants (Evolution Plan Phase 3 · F-04):
 *
 * 1. Core `src/` modules never import from `src/integrations/*` (SPIFFE, WIMSE, cheqd),
 *    guaranteeing those optional integrations can be extracted into sibling workspace packages
 *    (`@kya-os/workload-identity`, `@kya-os/cheqd`) without touching core protocol logic.
 * 2. `src/integrations/cheqd` is independent of `src/integrations/{spiffe,wimse}`.
 * 3. No production file in `src/` has a runtime import of `@modelcontextprotocol/*`, preserving
 *    the transport-agnostic core guarantee.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC_ROOT = fileURLToPath(new URL('..', import.meta.url));

function collectProdFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '__tests__') continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectProdFiles(full));
    } else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts') && !entry.name.endsWith('.spec.ts')) {
      results.push(full);
    }
  }
  return results;
}

function runtimeImportSpecifiers(source: string): string[] {
  const specs: string[] = [];
  // Match static runtime imports/exports (exclude `import type` / `export type`).
  const staticRe = /^\s*(?:import|export)\s+(?!type\b)[\s\S]*?\bfrom\s*['"]([^'"]+)['"]/gm;
  for (const match of source.matchAll(staticRe)) {
    if (match[1]) specs.push(match[1]);
  }
  const dynamicRe = /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  for (const match of source.matchAll(dynamicRe)) {
    if (match[1]) specs.push(match[1]);
  }
  return specs;
}

describe('package extraction & transport-agnostic architecture boundaries', () => {
  const prodFiles = collectProdFiles(SRC_ROOT);

  it('keeps core src/ free of imports into src/integrations/*', () => {
    const violations: string[] = [];
    for (const file of prodFiles) {
      const rel = relative(SRC_ROOT, file).replaceAll('\\', '/');
      if (rel.startsWith('integrations/')) continue;
      const source = readFileSync(file, 'utf8');
      for (const spec of runtimeImportSpecifiers(source)) {
        if (spec.includes('integrations/')) {
          violations.push(`${rel} -> ${spec}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('keeps cheqd decoupled from SPIFFE/WIMSE workload identity modules', () => {
    const violations: string[] = [];
    for (const file of prodFiles) {
      const rel = relative(SRC_ROOT, file).replaceAll('\\', '/');
      const source = readFileSync(file, 'utf8');
      for (const spec of runtimeImportSpecifiers(source)) {
        if (rel.startsWith('integrations/cheqd/') && (spec.includes('spiffe') || spec.includes('wimse'))) {
          violations.push(`${rel} -> ${spec}`);
        }
        if ((rel.startsWith('integrations/spiffe/') || rel.startsWith('integrations/wimse/')) && spec.includes('cheqd')) {
          violations.push(`${rel} -> ${spec}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it('keeps all production src/ modules free of runtime @modelcontextprotocol/* imports', () => {
    const violations: string[] = [];
    for (const file of prodFiles) {
      const rel = relative(SRC_ROOT, file).replaceAll('\\', '/');
      const source = readFileSync(file, 'utf8');
      for (const spec of runtimeImportSpecifiers(source)) {
        if (spec.startsWith('@modelcontextprotocol/')) {
          violations.push(`${rel} -> ${spec}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });
});
