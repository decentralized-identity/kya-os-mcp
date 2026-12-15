/**
 * The vectors of the workload identity profile (suite 1.18.0) are generated from fixed test keys at
 * a fixed time, so the committed files, `agent-deployment.json` and `workload-identity.json`, and
 * the reference suite's files of the same names in conformance/reference/, are exactly what
 * `pnpm run conformance:generate:workload` writes, on every run.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { REFERENCE_DIR, VECTORS_DIR } from '../loader.js';
import { vectorFileText } from '../numbers-as-written.js';
import { workloadProfileFiles } from '../workload-vectors.js';

/** The text of the committed file `name` in `dir`, with its line ends as the generator writes them. */
const committed = (dir: string, name: string): string => readFileSync(join(dir, name), 'utf8').replace(/\r\n/g, '\n');

describe('the committed workload profile vector files', () => {
  // Each run derives four 2,048-bit RSA keys by a seeded prime search in BigInt, which takes seconds on a
  // loaded CI runner: the timeout is a hang guard, as card-attestation-vectors.test.ts sets its own.
  it('are what their generator writes, on every run, and so are the reference suite\'s files', { timeout: 60_000 }, async () => {
    for (const run of [1, 2]) {
      const files = await workloadProfileFiles();
      expect(files.map(({ name }) => name), `run ${run}`).toEqual(['agent-deployment.json', 'workload-identity.json']);
      for (const { name, file, reference } of files) {
        expect(vectorFileText(file, name, []), `run ${run}: ${name}`).toBe(committed(VECTORS_DIR, name));
        expect(vectorFileText(reference, name, []), `run ${run}: reference/${name}`).toBe(committed(REFERENCE_DIR, name));
      }
    }
  });
});
