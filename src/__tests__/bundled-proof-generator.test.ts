/**
 * A page that makes proofs carries no table of unseen code points for the line its JWS check logs.
 *
 * Such a page imports `ProofGenerator` from the package root, which verifies a JWS with
 * `CryptoService`. 1.26.0 had that service quote an alg it refuses as `describeValue` quotes a value,
 * which brought `describe-value.js` and `unseen-code-points.js` onto every such page. This holds the
 * published bundle (`dist/`) to neither.
 */
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { BUILT, PACKAGE, packageModules, useConsumerDir } from './bundling.js';

describe.skipIf(!BUILT)('a bundle of ProofGenerator', () => {
  const consumerDir = useConsumerDir('kya-os-bundle-proof-generator-');

  it('holds CryptoService, and neither describe-value.js nor unseen-code-points.js', async () => {
    const result = await build({
      stdin: {
        contents: `export { ProofGenerator } from ${JSON.stringify(PACKAGE.name)};`,
        resolveDir: consumerDir(),
        loader: 'js',
      },
      bundle: true,
      write: false,
      metafile: true,
      format: 'esm',
      platform: 'browser',
      target: 'es2022',
      external: ['node:*'],
      logLevel: 'silent',
    });

    const [output] = Object.values(result.metafile.outputs);
    const modules = packageModules(output?.inputs ?? {});
    expect(modules).toContain('utils/crypto-service.js');
    expect(modules.filter((path) => path === 'utils/describe-value.js' || path === 'utils/unseen-code-points.js')).toEqual([]);
  }, 30_000);
});
