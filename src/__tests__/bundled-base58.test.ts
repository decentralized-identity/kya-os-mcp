/**
 * A page that reads multibase keys carries base58 and nothing else of the package for it.
 *
 * Such a page imports `base58Decode` and `base58Encode` from the package root. 1.26.0 had the
 * decoder quote a character it refuses as `describeValue` quotes a value, which brought
 * `describe-value.js` and its table of unseen code points onto every such page, beside base58.
 * This holds the published bundle (`dist/`) to base58 alone.
 */
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { BUILT, PACKAGE, useConsumerDir } from './bundling.js';

/** The package's own modules a bundle holds, by their path under `dist/`: those that put any bytes into the output. */
function packageModules(inputs: Record<string, { bytesInOutput: number }>): string[] {
  return Object.entries(inputs)
    .filter(([, input]) => input.bytesInOutput > 0)
    .map(([path]) => /(?:^|\/)dist\/(.+)$/.exec(path.replaceAll('\\', '/'))?.[1])
    .filter((path): path is string => path !== undefined)
    .sort();
}

describe.skipIf(!BUILT)("a bundle of base58's exports", () => {
  const consumerDir = useConsumerDir('kya-os-bundle-base58-');

  it('holds utils/base58.js alone of the package', async () => {
    const result = await build({
      stdin: {
        contents: `export { base58Decode, base58Encode, MAX_BASE58_DECODE_LENGTH } from ${JSON.stringify(PACKAGE.name)};`,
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
    expect(packageModules(output?.inputs ?? {})).toEqual(['utils/base58.js']);
  }, 30_000);
});
