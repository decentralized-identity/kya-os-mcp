/**
 * A page that canonicalises JSON and reads base58 can take both from `@kya-os/mcp/encoding`, built
 * as published (`dist/`). A bundler then reads those two modules, the checks canonical JSON calls,
 * and nothing else of the package or of its dependencies: none of the middleware, resolvers and
 * schemas the root reaches. The root keeps these exports too, and they are the same functions.
 */
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { BUILT, PACKAGE, dependencyGraph, packageGraph, packageModules, useConsumerDir } from './bundling.js';

describe.skipIf(!BUILT)('a bundle of the encoding entry', () => {
  const consumerDir = useConsumerDir('kya-os-bundle-encoding-');

  it('reads canonical JSON, base58 and the checks they call, and nothing else', async () => {
    const result = await build({
      stdin: {
        contents: `export { canonicalizeJSON, base58Decode, base58Encode, MAX_BASE58_DECODE_LENGTH } from ${JSON.stringify(`${PACKAGE.name}/encoding`)};`,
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
    expect({
      read: packageGraph(result.metafile.inputs),
      dependencies: dependencyGraph(result.metafile.inputs),
      held: packageModules(output?.inputs ?? {}),
    }).toEqual({
      // plain-text.js imports unseen-code-points.js for a check canonical JSON does not call: read, and left out.
      read: [
        'encoding/index.js',
        'utils/base58.js',
        'utils/canonical-json.js',
        'utils/guards.js',
        'utils/plain-text.js',
        'utils/unseen-code-points.js',
      ],
      dependencies: [],
      held: ['utils/base58.js', 'utils/canonical-json.js', 'utils/guards.js', 'utils/plain-text.js'],
    });
  }, 30_000);
});
