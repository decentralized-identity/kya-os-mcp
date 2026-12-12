/**
 * The did:webvh code a bundle that builds a runtime fetch provider carries, built as published
 * (`dist/`). `RuntimeFetchProvider` resolves did:webvh with a resolver of its own, so a bundle of it
 * holds the package's did:webvh resolver and `didwebvh-ts`, as it has since 1.28.0.
 * `BaseRuntimeFetchProvider` reads did:webvh only through a resolver passed in, and its module
 * imports none, so a bundle of it holds neither: only the check that a DID is a did:webvh, which
 * routes it to a resolver passed in. Loading the resolver with `import()` would not do: a bundler
 * that does not split code, as esbuild does not by default, puts what is imported in the same file.
 */
import { build, type Metafile } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { BUILT, PACKAGE, packageModules, useConsumerDir } from './bundling.js';

/** The package's did:webvh modules a bundle holds, and the bytes `didwebvh-ts` puts in it. */
function didWebvhIn(metafile: Metafile): { modules: string[]; didwebvhTsBytes: number } {
  const [output] = Object.values(metafile.outputs);
  const inputs = output?.inputs ?? {};
  return {
    modules: packageModules(inputs).filter((path) => path.startsWith('delegation/did-webvh')),
    didwebvhTsBytes: Object.entries(inputs)
      .filter(([path]) => path.replaceAll('\\', '/').includes('node_modules/didwebvh-ts/'))
      .reduce((bytes, [, input]) => bytes + input.bytesInOutput, 0),
  };
}

describe.skipIf(!BUILT)('a bundle that builds a runtime fetch provider', () => {
  const consumerDir = useConsumerDir('kya-os-bundle-fetch-');

  /** A consumer that builds `provider`, imported from `entry`, as a Worker or a page does. */
  async function bundled(entry: string, provider: string): Promise<Metafile> {
    const result = await build({
      stdin: {
        contents: `import { ${provider} } from ${JSON.stringify(entry)};\nexport const provider = new ${provider}();`,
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
    return result.metafile;
  }

  it.each([PACKAGE.name, `${PACKAGE.name}/providers`])(
    'holds no did:webvh resolver and no didwebvh-ts for BaseRuntimeFetchProvider from %s',
    async (entry) => {
      expect(didWebvhIn(await bundled(entry, 'BaseRuntimeFetchProvider'))).toEqual({
        modules: ['delegation/did-webvh-url.js'],
        didwebvhTsBytes: 0,
      });
    },
    30_000,
  );

  it('holds the did:webvh resolver and didwebvh-ts for RuntimeFetchProvider, as before', async () => {
    const { modules, didwebvhTsBytes } = didWebvhIn(await bundled(PACKAGE.name, 'RuntimeFetchProvider'));
    expect(modules).toContain('delegation/did-webvh-resolver.js');
    expect(didwebvhTsBytes).toBeGreaterThan(0);
  }, 30_000);
});
