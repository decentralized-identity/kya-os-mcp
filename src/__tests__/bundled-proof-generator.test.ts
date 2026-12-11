/**
 * What a page that makes proofs and delegations carries of the package, read from the published
 * bundle (`dist/`): every byte of it is in the page's first load.
 *
 * Such a page carries no table of unseen code points for the line its JWS check logs. It imports
 * `ProofGenerator` from the package root, which verifies a JWS with `CryptoService`. 1.26.0 had that
 * service quote an alg it refuses as `describeValue` quotes a value, which brought
 * `describe-value.js` and `unseen-code-points.js` onto every such page.
 *
 * Nor does it carry the catalog of refusal codes: `validateScopeAttenuation`, which a wallet holds a
 * delegation it makes to, names one code and whether it is transient. A wallet's page is held to the
 * list of the package's files it takes, so a file more is seen here.
 */
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { BUILT, PACKAGE, packageModules, useConsumerDir } from './bundling.js';

/** The package's modules in a browser's bundle of `contents`, a module at `resolveDir`. */
async function modulesOf(contents: string, resolveDir: string): Promise<string[]> {
  const result = await build({
    stdin: { contents, resolveDir, loader: 'js' },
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
  return packageModules(output?.inputs ?? {});
}

describe.skipIf(!BUILT)('a bundle of ProofGenerator', () => {
  const consumerDir = useConsumerDir('kya-os-bundle-proof-generator-');

  it('holds CryptoService, and neither describe-value.js nor unseen-code-points.js', async () => {
    const modules = await modulesOf(`export { ProofGenerator } from ${JSON.stringify(PACKAGE.name)};`, consumerDir());
    expect(modules).toContain('utils/crypto-service.js');
    expect(modules.filter((path) => path === 'utils/describe-value.js' || path === 'utils/unseen-code-points.js')).toEqual([]);
  }, 30_000);
});

describe.skipIf(!BUILT)("a bundle of a wallet's page", () => {
  const consumerDir = useConsumerDir('kya-os-bundle-wallet-page-');

  it('holds these files of the package and no other, the catalog of refusal codes among what it leaves out', async () => {
    const page = [
      `export { ProofGenerator, canonicalizeJSON, completeVCJWT, createUnsignedVCJWT, didKeyFragment, generateDidKeyFromBytes } from '${PACKAGE.name}';`,
      `export { attenuationWarnings, validateScopeAttenuation } from '${PACKAGE.name}/delegation';`,
      `export { WebCryptoProvider } from '${PACKAGE.name}/providers';`,
    ].join('\n');

    expect(await modulesOf(page, consumerDir())).toEqual([
      'delegation/chain-attenuation.js',
      'delegation/scope-matcher.js',
      'delegation/utils.js',
      'logging/logger.js',
      'proof/covered-request.js',
      'proof/generator.js',
      'proof/payload.js',
      'proof/signing-key.js',
      'providers/base.js',
      'providers/web-crypto.js',
      'types/protocol.js',
      'utils/base58.js',
      'utils/base64-reading.js',
      'utils/base64.js',
      'utils/canonical-json.js',
      'utils/crypto-service.js',
      'utils/did-helpers.js',
      'utils/ed25519-constants.js',
      'utils/ed25519-public-key.js',
      'utils/guards.js',
      'utils/plain-text.js',
      'utils/quote-text.js',
      'utils/refusal.js',
      'utils/rfc3339.js',
      'utils/transient-refusal.js',
    ]);
  }, 30_000);
});
