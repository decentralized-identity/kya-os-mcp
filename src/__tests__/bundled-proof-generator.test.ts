/**
 * What a page that makes proofs and delegations carries of the package, read from the published
 * bundle (`dist/`): every byte of it is in the page's first load.
 *
 * Such a page carries no table of unseen code points for the line its JWS check logs. It imports
 * `ProofGenerator` from the package root, which verifies a JWS with `CryptoService`. 1.26.0 had that
 * service quote an alg it refuses as `describeValue` quotes a value, which brought
 * `describe-value.js` and `unseen-code-points.js` onto every such page.
 *
 * A page that only makes proofs carries nothing that checks one: not `validateDetachedProof`, not
 * `CryptoService`, which reads a JWS, and not the logger. `ProofGenerator` has all of them, for its
 * `verifyProof`; `generateDetachedProof`, and `generateRequestProof` over it, have none.
 *
 * Nor does it carry the catalog of refusal codes: `validateScopeAttenuation`, which a wallet holds a
 * delegation it makes to, names one code and whether it is transient. A wallet's page is held to the
 * list of the package's files it takes, so a file more is seen here.
 */
import { build } from 'esbuild';
import { describe, expect, it } from 'vitest';
import { BUILT, PACKAGE, packageModules, useConsumerDir } from './bundling.js';

/** A browser's bundle of `contents`, a module at `resolveDir`: its code, and the package's modules in it. */
async function bundleOf(contents: string, resolveDir: string): Promise<{ code: string; modules: string[] }> {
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
  return { code: result.outputFiles[0]?.text ?? '', modules: packageModules(output?.inputs ?? {}) };
}

describe.skipIf(!BUILT)('a bundle of ProofGenerator', () => {
  const consumerDir = useConsumerDir('kya-os-bundle-proof-generator-');

  it('holds CryptoService, and neither describe-value.js nor unseen-code-points.js', async () => {
    const { modules } = await bundleOf(`export { ProofGenerator } from ${JSON.stringify(PACKAGE.name)};`, consumerDir());
    expect(modules).toContain('utils/crypto-service.js');
    expect(modules.filter((path) => path === 'utils/describe-value.js' || path === 'utils/unseen-code-points.js')).toEqual([]);
  }, 30_000);
});

describe.skipIf(!BUILT)("a bundle of a wallet's page", () => {
  const consumerDir = useConsumerDir('kya-os-bundle-wallet-page-');

  it('holds these files of the package and no other, the catalog of refusal codes among what it leaves out', async () => {
    const page = [
      `export { canonicalizeJSON, completeVCJWT, createUnsignedVCJWT, didKeyFragment, generateDetachedProof, generateDidKeyFromBytes } from '${PACKAGE.name}';`,
      `export { attenuationWarnings, validateScopeAttenuation } from '${PACKAGE.name}/delegation';`,
      `export { WebCryptoProvider } from '${PACKAGE.name}/providers';`,
    ].join('\n');

    const { code, modules } = await bundleOf(page, consumerDir());
    expect(modules).toEqual([
      'delegation/chain-attenuation.js',
      'delegation/scope-matcher.js',
      'delegation/utils.js',
      'proof/covered-request.js',
      'proof/generate-detached-proof.js',
      'proof/payload.js',
      'proof/signing-key.js',
      'providers/base.js',
      'providers/web-crypto.js',
      'types/protocol.js',
      'utils/base58.js',
      'utils/base64.js',
      'utils/canonical-json.js',
      'utils/did-helpers.js',
      'utils/ed25519-constants.js',
      'utils/ed25519-public-key.js',
      'utils/guards.js',
      'utils/plain-text.js',
      'utils/refusal.js',
      'utils/rfc3339.js',
      'utils/transient-refusal.js',
    ]);
    // `types/protocol.js` is there for the names of the two profiles alone.
    expect(code).not.toContain('validateDetachedProof');
  }, 30_000);

  it('checks no proof where it makes a request proof', async () => {
    const { code, modules } = await bundleOf(`export { generateRequestProof } from '${PACKAGE.name}/delegation';`, consumerDir());
    expect(modules).toContain('proof/generate-detached-proof.js');
    expect(modules.filter((path) => ['proof/generator.js', 'utils/crypto-service.js', 'logging/logger.js'].includes(path))).toEqual([]);
    expect(code).not.toContain('validateDetachedProof');
  }, 30_000);
});
