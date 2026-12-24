/**
 * Bundle one consumer at a time against the public exports of the built package.
 * Run after pnpm build. The limits are bytes, initially measured on 1.30.0.
 */
import { appendFileSync, existsSync } from 'node:fs';
import process from 'node:process';
import { fileURLToPath, URL } from 'node:url';
import { gzipSync } from 'node:zlib';
import { build, version } from 'esbuild';

const root = fileURLToPath(new URL('../', import.meta.url));
if (!existsSync(new URL('../dist/index.js', import.meta.url))) {
  throw new Error('Missing dist/index.js. Run pnpm build before pnpm run check:bundles.');
}

const server = "export { withKyaOs, NodeCryptoProvider } from '@kya-os/mcp';";
const encoding = "export { canonicalizeJSON, base58Decode, base58Encode, MAX_BASE58_DECODE_LENGTH } from '@kya-os/mcp/encoding';";
const walletPage = `
  export { canonicalizeJSON, completeVCJWT, createUnsignedVCJWT, didKeyFragment,
           generateDetachedProof, generateDidKeyFromBytes } from '@kya-os/mcp';
  export { attenuationWarnings, validateScopeAttenuation } from '@kya-os/mcp/delegation';
  export { WebCryptoProvider } from '@kya-os/mcp/providers';
`;

// Keep a separate ceiling for each use case. A smaller client cannot offset a larger server.
const budgets = [
  { name: 'README server', source: server, platform: 'node', bytes: 501_500, gzip: 163_000 },
  { name: 'withKyaOs', entry: '/middleware', platform: 'node', bytes: 500_500, gzip: 162_500 },
  { name: 'createKyaOsMiddleware', entry: '/middleware', platform: 'node', bytes: 495_000, gzip: 161_000 },
  { name: 'toMcpToolCallback', entry: '/middleware', platform: 'node', bytes: 750, gzip: 460 },
  { name: 'createGrantAgent', entry: '/agent', platform: 'node', bytes: 239_500, gzip: 82_500 },
  { name: 'checkedPerson', entry: '/checked-person', platform: 'node', bytes: 196_500, gzip: 63_000 },
  { name: 'makeShowing', entry: '/checked-person', bytes: 31_500, gzip: 12_000 },
  { name: 'reportGrant', entry: '/delegation', platform: 'node', bytes: 190_000, gzip: 66_000 },
  { name: 'generateRequestProof', entry: '/delegation', bytes: 29_100, gzip: 10_750 },
  { name: 'validateScopeAttenuation', entry: '/delegation', bytes: 3_150, gzip: 1_320 },
  { name: 'generateDetachedProof', entry: '', bytes: 20_900, gzip: 7_850 },
  { name: 'ProofGenerator', entry: '', bytes: 30_400, gzip: 11_000 },
  { name: 'RuntimeFetchProvider', entry: '/providers', bytes: 168_500, gzip: 58_500 },
  { name: 'BaseRuntimeFetchProvider', entry: '/providers', bytes: 45_000, gzip: 16_300 },
  { name: 'Encoding helpers', source: encoding, bytes: 4_100, gzip: 1_900 },
  { name: 'Wallet page', source: walletPage, bytes: 30_300, gzip: 11_250 },
];

const report = [
  '### Consumer bundle sizes',
  '',
  `Bytes used / limit · esbuild ${version} · ES2022 ESM · gzip level 9`,
  '',
  '| Consumer | Platform | Minified | Gzip | Result |',
  '| --- | --- | ---: | ---: | --- |',
];
const failures = [];
for (const budget of budgets) {
  const { name, entry, platform = 'browser' } = budget;
  // A self-reference uses the package's exports map and sideEffects declarations.
  const contents = budget.source ?? `export { ${name} } from '@kya-os/mcp${entry}';`;
  const result = await build({
    absWorkingDir: root,
    stdin: { contents, resolveDir: root },
    bundle: true,
    write: false,
    minify: true,
    metafile: true,
    format: 'esm',
    target: 'es2022',
    platform,
    external: ['node:*'],
  });
  const [output] = result.outputFiles;
  if (result.outputFiles.length !== 1 || !output.contents.length) {
    throw new Error(`${name} must produce a single nonempty bundle`);
  }

  const bytes = output.contents.length;
  const gzip = gzipSync(output.contents, { level: 9 }).length;
  const issues = [];
  if (bytes > budget.bytes) issues.push(`exceeds the minified limit by ${bytes - budget.bytes} B`);
  if (gzip > budget.gzip) issues.push(`exceeds the gzip limit by ${gzip - budget.gzip} B`);

  // Native ESM can load a module even if a bundler later drops its code.
  const files = Object.keys(result.metafile.inputs).map((file) => [file, file.replaceAll('\\', '/')]);
  if (entry !== '/checked-person') {
    for (const [file, path] of files) if (path.startsWith('dist/checked-person/')) issues.push(`imports ${file}`);
  }
  if (platform === 'node' && entry !== '/agent') {
    for (const [file, path] of files) {
      if (path.startsWith('dist/agent/')) issues.push(`imports ${file}`);
      if (/^dist\/middleware\/(testing\/|person-grant-(fixtures|refusals|settings|startup)\.js$)/.test(path)) {
        issues.push(`imports opt-in diagnostics ${file}`);
      }
    }
  }
  report.push(`| ${name} | ${platform} | ${bytes} / ${budget.bytes} | ${gzip} / ${budget.gzip} | ${issues.length ? 'FAIL' : 'Pass'} |`);
  for (const issue of issues) failures.push(`- ${name} ${issue}`);
}

if (failures.length) {
  process.exitCode = 1;
  report.push('', ...failures, '', 'Inspect the added imports before changing a limit. See CONTRIBUTING.md.');
}
const markdown = report.join('\n') + '\n';
process.stdout.write(markdown);
if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, markdown);
