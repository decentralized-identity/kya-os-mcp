/** The diagnostics are available only from the testing entry. Probe internals stay private. */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { runPersonGrantRefusals } from '../testing/index.js';
import { createPresentedGrantCheck } from '../presented-grant-check.js';
import type { KyaOsMiddleware } from '../with-kya-os.types.js';

const INTERNAL = /buildRevocationChecker|createGrantFixtures|runWithin|probeStartupOf|probeKitOf|probeTrust|frontedBy|registerProbeHost|probeHostOf|noteVerification|verificationOf|settingsKey|ensurePersonGrantRefusals|refusalReportOf|grantOfProbe|personGrantRefusalMemory|isProbeDid|PROBE_TLD|setupRefusals/;

describe('every path of the package\'s exports', () => {
  const manifest = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8')) as { exports: Record<string, string | { default?: string }> };
  const paths = Object.entries(manifest.exports).flatMap(([name, target]) => {
    const file = typeof target === 'string' ? target : target.default;
    return file?.startsWith('./dist/') ? [[name, file.replace('./dist/', '../../')] as const] : [];
  });

  it('is read, all of them', () => {
    expect(paths.map(([name]) => name)).toContain('./middleware/testing');
    expect(paths.length).toBeGreaterThanOrEqual(20);
  });

  it.each(paths)('%s names nothing that switches a probe on, makes its trust or holds back a log line', async (path, file) => {
    const entry = (await import(/* @vite-ignore */ file)) as Record<string, unknown>;
    const names = Object.keys(entry);
    expect(names.filter((name) => INTERNAL.test(name))).toEqual([]);
    const diagnostics = ['PersonGrantRefusalError', 'personGrantRefusals', 'runPersonGrantRefusals'];
    if (path === './middleware/testing') expect(names.sort()).toEqual(diagnostics);
    else expect(names.filter(name => diagnostics.includes(name))).toEqual([]);
  });
});

describe('what runPersonGrantRefusals takes', () => {
  it('is the middleware alone, or a check with the server it answers for, and nothing else', () => {
    const middleware = {} as KyaOsMiddleware;
    const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider() });
    const never = (_call: () => unknown): void => undefined;
    never(() => runPersonGrantRefusals(middleware));
    never(() => runPersonGrantRefusals(check, { serverDid: 'did:web:shop.example' }));
    // @ts-expect-error anything is not a target
    never(() => runPersonGrantRefusals({}));
    // @ts-expect-error a check needs the server it answers for
    never(() => runPersonGrantRefusals(check));
    // @ts-expect-error the middleware takes no server
    never(() => runPersonGrantRefusals(middleware, { serverDid: 'did:web:shop.example' }));
    // @ts-expect-error nor does a server stand in for the check
    never(() => runPersonGrantRefusals('did:web:shop.example', {}));
    expect(true).toBe(true);
  });
});
