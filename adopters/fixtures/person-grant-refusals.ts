/** Exercise the deployment gate and optional startup check through the published entry points. */
import assert from 'node:assert/strict';
import {
  type KyaOsDelegationConfig,
  type KyaOsMiddleware,
  MemoryNonceCacheProvider,
  createKyaOsMiddleware,
  createPresentedGrantCheck,
  generateIdentity,
  serveInProcess,
} from '@kya-os/mcp';
import { PersonGrantRefusalError, personGrantRefusals, runPersonGrantRefusals } from '@kya-os/mcp/middleware/testing';
import { runCases } from './shared/cases.js';
import { crypto } from './shared/keys.js';

const WALLET = 'did:web:wallet.example';
const identity = await generateIdentity(crypto);
const middleware = (delegation: KyaOsDelegationConfig = {}) =>
  createKyaOsMiddleware({ identity, session: { sessionTtlMinutes: 60 }, delegation: { trustedRootWallets: [WALLET], ...delegation } }, crypto);
const reply = async () => ({ content: [{ type: 'text' as const, text: 'ok' }] });
const serve = (server: KyaOsMiddleware) => serveInProcess(server).tool('notes.read', reply)({});
const clearEverything = { checkStatus: async () => false };
const denyEverything = { checkStatus: async () => true };

const refusal = (status: 'failed' | 'unexercised') => (error: unknown) =>
  error instanceof PersonGrantRefusalError && error.report.status === status;

async function checkDeployment(server: KyaOsMiddleware) {
  const report = await runPersonGrantRefusals(server);
  if (report.status !== 'passed') throw new PersonGrantRefusalError(report);
  return report;
}

/** Capture what an operator would see. */
async function operatorLines<T>(work: () => Promise<T>): Promise<{ value: T; lines: unknown[][] }> {
  const lines: unknown[][] = [];
  const { warn, error, info } = console;
  console.warn = console.error = console.info = (...line: unknown[]) => void lines.push(line);
  try {
    return { value: await work(), lines };
  } finally {
    Object.assign(console, { warn, error, info });
  }
}

await runCases('person-grant-refusals', 'deployment requires a complete pass and startup checks are opt-in', [
  {
    name: 'a wallet server skips the probes by default, including after importing the testing entry point',
    run: async () => {
      let calls = 0;
      const server = middleware({ statusListResolver: { checkStatus: async () => { calls++; return false; } } });
      assert.ok(await serve(server));
      assert.equal(calls, 0);
      assert.equal(server.refusalReport?.(), undefined);
    },
  },
  {
    name: 'the deployment gate rejects faulty and inconclusive checks before serving traffic',
    run: async () => {
      const report = await checkDeployment(middleware());
      assert.equal(report.control, 'admitted');
      assert.equal(report.cases.length, 22);
      await assert.rejects(checkDeployment(middleware({ statusListResolver: clearEverything })), refusal('failed'));
      await assert.rejects(checkDeployment(middleware({ statusListResolver: denyEverything })), refusal('unexercised'));
    },
  },
  {
    name: 'both verifier APIs accept explicit list signers and exercise isolated probe lists',
    run: async () => {
      const statusListIssuers = { [WALLET]: ['https://lists.example/status/1'] };
      await checkDeployment(middleware({ statusListIssuers }));
      const check = createPresentedGrantCheck({ cryptoProvider: crypto, nonceCache: new MemoryNonceCacheProvider() });
      const report = await runPersonGrantRefusals(check, { serverDid: identity.did, trustedRootWallets: [WALLET], statusListIssuers });
      assert.equal(report.status, 'passed');
      assert.throws(() => middleware({ statusListIssuers, statusListResolver: clearEverything }), /statusListResolver/);
    },
  },
  {
    name: 'strict startup keeps a passing report and blocks an inconclusive run',
    run: async () => {
      const refusalSuite = personGrantRefusals('strict');
      const server = middleware({ refusalSuite });
      const { value, lines } = await operatorLines(() => serve(server));
      assert.ok(value);
      assert.equal(server.refusalReport?.()?.status, 'passed');
      assert.deepEqual(lines, []);
      await assert.rejects(serve(middleware({ refusalSuite, statusListResolver: denyEverything })), refusal('unexercised'));
    },
  },
  {
    name: 'enforce blocks startup and names the bad grant',
    run: async () => {
      const server = middleware({ statusListResolver: clearEverything, refusalSuite: personGrantRefusals('enforce') });
      await assert.rejects(serve(server), (error: unknown) => error instanceof PersonGrantRefusalError && /a revoked entry/.test(error.message));
    },
  },
  {
    name: 'warn serves and logs the bad grant',
    run: async () => {
      const server = middleware({ statusListResolver: clearEverything, refusalSuite: personGrantRefusals('warn') });
      const { value, lines } = await operatorLines(() => serve(server));
      assert.ok(value);
      assert.ok(lines.some((line) => /would admit a bad grant/.test(String(line[0]))));
    },
  },
  {
    name: 'a standalone verifier can use the same deployment check',
    run: async () => {
      const check = createPresentedGrantCheck({ cryptoProvider: crypto, nonceCache: new MemoryNonceCacheProvider(), statusListCacheTtlMs: 0 });
      const report = await runPersonGrantRefusals(check, { serverDid: 'did:web:shop.example', trustedRootWallets: [WALLET] });
      assert.equal(report.status, 'passed');
      assert.equal(report.cases.length, 22);
    },
  },
  {
    name: 'a server that pins roots and lists no wallet runs nothing',
    run: async () => {
      const server = middleware({ trustedRootWallets: undefined, trustedRootIssuers: ['did:web:acme.example'], refusalSuite: personGrantRefusals('strict') });
      assert.ok(await serve(server));
      assert.equal(server.refusalReport?.(), undefined);
    },
  },
]);
