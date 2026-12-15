/**
 * An adopter lists the wallets whose grants it takes (`delegation.trustedRootWallets`), and the package runs a fixed set of bad grants through
 * the adopter's own check when the server starts: one that refuses them all serves, and one whose status resolver says every entry is clear
 * does not start. A host with no start, such as a gateway, runs the same suite at its own, through `createPresentedGrantCheck`. Every party
 * of the suite is made at run time, on a domain no one can resolve, so nothing is read over a network, and the run writes no line an operator
 * would read as an attack.
 */
import assert from 'node:assert/strict';
import {
  MemoryNonceCacheProvider,
  PersonGrantRefusalError,
  createKyaOsMiddleware,
  createPresentedGrantCheck,
  generateIdentity,
  runPersonGrantRefusals,
  serveInProcess,
} from '@kya-os/mcp';
import { runCases } from './shared/cases.js';
import { crypto } from './shared/keys.js';

const WALLET = 'did:web:wallet.example';
const reply = async () => ({ content: [{ type: 'text' as const, text: 'ok' }] });

/** The lines the library writes to the console as warnings and errors, which an operator reads. */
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

const identity = await generateIdentity(crypto);
const middleware = (delegation: Record<string, unknown>) =>
  createKyaOsMiddleware({ identity, session: { sessionTtlMinutes: 60 }, delegation: { trustedRootWallets: [WALLET], ...delegation } as never }, crypto);
/** A status resolver that finds every entry clear, as one written to get past an error does. */
const clearEverything = { checkStatus: async () => false };

await runCases('person-grant-refusals', 'a server that lists wallets serves only if its own check refuses every bad grant', [
  {
    name: 'a server whose check refuses every bad grant serves, writes no line, and keeps the report',
    run: async () => {
      const kyaos = middleware({});
      const { value, lines } = await operatorLines(() => serveInProcess(kyaos).tool('notes.read', reply)({}));
      assert.ok(value);
      assert.equal(kyaos.refusalReport?.()?.status, 'passed');
      assert.deepEqual(lines, []);
    },
  },
  {
    name: 'a server whose status resolver clears every entry does not start, and names what it would admit',
    run: async () => {
      const local = serveInProcess(middleware({ statusListResolver: clearEverything }));
      await assert.rejects(local.tool('notes.read', reply)({}), (error: unknown) => error instanceof PersonGrantRefusalError && /a revoked entry/.test(error.message));
    },
  },
  {
    name: 'the same server under "warn" serves, and says in one error line what it would admit',
    run: async () => {
      const { value, lines } = await operatorLines(() => serveInProcess(middleware({ statusListResolver: clearEverything, refusalSuite: 'warn' })).tool('notes.read', reply)({}));
      assert.ok(value);
      assert.ok(lines.some((line) => /would admit a bad grant/.test(String(line[0]))));
    },
  },
  {
    name: 'a host with no start runs the suite itself, through the check it already has',
    run: async () => {
      const check = createPresentedGrantCheck({ cryptoProvider: crypto, nonceCache: new MemoryNonceCacheProvider(), statusListCacheTtlMs: 0 });
      const report = await runPersonGrantRefusals(check, { serverDid: 'did:web:shop.example', trustedRootWallets: [WALLET] });
      assert.equal(report.status, 'passed');
      assert.ok(report.cases.length >= 18);
    },
  },
  {
    name: 'a server that pins roots and lists no wallet runs nothing',
    run: async () => {
      const kyaos = middleware({ trustedRootWallets: undefined, trustedRootIssuers: ['did:web:acme.example'] });
      assert.ok(await serveInProcess(kyaos).tool('notes.read', reply)({}));
      assert.equal(kyaos.refusalReport?.(), undefined);
    },
  },
]);
