/**
 * pnpm build && node scripts/benchmark-person-grant-startup.mjs [--slow-hook]
 * Time middleware construction through transport.start() in a warm process.
 * Key generation, provider construction and transport.close() are outside the sample.
 * The optional delay models a remote revocation check. No network access is needed.
 */
import assert from 'node:assert/strict';
import { log } from 'node:console';
import { performance } from 'node:perf_hooks';
import { version } from 'node:process';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { NodeCryptoProvider, createKyaOsMiddleware, createKyaOsTransport, logger } from '../dist/index.js';

const { values } = parseArgs({ options: { 'slow-hook': { type: 'boolean' } } });
const trials = 35;
const warmups = 5;
const provider = new NodeCryptoProvider();
const keys = await provider.generateKeyPair();
const wallets = { trustedRootWallets: ['did:web:wallet.example'] };
logger.configure({ level: 'error' });

async function measure(name, { freshDid, freshProvider, noWallet, hookMs } = {}) {
  let calls = 0;
  const revocationChecker = {
    async isRevoked() {
      calls++;
      if (hookMs) await delay(hookMs);
      return { revoked: false };
    },
  };
  const delegation = noWallet ? { trustedRootIssuers: ['did:web:issuer.example'] } : { ...wallets };
  if (hookMs !== undefined) delegation.revocationChecker = revocationChecker;
  const samples = [];
  let previous;
  let hookCalls = 0;
  for (let i = -warmups; i < trials; i++) {
    const did = `did:web:${name}-${freshDid ? i + warmups : 0}.example`;
    const identity = { ...keys, did, kid: `${did}#key-1` };
    const crypto = freshProvider ? new NodeCryptoProvider() : provider;
    const inner = { async start() {}, async close() {}, async send() {} };
    calls = 0;
    const start = performance.now();
    const middleware = createKyaOsMiddleware({ identity, session: { sessionTtlMinutes: 60 }, delegation }, crypto);
    const transport = createKyaOsTransport(inner, middleware);
    await transport.start();
    const elapsed = performance.now() - start;
    await transport.close();

    const report = middleware.refusalReport();
    if (noWallet) assert.equal(report, undefined);
    else {
      assert.equal(report.status, 'passed');
      assert.equal(report.control, 'admitted');
      assert.equal(report.cases.length, 22);
      if (previous) assert.equal(report === previous, !freshDid && !freshProvider, name);
      previous = report;
    }
    if (hookMs !== undefined) assert.ok(calls > 0);
    if (i >= 0) {
      samples.push(elapsed);
      hookCalls += calls;
    }
  }
  samples.sort((a, b) => a - b);
  const ms = (p) => samples[Math.ceil(p * samples.length) - 1].toFixed(3);
  log(`${name.padEnd(16)} median ${ms(0.5)} ms   p90 ${ms(0.9)} ms   revocation calls/start ${hookCalls / trials}`);
}

log(`Node ${version} · ${trials} starts per case after ${warmups} warmups`);
await measure('no-wallet', { noWallet: true });
await measure('uncached', { freshDid: true });
await measure('cached');
await measure('new-provider', { freshProvider: true });
await measure('local-hook', { freshDid: true, hookMs: 0 });
if (values['slow-hook']) await measure('slow-hook', { freshDid: true, hookMs: 10 });
