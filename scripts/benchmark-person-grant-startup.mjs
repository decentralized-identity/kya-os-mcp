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
import { NodeCryptoProvider, createKyaOsMiddleware, createKyaOsTransport, logger } from '@kya-os/mcp';
import { personGrantRefusals } from '@kya-os/mcp/middleware/testing';

const { values } = parseArgs({ options: { 'slow-hook': { type: 'boolean' } } });
const trials = 35;
const warmups = 5;
const provider = new NodeCryptoProvider();
const keys = await provider.generateKeyPair();
const wallets = { trustedRootWallets: ['did:web:wallet.example'] };
logger.configure({ level: 'error' });

async function measure(name, { freshDid, freshProvider, noWallet, optIn, hookMs }) {
  let calls = 0;
  const revocationChecker = {
    async isRevoked() {
      calls++;
      if (hookMs) await delay(hookMs);
      return { revoked: false };
    },
  };
  const delegation = noWallet ? { trustedRootIssuers: ['did:web:issuer.example'] } : { ...wallets };
  if (optIn) delegation.refusalSuite = personGrantRefusals('strict');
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
    if (!optIn) {
      assert.equal(report, undefined);
      assert.equal(calls, 0);
    } else {
      assert.equal(report.status, 'passed');
      assert.equal(report.control, 'admitted');
      assert.equal(report.cases.length, 22);
      const cached = previous !== undefined && !freshDid && !freshProvider;
      assert.equal(report === previous, cached, name);
      if (hookMs !== undefined) assert.equal(calls > 0, !cached, name);
      previous = report;
    }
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
await measure('wallet-default', { freshDid: true, hookMs: 0 });
await measure('strict-uncached', { optIn: true, freshDid: true });
await measure('strict-cached', { optIn: true, hookMs: 0 });
await measure('strict-provider', { optIn: true, freshProvider: true });
await measure('strict-local', { optIn: true, freshDid: true, hookMs: 0 });
if (values['slow-hook']) await measure('strict-slow', { optIn: true, freshDid: true, hookMs: 10 });
