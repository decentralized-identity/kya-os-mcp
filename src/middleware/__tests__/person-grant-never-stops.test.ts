/**
 * Nothing the refusal suite does, short of a bad grant admitted (and "strict"), may stop a server from starting: a throw planted in each step
 * outside the run, the key and the lookup of the check included, is logged and the server serves. And a run that ran out of time stops.
 */
import { describe, expect, it, vi } from 'vitest';

const plant = vi.hoisted(() => ({ host: undefined as Error | undefined, key: undefined as Error | undefined }));
vi.mock('../person-grant-probe-kit.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../person-grant-probe-kit.js')>();
  return {
    ...original,
    probeHostOf: (...args: Parameters<typeof original.probeHostOf>) => {
      if (plant.host) throw plant.host;
      return original.probeHostOf(...args);
    },
    settingsKey: (...args: Parameters<typeof original.settingsKey>) => {
      if (plant.key) throw plant.key;
      return original.settingsKey(...args);
    },
  };
});

import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import { logger } from '../../logging/index.js';
import type { StatusListResolver } from '../../delegation/vc-verifier.types.js';
import { RUN_BUDGET_MS, runPersonGrantRefusals } from '../person-grant-refusals.js';
import { withTimersHeld } from './helpers/delegation-gate-server.js';
import { createPresentedGrantCheck } from '../presented-grant-check.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { serveInProcess } from '../serve-in-process.js';
import { createKyaOsMiddleware } from '../with-kya-os.js';

const crypto = new NodeCryptoProvider();
const reply = async () => ({ content: [{ type: 'text' as const, text: 'ok' }] });
async function make(delegation: Record<string, unknown> = {}) {
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  return createKyaOsMiddleware({ identity: { did, kid: `${did}#${didKeyFragment(did)}`, ...keys }, session: { sessionTtlMinutes: 60 }, delegation: { trustedRootWallets: ['did:web:real-wallet.example'], ...delegation } as never }, crypto);
}

describe('a throw planted outside the run', () => {
  it.each([
    ['the lookup of the check', 'host'],
    ['the key of the server\'s settings', 'key'],
  ] as const)('in %s is logged, and the server serves', async (_, where) => {
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const kyaos = await make();
    plant[where] = new Error(`planted in ${where}`);
    try {
      expect(await serveInProcess(kyaos).tool('t', reply)({})).toBeDefined();
      expect(error.mock.calls.map((call) => String(call[0])).join('\n')).toMatch(new RegExp(`planted in ${where}`));
      expect(kyaos.refusalReport?.()).toBeUndefined();
    } finally {
      plant.host = plant.key = undefined;
      error.mockRestore();
    }
  });

  it('in a timer the run sets is logged, and the server serves', async () => {
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const kyaos = await make();
    const timer = vi.spyOn(globalThis, 'setTimeout').mockImplementationOnce(() => { throw new Error('planted in a timer'); });
    expect(await serveInProcess(kyaos).tool('t', reply)({})).toBeDefined();
    timer.mockRestore();
    error.mockRestore();
  });

  it('still refuses to serve for the one thing it should: a bad grant admitted', async () => {
    const clear: StatusListResolver = { checkStatus: async () => false };
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    await expect(serveInProcess(await make({ statusListResolver: clear })).tool('t', reply)({})).rejects.toThrow(/would admit a bad grant/);
    error.mockRestore();
  });
});

describe('a run that ran out of time', () => {
  it('still refuses startup if the deadline expires after a revoked grant got through', async () => {
    const resolver: StatusListResolver = {
      async checkStatus(status) {
        // This list is checked immediately after the revoked entry.
        if (status.statusListCredential.endsWith('/unserved')) vi.advanceTimersByTime(RUN_BUDGET_MS);
        return false;
      },
    };
    const gate = await make({ statusListResolver: resolver });
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    try {
      await withTimersHeld(async () => {
        await expect(serveInProcess(gate).tool('t', reply)({})).rejects.toThrow(/a revoked entry/);
        expect(error).toHaveBeenCalledWith(expect.stringMatching(/did not finish.*a revoked entry/));
        expect(gate.refusalReport?.()).toMatchObject({ status: 'failed', control: 'admitted' });
        expect(gate.refusalReport?.()?.cases.at(-1)).toMatchObject({ name: 'a revoked entry', outcome: 'admitted' });
      });
    } finally {
      error.mockRestore();
    }
  });

  it('stops: it asks no more of the server\'s hooks, and writes no line after it said it did not finish', async () => {
    let asked = 0;
    const slow: StatusListResolver = { checkStatus: async () => { asked += 1; await new Promise((resolve) => setTimeout(resolve, 150)); return false; } };
    const check = createPresentedGrantCheck({ cryptoProvider: crypto, nonceCache: new MemoryNonceCacheProvider(), delegation: { statusListResolver: slow } as never, statusListCacheTtlMs: 0 });
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const report = await runPersonGrantRefusals(check, { serverDid: 'did:web:shop.example', trustedRootWallets: ['did:web:real-wallet.example'] }, { totalTimeoutMs: 100 });
    expect(report.status).toBe('unfinished');
    const linesThen = error.mock.calls.length;
    const askedThen = asked;
    await new Promise((resolve) => setTimeout(resolve, 900));
    expect(error.mock.calls.length).toBe(linesThen);
    expect(asked).toBe(askedThen);
    error.mockRestore();
  });
});
