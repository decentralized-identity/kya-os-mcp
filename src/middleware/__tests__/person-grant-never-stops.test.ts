/** Explicit enforce mode logs setup errors. Strict enforcement requires a complete pass. */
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
  };
});
vi.mock('../person-grant-settings.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../person-grant-settings.js')>();
  return {
    ...original,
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
import { personGrantRefusals } from '../testing/index.js';
import { PersonGrantRefusalError, RUN_BUDGET_MS, runPersonGrantRefusals } from '../person-grant-refusals.js';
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
  it.each(['host', 'key', 'timer'] as const)('handles a %s setup failure according to the startup mode', async (where) => {
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const failure = new Error(`planted in ${where}`);
    try {
      for (const mode of ['enforce', 'strict'] as const) {
        const middleware = await make({ refusalSuite: personGrantRefusals(mode) });
        const timer = where === 'timer' ? vi.spyOn(globalThis, 'setTimeout').mockImplementationOnce(() => { throw failure; }) : undefined;
        if (where !== 'timer') plant[where] = failure;
        try {
          const call = serveInProcess(middleware).tool('t', reply)({});
          if (mode === 'strict') {
            await expect(call).rejects.toBeInstanceOf(PersonGrantRefusalError);
          } else {
            await expect(call).resolves.toBeDefined();
          }
          expect(error).toHaveBeenCalledWith(expect.stringContaining(failure.message));
          error.mockClear();
        } finally {
          timer?.mockRestore();
          plant.host = plant.key = undefined;
        }
      }
    } finally {
      error.mockRestore();
    }
  });

  it('still refuses to serve for the one thing it should: a bad grant admitted', async () => {
    const clear: StatusListResolver = { checkStatus: async () => false };
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    await expect(serveInProcess(await make({ statusListResolver: clear, refusalSuite: personGrantRefusals('enforce') })).tool('t', reply)({})).rejects.toThrow(/would admit a bad grant/);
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
    const gate = await make({ statusListResolver: resolver, refusalSuite: personGrantRefusals('enforce') });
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

  it('stops checking when the deadline expires even if a pending resolver later answers', async () => {
    let release!: () => void;
    const pending = new Promise<void>((resolve) => { release = resolve; });
    const checkStatus = vi.fn(async () => {
      vi.advanceTimersByTime(100);
      await pending;
      return false;
    });
    const check = createPresentedGrantCheck({
      cryptoProvider: crypto,
      nonceCache: new MemoryNonceCacheProvider(),
      delegation: { statusListResolver: { checkStatus } },
      statusListCacheTtlMs: 0,
    });
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    try {
      await withTimersHeld(async () => {
        const server = { serverDid: 'did:web:shop.example', trustedRootWallets: ['did:web:real-wallet.example'] };
        const report = await runPersonGrantRefusals(check, server, { totalTimeoutMs: 100 });
        expect(report.status).toBe('unfinished');
        const lines = error.mock.calls.length;
        release();
        await vi.advanceTimersByTimeAsync(0);
        expect(error).toHaveBeenCalledTimes(lines);
        expect(checkStatus).toHaveBeenCalledTimes(1);
      });
    } finally {
      release();
      error.mockRestore();
    }
  });
});
