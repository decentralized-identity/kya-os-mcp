/**
 * The suite runs once for a server and its settings in a process (the key), and nothing it does, short of a bad grant admitted, may stop a
 * server from starting. Keys use plain settings and hook identities. Cycles, BigInts and mutable counters
 * inside a hook leave its key intact, and the number of runs a process remembers is bounded.
 */
import { describe, expect, it, vi } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import { logger } from '../../logging/index.js';
import type { StatusListResolver } from '../../delegation/vc-verifier.types.js';
import { settingsKey } from '../person-grant-settings.js';
import { personGrantRefusals } from '../testing/index.js';
import { serveInProcess } from '../serve-in-process.js';
import { createKyaOsMiddleware } from '../with-kya-os.js';

const crypto = new NodeCryptoProvider();
const WALLET = 'did:web:real-wallet.example';
const reply = async () => ({ content: [{ type: 'text' as const, text: 'ok' }] });

async function serverOf(delegation: Record<string, unknown> = {}) {
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  const identity = { did, kid: `${did}#${didKeyFragment(did)}`, ...keys };
  // Copied by descriptor, so that a getter stays a getter and is not called here.
  const merged = (over: Record<string, unknown>): Record<string, unknown> =>
    Object.defineProperties({ trustedRootWallets: [WALLET], refusalSuite: personGrantRefusals('warn') }, { ...Object.getOwnPropertyDescriptors(delegation), ...Object.getOwnPropertyDescriptors(over) });
  return (over: Record<string, unknown> = {}) => createKyaOsMiddleware({ identity, session: { sessionTtlMinutes: 60 }, delegation: merged(over) as never }, crypto);
}
const quietly = () => vi.spyOn(logger, 'error').mockImplementation(() => undefined);

describe('what a host passes is never walked, and never throws', () => {
  it('starts with a status resolver that holds a client that refers to itself, and keeps the report', async () => {
    const client: Record<string, unknown> = {};
    client['self'] = client;
    const resolver = { client, checkStatus: async () => false } as unknown as StatusListResolver;
    const error = quietly();
    const make = await serverOf({ statusListResolver: resolver });
    const kyaos = make();
    expect(await serveInProcess(kyaos).tool('t', reply)({})).toBeDefined();
    expect(kyaos.refusalReport?.()).toBeDefined();
    error.mockRestore();
  });

  it('starts with a BigInt, a class instance and a getter that throws in what it passes', async () => {
    class Reader implements StatusListResolver {
      readonly #secret = 1n;
      async checkStatus(): Promise<boolean> {
        return this.#secret > 5n;
      }
    }
    // A setting only the suite's key reads, whose getter throws.
    const delegation: Record<string, unknown> = { statusListResolver: new Reader(), extra: 10n };
    Object.defineProperty(delegation, 'didCacheTtlMs', { enumerable: true, get(): never { throw new Error('a getter'); } });
    const error = quietly();
    const make = await serverOf(delegation);
    expect(await serveInProcess(make()).tool('t', reply)({})).toBeDefined();
    error.mockRestore();
  });
});

describe('once for a server and its settings, whatever state a hook has', () => {
  it('distinguishes a changed signer policy, including in-place edits', () => {
    const urls = ['https://lists.example'];
    const key = () => settingsKey('did:web:shop.example', { statusListIssuers: { [WALLET]: urls } });
    const before = key();
    expect(key()).toBe(before);
    urls[0] = 'https://other.example';
    expect(key()).not.toBe(before);
    expect(settingsKey(WALLET, {})).not.toBe(settingsKey(WALLET, { statusListIssuers: {} }));
  });

  it('distinguishes callback identities and keeps equivalent wallet lists together', () => {
    const key = (revocationChecker: () => void) => settingsKey('did:web:shop.example', { trustedRootWallets: [WALLET], revocationChecker });
    const first = vi.fn();
    expect(key(first)).toBe(key(first));
    expect(key(first)).not.toBe(key(vi.fn()));
    expect(first).not.toHaveBeenCalled();
  });

  it('checks a replacement resolver at startup even when the server DID and plain settings match', async () => {
    const make = await serverOf({ refusalSuite: personGrantRefusals('enforce') });
    const blocked = make({ statusListResolver: { checkStatus: async () => true } });
    const clear = make({ statusListResolver: { checkStatus: async () => false } });
    const error = quietly();
    try {
      await serveInProcess(blocked).tool('t', reply)({});
      expect(blocked.refusalReport?.()?.status).toBe('unexercised');
      expect(clear.refusalReport?.()).toBeUndefined();
      await expect(serveInProcess(clear).tool('t', reply)({})).rejects.toThrow(/a revoked entry/);
      expect(clear.refusalReport?.()?.status).toBe('failed');
      expect(blocked.refusalReport?.()?.status).toBe('unexercised');
    } finally {
      error.mockRestore();
    }
  });

  it('runs once in five starts where the resolver counts its own calls', async () => {
    const resolver = { calls: 0, async checkStatus() { this.calls += 1; return false; } };
    const error = quietly();
    const make = await serverOf({ statusListResolver: resolver });
    await serveInProcess(make()).tool('t', reply)({});
    const once = resolver.calls;
    for (let i = 0; i < 4; i += 1) await serveInProcess(make()).tool('t', reply)({});
    expect(resolver.calls).toBe(once);
    error.mockRestore();
  });
});

describe('what a process remembers of runs', () => {
  it('evicts the oldest of 65 settings and preserves the most recent result', async () => {
    const error = quietly();
    const checkStatus = vi.fn(async () => true);
    const make = await serverOf({ statusListResolver: { checkStatus } });
    const start = (dependencyTimeoutMs: number) => serveInProcess(make({ dependencyTimeoutMs })).tool('t', reply)({});
    try {
      for (let n = 0; n < 65; n++) await start(1000 + n);
      const before = checkStatus.mock.calls.length;
      await start(1064);
      expect(checkStatus).toHaveBeenCalledTimes(before);
      await start(1000);
      expect(checkStatus.mock.calls.length).toBeGreaterThan(before);
    } finally {
      error.mockRestore();
    }
  }, 60_000);
});
