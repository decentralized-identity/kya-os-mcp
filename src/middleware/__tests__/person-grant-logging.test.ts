import { expect, it, vi } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { createDefaultConsoleLogger } from '../../logging/index.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { runPersonGrantRefusals } from '../person-grant-refusals.js';
import { createPresentedGrantCheck } from '../presented-grant-check.js';

it('keeps unrelated warnings visible during a probe even if they mention the same domain', async () => {
  let entered!: () => void;
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { entered = resolve; });
  const proceed = new Promise<void>((resolve) => { release = resolve; });
  const check = createPresentedGrantCheck({
    cryptoProvider: new NodeCryptoProvider(),
    nonceCache: new MemoryNonceCacheProvider(),
    statusListCacheTtlMs: 0,
    delegation: {
      revocationChecker: {
        async isRevoked() {
          entered();
          await proceed;
          return { revoked: false };
        },
      },
    },
  });
  const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  const message = 'A separate server received a request naming wallet.probe.invalid';
  try {
    const run = runPersonGrantRefusals(check, {
      serverDid: 'did:web:shop.example',
      trustedRootWallets: ['did:web:wallet.example'],
    });
    await Promise.race([pending, run.then(() => { throw new Error('Probe exited before checking revocation'); })]);
    createDefaultConsoleLogger().warn(message);
    release();
    expect((await run).status).toBe('passed');
    expect(warn.mock.calls).toEqual([[message]]);
  } finally {
    release();
    warn.mockRestore();
  }
});
