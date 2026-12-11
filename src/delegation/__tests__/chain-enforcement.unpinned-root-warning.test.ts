/**
 * Low-level `validateDelegationChain` unpinned-root safety warning (F-03):
 * emits a one-time warning when called with neither `trustedRootIssuers` nor
 * `trustedRootWallets` unless `allowAnyRootIssuer: true` is passed explicitly.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DelegationCredential } from '../../types/protocol.js';

const MALFORMED = {} as unknown as DelegationCredential;

afterEach(() => {
  vi.restoreAllMocks();
  vi.resetModules();
});

describe('validateDelegationChain unpinned-root warning', () => {
  it('warns once per process when neither root pin list nor allowAnyRootIssuer is set', async () => {
    const { logger } = await import('../../logging/index.js');
    const { validateDelegationChain } = await import('../chain-enforcement.js');
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);

    const deps = {
      serverDid: 'did:web:server.example',
      verifier: { verifyDelegationCredential: async () => ({ valid: true }) },
      statusListConfigured: false,
    };

    await validateDelegationChain(MALFORMED, deps);
    await validateDelegationChain(MALFORMED, deps);

    const matching = warn.mock.calls.filter((call) =>
      String(call[0]).includes('validateDelegationChain called without trustedRootIssuers'),
    );
    expect(matching).toHaveLength(1);
  });

  it('stays silent when allowAnyRootIssuer: true or trustedRootIssuers is provided', async () => {
    const { logger } = await import('../../logging/index.js');
    const { validateDelegationChain } = await import('../chain-enforcement.js');
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);

    const base = {
      serverDid: 'did:web:server.example',
      verifier: { verifyDelegationCredential: async () => ({ valid: true }) },
      statusListConfigured: false,
    };

    await validateDelegationChain(MALFORMED, { ...base, allowAnyRootIssuer: true });
    await validateDelegationChain(MALFORMED, { ...base, trustedRootIssuers: ['did:web:root.example'] });
    await validateDelegationChain(MALFORMED, { ...base, trustedRootWallets: ['did:web:wallet.example'] });

    expect(warn).not.toHaveBeenCalled();
  });
});
