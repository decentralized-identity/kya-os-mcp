/**
 * `nodePostQuantumVerifier` where `node:crypto` cannot check a suite, or reads a key as another
 * type, as the runtimes that lack ML-DSA and SLH-DSA behave.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import type { PostQuantumPublicKey } from '../keys.js';

const key: PostQuantumPublicKey = { alg: 'ML-DSA-44', publicKey: new Uint8Array(1312) };

async function verifierModule(): Promise<typeof import('../verifier.js')> {
  vi.resetModules();
  return import('../verifier.js');
}

afterEach(() => {
  vi.doUnmock('node:crypto');
  vi.resetModules();
});

describe('nodePostQuantumVerifier', () => {
  it('checks no suite, and rejects a check, where the runtime has no node:crypto', async () => {
    vi.doMock('node:crypto', () => {
      throw new Error('no node:crypto in this runtime');
    });
    const { nodePostQuantumVerifier, supportedPostQuantumAlgorithms, PostQuantumUnsupportedError } = await verifierModule();
    const verifier = nodePostQuantumVerifier();
    expect(await supportedPostQuantumAlgorithms(verifier)).toEqual([]);
    const check = verifier.verify(key, new Uint8Array(1), new Uint8Array(2420));
    await expect(check).rejects.toBeInstanceOf(PostQuantumUnsupportedError);
    await expect(check).rejects.toMatchObject({ name: 'PostQuantumUnsupportedError', alg: 'ML-DSA-44', message: 'This verifier cannot check ML-DSA-44 signatures in this runtime' });
  });

  it('checks no suite whose keys node:crypto cannot read, as in Node 20', async () => {
    const createPublicKey = vi.fn(() => {
      throw Object.assign(new Error('decode error'), { code: 'ERR_OSSL_EVP_DECODE_ERROR' });
    });
    vi.doMock('node:crypto', () => ({ createPublicKey, verify: vi.fn() }));
    const { nodePostQuantumVerifier } = await verifierModule();
    const verifier = nodePostQuantumVerifier();
    expect(await verifier.supports('SLH-DSA-SHA2-128s')).toBe(false);
    expect(await verifier.supports('SLH-DSA-SHA2-128s')).toBe(false);
    expect(createPublicKey).toHaveBeenCalledTimes(1);
  });

  it('does not take a key node:crypto reads as another type for one of the suite', async () => {
    vi.doMock('node:crypto', () => ({ createPublicKey: () => ({ asymmetricKeyType: 'ml-dsa-65' }), verify: vi.fn(() => true) }));
    const { nodePostQuantumVerifier } = await verifierModule();
    expect(await nodePostQuantumVerifier().supports('ML-DSA-44')).toBe(false);
  });

  it('takes a key node:crypto reads without naming its type, as Node 22 built with OpenSSL 3.5 does', async () => {
    const verify = vi.fn(() => true);
    vi.doMock('node:crypto', () => ({ createPublicKey: () => ({ asymmetricKeyType: undefined }), verify }));
    const { nodePostQuantumVerifier } = await verifierModule();
    const verifier = nodePostQuantumVerifier();
    expect(await verifier.verify(key, new Uint8Array(1), new Uint8Array(2420))).toBe(true);
    expect(verify).toHaveBeenCalledTimes(1);
  });

  it('answers false where the key cannot be read, or node:crypto throws while it verifies', async () => {
    let reads = 0;
    vi.doMock('node:crypto', () => ({
      createPublicKey: () => {
        reads += 1;
        if (reads === 2) throw new Error('not a key');
        return { asymmetricKeyType: 'ml-dsa-44' };
      },
      verify: () => {
        throw new Error('verify failed');
      },
    }));
    const { nodePostQuantumVerifier } = await verifierModule();
    const verifier = nodePostQuantumVerifier();
    expect(await verifier.verify(key, new Uint8Array(1), new Uint8Array(2420))).toBe(false);
    expect(await verifier.verify(key, new Uint8Array(1), new Uint8Array(2420))).toBe(false);
  });
});
