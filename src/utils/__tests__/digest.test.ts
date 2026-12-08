import { afterEach, describe, expect, it, vi } from 'vitest';
import { sha256, sha256Digest, textDigest } from '../digest.js';

describe('SHA-256 digests', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('hashes bytes with SHA-256', async () => {
    const hash = await sha256(new TextEncoder().encode('abc'));
    expect(Buffer.from(hash).toString('hex')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });

  it('writes a digest as sha256: and 64 lowercase hex characters, a byte under 16 with its leading zero', async () => {
    await expect(sha256Digest(new Uint8Array([0x62]))).resolves.toBe(
      'sha256:3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d',
    );
  });

  it('digests text as its UTF-8 bytes', async () => {
    await expect(textDigest('')).resolves.toBe('sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
    await expect(textDigest('é')).resolves.toBe(await sha256Digest(new Uint8Array([0xc3, 0xa9])));
  });

  it('rejects where there is no WebCrypto, and never hashes some other way', async () => {
    vi.stubGlobal('crypto', undefined);
    await expect(sha256(new Uint8Array())).rejects.toThrow('WebCrypto SubtleCrypto is unavailable');
    vi.stubGlobal('crypto', { subtle: null });
    await expect(textDigest('abc')).rejects.toThrow('WebCrypto SubtleCrypto is unavailable');
  });
});
