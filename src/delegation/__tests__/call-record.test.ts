import { describe, expect, it } from 'vitest';
import {
  CALL_RECORD_MAX_BATCH,
  CALL_RECORD_MAX_BODY_BYTES,
  CALL_RECORD_MAX_LENGTH,
  CALL_RECORD_SECRET_BYTES,
  callRecordArgs,
  callRecordArgsMatch,
  callRecordKey,
  callRecordSecretOf,
  readCallRecord,
  stoppedRecordId,
} from '../index.js';
import { base64urlEncodeFromBytes } from '../../utils/base64.js';

const SEED = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const ONE = { iss: 'did:web:server.example', grant: 'urn:uuid:3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d', jti: 'AAECAwQFBgcICQoLDA0ODxAR' };

describe('callRecordSecretOf', () => {
  const handle = { type: 'private', extractable: false } as unknown as CryptoKey;

  it('takes the Ed25519 seed of a base64 private key', () => {
    expect([...callRecordSecretOf(Buffer.from([...SEED, ...SEED]).toString('base64'))!]).toEqual([...SEED]);
  });

  it('gives none for a handle with no secret of the author, and never exports the handle', () => {
    expect(callRecordSecretOf(handle)).toBeUndefined();
  });

  it('gives none for a key that has fewer than 32 bytes', () => {
    expect(callRecordSecretOf(Buffer.alloc(16).toString('base64'))).toBeUndefined();
  });

  it('uses the secret the author gives, for a handle and over a string key alike', () => {
    const own = Uint8Array.from({ length: CALL_RECORD_SECRET_BYTES }, () => 9);
    expect(callRecordSecretOf(handle, own)).toBe(own);
    expect(callRecordSecretOf(Buffer.from(SEED).toString('base64'), own)).toBe(own);
  });

  it('throws for a secret that is not 32 bytes', () => {
    expect(() => callRecordSecretOf(handle, new Uint8Array(31))).toThrow(TypeError);
  });
});

describe('callRecordKey and callRecordArgs', () => {
  it('give 32 bytes in base64url, 43 characters, and the same twice', async () => {
    const key = await callRecordKey(SEED, ONE);
    expect(key).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await callRecordKey(SEED, ONE)).toBe(key);
    expect(await callRecordArgs(key, { a: 1 })).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('give another key for another secret', async () => {
    expect(await callRecordKey(SEED.map((byte) => byte + 1), ONE)).not.toBe(await callRecordKey(SEED, ONE));
  });

  it('read no arguments as {}', async () => {
    const key = await callRecordKey(SEED, ONE);
    expect(await callRecordArgs(key, undefined)).toBe(await callRecordArgs(key, {}));
  });

  it('never throw from a check, and match nothing for a key or a tag of the wrong size', async () => {
    const key = await callRecordKey(SEED, ONE);
    const args = await callRecordArgs(key, { a: 1 });
    expect(await callRecordArgsMatch(args, key, { a: 1 })).toBe(true);
    expect(await callRecordArgsMatch(args, 'short', { a: 1 })).toBe(false);
    expect(await callRecordArgsMatch('short', key, { a: 1 })).toBe(false);
    await expect(callRecordArgs('short', {})).rejects.toThrow(TypeError);
  });
});

describe('stoppedRecordId', () => {
  it('is 43 characters, follows from the grant alone, and differs between grants', async () => {
    expect(await stoppedRecordId('g-1')).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(await stoppedRecordId('g-1')).toBe(await stoppedRecordId('g-1'));
    expect(await stoppedRecordId('g-1')).not.toBe(await stoppedRecordId('g-2'));
  });
});

describe('readCallRecord', () => {
  it.each([undefined, null, 0, {}, [], '', '.', '..', 'a.b.c', 'x'.repeat(CALL_RECORD_MAX_LENGTH + 1), `${'A'.repeat(10)}.${'B'.repeat(10)}.${base64urlEncodeFromBytes(new Uint8Array(64))}`])(
    'refuses %j without throwing',
    async (value) => {
      expect((await readCallRecord(value)).read).toBe(false);
    },
  );
});

describe('the limits of a request to a wallet', () => {
  it('are 100 records and 256 KiB of body', () => {
    expect(CALL_RECORD_MAX_BATCH).toBe(100);
    expect(CALL_RECORD_MAX_BODY_BYTES).toBe(256 * 1024);
  });
});
