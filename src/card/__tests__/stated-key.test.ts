import { describe, expect, it } from 'vitest';
import { statedEd25519Jwk } from '../stated-key.js';
import { base58Encode, MAX_BASE58_DECODE_LENGTH } from '../../utils/base58.js';

const KEY = new Uint8Array(Array.from({ length: 32 }, (_, at) => at + 1));
const JWK = { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(KEY).toString('base64url') };
const MULTIKEY = `z${base58Encode(new Uint8Array([0xed, 0x01, ...KEY]))}`;

describe('statedEd25519Jwk: the key a verification method states, as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads it', () => {
  it('reads a publicKeyJwk as it is, a Multikey publicKeyMultibase and a publicKeyBase58 as the same key', () => {
    expect(statedEd25519Jwk({ publicKeyJwk: JWK })).toEqual(JWK);
    expect(statedEd25519Jwk({ publicKeyMultibase: MULTIKEY })).toEqual(JWK);
    expect(statedEd25519Jwk({ publicKeyBase58: base58Encode(KEY) })).toEqual(JWK);
  });

  it('reads publicKeyJwk, then publicKeyMultibase, then publicKeyBase58, whatever order the method writes them in', () => {
    const other = `z${base58Encode(new Uint8Array([0xed, 0x01, ...new Uint8Array(32).fill(9)]))}`;
    expect(statedEd25519Jwk({ publicKeyBase58: base58Encode(new Uint8Array(32).fill(9)), publicKeyJwk: JWK })).toEqual(JWK);
    expect(statedEd25519Jwk({ publicKeyBase58: base58Encode(KEY), publicKeyMultibase: other })?.x).not.toBe(JWK.x);
  });

  it('reads a member stated as null as stated, so it gives no key though a later member would', () => {
    expect(statedEd25519Jwk({ publicKeyJwk: null, publicKeyMultibase: MULTIKEY })).toBeUndefined();
    expect(statedEd25519Jwk({ publicKeyMultibase: null, publicKeyBase58: base58Encode(KEY) })).toBeUndefined();
  });

  it.each([
    ['no key member', {}],
    ['a publicKeyJwk that is not an object', { publicKeyJwk: 'x' }],
    ['a publicKeyMultibase without the multibase prefix z', { publicKeyMultibase: MULTIKEY.slice(1) }],
    ['a publicKeyMultibase without the Multikey header', { publicKeyMultibase: `z${base58Encode(KEY)}` }],
    ['a publicKeyMultibase whose header names another key type', { publicKeyMultibase: `z${base58Encode(new Uint8Array([0xe7, 0x01, ...KEY]))}` }],
    ['a publicKeyMultibase that is not base58btc', { publicKeyMultibase: 'z0OIl' }],
    ['a publicKeyBase58 of 33 bytes', { publicKeyBase58: base58Encode(new Uint8Array([0, ...KEY])) }],
    ['a publicKeyBase58 of 31 bytes', { publicKeyBase58: base58Encode(KEY.slice(1)) }],
    ['a publicKeyBase58 that is a number', { publicKeyBase58: 12 }],
  ])('gives no key for %s', (_, method) => {
    expect(statedEd25519Jwk(method)).toBeUndefined();
  });

  it('gives no key for a base58 member past the decode bound, without decoding it', () => {
    expect(statedEd25519Jwk({ publicKeyBase58: '2'.repeat(MAX_BASE58_DECODE_LENGTH + 1) })).toBeUndefined();
    expect(statedEd25519Jwk({ publicKeyMultibase: `z${'2'.repeat(MAX_BASE58_DECODE_LENGTH + 1)}` })).toBeUndefined();
  });
});
