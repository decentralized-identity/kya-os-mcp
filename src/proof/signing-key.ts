/**
 * The Ed25519 key an identity signs with, as the JOSE library takes it.
 */

import { importPKCS8 } from 'jose';
import { base64ToBytes, bytesToBase64 } from '../utils/base64.js';
import { ED25519_KEY_SIZE, ED25519_PKCS8_DER_HEADER } from '../utils/ed25519-constants.js';

/**
 * `privateKey` in the form jose signs with. A base64 string, the raw private
 * key, is imported as a PKCS#8 key (the historical path); a `CryptoKey`
 * handle, a non-extractable one (passkey-PRF- or HSM/KMS-fronted) among them,
 * is used as it is. Either way the caller never has to materialize secret key
 * bytes for the library, per SPEC §4.5.
 */
export async function ed25519SigningKey(privateKey: string | CryptoKey): Promise<CryptoKey> {
  return typeof privateKey === 'string' ? importPKCS8(pkcs8Pem(privateKey), 'EdDSA') : privateKey;
}

/** The PEM of the PKCS#8 key whose raw 32-byte seed `base64PrivateKey` starts with. */
function pkcs8Pem(base64PrivateKey: string): string {
  const seed = base64ToBytes(base64PrivateKey).subarray(0, ED25519_KEY_SIZE);
  const key = new Uint8Array(ED25519_PKCS8_DER_HEADER.length + seed.length);
  key.set(ED25519_PKCS8_DER_HEADER);
  key.set(seed, ED25519_PKCS8_DER_HEADER.length);
  const base64Key = bytesToBase64(key);
  return `-----BEGIN PRIVATE KEY-----\n${base64Key.match(/.{1,64}/g)?.join('\n') ?? base64Key}\n-----END PRIVATE KEY-----`;
}
