/**
 * The key a showing is encrypted to. The server makes it from its own identity and the id of its grant
 * request, so any instance of it, and one started since, makes the same key again and stores none:
 *
 * 1. sign `org.kya-os/showing-key/1`, a zero byte and the request's `jti` with the identity's Ed25519 key;
 * 2. take 384 bits of HKDF-SHA-256 of the 64 bytes of that signature, with a salt of 32 zero bytes and
 *    the info `p256`;
 * 3. the P-256 private key is those bits, read as a big-endian number, modulo the curve's order less
 *    one, plus one.
 *
 * The signature is never sent anywhere. The text it is over is no JWT, which is base64url and dots, and
 * no Data Integrity hash, which is 64 bytes, so nothing else the identity signs is this text and this
 * text is nothing else. Whoever holds the identity's key can make every key made so.
 */

import type { ShowingKey, ShowingServer } from '../delegation/attestations-asked.js';
import { ed25519SigningKey } from '../proof/signing-key.js';

const LABEL = 'org.kya-os/showing-key/1';
/** The order of P-256 (SP 800-186 §3.2.1.3). */
const ORDER = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
/** The head of a PKCS#8 P-256 private key that states no public key, as RFC 5915 §3 allows; its 32 bytes follow. */
const PKCS8_HEAD = '3041020100301306072a8648ce3d020106082a8648ce3d030107042730250201010420';
const ECDH_P256 = { name: 'ECDH', namedCurve: 'P-256' };

const hexOf = (bytes: ArrayBuffer): string => Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('');
const bytesOf = (hex: string): Uint8Array<ArrayBuffer> => Uint8Array.from(hex.match(/../g)!, (byte) => Number.parseInt(byte, 16));

/** The private key's 32 bytes, in hex. */
async function scalarOf({ privateKey }: ShowingServer, requestId: string): Promise<string> {
  const { subtle } = globalThis.crypto;
  const encoder = new TextEncoder();
  const signature = await subtle.sign('Ed25519', await ed25519SigningKey(privateKey), encoder.encode(`${LABEL}\0${requestId}`));
  const secret = await subtle.importKey('raw', signature, 'HKDF', false, ['deriveBits']);
  const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: encoder.encode('p256') }, secret, 384);
  return ((BigInt(`0x${hexOf(bits)}`) % (ORDER - 1n)) + 1n).toString(16).padStart(64, '0');
}

const imported = (scalar: string, extractable: boolean): Promise<CryptoKey> =>
  globalThis.crypto.subtle.importKey('pkcs8', bytesOf(PKCS8_HEAD + scalar), ECDH_P256, extractable, ['deriveBits']);

/**
 * The public key a wallet encrypts its answer to the request `requestId` of `server` to.
 *
 * It is made twice each time. RFC 8032 has an Ed25519 key give one signature for one text, and a key
 * kept in hardware may add randomness of its own, so that no later call could open what a person shows.
 *
 * @throws where the two differ.
 */
export async function showingKey(server: ShowingServer, requestId: string): Promise<ShowingKey> {
  const scalar = await scalarOf(server, requestId);
  if (scalar !== (await scalarOf(server, requestId))) {
    throw new Error(
      "the server's identity key does not give the same signature for the same text each time, so the server could never open what a person shows it; use an identity whose key signs as RFC 8032 has it",
    );
  }
  const { x, y } = await globalThis.crypto.subtle.exportKey('jwk', await imported(scalar, true));
  return { kty: 'EC', crv: 'P-256', x: x!, y: y! };
}

/** The private key that opens a showing for the request `requestId` of `server`. */
export async function openingKey(server: ShowingServer, requestId: string): Promise<CryptoKey> {
  return imported(await scalarOf(server, requestId), false);
}
