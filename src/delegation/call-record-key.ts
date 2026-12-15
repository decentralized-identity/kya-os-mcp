/**
 * The keys and ids of a call record ({@link readCallRecord}): the record key a server derives for one
 * record, the tag `args` carries, and the one `jti` a `stopped` record has.
 *
 * A call record says that a call was made, not what it asked, so its `args` is a keyed hash of the
 * call's arguments that only the server can check. The server derives a key for each record from a
 * secret only it holds. To show a record's arguments in a dispute it reveals that record's key, and
 * anyone holding the arguments can check them against the tag ({@link callRecordArgsMatch}); the key
 * opens no other record, since each has its own and the derivation cannot be run backwards.
 */

import { canonicalizeJsonBytes } from '../utils/canonical-json.js';
import { base64ToBytes, base64urlEncodeFromBytes } from '../utils/base64.js';
import { strictBase64urlBytes } from '../utils/base64-reading.js';
import { sha256 } from '../utils/digest.js';

/** The label the key derivation names itself by, so that no other use of the secret yields these keys. */
export const CALL_RECORD_KEY_LABEL = 'kya-os/call-record-key/v1';
/** The label the id of a `stopped` record is made under. */
export const CALL_RECORD_STOPPED_LABEL = 'kya-os/call-record-stopped/v1';
/** The bytes of the secret a record key derives from, and of a record key. */
export const CALL_RECORD_SECRET_BYTES = 32;

/** What a record key is for: the three members of a record that name it, with `iss` the server's DID. */
export interface CallRecordKeyOf {
  readonly iss: string;
  readonly grant: string;
  readonly jti: string;
}

/** `bytes` as a buffer of its own, which WebCrypto's types take of no view over a shared one. */
const own = (bytes: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(bytes);

/** The members of `parts`, each as 4 bytes of its length in UTF-8 bytes, big-endian, and then those bytes. */
function lengthPrefixed(parts: readonly string[]): Uint8Array {
  const encoded = parts.map((part) => new TextEncoder().encode(part));
  const out = new Uint8Array(encoded.reduce((total, bytes) => total + 4 + bytes.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const bytes of encoded) {
    view.setUint32(at, bytes.length);
    out.set(bytes, at + 4);
    at += 4 + bytes.length;
  }
  return out;
}

/**
 * The 32-byte secret record keys derive from, or `undefined` for none.
 *
 * A secret the author gives is used as it is. Otherwise a `privateKey` that is the base64 raw key of
 * the identity gives its first 32 bytes, the Ed25519 seed. A `CryptoKey` handle, which may be
 * non-extractable and kept in a KMS, a module or a passkey, is never exported: its author gives a
 * secret of their own, and without one the server sends no record.
 *
 * @throws {TypeError} when `secret` is not 32 bytes.
 */
export function callRecordSecretOf(privateKey: string | CryptoKey, secret?: Uint8Array): Uint8Array | undefined {
  if (secret !== undefined) {
    if (secret.length !== CALL_RECORD_SECRET_BYTES) {
      throw new TypeError(`[kya-os] A call record secret has ${CALL_RECORD_SECRET_BYTES} bytes, not ${secret.length}`);
    }
    return secret;
  }
  if (typeof privateKey !== 'string') return undefined;
  const seed = base64ToBytes(privateKey).subarray(0, CALL_RECORD_SECRET_BYTES);
  return seed.length === CALL_RECORD_SECRET_BYTES ? seed : undefined;
}

/**
 * The key of one record: HKDF-SHA-256 of `secret`, with no salt, and as its info the label, `iss`,
 * `grant` and `jti`, each as 4 bytes of its length and then its UTF-8 bytes. 32 bytes, base64url.
 */
export async function callRecordKey(secret: Uint8Array, of: CallRecordKeyOf): Promise<string> {
  const base = await globalThis.crypto.subtle.importKey('raw', own(secret), 'HKDF', false, ['deriveBits']);
  const info = lengthPrefixed([CALL_RECORD_KEY_LABEL, of.iss, of.grant, of.jti]);
  const bits = await globalThis.crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: own(info) }, base, 256);
  return base64urlEncodeFromBytes(new Uint8Array(bits));
}

/**
 * The `args` of a record: HMAC-SHA-256, under the record's key, of the RFC 8785 (JCS) form of the
 * call's arguments, `{}` where it had none; 32 bytes, base64url, so 43 characters.
 */
export async function callRecordArgs(key: string, args: unknown): Promise<string> {
  const canonical = canonicalArgumentsOf(args);
  if (canonical === undefined) throw new TypeError('[kya-os] The arguments of a call cannot be canonicalized, so no call record is made of them');
  return callRecordTag(key, canonical);
}

/**
 * The RFC 8785 (JCS) bytes of a call's arguments, `{}` where it had none, or `undefined` for
 * arguments that cannot be canonicalized, such as a cycle or a BigInt. A server takes them before the
 * tool runs, since a tool may change the object it was given. Never throws.
 */
export function canonicalArgumentsOf(args: unknown): Uint8Array | undefined {
  try {
    return canonicalizeJsonBytes(args ?? {});
  } catch {
    return undefined;
  }
}

/** The tag of `canonical`, the bytes {@link canonicalArgumentsOf} gives, under `key`: HMAC-SHA-256, 43 characters of base64url. */
export async function callRecordTag(key: string, canonical: Uint8Array): Promise<string> {
  const keyBytes = strictBase64urlBytes(key);
  if (keyBytes?.length !== CALL_RECORD_SECRET_BYTES) throw new TypeError('[kya-os] A call record key is 32 bytes in base64url');
  const hmac = await globalThis.crypto.subtle.importKey('raw', own(keyBytes), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const tag = await globalThis.crypto.subtle.sign('HMAC', hmac, own(canonical));
  return base64urlEncodeFromBytes(new Uint8Array(tag));
}

/**
 * Whether `args`, the tag of a record, is the one `key`, revealed for that record, makes of
 * `callArguments`. Never throws: a key or a tag that is no 32 bytes in base64url does not match.
 */
export async function callRecordArgsMatch(args: string, key: string, callArguments: unknown): Promise<boolean> {
  try {
    return (await callRecordArgs(key, callArguments)) === args;
  } catch {
    return false;
  }
}

/**
 * The `jti` of the one `stopped` record a grant has: SHA-256 of the label, a zero byte and the
 * grant's id, 43 characters of base64url. A server that restarted and forgot it sent one sends
 * another with the same `jti` (its `iat` differs), so a wallet that keeps one row for each (grant,
 * `jti`) keeps one.
 */
export async function stoppedRecordId(grant: string): Promise<string> {
  return base64urlEncodeFromBytes(await sha256(new TextEncoder().encode(`${CALL_RECORD_STOPPED_LABEL}\u0000${grant}`)));
}
