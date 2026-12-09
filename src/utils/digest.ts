/**
 * SHA-256 digests as this package writes them: `sha256:` and 64 lowercase hex characters. The
 * workload identity integrations name a credential by one, and hash here.
 */

/** A SHA-256 digest, `sha256:<64 lowercase hex>`. */
export type Sha256Digest = `sha256:${string}`;

/** The one WebCrypto call hashing needs, typed here so that no DOM library is needed. */
interface Hashing {
  digest(algorithm: 'SHA-256', data: Uint8Array): Promise<ArrayBuffer>;
}

/** SHA-256 over `bytes`, by WebCrypto (Node 20 and later, Workers, browsers). Rejects where there is none. */
export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const subtle = (globalThis as { crypto?: { subtle?: Hashing } }).crypto?.subtle;
  if (typeof subtle?.digest !== 'function') throw new Error('WebCrypto SubtleCrypto is unavailable');
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

/** The digest of `bytes`. */
export async function sha256Digest(bytes: Uint8Array): Promise<Sha256Digest> {
  const hash = await sha256(bytes);
  return `sha256:${Array.from(hash, (byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}

/** The digest of `text`, as UTF-8: of a token, as it was handed over, or of a name made of others. */
export async function textDigest(text: string): Promise<Sha256Digest> {
  return sha256Digest(new TextEncoder().encode(text));
}
