/**
 * What reading a certificate came to, kept by the SHA-256 digest of what was read.
 *
 * A kept-alive connection carries many requests, and each asks the verifier again: of the peer's
 * chain, and of the bundle of the trust domain its leaf names. The verdict a path search reaches is
 * kept (`./x509-verdicts.ts`), but it is kept by the certificates, so each must be read first, and
 * a certificate's sender chooses how much reading it takes, up to `MAX_DER_BYTES` (`./der.ts`). So what
 * reading each came to, the certificate or the error that refused it, is kept too, and a request
 * that brings the same bytes again costs a digest of them.
 *
 * It is kept by the digest of the bytes, not by any object that carried them, so a chain handed
 * over again in new arrays, or a bundle source that answers with new objects each time, finds what
 * was read as the first did. At most {@link MAX_KEPT_PARSES} readings are kept in each memory, so
 * one holds at most that many certificates of `MAX_DER_BYTES` each, and the one least recently
 * given is dropped first. A sender that cycles certificates can push out another's, which costs
 * that one a reading again, never another reading.
 *
 * What is kept is given again as it is, shared by every caller: nothing reads a certificate but to
 * judge it, and none of it reaches a verifier's result.
 */

import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { sha256 } from '../../utils/digest.js';
import { BoundedCache } from '../../utils/ttl-cache.js';
import { parseCertificate, type ParsedCertificate } from './x509-certificate.js';

/** The most readings each memory keeps. */
export const MAX_KEPT_PARSES = 1024;

/** A memory of what reading bytes came to, by their SHA-256 digest, the one least recently given dropped first. */
export class KeptReadings<V> {
  private readonly kept = new BoundedCache<V>({ maxEntries: MAX_KEPT_PARSES });

  /** What `read` came to for `bytes` when they were read last, while it is kept; what it comes to now otherwise. */
  async of(bytes: Uint8Array, read: () => V): Promise<V> {
    const key = base64urlEncodeFromBytes(await sha256(bytes));
    const found = this.kept.peek(key);
    const value = found === undefined ? read() : found;
    // Set again on every hit, so the one dropped first is the one least recently given.
    this.kept.set(key, value, Number.POSITIVE_INFINITY);
    return value;
  }
}

type Reading = { readonly certificate: ParsedCertificate } | { readonly error: unknown };

const certificates = new KeptReadings<Reading>();

/**
 * The certificate in `der`, read once while it is kept.
 *
 * @throws whatever reading it threw ({@link parseCertificate}), the same error again.
 */
export async function parsedCertificate(der: Uint8Array): Promise<ParsedCertificate> {
  const reading = await certificates.of(der, () => {
    try {
      // A copy: what is kept never shares the bytes of a caller that may write to them.
      return { certificate: parseCertificate(der.slice()) };
    } catch (error) {
      return { error };
    }
  });
  if ('error' in reading) throw reading.error;
  return reading.certificate;
}
