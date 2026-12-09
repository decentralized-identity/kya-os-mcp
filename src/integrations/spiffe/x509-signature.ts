/**
 * Whether a certificate's issuer signed it, checked with WebCrypto so that it runs wherever the
 * verifier does. The signature algorithms are the ones a SPIRE server, or a CA upstream of one,
 * signs with:
 *
 * - ECDSA with SHA-256, SHA-384 or SHA-512 (RFC 5758 §3.2), by a P-256, P-384 or P-521 key;
 * - RSASSA-PKCS1-v1_5 with SHA-256, SHA-384 or SHA-512 (RFC 4055 §5), by an RSA key of 2,048 to
 *   8,192 bits whose public exponent is odd, and from 3 to 65537, which every CA writes;
 * - Ed25519 (RFC 8410 §3), by a key that is not of small order.
 *
 * Every other algorithm is `algorithm`: RSASSA-PSS, whose parameters this module does not read,
 * and anything with SHA-1 among them. So is a key of a type, a curve or a size it does not take,
 * which is read from the key's own bytes before WebCrypto is handed it: an RSA key's exponent sets
 * what one check costs, and a key with an exponent past 65537 would let whoever sent it raise that
 * cost, many times over under a key of 8,192 bits, for nothing a CA needs. A key that is usable, but of another type than the algorithm, did not sign
 * the certificate: `signature`, as is a signature that does not verify or is not one at all.
 *
 * {@link isAcceptedKey} holds a leaf's key to the same rule, so that a leaf names its workload
 * only by a key the verifier would take from a signer.
 */

import { isSmallOrderEd25519Key } from '../../utils/ed25519-public-key.js';
import { DER_TAG, DerError, elementAtIndex, elementsOf, readElement, readInteger } from './der.js';
import type { AlgorithmIdentifier } from './x509-certificate.js';

/** What a signature check found: it verified, the algorithm or the key is not one taken, or it did not verify. */
export type SignatureCheck = 'verified' | 'algorithm' | 'signature';

/** What a signature is checked over: the signed bytes, the algorithm, and the signature. */
export interface SignedPart {
  readonly tbs: Uint8Array;
  readonly signatureAlgorithm: AlgorithmIdentifier;
  readonly signature: Uint8Array;
}

/** A key as a certificate states it: an issuer's, to check a signature with, or a leaf's. */
export interface CertificateKey {
  readonly spki: Uint8Array;
  readonly keyAlgorithm: AlgorithmIdentifier;
  readonly keyCurve?: string;
  readonly publicKey: Uint8Array;
}

type Hash = 'SHA-256' | 'SHA-384' | 'SHA-512';
type KeyType = 'ec' | 'rsa' | 'ed25519';

/** Signature algorithm OIDs, the key type each takes, and its hash. */
const SIGNATURE_ALGORITHMS = new Map<string, { type: KeyType; hash?: Hash }>([
  ['1.2.840.10045.4.3.2', { type: 'ec', hash: 'SHA-256' }],
  ['1.2.840.10045.4.3.3', { type: 'ec', hash: 'SHA-384' }],
  ['1.2.840.10045.4.3.4', { type: 'ec', hash: 'SHA-512' }],
  ['1.2.840.113549.1.1.11', { type: 'rsa', hash: 'SHA-256' }],
  ['1.2.840.113549.1.1.12', { type: 'rsa', hash: 'SHA-384' }],
  ['1.2.840.113549.1.1.13', { type: 'rsa', hash: 'SHA-512' }],
  ['1.3.101.112', { type: 'ed25519' }],
]);

/** Key algorithm OIDs (RFC 5480 §2.1.1, RFC 3279 §2.3.1, RFC 8410 §3). */
const KEY_TYPES = new Map<string, KeyType>([
  ['1.2.840.10045.2.1', 'ec'],
  ['1.2.840.113549.1.1.1', 'rsa'],
  ['1.3.101.112', 'ed25519'],
]);

/** Named curves, and the size in octets of each half of a signature on one. */
const CURVES = new Map<string, { namedCurve: string; size: number }>([
  ['1.2.840.10045.3.1.7', { namedCurve: 'P-256', size: 32 }],
  ['1.3.132.0.34', { namedCurve: 'P-384', size: 48 }],
  ['1.3.132.0.35', { namedCurve: 'P-521', size: 66 }],
]);

/** The fewest and the most bits of an RSA key taken. */
const RSA_BITS = { least: 2048, most: 8192 } as const;
/** The largest RSA public exponent taken: 65537, F4, the one every CA writes. */
const MAX_RSA_EXPONENT = 65_537;

const NULL_PARAMETERS = Uint8Array.of(DER_TAG.null, 0x00);

/**
 * Check that `issuer`'s key signed `signed`. It never throws: a key or a signature that cannot be
 * read is a refusal like any other.
 */
export async function verifyCertificateSignature(signed: SignedPart, issuer: CertificateKey): Promise<SignatureCheck> {
  const algorithm = SIGNATURE_ALGORITHMS.get(signed.signatureAlgorithm.oid);
  if (algorithm === undefined) return 'algorithm';
  const parameters = signed.signatureAlgorithm.parameters;
  // RFC 5758 §3.2 and RFC 8410 §3 leave the parameters out; RFC 4055 §5 writes NULL, and a writer that leaves it out is read too.
  if (parameters !== undefined && (algorithm.type !== 'rsa' || !isNull(parameters))) return 'algorithm';
  const keyType = keyTypeOf(issuer);
  if (keyType === undefined) return 'algorithm';
  if (keyType !== algorithm.type) return 'signature';
  const hash = algorithm.hash ?? 'SHA-256';
  const key = await importedKey(issuer, keyType, hash);
  if (key === undefined) return 'algorithm';
  try {
    if (keyType !== 'ec') return verdict(await crypto.subtle.verify({ name: key.algorithm.name }, key, signed.signature.slice(), signed.tbs.slice()));
    const raw = rawEcdsaSignature(signed.signature, CURVES.get(issuer.keyCurve ?? '')?.size ?? 0);
    return raw === undefined ? 'signature' : verdict(await crypto.subtle.verify({ name: 'ECDSA', hash }, key, raw, signed.tbs.slice()));
  } catch {
    return 'signature';
  }
}

/**
 * Whether `key` is one {@link verifyCertificateSignature} takes from an issuer: of a type, a curve
 * and a size it takes, read from its bytes first, and one WebCrypto then imports. It never throws.
 */
export async function isAcceptedKey(key: CertificateKey): Promise<boolean> {
  const keyType = keyTypeOf(key);
  return keyType !== undefined && (await importedKey(key, keyType, 'SHA-256')) !== undefined;
}

/**
 * The type of a key, when it is one taken: an EC key on a curve taken; an RSA key with NULL
 * parameters, of a size and an exponent taken; an Ed25519 key of 32 octets, with no parameters
 * and not of small order, which WebCrypto would take and under which a forgery verifies.
 */
function keyTypeOf(key: CertificateKey): KeyType | undefined {
  const type = KEY_TYPES.get(key.keyAlgorithm.oid);
  const parameters = key.keyAlgorithm.parameters;
  if (type === 'ec') return key.keyCurve !== undefined && CURVES.has(key.keyCurve) ? type : undefined;
  if (type === 'rsa') return parameters !== undefined && isNull(parameters) && isTakenRsaKey(key.publicKey) ? type : undefined;
  if (type === 'ed25519') return parameters === undefined && key.publicKey.length === 32 && !isSmallOrderEd25519Key(key.publicKey) ? type : undefined;
  return undefined;
}

/**
 * Whether an RSAPublicKey (RFC 8017 §A.1.1) is one taken: a modulus of {@link RSA_BITS}, and a
 * public exponent that is odd and at least 3 (RFC 8017 §3.1), and no more than
 * {@link MAX_RSA_EXPONENT}, read once the zero its sign may need is left off.
 */
function isTakenRsaKey(publicKey: Uint8Array): boolean {
  try {
    const parts = elementsOf(readElement(publicKey), DER_TAG.sequence);
    if (parts.length !== 2) return false;
    const modulus = unsigned(readInteger(elementAtIndex(parts, 0)));
    const exponent = unsigned(readInteger(elementAtIndex(parts, 1)));
    if (modulus === undefined || exponent === undefined) return false;
    const bits = modulus.length * 8 - (Math.clz32(modulus[0] ?? 0) - 24);
    if (bits < RSA_BITS.least || bits > RSA_BITS.most) return false;
    // Three octets hold every exponent up to the most taken; a longer one is past it, and is not read.
    const value = exponent.length <= 3 ? exponent.reduce((read, octet) => read * 256 + octet, 0) : Number.POSITIVE_INFINITY;
    return value % 2 === 1 && value >= 3 && value <= MAX_RSA_EXPONENT;
  } catch (error) {
    if (error instanceof DerError) return false;
    throw error;
  }
}

/** The octets of a positive INTEGER read by `readInteger`, with no leading zero; `undefined` for one that is not positive. */
function unsigned(octets: Uint8Array): Uint8Array | undefined {
  if ((octets[0] ?? 0) >= 0x80) return undefined;
  const value = octets[0] === 0 ? octets.subarray(1) : octets;
  return value.length === 0 ? undefined : value;
}

/** The key, imported to verify with as a key of `type`, or `undefined` when WebCrypto will not import it. */
async function importedKey(key: CertificateKey, type: KeyType, hash: Hash): Promise<CryptoKey | undefined> {
  const algorithm =
    type === 'ec'
      ? { name: 'ECDSA', namedCurve: CURVES.get(key.keyCurve ?? '')?.namedCurve ?? '' }
      : type === 'rsa'
        ? { name: 'RSASSA-PKCS1-v1_5', hash }
        : { name: 'Ed25519' };
  try {
    return await crypto.subtle.importKey('spki', key.spki.slice(), algorithm, false, ['verify']);
  } catch {
    return undefined;
  }
}

/**
 * An ECDSA signature as WebCrypto takes it, `r` then `s`, each `size` octets, from the DER
 * `Ecdsa-Sig-Value` a certificate holds (RFC 3279 §2.2.3). `undefined` when it is not one: not DER,
 * not two integers, or an integer that is not from 1 to what `size` octets hold.
 */
export function rawEcdsaSignature(signature: Uint8Array, size: number): Uint8Array<ArrayBuffer> | undefined {
  try {
    const parts = elementsOf(readElement(signature), DER_TAG.sequence);
    if (parts.length !== 2) return undefined;
    const raw = new Uint8Array(size * 2);
    for (const [index, part] of [0, 1].entries()) {
      let octets = readInteger(elementAtIndex(parts, part));
      if ((octets[0] ?? 0) >= 0x80) return undefined;
      if (octets[0] === 0) octets = octets.subarray(1);
      if (octets.length === 0 || octets.length > size) return undefined;
      raw.set(octets, index * size + size - octets.length);
    }
    return raw;
  } catch (error) {
    if (error instanceof DerError) return undefined;
    throw error;
  }
}

function verdict(verified: boolean): SignatureCheck {
  return verified ? 'verified' : 'signature';
}

function isNull(parameters: Uint8Array): boolean {
  return parameters.length === 2 && parameters[0] === NULL_PARAMETERS[0] && parameters[1] === NULL_PARAMETERS[1];
}
