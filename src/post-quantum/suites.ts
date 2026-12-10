/**
 * The post-quantum signature suites: ML-DSA (FIPS 204) at its three parameter sets, and
 * SLH-DSA-SHA2-128s (FIPS 205), named as RFC 9964 and draft-ietf-cose-sphincs-plus name them for
 * JOSE. Each suite is the pure form of its algorithm with an empty context string, as RFC 9964 §5
 * requires of ML-DSA; the pre-hash forms, HashML-DSA and HashSLH-DSA, are not suites here.
 */

/** The JOSE `alg` of each post-quantum suite, in the order of their security categories. */
export const POST_QUANTUM_ALGORITHMS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128s'] as const;

/** The JOSE `alg` of a post-quantum suite. */
export type PostQuantumAlgorithm = (typeof POST_QUANTUM_ALGORITHMS)[number];

/** What a verifier needs to know of one suite. */
export interface PostQuantumSuite {
  /** The JOSE `alg`, which an `AKP` JWK states as its own `alg` too (RFC 9964 §4). */
  readonly alg: PostQuantumAlgorithm;
  /** The NIST security category of the parameter set. */
  readonly securityCategory: 1 | 2 | 3 | 5;
  /** The length of a public key, in bytes. */
  readonly publicKeyLength: number;
  /** The length of a signature, in bytes. */
  readonly signatureLength: number;
  /** The last arc of the algorithm's object identifier under NIST's 2.16.840.1.101.3.4.3 (sigAlgs). */
  readonly oidArc: number;
  /**
   * The multicodec header of a `Multikey` public key, as varint bytes, where the W3C
   * quantum-resistant cryptosuites define one (VC-DI-QR §2.1.1): for ML-DSA-44 and
   * SLH-DSA-SHA2-128s only. An ML-DSA-65 or ML-DSA-87 key is published as a JWK.
   */
  readonly multikeyHeader?: Uint8Array;
  /** The Data Integrity cryptosuite over JCS that signs with this suite, where VC-DI-QR defines one. */
  readonly cryptosuite?: string;
}

/** Each post-quantum suite, by its `alg`. */
export const POST_QUANTUM_SUITES: Readonly<Record<PostQuantumAlgorithm, PostQuantumSuite>> = Object.freeze({
  'ML-DSA-44': Object.freeze({
    alg: 'ML-DSA-44',
    securityCategory: 2,
    publicKeyLength: 1312,
    signatureLength: 2420,
    oidArc: 17,
    multikeyHeader: Uint8Array.of(0x90, 0x24),
    cryptosuite: 'mldsa44-jcs-2024',
  }),
  'ML-DSA-65': Object.freeze({
    alg: 'ML-DSA-65',
    securityCategory: 3,
    publicKeyLength: 1952,
    signatureLength: 3309,
    oidArc: 18,
  }),
  'ML-DSA-87': Object.freeze({
    alg: 'ML-DSA-87',
    securityCategory: 5,
    publicKeyLength: 2592,
    signatureLength: 4627,
    oidArc: 19,
  }),
  'SLH-DSA-SHA2-128s': Object.freeze({
    alg: 'SLH-DSA-SHA2-128s',
    securityCategory: 1,
    publicKeyLength: 32,
    signatureLength: 7856,
    oidArc: 20,
    multikeyHeader: Uint8Array.of(0xa0, 0x24),
    cryptosuite: 'slhdsa128-jcs-2024',
  }),
} satisfies Record<PostQuantumAlgorithm, PostQuantumSuite>);

/** Whether `value` is the `alg` of a post-quantum suite, spelled exactly. */
export function isPostQuantumAlgorithm(value: unknown): value is PostQuantumAlgorithm {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(POST_QUANTUM_SUITES, value);
}

/** A DER length: short form below 128, long form otherwise. */
function derLength(length: number): number[] {
  if (length < 0x80) return [length];
  const bytes: number[] = [];
  for (let rest = length; rest > 0; rest >>>= 8) bytes.unshift(rest & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

/**
 * The DER bytes of a SubjectPublicKeyInfo for `publicKey` of `suite`: an AlgorithmIdentifier of
 * the suite's object identifier with no parameters, the form OpenSSL reads and writes for ML-DSA and
 * SLH-DSA keys, and the key as the bit string.
 */
export function subjectPublicKeyInfo(suite: PostQuantumSuite, publicKey: Uint8Array): Uint8Array {
  const oid = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, suite.oidArc];
  const algorithm = [0x30, ...derLength(oid.length), ...oid];
  const bitString = [0x03, ...derLength(publicKey.length + 1), 0x00];
  const body = algorithm.length + bitString.length + publicKey.length;
  const header = [0x30, ...derLength(body), ...algorithm, ...bitString];
  const der = new Uint8Array(header.length + publicKey.length);
  der.set(header);
  der.set(publicKey, header.length);
  return der;
}
