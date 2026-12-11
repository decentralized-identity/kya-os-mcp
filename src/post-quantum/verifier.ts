/**
 * Checking a post-quantum signature: a `PostQuantumVerifier` says which suites it can check in
 * the runtime it runs in, and checks a signature of one of them.
 *
 * `nodePostQuantumVerifier` checks them with `node:crypto`, which reads ML-DSA and SLH-DSA keys
 * where Node is built with OpenSSL 3.5 or later: Node 24, and the Node 22 releases that carry
 * OpenSSL 3.5. It decides which suites it can check by asking the runtime, not by reading its
 * version. Where `node:crypto` cannot read a suite, as in Node 20, Workers and browsers, it checks
 * none, and an operator there passes a verifier of its own.
 */

import { POST_QUANTUM_ALGORITHMS, POST_QUANTUM_SUITES, subjectPublicKeyInfo, type PostQuantumAlgorithm } from './suites.js';
import type { PostQuantumPublicKey } from './keys.js';

/** Checks post-quantum signatures, each the pure form of its algorithm with an empty context. */
export interface PostQuantumVerifier {
  /** Whether this verifier can check a signature of `alg` in this runtime. */
  supports(alg: PostQuantumAlgorithm): Promise<boolean>;
  /**
   * Whether `signature` is a signature of `message` under `key`.
   *
   * @throws {PostQuantumUnsupportedError} where the verifier cannot check `key`'s suite.
   */
  verify(key: PostQuantumPublicKey, message: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

/** A post-quantum suite that a verifier cannot check in the runtime it runs in. */
export class PostQuantumUnsupportedError extends Error {
  override readonly name = 'PostQuantumUnsupportedError';

  constructor(readonly alg: PostQuantumAlgorithm) {
    super(`This verifier cannot check ${alg} signatures in this runtime`);
  }
}

type NodeCrypto = typeof import('node:crypto');

/** The `asymmetricKeyType` Node gives a key of each suite, where it names one. */
const NODE_KEY_TYPES: Readonly<Record<PostQuantumAlgorithm, string>> = {
  'ML-DSA-44': 'ml-dsa-44',
  'ML-DSA-65': 'ml-dsa-65',
  'ML-DSA-87': 'ml-dsa-87',
  'SLH-DSA-SHA2-128s': 'slh-dsa-sha2-128s',
};

/** Loads `node:crypto` once, or nothing where the runtime has none. Never at module load. */
function nodeCryptoLoader(): () => Promise<NodeCrypto | undefined> {
  let loading: Promise<NodeCrypto | undefined> | undefined;
  return () => (loading ??= import('node:crypto').catch(() => undefined));
}

/**
 * A key object for `der`, or undefined where the runtime cannot read it as a key of `alg`. Node
 * 22 builds with OpenSSL 3.5 read the key and name no type for it; Node 24 names the type, and a
 * key it names as another type is not read as one of `alg`.
 */
function keyObject(nodeCrypto: NodeCrypto, alg: PostQuantumAlgorithm, der: Uint8Array): import('node:crypto').KeyObject | undefined {
  try {
    const key = nodeCrypto.createPublicKey({ key: Buffer.from(der), format: 'der', type: 'spki' });
    const type: string | undefined = key.asymmetricKeyType;
    return type === undefined || type === NODE_KEY_TYPES[alg] ? key : undefined;
  } catch {
    return undefined;
  }
}

/**
 * A verifier that checks each suite with `node:crypto`, where the runtime can read the suite's
 * keys. Whether it can is decided once per suite, by reading a key of that suite.
 */
export function nodePostQuantumVerifier(): PostQuantumVerifier {
  const loadNodeCrypto = nodeCryptoLoader();
  const support = new Map<PostQuantumAlgorithm, Promise<boolean>>();

  const supports = (alg: PostQuantumAlgorithm): Promise<boolean> => {
    let answer = support.get(alg);
    if (answer === undefined) {
      const suite = POST_QUANTUM_SUITES[alg];
      answer = loadNodeCrypto().then(
        (nodeCrypto) =>
          nodeCrypto !== undefined &&
          keyObject(nodeCrypto, alg, subjectPublicKeyInfo(suite, new Uint8Array(suite.publicKeyLength))) !== undefined,
      );
      support.set(alg, answer);
    }
    return answer;
  };

  return {
    supports,
    async verify(key, message, signature) {
      if (!(await supports(key.alg))) throw new PostQuantumUnsupportedError(key.alg);
      const suite = POST_QUANTUM_SUITES[key.alg];
      if (key.publicKey.length !== suite.publicKeyLength || signature.length !== suite.signatureLength) return false;
      const nodeCrypto = (await loadNodeCrypto()) as NodeCrypto;
      const publicKey = keyObject(nodeCrypto, key.alg, subjectPublicKeyInfo(suite, key.publicKey));
      if (publicKey === undefined) return false;
      try {
        return nodeCrypto.verify(null, message, publicKey, signature);
      } catch {
        return false;
      }
    },
  };
}

/** The suites `verifier` can check in this runtime, in the order of `POST_QUANTUM_ALGORITHMS`. */
export async function supportedPostQuantumAlgorithms(
  verifier: PostQuantumVerifier = nodePostQuantumVerifier(),
): Promise<PostQuantumAlgorithm[]> {
  const answers = await Promise.all(POST_QUANTUM_ALGORITHMS.map((alg) => verifier.supports(alg)));
  return POST_QUANTUM_ALGORITHMS.filter((_, index) => answers[index]);
}
