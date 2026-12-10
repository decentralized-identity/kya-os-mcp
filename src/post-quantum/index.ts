/**
 * `@kya-os/mcp/post-quantum`: checking ML-DSA and SLH-DSA signatures, the post-quantum suites a
 * KYA-OS companion signature uses beside an Ed25519 one.
 *
 * - `readPostQuantumJwk`, `readPostQuantumMultikey` and `readPostQuantumMethodKey` read a
 *   post-quantum public key as a DID document publishes it, and `postQuantumJwkThumbprint` gives
 *   its RFC 7638 thumbprint.
 * - `verifyPostQuantumJws` checks a JWS in compact serialization, its payload carried or detached,
 *   under one such key.
 * - `nodePostQuantumVerifier` checks the signatures with `node:crypto` where the runtime can:
 *   Node 24, and Node 22 releases built with OpenSSL 3.5. Elsewhere pass a `PostQuantumVerifier`
 *   of your own.
 *
 * Experimental: the KYA-OS post-quantum profile is a draft before the DIF Trusted AI Agents
 * Working Group, and these exports may change in a minor release until it is ratified. Nothing
 * else in the package reads a companion signature yet.
 *
 * Followed: FIPS 204, FIPS 205, RFC 9964, draft-ietf-cose-sphincs-plus-11 and the W3C
 * Quantum-Resistant Cryptosuites first public working draft of 16 June 2026.
 */

export {
  POST_QUANTUM_ALGORITHMS,
  POST_QUANTUM_SUITES,
  isPostQuantumAlgorithm,
  type PostQuantumAlgorithm,
  type PostQuantumSuite,
} from './suites.js';
export {
  postQuantumJwk,
  postQuantumJwkThumbprint,
  readPostQuantumJwk,
  readPostQuantumMethodKey,
  readPostQuantumMultikey,
  type PostQuantumKeyReading,
  type PostQuantumPublicKey,
} from './keys.js';
export {
  PostQuantumUnsupportedError,
  nodePostQuantumVerifier,
  supportedPostQuantumAlgorithms,
  type PostQuantumVerifier,
} from './verifier.js';
export { verifyPostQuantumJws, type PostQuantumJwsResult, type VerifyPostQuantumJwsOptions } from './jws.js';
