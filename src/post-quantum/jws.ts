/**
 * A post-quantum JWS in compact serialization, read as SPEC.md §7.4 reads a proof's JWS and
 * checked under one key: the form a post-quantum companion signature takes beside a proof.
 *
 * This checks the JWS alone. Which key its `kid` names, and how its header must match the proof
 * it accompanies, are for the caller that holds the proof.
 */

import { jwsSegmentText, strictBase64urlBytes } from '../utils/base64-reading.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { jsonTextNestsDeeperThan } from '../utils/plain-data.js';
import { MAX_JSON_NESTING_DEPTH } from '../utils/json-preflight.js';
import type { PostQuantumPublicKey } from './keys.js';
import { POST_QUANTUM_SUITES } from './suites.js';
import { nodePostQuantumVerifier, type PostQuantumVerifier } from './verifier.js';

/** What checking a post-quantum JWS found. */
export type PostQuantumJwsResult =
  /** The signature verifies; the header and the payload it signs, read only now. */
  | { readonly status: 'verified'; readonly header: Readonly<Record<string, unknown>>; readonly payload: Uint8Array }
  /** The verifier cannot check the key's suite in this runtime, so the JWS was not checked. */
  | { readonly status: 'unsupported' }
  /** The JWS does not read, names another suite than the key's, or its signature does not verify. */
  | { readonly status: 'refused'; readonly reason: string };

/** Options for {@link verifyPostQuantumJws}. */
export interface VerifyPostQuantumJwsOptions {
  /**
   * The payload of a JWS whose payload is detached (`<header>..<signature>`). Given, the JWS MUST
   * carry no payload segment, and the signature is checked over this payload.
   */
  readonly detachedPayload?: Uint8Array;
  /** Checks the signature; `nodePostQuantumVerifier()` unless given. */
  readonly verifier?: PostQuantumVerifier;
}

function refused(reason: string): PostQuantumJwsResult {
  return { status: 'refused', reason };
}

/**
 * Checks `jws` under `key`.
 *
 * 1. The JWS is three segments, each base64url as RFC 7515 §2 writes it: no white space, no
 *    padding, no character outside the base64url alphabet (SPEC.md §7.4 step 1). Its payload
 *    segment is empty when `detachedPayload` is given, and carries the payload otherwise.
 * 2. The header is a JSON object in UTF-8, nested at most 64 levels deep, whose `alg` is `key`'s
 *    suite. Its other parameters are not acted on before the signature verifies
 *    (SPEC.md §7.4 step 2).
 * 3. The signature is the suite's length, and verifies over the header segment and the payload
 *    segment, the payload written as base64url without padding where it is detached.
 * 4. The header has no `crit`: this check understands no extension (RFC 7515 §4.1.11).
 *
 * The result is `unsupported`, not `refused`, where the verifier cannot check `key`'s suite in
 * this runtime: a verifier treats such a companion as absent, not as invalid.
 */
export async function verifyPostQuantumJws(
  jws: string,
  key: PostQuantumPublicKey,
  options: VerifyPostQuantumJwsOptions = {},
): Promise<PostQuantumJwsResult> {
  const { detachedPayload, verifier = nodePostQuantumVerifier() } = options;
  if (typeof jws !== 'string') return refused('A JWS is a string');
  const segments = jws.split('.');
  if (segments.length !== 3) return refused('A compact JWS is three segments');
  const [headerSegment, payloadSegment, signatureSegment] = segments as [string, string, string];

  const headerText = jwsSegmentText(headerSegment);
  if (headerText === undefined) return refused('The header segment is base64url of UTF-8 text (RFC 7515 §2)');
  if (jsonTextNestsDeeperThan(headerText, MAX_JSON_NESTING_DEPTH)) {
    return refused(`The header nests at most ${MAX_JSON_NESTING_DEPTH} levels deep`);
  }
  let header: unknown;
  try {
    header = JSON.parse(headerText);
  } catch {
    return refused('The header is a JSON text');
  }
  if (typeof header !== 'object' || header === null || Array.isArray(header)) return refused('The header is a JSON object');
  const alg = (header as Record<string, unknown>).alg;
  if (alg !== key.alg) return refused(`The header's alg is ${JSON.stringify(alg)}, not ${key.alg}, the key's suite`);

  let payload: Uint8Array;
  let signedPayloadSegment: string;
  if (detachedPayload !== undefined) {
    if (payloadSegment !== '') return refused('A JWS with a detached payload carries no payload segment');
    payload = detachedPayload;
    signedPayloadSegment = base64urlEncodeFromBytes(detachedPayload);
  } else {
    const carried = strictBase64urlBytes(payloadSegment);
    if (carried === undefined) return refused('The payload segment is base64url (RFC 7515 §2)');
    payload = carried;
    signedPayloadSegment = payloadSegment;
  }

  const signature = strictBase64urlBytes(signatureSegment);
  if (signature === undefined) return refused('The signature segment is base64url (RFC 7515 §2)');
  const length = POST_QUANTUM_SUITES[key.alg].signatureLength;
  if (signature.length !== length) return refused(`A ${key.alg} signature is ${length} bytes, not ${signature.length}`);

  if (!(await verifier.supports(key.alg))) return { status: 'unsupported' };
  const signingInput = new TextEncoder().encode(`${headerSegment}.${signedPayloadSegment}`);
  if (!(await verifier.verify(key, signingInput, signature))) return refused('The signature does not verify');

  if (Object.prototype.hasOwnProperty.call(header, 'crit')) return refused('The header names a crit extension this check does not understand');
  return { status: 'verified', header: header as Record<string, unknown>, payload };
}
