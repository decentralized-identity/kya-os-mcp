/**
 * A showing: what a person's wallet shows the server that asked for a checked person, beside the grant.
 * It is in this format, which REFERENCE-IMPLEMENTATION.md states and no specification requires:
 * - a compact JWE of at most `SHOWING_MAX_LENGTH` characters, its header exactly
 *   `{ alg: "ECDH-ES", enc: "A256GCM", kid, cty: "JWT", epk }`, where `kid` is the `jti` of the grant
 *   request it answers and the key is that request's `encryptTo`;
 * - in it a compact JWS, its header exactly `{ alg: "EdDSA", typ: "kya-presentation+jwt", kid }`, where
 *   `kid` is the `#presentation` method of the person its payload's `iss` names;
 * - the JWS's payload exactly the members of {@link Presentation}, each named once;
 * - its Ed25519 signature by the key of `kid`, which the person's DID document lists under
 *   `assertionMethod`.
 *
 * The person signs for one server and one grant, so a showing is no use with another of either, and
 * only that server can open it: the agent that carries it learns nothing of the person. The payload's
 * `pad` keeps its length from saying who checked them, or how strongly.
 */

import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { sha256 } from '../utils/digest.js';

/** The type a presentation's header names. */
export const PRESENTATION_TYPE = 'kya-presentation+jwt';
/** The method of the person's DID whose key signs one. */
export const PRESENTATION_METHOD = '#presentation';
/** How a showing is encrypted: straight to the key both sides agree on, which no other key wraps. */
export const SHOWING_ALGORITHM = 'ECDH-ES';
export const SHOWING_CIPHER = 'A256GCM';
/**
 * A wallet pads a presentation's payload to a multiple of this many bytes, as JSON in UTF-8. One
 * credential of up to 3,500 characters fits the first, and a server takes a showing of two.
 */
export const PRESENTATION_STEP = 4_096;

/** The payload of the JWT in a showing. */
export interface Presentation {
  /** The person: the issuer of the root of the grant's chain. */
  readonly iss: string;
  /** The server it is made for, the `iss` of the grant request. */
  readonly aud: string;
  /** The `jti` of the grant request. */
  readonly nonce: string;
  /** The SHA-256, in base64url, of the grant's VC-JWT exactly as it travels. */
  readonly grantSha256: string;
  /** When the person made it, in whole seconds since the epoch. */
  readonly iat: number;
  /** When it ends: when the grant does. */
  readonly exp: number;
  /** A W3C Verifiable Presentation whose `verifiableCredential` has one credential of each kind the request asks for, in any order. */
  readonly vp: Readonly<Record<string, unknown>>;
  /** Zeros, or nothing: what a wallet fills the payload up with. A server reads nothing from it. */
  readonly pad: string;
}

/** The {@link Presentation.grantSha256} of `grant`. */
export async function grantSha256(grant: string): Promise<string> {
  return base64urlEncodeFromBytes(await sha256(new TextEncoder().encode(grant)));
}
