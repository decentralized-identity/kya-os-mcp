/**
 * Signing a detached proof, with nothing that checks one. A bundler keeps every method of a class, so
 * a page that makes proofs with `ProofGenerator` carries `verifyProof` too, with the JWS reader it
 * needs. This is a function because a proof takes no state beyond the identity and the crypto given
 * here. `ProofGenerator.generateProof` (`./generator.ts`) calls it, so the two sign the same proof.
 */

import { CompactSign } from 'jose';
import type { CryptoProvider } from '../providers/base.js';
import { RESPONSE_PROOF_PROFILE_BODY, RESPONSE_PROOF_PROFILE_ENVELOPE, type DetachedProof, type ProofMeta } from '../types/protocol.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { canonicalizeJson } from '../utils/canonical-json.js';
import type { ProofAgentIdentity, ProofOptions, ProofSession, ToolRequest, ToolResponse } from './generator.js';
import { buildProofJwsPayload, computeCanonicalHashes, signedProofMeta } from './payload.js';
import { ed25519SigningKey } from './signing-key.js';

/**
 * Internal option key: a `requestHash` already computed over the request, so
 * a proof can be minted later without keeping the request itself. A symbol,
 * so it is not part of {@link ProofOptions} and never rides a string-keyed
 * options object; exported from this module only, not from the package
 * entry points. The value must be what {@link ProofGenerator.hashRequest}
 * returns for the request the proof is about.
 */
export const PRECOMPUTED_REQUEST_HASH: unique symbol = Symbol('kya-os.precomputed-request-hash');

/**
 * The members of a proof's meta the generator sets itself, from its identity, the session, the
 * request and response, and `profile`: never from an option of the same name.
 */
const GENERATOR_SET_MEMBERS = [
  'did', 'kid', 'ts', 'nonce', 'audience', 'sessionId', 'requestHash', 'responseHash', 'prf',
] as const satisfies ReadonlyArray<keyof ProofMeta>;

/**
 * Internal option key: parameters the proof's JWS protected header carries beside `alg` and `kid`,
 * which they never replace. The header is part of the signing input, so the signature covers them,
 * and a verifier that does not know one ignores it (RFC 7515 §4). A symbol, as
 * {@link PRECOMPUTED_REQUEST_HASH} is, and exported from this module only: a request proof states
 * its delegation this way (`../delegation/stated-delegation.ts`).
 */
export const PROTECTED_HEADER_PARAMETERS: unique symbol = Symbol('kya-os.protected-header-parameters');

/** {@link ProofOptions} with the internal precomputed request hash and protected header parameters. */
export interface InternalProofOptions extends ProofOptions {
  [PRECOMPUTED_REQUEST_HASH]?: string;
  [PROTECTED_HEADER_PARAMETERS]?: Readonly<Record<string, string>>;
}

/**
 * Make a detached proof for an MCP tool call: a JWS that binds the request, and the response when one
 * is given, to the agent's identity and the session. Take this where proofs are only made, as in a
 * browser; take `ProofGenerator` where the same code also checks its own proofs (`verifyProof`).
 *
 * @param input.identity - The signer: its DID, its key's id and its Ed25519 private key
 * @param input.response - The response the proof covers; left out, the proof covers the request alone
 * @param input.session - The session context from the handshake, or, for a proof that names the
 *   request proof it answers (`options.requestProofDigest`), the audience alone
 * @throws {Error} If JWS generation fails (invalid key, crypto error)
 * @throws {TypeError} If the proof would name neither a session nor a request proof
 */
export async function generateDetachedProof(input: {
  identity: Pick<ProofAgentIdentity, 'did' | 'kid' | 'privateKey'>;
  crypto: CryptoProvider;
  request: ToolRequest;
  response?: ToolResponse;
  session: ProofSession;
  options?: ProofOptions;
}): Promise<DetachedProof> {
  const { identity, crypto, request, response, session, options = {} } = input;
  // `profile` is a minting option, not a proof claim: destructure it out so
  // the spread below can never leak a `profile` key into the signed meta. The
  // claim form is `prf`, set only for the envelope profile (the body profile stays byte-identical on the wire).
  const { profile = RESPONSE_PROOF_PROFILE_BODY, ...metaOptions } = options;
  // The members the generator sets, `prf` among them, which derives ONLY from
  // `profile`, always win. TypeScript keeps them out of ProofOptions, but a
  // plain-JS caller could still pass one: strip each, so no value of the
  // caller's can ride the spread into the signed payload in its place, and no
  // `responseHash` binds a response the generator was not given.
  for (const member of GENERATOR_SET_MEMBERS) Reflect.deleteProperty(metaOptions, member);
  // A request hash computed earlier, when the caller no longer holds the
  // request; never copied into the meta.
  const precomputed = (options as InternalProofOptions)[PRECOMPUTED_REQUEST_HASH];
  Reflect.deleteProperty(metaOptions, PRECOMPUTED_REQUEST_HASH);
  // Parameters for the protected header, which is signed; never copied into the meta either.
  const headerParameters = (options as InternalProofOptions)[PROTECTED_HEADER_PARAMETERS];
  Reflect.deleteProperty(metaOptions, PROTECTED_HEADER_PARAMETERS);
  // A proof names its session, or the request proof it answers (SPEC §7.2).
  if (session.sessionId === undefined && !metaOptions.requestProofDigest) {
    throw new TypeError('A response proof names its session, or the request proof it answers (requestProofDigest)');
  }
  const hashes = await computeCanonicalHashes(request, response, (bytes) => crypto.hash(bytes), profile);
  if (precomputed !== undefined) hashes.requestHash = precomputed;
  const proofNonce = base64urlEncodeFromBytes(
    await crypto.randomBytes(16),
  );

  // Only what the signature covers goes into the meta (`signedProofMeta`): an option the
  // schema does not name, or an optional claim given as "", never reaches it.
  const meta: ProofMeta = signedProofMeta({
    did: identity.did,
    kid: identity.kid,
    ts: Math.floor(Date.now() / 1000),
    nonce: proofNonce,
    audience: session.audience,
    ...(session.sessionId === undefined ? {} : { sessionId: session.sessionId }),
    requestHash: hashes.requestHash,
    ...(hashes.responseHash !== undefined
      ? { responseHash: hashes.responseHash }
      : {}),
    ...(profile === RESPONSE_PROOF_PROFILE_ENVELOPE
      ? { prf: RESPONSE_PROOF_PROFILE_ENVELOPE }
      : {}),
    ...metaOptions,
  });

  const jws = await signJws(identity, meta, headerParameters);

  return { jws, meta };
}

async function signJws(
  identity: Pick<ProofAgentIdentity, 'kid' | 'privateKey'>,
  meta: ProofMeta,
  headerParameters: Readonly<Record<string, string>> = {},
): Promise<string> {
  try {
    // jose's CompactSign owns the JWS signing-input construction, so
    // canonicalization stays inside the library and the signing input is the
    // same regardless of how the signing key was supplied.
    const privateKey = await ed25519SigningKey(identity.privateKey);

    // Shared payload shape (buildProofJwsPayload): the verifier reconstructs
    // this exact object from received meta, so the two cannot drift.
    const payload = buildProofJwsPayload(meta);

    // Use canonicalized JSON (RFC 8785) for deterministic payload serialization.
    // This ensures signature verification succeeds regardless of JSON key ordering.
    const canonicalPayload = canonicalizeJson(payload);
    const payloadBytes = new TextEncoder().encode(canonicalPayload);

    // `alg` and `kid` come first and are the generator's own, whatever else the header is given.
    const own = { alg: 'EdDSA', kid: identity.kid };
    const jws = await new CompactSign(payloadBytes)
      .setProtectedHeader({ ...own, ...headerParameters, ...own })
      .sign(privateKey);

    return jws;
  } catch (error) {
    throw new Error(
      `Failed to generate JWS: ${error instanceof Error ? error.message : 'Unknown error'}`
    );
  }
}
