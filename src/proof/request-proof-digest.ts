/**
 * The digest of a request proof (SPEC.md §7.8), which a response proof signs as
 * `requestProofDigest` to name the call it answers.
 *
 * Two calls with the same tool and arguments have one `requestHash`, since the
 * hash covers `{ method, params }` and nothing that tells two sendings apart.
 * A request proof does tell them apart: its nonce and time are its own, and its
 * signature covers them. So a response proof that names the request proof it
 * answers is the response proof for one call, and not for every call like it.
 *
 * The digest is over the request proof's signed form: the JWS signing input
 * exactly as signed, and the signature's bytes. A request proof travels in two
 * forms, the session form (`_kyaos_proof`, `{ jws, meta }`, SPEC.md §7.4) and
 * the Entity Card form (`org.kya-os/request-proof`, SPEC-ENTITY-CARD.md §8).
 * In both, the payload is the one a verifier rebuilds from the claims, so a
 * proof whose JWS carries its payload and the same proof sent detached have one
 * digest, and the signature is read strictly as SPEC.md §7.4 reads a segment,
 * so the strings that read to one signature have one digest too.
 *
 * Pure: no transport, no framework, no key material.
 */

import type { Digest } from '../audit/types.js';
import { canonicalPayloadBytes } from '../card/proof/canonical.js';
import { CardProofMetaSchema, type CardProofMeta } from '../card/proof/types.js';
import { NoSignedFormError } from '../delegation/signed-form.js';
import { validateDetachedProof, type DetachedProof } from '../types/protocol.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { strictBase64urlBytes } from '../utils/base64-reading.js';
import { canonicalizeJson, canonicalizeJsonBytes } from '../utils/canonical-json.js';
import { domainDigest, type Sha256 } from '../utils/domain-digest.js';
import { isRecord } from '../utils/guards.js';
import { buildProofJwsPayload, signedProofMeta } from './payload.js';

/** Domain of a request proof digest: `SHA-256(UTF8(domain) || 0x00 || JCS(signed form))`. */
export const REQUEST_PROOF_DIGEST_DOMAIN = 'org.kya-os.request-proof.v1';

/**
 * A request proof in either form: the session form `{ jws, meta }`
 * (`_kyaos_proof`, or `params._meta['org.kya-os/holder-proof']`), or the
 * Entity Card form `org.kya-os/proof.v1` (`params._meta['org.kya-os/request-proof']`).
 */
export type RequestProof = DetachedProof | CardProofMeta;

/**
 * What a request proof's signature covers, and that signature (SPEC.md §7.8):
 * the JSON value a request proof digest is taken over.
 */
export interface RequestProofSignedForm {
  /** The JWS signing input as signed: the header segment as received, `.`, and the payload segment a verifier rebuilds. */
  signingInput: string;
  /** The signature's bytes, written as base64url without padding. */
  signature: string;
}

const encoder = new TextEncoder();

/**
 * The signed form of a request proof (SPEC.md §7.8).
 *
 * The JWS is read as SPEC.md §7.4 reads a proof's: three segments, each of the
 * base64url alphabet alone, with no white space and no `=`, the header and the
 * signature not empty. The payload segment of the signing input is the one a
 * verifier rebuilds from the proof's claims (§7.4 for the session form, the
 * covered claims of SPEC-ENTITY-CARD.md §8 for the Card form), written as
 * base64url without padding: whether the JWS carries it plays no part. A
 * Card proof's JWS is detached, so its payload segment is empty.
 *
 * @throws {NoSignedFormError} for a value that is neither form, whose claims
 *   are not of their form, or whose JWS does not read so.
 */
export function requestProofSignedForm(proof: unknown): RequestProofSignedForm {
  if (!isRecord(proof)) throw new NoSignedFormError('A request proof is an object');
  const form = isRecord(proof['meta']) ? sessionForm(proof) : cardForm(proof);
  const segments = form.jws.split('.');
  if (segments.length !== 3) throw new NoSignedFormError('A request proof JWS is three segments');
  const [header, carried, signature] = segments as [string, string, string];
  const bytes = segments.map(strictBase64urlBytes);
  if (bytes.some((read) => read === undefined)) {
    throw new NoSignedFormError('A request proof JWS segment is base64url as RFC 7515 §2 writes it (SPEC §7.4)');
  }
  if (header.length === 0) throw new NoSignedFormError('A request proof JWS has a protected header');
  if (form.detached && carried.length > 0) throw new NoSignedFormError('An Entity Card request proof JWS is detached');
  const signatureBytes = bytes[2]!;
  if (signature.length === 0 || signatureBytes.length === 0) {
    throw new NoSignedFormError('A request proof signature is base64url of at least one byte');
  }
  return {
    signingInput: `${header}.${base64urlEncodeFromBytes(form.payload)}`,
    signature: base64urlEncodeFromBytes(signatureBytes),
  };
}

/**
 * The digest of a request proof (SPEC.md §7.8): SHA-256, under the request
 * proof domain, over the RFC 8785 (JCS) form of its {@link requestProofSignedForm}.
 * A response proof signs it as `requestProofDigest`; a caller computes it over
 * the request proof it sent and holds the response proof to it.
 *
 * @throws {NoSignedFormError} for a value with no signed form, which no response proof names.
 */
export async function requestProofDigest(proof: unknown, hash: Sha256): Promise<Digest> {
  const form = requestProofSignedForm(proof);
  return domainDigest(REQUEST_PROOF_DIGEST_DOMAIN, canonicalizeJsonBytes(form), hash);
}

/** What a form contributes to the signed form: its JWS, and the payload a verifier rebuilds. */
interface FormParts {
  jws: string;
  payload: Uint8Array;
  detached: boolean;
}

/** The session form: `meta` as SPEC.md §7.2 has it, and the payload SPEC.md §7.4 rebuilds from it. */
function sessionForm(proof: Record<string, unknown>): FormParts {
  const valid = validateDetachedProof(proof);
  if (!valid.success || valid.data === undefined) {
    throw new NoSignedFormError(`A session request proof is of its form: ${valid.error?.message ?? 'it is not'}`);
  }
  const { jws, meta } = valid.data;
  return { jws, payload: encoder.encode(canonicalizeJson(buildProofJwsPayload(signedProofMeta(meta)))), detached: false };
}

/** The Entity Card form: `org.kya-os/proof.v1` claims, and the canonical bytes its detached JWS signs. */
function cardForm(proof: Record<string, unknown>): FormParts {
  const parsed = CardProofMetaSchema.safeParse(proof);
  if (!parsed.success) throw new NoSignedFormError('An Entity Card request proof is of its form (SPEC-ENTITY-CARD §8)');
  return { jws: parsed.data.jws, payload: canonicalPayloadBytes(parsed.data), detached: true };
}
