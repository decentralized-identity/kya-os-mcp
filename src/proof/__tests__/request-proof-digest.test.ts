/**
 * The digest of a request proof (SPEC.md §7.8), and a response proof that names it.
 *
 * Two calls with the same tool and arguments have one `requestHash`. A request proof tells them
 * apart: its nonce and time are its own, under its signature. So a response proof that signs the
 * digest of the request proof it answers is the response proof for one call, and a caller that
 * holds it to the request proof it sent refuses the response proof for another.
 *
 * The digest is checked here against one computed from its definition, with node:crypto, and not
 * through the library's own helpers.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import { NoSignedFormError } from '../../delegation/signed-form.js';
import { buildCardProof } from '../../card/proof/build.js';
import { canonicalPayloadBytes } from '../../card/proof/canonical.js';
import { KYA_OS_CARD_PROOF_META_KEY, type CardProofMeta } from '../../card/proof/types.js';
import { keypair, AUD, NONCE, REQ, clock } from '../../card/__tests__/proof-helpers.js';
import { canonicalizeJson } from '../../utils/canonical-json.js';
import { base64url } from '../../__tests__/utils/encodings.js';
import { nodeCrypto, nodeHash as hash } from '../../__tests__/utils/node-crypto-provider.js';
import { generateDidKeyFromBase64, didKeyFragment } from '../../utils/did-helpers.js';
import type { DetachedProof } from '../../types/protocol.js';
import { PROOF_VERIFICATION_ERROR_CODES } from '../errors.js';
import { buildProofJwsPayload, signedProofMeta } from '../payload.js';
import {
  REQUEST_PROOF_DIGEST_DOMAIN,
  requestProofDigest,
  requestProofSignedForm,
} from '../request-proof-digest.js';
import { ProofGenerator } from '../generator.js';
import { validateDetachedProof } from '../../types/protocol.js';
import { REQUEST, RESPONSE, jwkFor, makeIdentity, makeVerifier, payloadOf, signed } from './helpers/chain-bound-proofs.js';

/** `SHA-256(UTF8(domain) || 0x00 || JCS(form))`, as `sha256:<hex>`, from the definition. */
function expectedDigest(form: { signingInput: string; signature: string }): string {
  const sha = createHash('sha256');
  sha.update(Buffer.from(`${REQUEST_PROOF_DIGEST_DOMAIN}\0`, 'utf8'));
  sha.update(Buffer.from(canonicalizeJson(form), 'utf8'));
  return `sha256:${sha.digest('hex')}`;
}

/** A holder with a did:key identity. */
async function holder() {
  const keys = await nodeCrypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  return { did, kid: `${did}#${didKeyFragment(did)}`, ...keys };
}

/** A session request proof for one call of `records.read`. */
async function sessionProof(): Promise<DetachedProof> {
  return generateRequestProof({
    identity: await holder(),
    crypto: nodeCrypto,
    toolName: 'records.read',
    args: { recordId: 'r-1' },
    audience: 'did:web:vault.example',
    sessionId: 'sess_response_proof',
  });
}

/** An Entity Card request proof for REQ. */
async function cardProof(): Promise<CardProofMeta> {
  const { signer } = await keypair();
  const built = await buildCardProof(REQ, signer, { audience: AUD, nonce: NONCE, now: clock });
  return built[KYA_OS_CARD_PROOF_META_KEY];
}

const segmentsOf = (jws: string) => jws.split('.') as [string, string, string];

/** `signature` rewritten with its last character's spare bits set: other text, the same bytes. */
function withSpareBits(signature: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  // 64 bytes are 86 characters: the last carries 2 bits of the signature and 4 spare bits.
  expect(signature).toHaveLength(86);
  const last = alphabet.indexOf(signature.at(-1)!);
  return signature.slice(0, -1) + alphabet[last | 0b1111];
}

describe('the signed form of a session request proof', () => {
  it('is the signing input as signed and the signature, and its digest is the domain digest of its JCS', async () => {
    const proof = await sessionProof();
    const [header, payload, signature] = segmentsOf(proof.jws);

    const form = requestProofSignedForm(proof);

    expect(form).toEqual({ signingInput: `${header}.${payload}`, signature });
    // The payload segment is the one a verifier rebuilds from `meta` (SPEC.md §7.4).
    expect(payload).toBe(base64url(canonicalizeJson(buildProofJwsPayload(signedProofMeta(proof.meta)))));
    expect(await requestProofDigest(proof, hash)).toBe(expectedDigest(form));
  });

  it('is one form whether the JWS carries its payload or is sent detached', async () => {
    const proof = await sessionProof();
    const [header, , signature] = segmentsOf(proof.jws);
    const detached = { ...proof, jws: `${header}..${signature}` };

    expect(requestProofSignedForm(detached)).toEqual(requestProofSignedForm(proof));
    expect(await requestProofDigest(detached, hash)).toBe(await requestProofDigest(proof, hash));
  });

  it('is one form for every string that reads to the same signature', async () => {
    const proof = await sessionProof();
    const [header, payload, signature] = segmentsOf(proof.jws);
    const spare = withSpareBits(signature);
    expect(spare).not.toBe(signature);

    const rewritten = { ...proof, jws: `${header}.${payload}.${spare}` };

    expect(requestProofSignedForm(rewritten).signature).toBe(signature);
    expect(await requestProofDigest(rewritten, hash)).toBe(await requestProofDigest(proof, hash));
  });

  it('differs between two request proofs for the same call', async () => {
    const [first, second] = [await sessionProof(), await sessionProof()];
    expect(await requestProofDigest(first, hash)).not.toBe(await requestProofDigest(second, hash));
  });

  it('follows the claims, not the payload the JWS carries', async () => {
    const proof = await sessionProof();
    const altered = { ...proof, meta: { ...proof.meta, nonce: 'another-nonce' } };
    expect(await requestProofDigest(altered, hash)).not.toBe(await requestProofDigest(proof, hash));
  });

  it.each([
    ['a padded signature', (s: string) => `${s}==`],
    ['a signature with white space', (s: string) => `${s.slice(0, 40)} ${s.slice(40)}`],
    ['a signature of the base64 alphabet', (s: string) => s.replace(/-/g, '+').replace(/_/g, '/').replace(/^./, '+')],
    ['an empty signature', () => ''],
    // 86 characters and 3 more: a last group of one character, which reads to no byte.
    ['a last group of one character', (s: string) => `${s}AAA`],
  ])('does not exist for %s', async (_, rewrite) => {
    const proof = await sessionProof();
    const [header, payload, signature] = segmentsOf(proof.jws);
    const broken = { ...proof, jws: `${header}.${payload}.${rewrite(signature)}` };

    expect(() => requestProofSignedForm(broken)).toThrow(NoSignedFormError);
    await expect(requestProofDigest(broken, hash)).rejects.toThrow(NoSignedFormError);
  });

  it.each([
    ['no object', 'a string'],
    ['null', null],
    ['an empty header', { jws: '.e30.c2ln' }],
    ['two segments', { jws: 'eyJhbGciOiJFZERTQSJ9.c2ln' }],
    ['no meta of its form', { jws: 'eyJhbGciOiJFZERTQSJ9.e30.c2ln', meta: { did: 'did:web:x' } }],
  ])('does not exist for %s', async (_, value) => {
    expect(() => requestProofSignedForm(value)).toThrow(NoSignedFormError);
  });

  it('does not exist for a proof with an empty header segment', async () => {
    const proof = await sessionProof();
    const [, payload, signature] = segmentsOf(proof.jws);
    expect(() => requestProofSignedForm({ ...proof, jws: `.${payload}.${signature}` })).toThrow(NoSignedFormError);
  });
});

describe('the signed form of an Entity Card request proof', () => {
  it('is the detached signing input over the covered claims, and the signature', async () => {
    const proof = await cardProof();
    const [header, payload, signature] = segmentsOf(proof.jws);
    expect(payload).toBe('');

    const form = requestProofSignedForm(proof);

    expect(form).toEqual({ signingInput: `${header}.${base64url(canonicalPayloadBytes(proof))}`, signature });
    expect(await requestProofDigest(proof, hash)).toBe(expectedDigest(form));
  });

  it('does not exist for a Card proof whose JWS carries a payload', async () => {
    const proof = await cardProof();
    const [header, , signature] = segmentsOf(proof.jws);
    const attached = { ...proof, jws: `${header}.${base64url(canonicalPayloadBytes(proof))}.${signature}` };
    expect(() => requestProofSignedForm(attached)).toThrow(NoSignedFormError);
  });

  it('is one form for every string that reads to the same signature', async () => {
    const proof = await cardProof();
    const [header, , signature] = segmentsOf(proof.jws);
    const rewritten = { ...proof, jws: `${header}..${withSpareBits(signature)}` };
    expect(await requestProofDigest(rewritten, hash)).toBe(await requestProofDigest(proof, hash));
  });

  it('differs from the digest of another Card proof for the same request', async () => {
    const first = await cardProof();
    const { signer } = await keypair();
    const second = (await buildCardProof(REQ, signer, { audience: AUD, nonce: `${NONCE}-2`, now: clock }))[KYA_OS_CARD_PROOF_META_KEY];
    expect(await requestProofDigest(first, hash)).not.toBe(await requestProofDigest(second, hash));
  });

  it('does not exist for claims that are not of the Card form', async () => {
    const proof = await cardProof();
    const { audience: _left, ...short } = proof;
    expect(() => requestProofSignedForm(short)).toThrow(NoSignedFormError);
  });
});

describe('a response proof held to the request proof it answers', () => {
  it('verifies against the request proof it names', async () => {
    const sent = await sessionProof();
    const { proof, jwk } = await signed({ requestProofDigest: await requestProofDigest(sent, hash) });

    const result = await makeVerifier().verifyProof(proof, jwk, { request: REQUEST, response: RESPONSE, requestProof: sent });

    expect(result.valid).toBe(true);
    expect(result.meta?.requestProofDigest).toBe(await requestProofDigest(sent, hash));
  });

  it('is refused against another request proof for the same call', async () => {
    const [sent, other] = [await sessionProof(), await sessionProof()];
    const { proof, jwk } = await signed({ requestProofDigest: await requestProofDigest(sent, hash) });

    const result = await makeVerifier().verifyProof(proof, jwk, { request: REQUEST, response: RESPONSE, requestProof: other });

    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
    expect(result.details).toEqual({ binding: 'request-proof' });
  });

  it('is refused when it names no request proof and one is supplied', async () => {
    const { proof, jwk } = await signed();

    const result = await makeVerifier().verifyProof(proof, jwk, {
      request: REQUEST, response: RESPONSE, requestProof: await sessionProof(),
    });

    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
    expect(result.details).toEqual({ binding: 'request-proof-unbound' });
  });

  it('is refused against a request proof with no signed form, which no proof names', async () => {
    const sent = await sessionProof();
    const { proof, jwk } = await signed({ requestProofDigest: await requestProofDigest(sent, hash) });
    const [header, payload, signature] = segmentsOf(sent.jws);

    const result = await makeVerifier().verifyProof(proof, jwk, {
      request: REQUEST, response: RESPONSE, requestProof: { ...sent, jws: `${header}.${payload}.${signature}==` },
    });

    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.REQUEST_PROOF_BINDING_MISMATCH);
    expect(result.details).toEqual({ binding: 'request-proof' });
  });

  it('is checked for the request before the request proof', async () => {
    const sent = await sessionProof();
    const { proof, jwk } = await signed({ requestProofDigest: await requestProofDigest(sent, hash) });

    const result = await makeVerifier().verifyProof(proof, jwk, {
      request: { ...REQUEST, params: { recordId: 'r-2' } }, response: RESPONSE, requestProof: await sessionProof(),
    });

    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.CONTENT_BINDING_MISMATCH);
  });

  it('compares nothing when no request proof, or null, is supplied', async () => {
    const { proof, jwk } = await signed({ requestProofDigest: await requestProofDigest(await sessionProof(), hash) });
    expect((await makeVerifier().verifyProof(proof, jwk, { request: REQUEST, response: RESPONSE })).valid).toBe(true);
    expect((await makeVerifier().verifyProof(proof, jwk, { request: REQUEST, response: RESPONSE, requestProof: null })).valid).toBe(true);
  });

  it('cannot have the claim swapped after signing', async () => {
    const [sent, other] = [await sessionProof(), await sessionProof()];
    const { proof, jwk } = await signed({ requestProofDigest: await requestProofDigest(sent, hash) });
    const swapped = { ...proof, meta: { ...proof.meta, requestProofDigest: await requestProofDigest(other, hash) } };

    const result = await makeVerifier().verifyProof(swapped, jwk, { request: REQUEST, response: RESPONSE, requestProof: other });

    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.INVALID_JWS_SIGNATURE);
  });
});

describe('a response proof with no session', () => {
  /** A proof over REQUEST and RESPONSE for the audience alone, with `options`. */
  async function sessionless(options: Parameters<ProofGenerator['generateProof']>[3]) {
    const identity = await makeIdentity();
    const proof = await new ProofGenerator(identity, nodeCrypto).generateProof(
      REQUEST, RESPONSE, { audience: identity.did }, options,
    );
    return { proof, jwk: jwkFor(identity) };
  }

  it('names the request proof it answers instead, and verifies against it', async () => {
    const sent = await cardProof();
    const { proof, jwk } = await sessionless({ requestProofDigest: await requestProofDigest(sent, hash) });

    expect(proof.meta).not.toHaveProperty('sessionId');
    expect(payloadOf(proof)).not.toHaveProperty('sessionId');
    expect(validateDetachedProof(proof).success).toBe(true);
    const result = await makeVerifier().verifyProof(proof, jwk, { request: REQUEST, response: RESPONSE, requestProof: sent });
    expect(result).toMatchObject({ valid: true });
  });

  it('is not made when it would name neither a session nor a request proof', async () => {
    await expect(sessionless({})).rejects.toThrow(
      new TypeError('A response proof names its session, or the request proof it answers (requestProofDigest)'),
    );
  });

  it('is not of its form once the request proof it names is stripped', async () => {
    const { proof, jwk } = await sessionless({ requestProofDigest: await requestProofDigest(await cardProof(), hash) });
    const { requestProofDigest: _stripped, ...meta } = proof.meta;

    expect(validateDetachedProof({ ...proof, meta }).success).toBe(false);
    const result = await makeVerifier().verifyProof({ ...proof, meta }, jwk);
    expect(result.valid).toBe(false);
    expect(result.errorCode).toBe(PROOF_VERIFICATION_ERROR_CODES.INVALID_PROOF_STRUCTURE);
  });
});
