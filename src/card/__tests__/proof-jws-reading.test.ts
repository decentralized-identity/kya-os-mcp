/**
 * `verifyCardProof` reads each segment of a proof's JWS as RFC 7515 §2 writes base64url
 * (SPEC-ENTITY-CARD.md §8.4, SPEC.md §7.4 step 1): of that alphabet alone, with no white space and no `=`.
 *
 * jose, which checks the signature, passes over white space and takes `=` after a segment, so a proof read
 * by jose alone would be accepted here in forms that another verifier refuses.
 */
import { generateKeyPair, exportJWK } from 'jose';
import { describe, expect, it } from 'vitest';
import { verifyCardProof, type CardProofMeta } from '../index.js';
import type { ProofPublicJwk } from '../schema.js';
import { canonicalPayloadBytes, computeRequestHash } from '../proof/canonical.js';
import { AUD, DID, KID, NONCE, REQ, T0, deps } from './proof-helpers.js';

const base64url = (bytes: Uint8Array | string): string => Buffer.from(bytes).toString('base64url');

/** `segment` with the `=` its last group of four lacks. */
const padded = (segment: string): string => segment.padEnd(Math.ceil(segment.length / 4) * 4, '=');

/** The protected header every proof here carries. Its last member puts a `_` in the segment, so the two alphabets differ on it. */
const HEADER = base64url(JSON.stringify({ alg: 'EdDSA', kid: KID, note: '???' }));

/** A valid proof whose signature covers the header segment `header` exactly as it is written. */
async function proofUnder(header: string): Promise<{ proof: CardProofMeta; publicJwk: ProofPublicJwk }> {
  const { publicKey, privateKey } = await generateKeyPair('EdDSA', { extractable: true });
  const { x } = await exportJWK(publicKey);
  const unsigned: CardProofMeta = {
    prf: 'org.kya-os/proof.v1',
    alg: 'EdDSA',
    did: DID,
    kid: KID,
    audience: AUD,
    nonce: NONCE,
    created: T0 / 1000,
    expires: T0 / 1000 + 60,
    requestHash: await computeRequestHash(REQ),
    jws: '',
  };
  const signingInput = new TextEncoder().encode(`${header}.${base64url(canonicalPayloadBytes(unsigned))}`);
  const signature = new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, signingInput));
  return {
    proof: { ...unsigned, jws: `${header}..${base64url(signature)}` },
    publicJwk: { kty: 'OKP', crv: 'Ed25519', x: x ?? '', kid: KID },
  };
}

/** Ways to write a segment that are not RFC 7515 §2's, each of which some base64url decoder in use reads. */
const REWRITTEN: [string, (segment: string) => string][] = [
  ['a space inside it', (segment) => `${segment.slice(0, 8)} ${segment.slice(8)}`],
  ['a line break inside it', (segment) => `${segment.slice(0, 8)}\n${segment.slice(8)}`],
  ['a tab before it', (segment) => `\t${segment}`],
  ['a line break after it', (segment) => `${segment}\n`],
  ['padding', padded],
];

describe('verifyCardProof reads a JWS segment as RFC 7515 §2 writes it', () => {
  it('accepts a proof whose segments are so written', async () => {
    const { proof, publicJwk } = await proofUnder(HEADER);

    expect(await verifyCardProof(proof, REQ, deps(publicJwk))).toMatchObject({ ok: true, did: DID });
  });

  it.each(REWRITTEN)('refuses a signature segment with %s', async (_name, rewrite) => {
    const { proof, publicJwk } = await proofUnder(HEADER);
    const [header, , signature] = proof.jws.split('.') as [string, string, string];
    const jws = `${header}..${rewrite(signature)}`;
    expect(jws).not.toBe(proof.jws);

    expect(await verifyCardProof({ ...proof, jws }, REQ, deps(publicJwk))).toEqual({ ok: false, reasons: ['invalid_signature'] });
  });

  it.each([
    ...REWRITTEN,
    ['the base64 alphabet', (segment: string) => segment.replace(/-/g, '+').replace(/_/g, '/')] as const,
  ])('refuses a header segment with %s, though the signature covers it so written', async (_name, rewrite) => {
    const header = rewrite(HEADER);
    expect(header).not.toBe(HEADER);
    const { proof, publicJwk } = await proofUnder(header);

    expect(await verifyCardProof(proof, REQ, deps(publicJwk))).toEqual({ ok: false, reasons: ['invalid_signature'] });
  });
});
