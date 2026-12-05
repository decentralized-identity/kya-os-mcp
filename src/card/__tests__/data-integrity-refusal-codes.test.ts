/**
 * `checkEddsaJcs2022Proof` codes a proof that does not verify as the delegation verifier codes the
 * same step: `invalid_proof` for a proof of another kind or a signature that does not verify,
 * `key_not_authorized` for a key the issuer does not list for the proof's purpose or a proof made
 * for another purpose, and `did_invalid` for a listed key that is not a usable Ed25519 key.
 * `verifyEddsaJcs2022` answers the same check as a boolean.
 */
import { describe, expect, it } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import type { DIDResolver } from '../../delegation/vc-verifier.types.js';
import { checkEddsaJcs2022Proof, verifyEddsaJcs2022 } from '../data-integrity.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { describeValue } from '../../utils/describe-value.js';
import { unsignedCredential } from './attestation-helpers.js';
import { identity, signEddsaJcs2022 } from './signed-chain-helpers.js';

const didKey = createDidKeyResolver();
const issuer = identity();
const SIGNED = signEddsaJcs2022(unsignedCredential(issuer, { type: 'KYBCredential', subject: 'did:web:example.com' }), issuer);

/** A did:key resolver whose documents list each key with the public JWK `x` given in place of its own. */
const listingKey = (x: unknown): DIDResolver => ({
  resolve: async (did) => {
    const document = await didKey.resolve(did);
    if (!document) return document;
    const methods = (document.verificationMethod ?? []).map(({ publicKeyMultibase: _multibase, ...method }) => ({
      ...method,
      publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x },
    }));
    return { ...document, verificationMethod: methods };
  },
});

const check = (document: Record<string, unknown>, didResolver: DIDResolver = didKey) =>
  checkEddsaJcs2022Proof(document, didResolver, 'assertionMethod');

const withProof = (members: Record<string, unknown>) => ({ ...SIGNED, proof: { ...SIGNED.proof, ...members } });

describe('checkEddsaJcs2022Proof', () => {
  it('passes a proof its issuer made for assertionMethod', async () => {
    expect(await check(SIGNED)).toEqual({ valid: true });
    expect(await verifyEddsaJcs2022(SIGNED, didKey, 'assertionMethod')).toBe(true);
  });

  it.each<[string, Record<string, unknown>, string]>([
    ['made for another purpose', { proofPurpose: 'authentication' }, 'Proof purpose "authentication" is not assertionMethod'],
    ['stating no purpose', { proofPurpose: undefined }, 'Proof purpose is absent, not assertionMethod'],
    ['naming its key by no string', { verificationMethod: 7 }, 'Proof verificationMethod of type number is not a DID URL'],
    ['naming a key of another DID', { verificationMethod: identity().method }, 'is not a key of the issuer'],
  ])('refuses a proof %s as key_not_authorized', async (_name, members, words) => {
    expect(await check(withProof(members))).toEqual({ valid: false, reason: expect.stringContaining(words) as string, ...codedAs('key_not_authorized') });
  });

  it('refuses a key the issuer lists only for another purpose as key_not_authorized', async () => {
    const authenticationOnly: DIDResolver = { resolve: async (did) => ({ ...(await didKey.resolve(did))!, assertionMethod: [] }) };
    expect(await check(SIGNED, authenticationOnly)).toMatchObject({
      reason: `Verification method ${describeValue(issuer.method)} not found under assertionMethod of ${describeValue(issuer.did)}`,
      ...codedAs('key_not_authorized'),
    });
  });

  it.each<[string, unknown]>([
    ['a small-order point', Buffer.from([1, ...new Array<number>(31).fill(0)]).toString('base64url')],
    ['too short', 'AQ'],
    ['not base64url', '!!!'],
  ])('refuses a listed key that is %s as did_invalid', async (_name, x) => {
    expect(await check(SIGNED, listingKey(x))).toEqual({
      valid: false,
      reason: `Verification method ${describeValue(issuer.method)} has no usable Ed25519 public key`,
      ...codedAs('did_invalid'),
    });
  });

  it.each<[string, unknown]>([
    ['another cryptosuite', { ...SIGNED.proof, cryptosuite: 'ecdsa-rdfc-2019' }],
    ['a proof set', [SIGNED.proof]],
    ['a proofValue that is not base58btc multibase', { ...SIGNED.proof, proofValue: 'not-multibase' }],
    ['a proofValue that is not a 64-byte signature', { ...SIGNED.proof, proofValue: 'z1111' }],
    ['a proofValue with characters base58 has not', { ...SIGNED.proof, proofValue: 'z0OIl' }],
  ])('refuses %s as invalid_proof', async (_name, proof) => {
    expect(await check({ ...SIGNED, proof })).toMatchObject(codedAs('invalid_proof'));
    expect(await verifyEddsaJcs2022({ ...SIGNED, proof }, didKey, 'assertionMethod')).toBe(false);
  });

  it('refuses a document changed after it was signed as invalid_proof', async () => {
    expect(await check({ ...SIGNED, validUntil: '2099-01-01T00:00:00Z' })).toEqual({
      valid: false,
      reason: "The proof's signature does not verify",
      ...codedAs('invalid_proof'),
    });
  });
});
