/**
 * The published proof schema admits a response proof that names the request proof it answers
 * (SPEC.md §7.2, §7.8): `requestProofDigest` in the `sha256:<hex>` form, and with it a proof that
 * names no session. A proof that names neither is not of the schema.
 */
import { readFileSync } from 'node:fs';
import { Ajv2020, type AnySchema } from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import { nodeCrypto } from '../../__tests__/utils/node-crypto-provider.js';
import { ProofGenerator } from '../generator.js';
import { REQUEST, RESPONSE, makeIdentity, signed } from './helpers/chain-bound-proofs.js';

const DIGEST = `sha256:${'ab'.repeat(32)}`;

describe('the published proof schema', () => {
  const schema = JSON.parse(
    readFileSync(new URL('../../../schemas/detached-proof.json', import.meta.url), 'utf8'),
  ) as AnySchema;
  const conforms = new Ajv2020({ strict: false }).compile(schema);

  it('admits a proof that names its session, its request proof, or both', async () => {
    const { proof } = await signed();
    const identity = await makeIdentity();
    const sessionless = await new ProofGenerator(identity, nodeCrypto).generateProof(
      REQUEST, RESPONSE, { audience: identity.did }, { requestProofDigest: DIGEST },
    );

    for (const admitted of [proof, { ...proof, meta: { ...proof.meta, requestProofDigest: DIGEST } }, sessionless]) {
      expect(conforms(admitted), JSON.stringify(conforms.errors)).toBe(true);
    }
  });

  it('rejects a proof that names neither, and a request proof digest that is not a sha256 digest', async () => {
    const { proof } = await signed();
    const { sessionId: _left, ...meta } = proof.meta;

    expect(conforms({ ...proof, meta })).toBe(false);
    for (const written of ['urn:uuid:call', DIGEST.toUpperCase(), DIGEST.slice(0, -1), `sha512:${DIGEST.slice(7)}`]) {
      expect(conforms({ ...proof, meta: { ...meta, requestProofDigest: written } })).toBe(false);
    }
  });
});
