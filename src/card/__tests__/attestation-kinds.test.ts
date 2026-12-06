/**
 * SPEC-ENTITY-CARD §4.1.2: an attestation's `type` is the type its credential states for itself.
 * This version defines two kinds, `KYCCredential` and `KYBCredential`. An attestation of a kind a
 * Verifier does not recognise is neither counted nor held against the Card, so a kind a later
 * version or a profile adds does not get a Card that carries it refused whole by a Verifier that
 * predates it; and since an attestation of a kind not required does not refuse the Card, one of a
 * known kind that is not required is reported untrusted, since the relying party names no issuer for
 * it, and leaves `ok` as it is.
 */
import { readFileSync } from 'node:fs';
import Ajv2020, { type AnySchema } from 'ajv/dist/2020.js';
import { describe, expect, it } from 'vitest';
import {
  EntityCardSchema,
  KNOWN_ATTESTATION_TYPES,
  isKnownAttestationType,
  verifyCard,
  type Attestation,
  type EntityCard,
} from '../index.js';
import { issuedKyb } from './attestation-helpers.js';

const PUBLISHED = JSON.parse(
  readFileSync(new URL('../../../schemas/kya-os-card.schema.json', import.meta.url), 'utf8'),
) as AnySchema;
const conforms = new Ajv2020({ allErrors: true, strict: false, validateFormats: false }).compile(PUBLISHED);

const BASE: EntityCard = { id: 'did:web:example.com:agents:planner', entityType: 'agent', name: 'Planner' };
const ISSUED = issuedKyb(BASE.id);
const KYB: Attestation = { type: 'KYBCredential', vc: ISSUED.vc };
const REQUIRE_KYB = [{ type: 'KYBCredential', subject: 'entity', issuers: [ISSUED.issuer.did] }] as const;
const NEW_KIND: Attestation = {
  type: 'AgentDeploymentCredential',
  vc: { type: ['VerifiableCredential', 'AgentDeploymentCredential'] },
};

describe('attestation kinds (SPEC-ENTITY-CARD §4.1.2)', () => {
  it('defines the two kinds of this version, each named by its credential type', () => {
    expect(KNOWN_ATTESTATION_TYPES).toEqual(['KYCCredential', 'KYBCredential']);
    expect(isKnownAttestationType('KYBCredential')).toBe(true);
    expect(isKnownAttestationType('AgentDeploymentCredential')).toBe(false);
  });

  it('no longer defines the labels of identity/card/v1.2.0', () => {
    expect(isKnownAttestationType('IdentityVerification')).toBe(false);
    expect(isKnownAttestationType('CapabilityAttestation')).toBe(false);
  });

  it('admits a Card carrying a kind this version does not define, in the zod and the published schema', () => {
    const card = { ...BASE, attestations: [KYB, NEW_KIND] };
    expect(EntityCardSchema.safeParse(card).success).toBe(true);
    expect(conforms(card), JSON.stringify(conforms.errors)).toBe(true);
  });

  it('still refuses an attestation with an empty type, or with a member it does not define', () => {
    for (const attestation of [{ ...NEW_KIND, type: '' }, { ...NEW_KIND, extra: 1 }]) {
      const card = { ...BASE, attestations: [attestation] };
      expect(EntityCardSchema.safeParse(card).success).toBe(false);
      expect(conforms(card)).toBe(false);
    }
  });

  it('does not refuse a Card for an unrecognised kind, and reports it unrecognised with nothing else', async () => {
    const res = await verifyCard({ ...BASE, attestations: [NEW_KIND] }, {});
    expect(res.ok).toBe(true);
    expect(res.attestations).toEqual([{ type: 'AgentDeploymentCredential', verified: false, recognized: false }]);
  });

  it('reads an attestation of a v1.2.0 label as a kind it does not recognise', async () => {
    const legacy: Attestation = { type: 'IdentityVerification', vc: KYB.vc };
    const res = await verifyCard({ ...BASE, attestations: [legacy] }, { attestationVerifier: async () => true });
    expect(res.ok).toBe(true);
    expect(res.attestations).toEqual([{ type: 'IdentityVerification', verified: false, recognized: false }]);
  });

  it('never hands an unrecognised kind to the attestation verifier', async () => {
    const seen: string[] = [];
    const res = await verifyCard(
      { ...BASE, attestations: [NEW_KIND, KYB] },
      {
        attestationVerifier: async (attestation) => {
          seen.push(attestation.type);
          return true;
        },
        requireAttestations: REQUIRE_KYB,
      },
    );
    expect(seen).toEqual(['KYBCredential']);
    expect(res.ok).toBe(true);
    expect(res.attestations.map((a) => [a.type, a.verified, a.recognized])).toEqual([
      ['AgentDeploymentCredential', false, false],
      ['KYBCredential', true, undefined],
    ]);
  });

  it('leaves the Card ok with a recognised kind not required, reporting it untrusted without asking the verifier', async () => {
    let asked = false;
    const attestationVerifier = async () => {
      asked = true;
      return true;
    };
    const res = await verifyCard({ ...BASE, attestations: [NEW_KIND, KYB] }, { attestationVerifier });
    expect(res.ok).toBe(true);
    expect(res).not.toHaveProperty('code');
    expect(res.attestations[1]).toMatchObject({
      type: 'KYBCredential',
      verified: false,
      reason: 'the relying party requires no KYBCredential, so trusts no issuer of one',
      code: 'untrusted_issuer',
      transient: false,
    });
    expect(asked).toBe(false);
  });

  it('leaves the level as it would be without any attestation', async () => {
    const card: EntityCard = { ...BASE, capabilities: [{ name: 'plan', attestations: [{ vc: 'cap-jwt' }] }] };
    const deps = { capabilityVerifier: async () => ({ verified: ['plan'], unverified: [], fresh: true }) };
    const without = await verifyCard(card, deps);
    for (const answer of [true, false]) {
      const withKinds = await verifyCard(
        { ...card, attestations: [NEW_KIND, KYB] },
        { ...deps, attestationVerifier: async () => answer, requireAttestations: REQUIRE_KYB },
      );
      expect(withKinds.attestations[1]?.verified).toBe(answer);
      expect(withKinds.conformanceLevel).toBe(without.conformanceLevel);
      expect(withKinds.verifiedCapabilities).toEqual(without.verifiedCapabilities);
    }
  });
});
