/**
 * SPEC-ENTITY-CARD §4.1.2: `verifyCard` asks its `attestationVerifier` only about an attestation a
 * requirement of `requireAttestations` names. A verifier given with no requirement is therefore
 * never asked, which a host that expects it to check every attestation is told once per process:
 * the first time such a call leaves an attestation of a kind this version defines unchecked. A
 * call with a requirement, a call with no verifier, and a Card that carries no attestation of a
 * known kind warn of nothing. Every case goes through `@kya-os/mcp/card` as an adopter calls it.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { verifyCard, type Attestation, type AttestationVerifier, type EntityCard } from '../index.js';
import { identity } from './signed-chain-helpers.js';
import { issuedKyb } from './attestation-helpers.js';

const BASE: EntityCard = { id: 'did:web:example.com:agents:planner', entityType: 'agent', name: 'Planner' };
const ISSUED = issuedKyb(BASE.id);
const KYB: Attestation = { type: 'KYBCredential', vc: ISSUED.vc };
const NEW_KIND: Attestation = { type: 'AgentDeploymentCredential', vc: { type: ['VerifiableCredential', 'AgentDeploymentCredential'] } };
const WITH_KYB: EntityCard = { ...BASE, attestations: [KYB] };

/** The key every copy of the package records the warning under, written out rather than imported. */
const WARNED = Symbol.for('@kya-os/mcp/unasked-attestation-verifier-warned');
const SECTION = 'Attestations are checked against their own credential, and refuse the Card only where required';

describe('an attestationVerifier given with no requirement (SPEC-ENTITY-CARD §4.1.2)', () => {
  const registry = globalThis as { [WARNED]?: true };
  let previous: true | undefined;
  let asked: number;
  const attestationVerifier: AttestationVerifier = async () => {
    asked += 1;
    return { verified: true };
  };

  beforeEach(() => {
    previous = registry[WARNED];
    delete registry[WARNED];
    asked = 0;
  });

  afterEach(() => {
    if (previous === undefined) delete registry[WARNED];
    else registry[WARNED] = previous;
    vi.restoreAllMocks();
  });

  it('warns once per process, naming the option to set and the section of UPGRADING.md', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    const first = await verifyCard(WITH_KYB, { attestationVerifier });
    expect(first.ok).toBe(true);
    expect(first.attestations).toEqual([{ type: 'KYBCredential', verified: false, checked: false }]);
    expect(asked).toBe(0);
    expect(warn).toHaveBeenCalledTimes(1);
    const [words] = warn.mock.calls[0] as [string];
    expect(words.startsWith('[kya-os] verifyCard was given an attestationVerifier and no requireAttestations')).toBe(true);
    expect(words).toContain('Set VerifyCardDeps.requireAttestations');
    expect(words).toContain(`UPGRADING.md, "${SECTION}"`);

    await verifyCard(WITH_KYB, { attestationVerifier });
    await verifyCard({ ...BASE, id: 'did:web:example.com:agents:other', attestations: [KYB] }, { attestationVerifier: async () => ({ verified: false }) });
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('warns for a requirement list with nothing in it, as for none', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    const res = await verifyCard({ ...BASE, attestations: [NEW_KIND, KYB] }, { attestationVerifier, requireAttestations: [] });
    expect(res.attestations[1]).toEqual({ type: 'KYBCredential', verified: false, checked: false });
    expect(asked).toBe(0);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('does not warn where a requirement is set, whether or not it names the kind the Card carries', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    const named = await verifyCard(WITH_KYB, {
      attestationVerifier,
      requireAttestations: [{ type: 'KYBCredential', subject: 'entity', issuers: [ISSUED.issuer.did] }],
    });
    expect(named.attestations[0]).toMatchObject({ type: 'KYBCredential', verified: true });
    expect(asked).toBe(1);
    // The Card's KYB credential is left unchecked here too, by a relying party that has said what it requires.
    const other = await verifyCard(WITH_KYB, {
      attestationVerifier,
      requireAttestations: [{ type: 'KYCCredential', subject: 'entity', issuers: [identity().did], required: false }],
    });
    expect(other.ok).toBe(true);
    expect(other.attestations).toEqual([{ type: 'KYBCredential', verified: false, checked: false }]);
    expect(asked).toBe(1);
    expect(warn).not.toHaveBeenCalled();
  });

  it('does not warn where no verifier is given', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    const res = await verifyCard(WITH_KYB, {});
    expect(res.attestations).toEqual([{ type: 'KYBCredential', verified: false, checked: false }]);
    await verifyCard(WITH_KYB, { requireAttestations: [] });
    expect(warn).not.toHaveBeenCalled();
  });

  it('does not warn for a Card that carries no attestation of a kind this version defines', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => {});
    await verifyCard(BASE, { attestationVerifier });
    await verifyCard({ ...BASE, attestations: [] }, { attestationVerifier });
    const unknown = await verifyCard({ ...BASE, attestations: [NEW_KIND] }, { attestationVerifier });
    expect(unknown.attestations).toEqual([{ type: 'AgentDeploymentCredential', verified: false, recognized: false, checked: false }]);
    expect(warn).not.toHaveBeenCalled();
    // The warning is still to come: the first Card that carries one of a known kind gives it.
    await verifyCard(WITH_KYB, { attestationVerifier });
    expect(warn).toHaveBeenCalledTimes(1);
  });
});
