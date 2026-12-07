/**
 * The seams `verifyCard` asks are code the host supplies, and one written in JavaScript, or one with
 * a fault, can answer anything. Each verdict counts only as the literal its type promises: a
 * proof on an object whose `ok` is `true` and whose `did` is a
 * string, a capability on a name in an array of strings, a responsible party on `true` or an
 * object whose `verified` is `true`, and a capability or accountability check is fresh on `true`.
 * An attestation verifies only on an object whose `verified` is `true`: a boolean is no verdict, since
 * a verifier composed as `(await inner()) && other` answers `true` for `inner`'s refusal.
 * Any other answer leaves the claim unverified, and `verifyCard` does not throw for it; an
 * attestation a requirement needs then refuses the Card with its code.
 */

import { describe, expect, it } from 'vitest';
import { revokedProxy } from '../../__tests__/utils/verdict-answers.js';
import { createAttestationVerifier, verifyCard, type AttestationVerifier, type EntityCard, type VerifyCardDeps } from '../index.js';
import { issuedKyb } from './attestation-helpers.js';

const ISSUED = issuedKyb('did:web:acme.example');
const CARD: EntityCard = {
  id: 'did:web:example.com:agents:acme',
  entityType: 'agent',
  name: 'Acme',
  capabilities: ['handshake'],
  responsibleParty: 'did:web:acme.example',
  attestations: [{ type: 'KYBCredential', vc: ISSUED.vc }],
};

/** Seams that verify every claim of {@link CARD} at L3, so each test changes one answer alone. */
const ANSWERING: VerifyCardDeps = {
  capabilityVerifier: async () => ({ verified: ['handshake'], unverified: [], fresh: true }),
  accountabilityVerifier: async () => ({ verified: true, fresh: true }),
  attestationVerifier: async () => ({ verified: true }),
  requireAttestations: [{ type: 'KYBCredential', subject: 'responsibleParty', issuers: [ISSUED.issuer.did] }],
  proof: {},
  request: { method: 'tools/call', params: {} },
  proofVerifier: async () => ({ ok: true, did: CARD.id, level: 'L3', reasons: [] }),
};

/** `verifyCard` on {@link CARD} when the seam `name` answers `answer`. */
const withAnswer = (name: keyof VerifyCardDeps, answer: unknown) =>
  verifyCard(CARD, { ...ANSWERING, [name]: async () => answer });

/** An object whose `member` throws when read. */
const throwingOn = (member: string, rest: Record<string, unknown> = {}): object =>
  Object.defineProperty({ ...rest }, member, {
    enumerable: true,
    get() {
      throw new Error('getter boom');
    },
  });

describe('verifyCard, with every seam answering as its type promises', () => {
  it('verifies the Card at L3', async () => {
    expect(await verifyCard(CARD, ANSWERING)).toMatchObject({
      ok: true,
      conformanceLevel: 'L3',
      verifiedCapabilities: ['handshake'],
      attestations: [{ verified: true }],
      proof: { verified: true, did: CARD.id, level: 'L3', reasons: [] },
    });
  });
});

describe('an attestation verifier whose answer is not a verdict', () => {
  it.each([
    ['true', true, "the attestation verifier's answer (true) is a boolean, not an AttestationVerdict, which is read by its verified member"],
    ['false', false, "the attestation verifier's answer (false) is a boolean, not an AttestationVerdict, which is read by its verified member"],
    ['"false"', 'false', 'the attestation verifier\'s answer ("false") is not an AttestationVerdict, an object'],
    ['1', 1, "the attestation verifier's answer (of type number) is not an AttestationVerdict, an object"],
    ['{}', {}, "the verified member of the attestation verifier's answer (of type undefined) is neither true nor false"],
    ['{ verified: "true" }', { verified: 'true' }, 'the verified member of the attestation verifier\'s answer ("true") is neither true nor false'],
    ['undefined', undefined, "the attestation verifier's answer (of type undefined) is not an AttestationVerdict, an object"],
    ['null', null, "the attestation verifier's answer (of type null) is not an AttestationVerdict, an object"],
    [
      "{ verified: true, code: 'invalid_proof' }",
      { verified: true, code: 'invalid_proof' },
      'the attestation verifier\'s answer states verified true and the code "invalid_proof", which contradict each other',
    ],
  ])('leaves the attestation unverified on %s, coded configuration_error, and the Card that requires it refused as such', async (_label, answer, reason) => {
    const result = await withAnswer('attestationVerifier', answer);
    expect(result).toMatchObject({ ok: false, code: 'configuration_error', transient: false });
    expect(result.attestations).toEqual([
      expect.objectContaining({ type: 'KYBCredential', verified: false, code: 'configuration_error', transient: false, reason }),
    ]);
  });

  it('leaves the attestation unverified, coded runtime_error, on an answer whose verified throws when read', async () => {
    const result = await withAnswer('attestationVerifier', throwingOn('verified'));
    expect(result.attestations).toEqual([
      expect.objectContaining({ verified: false, code: 'runtime_error', transient: true, reason: "the attestation verifier's answer threw when it was read" }),
    ]);
  });

  it('refuses a forgery that a verifier composed over the library verifier with && would pass, since that answers a boolean', async () => {
    const inner = createAttestationVerifier({ didResolver: { resolve: async () => ({ didDocument: null, didResolutionMetadata: { error: 'notFound' }, didDocumentMetadata: {} }) } as never });
    const sanctionsClear = async (): Promise<boolean> => true;
    // A host's decorator written against the boolean seam: inner's refusal is an object, so && answers sanctionsClear's true.
    const composed = (async (attestation: Parameters<AttestationVerifier>[0], ctx: Parameters<AttestationVerifier>[1]) =>
      (await inner(attestation, ctx)) && (await sanctionsClear())) as unknown as AttestationVerifier;
    expect(await composed(CARD.attestations![0]!, { subjectDid: ISSUED.issuer.did, trustedIssuers: [ISSUED.issuer.did] })).toBe(true);
    const result = await verifyCard(CARD, { ...ANSWERING, attestationVerifier: composed });
    expect(result).toMatchObject({ ok: false, code: 'configuration_error' });
    expect(result.attestations[0]).toMatchObject({ verified: false, code: 'configuration_error' });
  });

  it('reads a refusal with a code that is not one of the catalog as claim_unverified, keeping its reason', async () => {
    const result = await withAnswer('attestationVerifier', { verified: false, code: 'nope', reason: 'issuer\nunknown' });
    expect(result.attestations[0]).toMatchObject({ verified: false, code: 'claim_unverified', transient: false });
    expect(result.attestations[0]?.reason).not.toContain('\n');
  });

  it('does not report claims of an attestation that did not verify', async () => {
    const result = await withAnswer('attestationVerifier', { verified: false });
    expect(result.attestations[0]).not.toHaveProperty('claims');
  });
});

describe('a proof verifier whose answer is not a proof verdict', () => {
  const unreadable = { verified: false, did: undefined, level: undefined, reasons: ['proof_verdict_unreadable'] };

  it.each([
    ['{ ok: "false" }', { ok: 'false', did: CARD.id, level: 'L3', reasons: [] }],
    ['{ ok: 1 }', { ok: 1, did: CARD.id, level: 'L3', reasons: [] }],
    ['{}', {}],
    ['undefined', undefined],
    ['null', null],
    ['true', true],
    ['a string', 'ok'],
    ['an ok verdict with no did', { ok: true, level: 'L3', reasons: [] }],
    ['an ok verdict whose did is not a string', { ok: true, did: { toString: () => CARD.id }, level: 'L3', reasons: [] }],
    ['an answer whose ok throws', throwingOn('ok', { did: CARD.id })],
    ['an answer whose did throws', throwingOn('did', { ok: true })],
    ['an answer whose level throws', throwingOn('level', { ok: true, did: CARD.id })],
    ['an answer whose reasons throws', throwingOn('reasons', { ok: false })],
  ])('leaves the proof unverified, and the Card at L2, on %s', async (_label, answer) => {
    const result = await withAnswer('proofVerifier', answer);
    expect(result.conformanceLevel).toBe('L2');
    expect(result.proof).toEqual(unreadable);
  });

  it('passes no proof DID to the accountability verifier on such an answer', async () => {
    const seen: (string | undefined)[] = [];
    await verifyCard(CARD, {
      ...ANSWERING,
      proofVerifier: (async () => ({ ok: 'yes', did: CARD.id })) as never,
      accountabilityVerifier: async (_card, ctx) => {
        seen.push(ctx.proofDid);
        return true;
      },
    });
    expect(seen).toEqual([undefined]);
  });

  it('keeps a refusal and the reasons it gave that are strings', async () => {
    const result = await withAnswer('proofVerifier', { ok: false, did: CARD.id, level: 'L3', reasons: ['expired', 7, 'audience_mismatch'] });
    expect(result.conformanceLevel).toBe('L2');
    expect(result.proof).toEqual({ verified: false, did: undefined, level: undefined, reasons: ['expired', 'audience_mismatch'] });
    expect((await withAnswer('proofVerifier', { ok: false, reasons: 'expired' })).proof).toMatchObject({ verified: false, reasons: [] });
  });

  it('reports a level only when it is one a proof can have', async () => {
    expect((await withAnswer('proofVerifier', { ok: true, did: CARD.id, level: 'L3-minus', reasons: [] })).proof).toMatchObject({
      verified: true,
      level: 'L3-minus',
    });
    expect((await withAnswer('proofVerifier', { ok: true, did: CARD.id, level: 'L9', reasons: [] })).proof).toEqual({
      verified: true,
      did: CARD.id,
      level: undefined,
      reasons: [],
    });
  });

  it.each([
    ['a proof and no request', { request: undefined }],
    ['a request and no proof', { proof: undefined }],
  ] as const)('is not asked about %s, and the Card has no proof verdict', async (_label, missing) => {
    let asked = 0;
    const proofVerifier: VerifyCardDeps['proofVerifier'] = async () => {
      asked += 1;
      return { ok: true, did: CARD.id, level: 'L3', reasons: [] };
    };
    const result = await verifyCard(CARD, { ...ANSWERING, ...missing, proofVerifier });
    expect(asked).toBe(0);
    expect(result.proof).toBeUndefined();
  });
});

describe('a capability verifier whose answer is not a capability check', () => {
  it.each([
    ['undefined', undefined],
    ['null', null],
    ['a string', 'handshake'],
    ['{}', {}],
    ['a verified that is a string', { verified: 'handshake', unverified: [] }],
    ['a verified that holds a value that is not a string', { verified: ['handshake', 7], unverified: [] }],
    ['an unverified that is not an array', { verified: ['handshake'], unverified: 0 }],
    ['an unverified that holds a value that is not a string', { verified: ['handshake'], unverified: [null] }],
    ['an answer whose verified throws', throwingOn('verified', { unverified: [] })],
    ['an answer whose unverified throws', throwingOn('unverified', { verified: ['handshake'] })],
    ['an answer whose fresh throws', throwingOn('fresh', { verified: ['handshake'], unverified: [] })],
  ])('counts no capability verified, and does not throw, on %s', async (_label, answer) => {
    const result = await withAnswer('capabilityVerifier', answer);
    expect(result).toMatchObject({ ok: true, conformanceLevel: 'L1', verifiedCapabilities: [] });
  });

  it.each([['"false"', 'false'], ['"true"', 'true'], ['1', 1], ['0', 0], ['null', null], ['false', false]])(
    'reads a fresh of %s as not fresh, which keeps the Card at L2',
    async (_label, fresh) => {
      const result = await withAnswer('capabilityVerifier', { verified: ['handshake'], unverified: [], fresh });
      expect(result).toMatchObject({ conformanceLevel: 'L2', verifiedCapabilities: ['handshake'] });
    },
  );

  it('reads a fresh that is left out, or undefined, as unknown, which does not demote', async () => {
    expect(await withAnswer('capabilityVerifier', { verified: ['handshake'], unverified: [] })).toMatchObject({ conformanceLevel: 'L3' });
    expect(await withAnswer('capabilityVerifier', { verified: ['handshake'], unverified: [], fresh: undefined })).toMatchObject({
      conformanceLevel: 'L3',
    });
  });

  it('keeps the floor at L1 while a capability is unverified', async () => {
    expect(await withAnswer('capabilityVerifier', { verified: ['handshake'], unverified: ['payments'] })).toMatchObject({
      conformanceLevel: 'L1',
      verifiedCapabilities: ['handshake'],
    });
  });
});

describe('an accountability verifier whose answer is not an accountability verdict', () => {
  const ANSWER = "the accountability verifier's answer";
  it.each([
    ['"true"', 'true', `${ANSWER} ("true") is neither a boolean nor an object`],
    ['1', 1, `${ANSWER} (of type number) is neither a boolean nor an object`],
    ['undefined', undefined, `${ANSWER} (of type undefined) is neither a boolean nor an object`],
    ['null', null, `${ANSWER} (of type null) is neither a boolean nor an object`],
    ['{ verified: "true" }', { verified: 'true', fresh: true }, `the verified member of ${ANSWER} ("true") is neither true nor false`],
    ['a boxed true', { verified: new Boolean(true) }, `the verified member of ${ANSWER} (of type object) is neither true nor false`],
    ['{}', {}, `the verified member of ${ANSWER} (of type undefined) is neither true nor false`],
    ['an answer whose verified throws', throwingOn('verified', { fresh: true }), `${ANSWER} threw when it was read`],
    ['an answer whose fresh throws', throwingOn('fresh', { verified: true }), `${ANSWER} threw when it was read`],
    ['a verified that throws when it is looked at', { verified: revokedProxy() }, `${ANSWER} threw when it was read`],
  ])('does not verify the responsible party, says why, and does not throw, on %s', async (_label, answer, reason) => {
    const result = await withAnswer('accountabilityVerifier', answer);
    expect(result.ok).toBe(false);
    expect(result.accountability).toMatchObject({ responsibleParty: CARD.responsibleParty, verified: false, reason });
  });

  it('verifies on the literal true, or an object whose verified is true, and does not on false, with no reason', async () => {
    for (const [answer, verified] of [[true, true], [{ verified: true }, true], [false, false], [{ verified: false }, false]] as const) {
      const { accountability } = await withAnswer('accountabilityVerifier', answer);
      expect(accountability).toMatchObject({ verified });
      expect(accountability).not.toHaveProperty('reason');
    }
  });

  it('reads verified and fresh once each, so a getter is held to what it first answered', async () => {
    const reads = { verified: 0, fresh: 0 };
    const answer = {
      get verified() {
        reads.verified += 1;
        return reads.verified === 1;
      },
      get fresh() {
        reads.fresh += 1;
        return reads.fresh === 1;
      },
    };
    const result = await withAnswer('accountabilityVerifier', answer);
    expect(result.accountability).toMatchObject({ verified: true, fresh: true });
    expect(reads).toEqual({ verified: 1, fresh: 1 });
    let asked = 0;
    const turning = { get verified() { asked += 1; return asked !== 1; } };
    expect((await withAnswer('accountabilityVerifier', turning)).accountability).toMatchObject({ verified: false });
    expect(asked).toBe(1);
  });
});
