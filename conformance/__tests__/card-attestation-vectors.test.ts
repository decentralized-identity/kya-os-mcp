/**
 * The Entity Card attestation vectors (suite 1.17.0) hold SPEC-ENTITY-CARD.md §4.1.2 one case at a
 * time: each rule of its **Checks**, each step of **Deciding a requirement**, and the capability
 * context of §9.2. They are generated from fixed test keys at a fixed time, so the committed file,
 * and the reference suite's file of the same name in conformance/reference/, are exactly what
 * `pnpm run conformance:generate:card-attestation` writes. The runner holds an adapter's report of
 * each Card to what its vector states, a refused Card's included, so an adapter passes none of them
 * by its outcome alone: in the normative suite to what the specification requires of the report,
 * and in the reference suite to the report the reference gives. Here each status list is also held
 * to the bits it was made with.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';
import { readCredential } from '../../src/card/attestation-credential.js';
import { checkEddsaJcs2022Proof } from '../../src/card/data-integrity.js';
import { ed25519SignerFromJwk, signCardCredential } from '../../src/card/index.js';
import { createDidKeyResolver } from '../../src/delegation/did-key-resolver.js';
import type { DIDDocument, DIDResolver } from '../../src/delegation/vc-verifier.types.js';
import { REFUSAL_CODES, isTransientRefusal } from '../../src/refusal-codes.js';
import { base58Decode } from '../../src/utils/base58.js';
import { fixedParty } from '../crypto-kit.js';
import {
  CARD_ATTESTATION_VECTOR_FILE,
  TRANSIENT_CODES,
  UNSAFE_INTEGER,
  UNSERVED_WEB_ISSUER,
  UNSERVED_WEB_ISSUER_KEY,
  cardAttestationReferenceFile,
  cardAttestationVectorFile,
  cardAttestationVectorGroups,
  gzipFixed,
  unservedIssuerJwt,
  unservedIssuerObject,
  unservedIssuerVcJwt,
} from '../card-attestation-vectors.js';
import { REFERENCE_DIR, VECTORS_DIR, loadReferenceVectors, loadVectors } from '../loader.js';
import { SUITE_VERSION } from '../vector-files.js';
import { vectorFileText } from '../numbers-as-written.js';
import { ReferenceConformanceAdapter, entityCardReport } from '../reference-adapter.js';
import { entityCardReportMismatch, runConformance, servedEntityCardInput } from '../runner.js';
import { MAX_ATTESTATIONS_CHECKED_PER_KIND } from '../../src/card/verify-claims.js';
import type { AdapterResult, ConformanceVector, EntityCardExpectation, EntityCardInput, EntityCardReport, ReferenceFile } from '../types.js';

/** The vectors of the file, which the normative suite holds, as the loader reads them. */
async function attestationVectors(): Promise<ConformanceVector[]> {
  const ids = new Set((await cardAttestationVectorFile()).vectors.map(({ id }) => id));
  return loadVectors().filter(({ id }) => ids.has(id));
}

/**
 * The vectors of the reference suite the generator makes, as the loader reads them: each of the
 * file's, with the reference's report as its `referenceReport` where the file holds the Card to
 * less, then each only the reference suite holds.
 */
async function referenceAttestationVectors(): Promise<ConformanceVector[]> {
  const ids = new Set(Object.values(await cardAttestationVectorGroups()).flat().map(({ id }) => id));
  return loadReferenceVectors().filter(({ id }) => ids.has(id));
}

const inputOf = (vector: ConformanceVector): EntityCardInput => vector.input as EntityCardInput;

/** What `vector` says a verifier reports of its Card: for a vector of the normative suite, what the specification requires of the report. */
const reportOf = (vector: ConformanceVector): EntityCardExpectation => vector.expectedReport as EntityCardExpectation;

/** The report the reference gives of the Card of `vector`, a vector of either suite or of the generator's groups. */
const exactOf = (vector: ConformanceVector): EntityCardExpectation => (vector.referenceReport ?? vector.expectedReport) as EntityCardExpectation;

/** Each code a report `expected` of a Card gives, of its attestations, its requirements and the Card itself, one code or a list. */
const codesOf = (expected: EntityCardExpectation): unknown[] => [
  ...expected.attestations.map(({ code }) => code),
  ...(expected.requiredAttestations ?? []).map((requirement) => (requirement.met ? undefined : requirement.code)),
  expected.code,
];

/** The case of §4.1.2 each vector holds, by its id after `entity-card/`. */
const CASES = [
  // Rule 1
  'attestation-base-context-not-first',
  'attestation-type-no-verifiable-credential',
  'attestation-issuer-not-a-did',
  'attestation-subject-not-a-did',
  'attestation-subject-array-of-two',
  'attestation-jwt-payload-v1-credential',
  'attestation-jwt-signature-padded',
  'attestation-jwt-signature-spare-bits',
  'attestation-jwt-iss-not-issuer',
  'attestation-jwt-sub-not-subject',
  'attestation-jwt-v2-iss-no-issuer',
  'attestation-v2-expiration-date',
  'attestation-v1-no-issuance-date',
  'attestation-v2-valid-until-no-offset',
  'attestation-v1-expiration-date-no-offset',
  'attestation-proof-expires-date-only',
  'attestation-proof-expires-number',
  'attestation-jwt-exp-not-numeric-date',
  'attestation-jwt-nbf-not-numeric-date',
  'attestation-no-proof',
  'attestation-status-null',
  'attestation-jwt-exp-null',
  'attestation-jwt-nbf-null',
  'attestation-string-lone-surrogate',
  'attestation-v2-valid-until-unicode-digits',
  'attestation-jwt-kid-number-before-resolution',
  'attestation-nesting-64',
  'attestation-nesting-65-before-resolution',
  'attestation-jwt-nesting-65-before-resolution',
  'attestation-status-not-objects',
  'attestation-status-no-type',
  'attestation-status-type-empty',
  'attestation-status-no-purpose',
  'attestation-context-appended-v2',
  'attestation-context-appended-v1',
  'attestation-context-true-signed-as-one',
  // Rule 2
  'attestation-type-other-kind',
  'attestation-type-two-kinds',
  'attestation-context-not-second',
  'attestation-kyc-level-not-a-level',
  'attestation-provider-not-a-string',
  'attestation-provider-empty',
  // Rules 3 and 4
  'attestation-subject-copied',
  'attestation-subject-host-upper-case',
  'attestation-card-text-subject-twice',
  'attestation-subject-percent-encoded',
  'attestation-subject-colon-encoded',
  'attestation-kyc-about-agent',
  'attestation-kyb-about-human',
  'attestation-subject-host-kelvin-sign',
  'attestation-subject-not-utf8',
  'attestation-subject-webvh-no-location',
  'attestation-issuer-other-party',
  'attestation-issuer-not-normal-form',
  'attestation-issuer-webvh-not-normal-form',
  'attestation-issuer-webvh-no-location',
  'attestation-issuer-percent-encoded',
  // Rule 5
  'attestation-forged',
  'attestation-proof-null',
  'attestation-altered',
  'attestation-proof-context-unstated',
  'attestation-forged-expired',
  'attestation-proof-no-purpose',
  'attestation-proof-other-purpose',
  'attestation-jwt-alg-not-eddsa',
  'attestation-jwt-alg-ed25519',
  'attestation-jwt-alg-before-resolution',
  'attestation-jwt-kid-before-resolution',
  'attestation-jwt-kid-bare-fragment-before-resolution',
  'attestation-jwt-kid-query-before-resolution',
  'attestation-jwt-kid-hash-alone-before-resolution',
  'attestation-jwt-kid-empty-fragment-before-resolution',
  'attestation-jwt-kid-fragment-space-before-resolution',
  'attestation-jwt-kid-fragment-second-hash-before-resolution',
  'attestation-jwt-kid-host-case-before-resolution',
  'attestation-jwt-crit-b64-before-resolution',
  'attestation-jwt-b64-before-resolution',
  'attestation-jwt-signature-short-before-resolution',
  'attestation-jwt-signature-empty-before-resolution',
  'attestation-proof-cryptosuite-before-resolution',
  'attestation-proof-purpose-before-resolution',
  'attestation-proof-key-of-other-did-before-resolution',
  'attestation-proof-value-before-resolution',
  'attestation-proof-previous-proof-before-resolution',
  'attestation-proof-purpose-and-value-before-resolution',
  'attestation-proof-previous-and-purpose-before-resolution',
  'attestation-proof-key-query-before-resolution',
  'attestation-proof-key-no-fragment-before-resolution',
  'attestation-proof-key-empty-fragment-before-resolution',
  'attestation-proof-key-fragment-space-before-resolution',
  'attestation-proof-key-fragment-second-hash-before-resolution',
  'attestation-proof-created-date-only',
  'attestation-proof-created-no-offset',
  'attestation-proof-created-before-resolution',
  'attestation-proof-created-offset',
  'attestation-proof-created-lower-case',
  'attestation-proof-set-of-one',
  'attestation-proof-set-two',
  'attestation-proof-set-other-suite',
  'attestation-proof-set-only-other-suite',
  'attestation-proof-set-empty',
  'attestation-proof-set-member-not-object',
  'attestation-proof-set-before-resolution',
  'attestation-proof-set-first-check-decides',
  'attestation-proof-set-first-check-decides-reversed',
  'attestation-proof-set-one-fails',
  'attestation-proof-set-key-before-signature',
  'attestation-proof-set-key-before-signature-reversed',
  'attestation-proof-set-context-appended',
  'attestation-proof-set-expires',
  'attestation-jwt-no-kid',
  'attestation-jwt-no-kid-second-key',
  'attestation-jwt-kid-fragment-alone',
  'attestation-issuer-document-other-id',
  'attestation-jwt-issuer-document-other-id',
  'attestation-issuer-document-method-no-type',
  'attestation-issuer-document-controller-array',
  'attestation-issuer-document-other-method-no-type',
  'attestation-jwt-issuer-document-other-method-no-type',
  'attestation-issuer-document-methods-not-a-list',
  'attestation-issuer-document-assertion-method-string',
  'attestation-jwt-no-kid-issuer-document-assertion-method-string',
  'attestation-issuer-document-assertion-method-one-object',
  'attestation-issuer-document-assertion-method-empty',
  'attestation-jwt-no-kid-issuer-document-assertion-method-empty',
  'attestation-issuer-document-key-agreement-not-a-list',
  'attestation-key-controller-other-did',
  'attestation-jwt-key-controller-other-did',
  'attestation-key-duplicate-id',
  'attestation-key-embedded-and-listed',
  'attestation-key-embedded-no-type',
  'attestation-key-other-relationship-embeds',
  'attestation-issuer-did-key-p256',
  'attestation-jwt-issuer-did-key-p256',
  'attestation-issuer-did-key-x25519',
  'attestation-issuer-did-key-ed25519-short',
  'attestation-issuer-did-key-ed25519-long',
  'attestation-issuer-did-key-not-base58',
  'attestation-jwt-issuer-did-key-not-base58',
  'attestation-issuer-did-key-not-base58btc',
  'attestation-key-authentication-only',
  'attestation-key-p256',
  'attestation-key-small-order',
  'attestation-key-small-order-non-canonical',
  'attestation-key-no-point',
  'attestation-jwt-key-p256',
  'attestation-jwt-key-small-order',
  'attestation-jwt-key-small-order-non-canonical',
  'attestation-jwt-key-no-point',
  'attestation-key-multikey',
  'attestation-key-multibase-no-header',
  'attestation-key-base58',
  'attestation-key-jwk-null-first',
  'attestation-key-first-member-read',
  'attestation-jwt-key-multibase-no-header',
  'attestation-jwt-key-base58',
  'attestation-jwt-duplicate-kid-last-read',
  'attestation-jwt-duplicate-kid-escaped',
  'attestation-jwt-duplicate-issuer-last-read',
  'attestation-key-x-spare-bit',
  'attestation-jwt-key-x-spare-bit',
  'attestation-key-x-padded',
  'attestation-jwt-key-x-padded',
  'attestation-key-x-standard-alphabet',
  'attestation-jwt-key-x-standard-alphabet',
  'attestation-key-x-space',
  'attestation-jwt-key-x-space',
  'attestation-key-jwk-key-ops',
  'attestation-jwt-key-jwk-key-ops',
  'attestation-status-list-signer-key-small-order',
  'attestation-status-list-signer-multibase-no-header',
  'attestation-status-list-signer-base58',
  'attestation-status-list-signer-x-spare-bit',
  'attestation-status-list-signer-x-padded',
  'attestation-status-list-signer-x-standard-alphabet',
  'attestation-status-list-signer-x-space',
  'attestation-issuer-not-listed',
  // Rule 6
  'attestation-expired-v2',
  'attestation-not-yet-valid-v2',
  'attestation-expired-v1',
  'attestation-not-yet-valid-v1',
  'attestation-expired-past-tolerance',
  'attestation-not-yet-valid-past-tolerance',
  'attestation-expired-past-tolerance-fraction',
  'attestation-not-yet-valid-past-tolerance-fraction',
  'attestation-window-ends-before-start',
  'attestation-jwt-exp-passed',
  'attestation-proof-expired',
  // Rule 7
  'attestation-revoked',
  'attestation-suspended',
  'attestation-revoked-then-suspended',
  'attestation-suspended-then-revoked',
  'attestation-status-unreadable-then-revoked',
  'attestation-status-revoked-then-unreadable',
  'attestation-status-unreadable-then-clear',
  'attestation-status-unreadable-codes-in-order',
  'attestation-status-unreadable-codes-in-order-reversed',
  'attestation-status-index-past-end',
  'attestation-status-index-not-digits-unserved',
  'attestation-status-index-too-large-unserved',
  'attestation-status-index-largest-unserved',
  'attestation-status-unreadable-then-index-too-large',
  'attestation-status-index-too-large-then-revoked',
  'attestation-status-index-too-large-then-other-type',
  'attestation-status-index-not-digits-no-checker',
  'attestation-status-index-not-digits-then-clear',
  'attestation-status-size-two-revoked',
  'attestation-status-size-two-clear',
  'attestation-status-unreadable-then-size-two',
  'attestation-status-url-relative',
  'attestation-status-url-leading-space',
  'attestation-status-url-not-ascii',
  'attestation-status-url-bad-percent',
  'attestation-status-url-port-past-range',
  'attestation-status-id-is-list-url',
  'attestation-status-unreadable-then-malformed',
  'attestation-status-malformed-then-revoked',
  'attestation-status-index-leading-zeros',
  'attestation-status-example-1',
  'attestation-status-refresh',
  'attestation-status-message',
  'attestation-suspension-no-checker',
  'attestation-status-other-type',
  'attestation-status-type-array-clear',
  'attestation-status-type-array-revoked',
  'attestation-status-other-type-array',
  'attestation-status-other-purpose',
  'attestation-status-other-type-refresh',
  'attestation-status-other-type-no-purpose',
  'attestation-status-revoked-then-other-type',
  'attestation-status-list-other-issuer',
  'attestation-status-list-forged',
  'attestation-status-list-jwt',
  'attestation-status-list-jwt-whitespace',
  'attestation-status-list-jwt-no-break-space',
  'attestation-status-list-jwt-json-string',
  'attestation-status-list-http',
  // §9.2
  'capability-credential-context',
  'capability-credential-no-context',
  'capability-credential-context-appended',
  'capability-credential-untrusted-issuer',
  'capability-credential-other-entity',
  'capability-credential-other-capability',
  'capability-credential-expired',
  // Deciding a requirement
  'attestation-required-none-could-meet',
  'attestation-optional-none-could-meet',
  'attestation-required-transient-first',
  'attestation-optional-transient-first',
  'attestation-required-status-unreadable-then-revoked',
  'attestation-required-non-transient-first',
  'attestation-card-code-requirement-before-transient-revocation',
  'attestation-card-code-accountability-before-requirement',
  'attestation-card-code-unreadable-entry-before-requirement',
  'attestation-card-code-entry-size-before-requirement',
  'attestation-card-code-entry-index-too-large-before-requirement',
  'attestation-optional-read-candidate-first',
  'attestation-required-unread-other-party',
  'attestation-required-read-other-party',
  'attestation-optional-below-level',
  'attestation-optional-below-level-expired',
  'attestation-not-asked-kind',
  'attestation-not-asked-party',
  'attestation-for-caller',
  'attestation-not-for-caller',
  'attestation-for-caller-host-case',
  'attestation-responsible-party-met',
  'attestation-responsible-party-unbound',
  'attestation-responsible-party-undecided',
  'attestation-responsible-party-card-revoked',
  'attestation-responsible-party-card-index-past-end',
  'attestation-responsible-party-card-list-http',
  'attestation-responsible-party-no-accountability-verifier',
  'attestation-responsible-party-no-status-checker',
  'attestation-responsible-party-not-named',
  'attestation-responsible-party-is-id-bound',
  'attestation-responsible-party-is-id-kind',
  'attestation-responsible-party-is-id-unbound',
  // Not checked: kinds this version does not define
  'attestation-unknown-kind-alone',
  'attestation-unknown-kind-beside-met',
  'attestation-legacy-identity-verification',
  // Valid credentials, as objects and as JWTs, in both data models
  'attestation-kyb-object-v2',
  'attestation-kyb-object-v1',
  'attestation-kyb-jwt-v2',
  'attestation-kyb-jwt-v1',
  'attestation-kyc-object-v2',
  'attestation-kyc-object-v1',
  'attestation-kyc-jwt-v2',
  'attestation-kyc-jwt-v1',
  'attestation-kyb-object-v1-no-data-integrity-context',
  'attestation-kyb-object-unsafe-integer',
  'attestation-kyb-object-unsafe-integer-in-context',
];

/**
 * The cases only the reference suite holds, by their id after `entity-card/`: each tests no more
 * than which code a Verifier reports where SPEC-ENTITY-CARD.md lets it report any of several, by the
 * order of the rules, of the lettered checks of rule 5, of a credential's status entries or proofs,
 * or of a Card's refusals, or which failed candidate a requirement reports.
 */
const REFERENCE_ONLY = new Set([
  'attestation-forged-expired',
  'attestation-proof-purpose-and-value-before-resolution',
  'attestation-proof-previous-and-purpose-before-resolution',
  'attestation-proof-set-first-check-decides',
  'attestation-proof-set-first-check-decides-reversed',
  'attestation-proof-set-key-before-signature',
  'attestation-proof-set-key-before-signature-reversed',
  'attestation-revoked-then-suspended',
  'attestation-suspended-then-revoked',
  'attestation-status-unreadable-codes-in-order',
  'attestation-status-unreadable-codes-in-order-reversed',
  'attestation-status-index-too-large-then-revoked',
  'attestation-status-index-too-large-then-other-type',
  'attestation-status-malformed-then-revoked',
  'attestation-status-revoked-then-other-type',
  'attestation-card-code-accountability-before-requirement',
  'attestation-card-code-unreadable-entry-before-requirement',
  'attestation-card-code-entry-size-before-requirement',
  'attestation-card-code-entry-index-too-large-before-requirement',
  'attestation-optional-read-candidate-first',
]);

describe('the committed Entity Card attestation vector file', () => {
  it('is what its generator writes, on every run, and so is the reference suite\'s file', async () => {
    const committed = readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8').replace(/\r\n/g, '\n');
    expect(vectorFileText(await cardAttestationVectorFile(), CARD_ATTESTATION_VECTOR_FILE, [])).toBe(committed);
    expect(vectorFileText(await cardAttestationVectorFile(), CARD_ATTESTATION_VECTOR_FILE, [])).toBe(committed);
    const reference = readFileSync(join(REFERENCE_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8').replace(/\r\n/g, '\n');
    expect(vectorFileText(await cardAttestationReferenceFile(), CARD_ATTESTATION_VECTOR_FILE, [])).toBe(reference);
    expect(vectorFileText(await cardAttestationReferenceFile(), CARD_ATTESTATION_VECTOR_FILE, [])).toBe(reference);
  });

  it('holds no vector in both suites, and gives the reference\'s report only where it holds the Card to more than the file does', async () => {
    const reference = JSON.parse(readFileSync(join(REFERENCE_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8')) as ReferenceFile;
    expect(reference).toMatchObject({ version: SUITE_VERSION, category: 'entity-card', overlays: CARD_ATTESTATION_VECTOR_FILE });
    const normative = new Map((await attestationVectors()).map((vector) => [vector.id, vector]));
    expect(reference.vectors.filter(({ id }) => normative.has(id))).toEqual([]);
    for (const { id, referenceReport } of reference.reports) {
      expect(normative.has(id), id).toBe(true);
      expect(referenceReport, id).not.toEqual(reportOf(normative.get(id)!));
    }
  });

  it('states no didResolutions, and gives each code the reference gives, alone or in a list of the codes a Verifier may give', async () => {
    for (const vector of await referenceAttestationVectors()) {
      if (REFERENCE_ONLY.has(vector.id.replace(/^entity-card\//, ''))) continue;
      expect(reportOf(vector).didResolutions, vector.id).toBeUndefined();
      const exact = codesOf(exactOf(vector));
      codesOf(reportOf(vector)).forEach((code, place) => {
        if (Array.isArray(code)) expect(code, vector.id).toContain(exact[place]);
        else expect(code, vector.id).toBe(exact[place]);
      });
    }
  });

  it('holds its integer beyond 2^53 - 1 as an integer every JSON parser reads as written', async () => {
    const committed = readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8');
    expect(committed.match(/"headcount": 9007199254740992\n/g)).toHaveLength(1);
    expect(committed.match(/"revision": 9007199254740992\n/g)).toHaveLength(2);
    const vector = (await attestationVectors()).find(({ id }) => id === 'entity-card/attestation-kyb-object-unsafe-integer')!;
    const [{ vc }] = (inputOf(vector).card as { attestations: [{ vc: { credentialSubject: { headcount: number } } }] }).attestations;
    expect(vc.credentialSubject.headcount).toBe(UNSAFE_INTEGER);
    expect(BigInt(vc.credentialSubject.headcount)).toBe(2n ** 53n);
    expect(Number.isSafeInteger(vc.credentialSubject.headcount)).toBe(false);
  });

  it('holds its lone surrogate escaped, as JSON writes it, which the loader reads back as the lone surrogate', async () => {
    const committed = readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8');
    expect(committed.match(/"legalName": "Acme \\ud800 Pay"/g)).toHaveLength(1);
    const vector = (await attestationVectors()).find(({ id }) => id === 'entity-card/attestation-string-lone-surrogate')!;
    const [{ vc }] = (inputOf(vector).card as { attestations: [{ vc: { credentialSubject: { legalName: string } } }] }).attestations;
    expect(vc.credentialSubject.legalName).toBe('Acme \uD800 Pay');
    expect(vc.credentialSubject.legalName.charCodeAt(5)).toBe(0xd800);
    expect(Buffer.from(vc.credentialSubject.legalName, 'utf8').toString('utf8')).not.toBe(vc.credentialSubject.legalName);
  });

  it('states as transient exactly the codes the package says are, and the trust bundle code no Entity Card refusal carries', () => {
    // `bundle_unavailable` is SPEC-WORKLOAD.md's, of a workload's trust bundle: no Entity Card vector gives it.
    const codes = Object.values(REFUSAL_CODES) as string[];
    expect(codes.filter((code) => isTransientRefusal(code)).sort()).toEqual([...TRANSIENT_CODES, 'bundle_unavailable'].sort());
  });

  it('signs a VC Data Model 1.1 credential as an object as the package\'s signCardCredential does, the data integrity context listed', async () => {
    const vector = (await attestationVectors()).find(({ id }) => id === 'entity-card/attestation-kyb-object-v1')!;
    const [{ vc }] = (inputOf(vector).card as { attestations: [{ vc: Record<string, unknown> }] }).attestations;
    const { proof, ...credential } = vc as { proof: { created: string } } & Record<string, unknown>;
    const issuer = fixedParty('org.kya-os/conformance/attestation/kyb-issuer');
    const base64url = (base64: string): string => Buffer.from(base64, 'base64').toString('base64url');
    const signer = await ed25519SignerFromJwk({
      did: issuer.did,
      kid: issuer.kid,
      privateJwk: { kty: 'OKP', crv: 'Ed25519', x: base64url(issuer.publicKey), d: base64url(issuer.privateKey) },
    });
    const contexts = credential['@context'] as string[];
    expect(contexts.at(-1)).toBe('https://w3id.org/security/data-integrity/v2');
    // The package appends the data integrity context to a 1.1 credential that does not list it.
    const unlisted = { ...credential, '@context': contexts.slice(0, -1) };
    expect(await signCardCredential(unlisted, signer, { created: proof.created })).toEqual(vc);
  });

  it('holds each case of SPEC-ENTITY-CARD.md §4.1.2 in a vector of its own, of the normative suite or, where only the reference decides its codes, of the reference suite', async () => {
    const vectors = await attestationVectors();
    expect(vectors.map(({ id }) => id)).toEqual(CASES.filter((name) => !REFERENCE_ONLY.has(name)).map((name) => `entity-card/${name}`));
    expect(vectors.every(({ category }) => category === 'entity-card')).toBe(true);
    const reference = JSON.parse(readFileSync(join(REFERENCE_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8')) as ReferenceFile;
    expect(reference.vectors.map(({ id }) => id)).toEqual(CASES.filter((name) => REFERENCE_ONLY.has(name)).map((name) => `entity-card/${name}`));
    expect((await referenceAttestationVectors()).map(({ id }) => id)).toEqual([...vectors, ...reference.vectors].map(({ id }) => id));
  });
});

/** The reference, with `change` made to what it reports of the Card of `vector`, one of those it is run on. */
class ChangedReport extends ReferenceConformanceAdapter {
  constructor(
    private readonly vector: ConformanceVector,
    private readonly change: (report: EntityCardReport) => EntityCardReport,
  ) {
    super();
  }

  override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
    const result = await super.verifyEntityCard(input);
    return input.card === inputOf(this.vector).card && result.report !== undefined ? { ...result, report: this.change(result.report) } : result;
  }
}

/** The vector `id` among `vectors`. */
const vectorOf = (vectors: ConformanceVector[], id: string): ConformanceVector => vectors.find((vector) => vector.id === id)!;

/** The vectors of the file the runner fails `adapter` on, by id. */
async function failedBy(adapter: ReferenceConformanceAdapter, vectors: ConformanceVector[]): Promise<string[]> {
  const report = await runConformance(adapter, vectors);
  return report.results.filter(({ ok }) => !ok).map(({ id }) => id);
}

describe('the reference verifier on the attestation vectors', () => {
  it('carries no more attestation credentials of one kind on a Card than the reference checks, so no vector holds its local limit', async () => {
    for (const vector of await attestationVectors()) {
      const card = inputOf(vector).card;
      const attestations = typeof card === 'string' ? (JSON.parse(card) as { attestations?: { type: unknown }[] }).attestations : (card as { attestations?: { type: unknown }[] }).attestations;
      const ofKind = new Map<unknown, number>();
      for (const { type } of attestations ?? []) ofKind.set(type, (ofKind.get(type) ?? 0) + 1);
      expect(Math.max(0, ...ofKind.values()), vector.id).toBeLessThanOrEqual(MAX_ATTESTATIONS_CHECKED_PER_KIND);
    }
  });

  it('reports what each vector of both suites states, and refuses a Card exactly when the vector expects fail', async () => {
    for (const vector of await referenceAttestationVectors()) {
      const input = inputOf(vector);
      const result = await entityCardReport(input);
      const resolutions = { count: 0 };
      const { report } = await new ReferenceConformanceAdapter().verifyEntityCard(servedEntityCardInput(input, resolutions));
      expect(entityCardReportMismatch(report!, reportOf(vector), resolutions.count), vector.id).toBeUndefined();
      expect(entityCardReportMismatch(report!, exactOf(vector), resolutions.count), vector.id).toBeUndefined();
      expect(result.ok, vector.id).toBe(vector.expected === 'pass');
      expect(result.code, vector.id).toBe(exactOf(vector).code);
    }
  });

  it('passes every vector of the file in the runner, and every vector of the reference suite', async () => {
    expect(await failedBy(new ReferenceConformanceAdapter(), await attestationVectors())).toEqual([]);
    expect(await failedBy(new ReferenceConformanceAdapter(), await referenceAttestationVectors())).toEqual([]);
  });
});

describe('the runner on the attestation vectors', () => {
  it('gives the adapter no part of what a verifier reports, so one that gives back what it was given passes none', async () => {
    const vectors = await attestationVectors();
    for (const vector of vectors) {
      expect(reportOf(vector), vector.id).toBeTypeOf('object');
      expect(JSON.stringify(vector.input), vector.id).not.toContain('"expectedReport"');
      expect(Object.keys(inputOf(vector)), vector.id).not.toContain('expected');
    }
    class Echo extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const { outcome } = await super.verifyEntityCard(input);
        const given = input as unknown as Record<string, unknown>;
        return { outcome, report: (given['expectedReport'] ?? given['expected']) as EntityCardReport };
      }
    }
    const report = await runConformance(new Echo(), vectors);
    expect(report.passed).toBe(0);
    expect(report.results.every(({ actual, expected }) => actual === expected)).toBe(true);
  });

  it('refuses to load an entity-card vector that states what a verifier reports in its input', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kya-os-vectors-'));
    try {
      const [vector] = JSON.parse(readFileSync(join(VECTORS_DIR, 'entity-card-attestation.json'), 'utf8')).vectors as ConformanceVector[];
      const { expectedReport, ...rest } = vector!;
      const file = (v: unknown) => JSON.stringify({ version: '1.0.0', category: 'entity-card', vectors: [v] });
      writeFileSync(join(dir, 'leaky.json'), file({ ...rest, input: { ...(rest.input as object), expected: expectedReport } }));
      expect(() => loadVectors(dir)).toThrow(/states "expected" in its input/);
      writeFileSync(join(dir, 'leaky.json'), file({ ...rest, category: undefined, expectedReport: 'pass' }));
      expect(() => loadVectors(dir)).toThrow(/"expectedReport" that is not an entity-card vector's object/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reads a member a report gives as null as one it leaves out, and a wrong value still fails', async () => {
    const nulled = (report: EntityCardReport): EntityCardReport => {
      const filled = (value: Record<string, unknown>, keys: string[]) => Object.fromEntries(keys.map((key) => [key, value[key] ?? null]));
      return {
        ...report,
        code: report.code ?? null,
        attestations: report.attestations.map((attestation) => ({
          ...attestation,
          ...filled(attestation as unknown as Record<string, unknown>, ['recognized', 'code', 'transient']),
        })),
      } as unknown as EntityCardReport;
    };
    class Nulls extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const result = await super.verifyEntityCard(input);
        return { ...result, report: nulled(result.report!) };
      }
    }
    const vectors = await attestationVectors();
    expect(await failedBy(new Nulls(), vectors)).toEqual([]);
    class WrongCode extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const result = await super.verifyEntityCard(input);
        const report = result.report!;
        return { ...result, report: { ...report, code: report.code === undefined ? 'invalid_proof' : null } as unknown as EntityCardReport };
      }
    }
    expect(await failedBy(new WrongCode(), vectors)).toHaveLength(vectors.length);
  });

  it('fails every vector for an adapter that accepts every Card and reports nothing of it', async () => {
    class AlwaysPass extends ReferenceConformanceAdapter {
      override async verifyEntityCard(): Promise<AdapterResult> {
        return { outcome: 'pass' };
      }
    }
    const vectors = await attestationVectors();
    const report = await runConformance(new AlwaysPass(), vectors);
    expect(report.passed).toBe(0);
    expect(report.failed).toBe(vectors.length);
  });

  it('fails every vector for an adapter whose outcome is right but that reports nothing of the Card', async () => {
    class OutcomeOnly extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const { outcome, detail } = await super.verifyEntityCard(input);
        return { outcome, ...(detail !== undefined ? { detail } : {}) };
      }
    }
    const vectors = await attestationVectors();
    const report = await runConformance(new OutcomeOnly(), vectors);
    expect(report.passed).toBe(0);
    expect(report.results.every(({ actual, expected }) => actual === expected)).toBe(true);
    expect(report.results[0]!.detail).toContain('no report of the Card');
  });

  it('fails a vector whose Card the adapter refuses with another code, and only that one', async () => {
    const id = 'entity-card/attestation-required-none-could-meet';
    const vectors = await attestationVectors();
    expect(vectorOf(vectors, id).expected).toBe('fail');
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({ ...report, code: 'invalid_proof' }));
    const report = await runConformance(adapter, vectors);
    expect(report.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card: Card code: expected attestation_required, got invalid_proof'],
    ]);
  });

  it('fails a vector whose Card the adapter accepts with another code for an attestation, and only that one', async () => {
    const id = 'entity-card/attestation-revoked';
    const vectors = await attestationVectors();
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({
      ...report,
      attestations: [{ recognized: true, checked: true, verified: false, code: 'attestation_suspended', transient: false }],
    }));
    const report = await runConformance(adapter, vectors);
    const failed = report.results.filter(({ ok }) => !ok);
    expect(failed.map((result) => result.id)).toEqual([id]);
    expect(failed[0]!.actual).toBe('pass');
    expect(failed[0]!.detail).toBe('another report of the Card: attestation 0 code: expected attestation_revoked, got attestation_suspended');
  });

  it('hands the adapter no didDocuments, and serves each document through a resolveDid that answers a copy of it, and nothing for a DID it does not serve', async () => {
    const vectors = await attestationVectors();
    const served = vectors.find((vector) => inputOf(vector).didDocuments !== undefined)!;
    const [did, document] = Object.entries(inputOf(served).didDocuments!)[0]!;
    const resolutions = { count: 0 };
    const input = servedEntityCardInput(inputOf(served), resolutions);
    expect('didDocuments' in input).toBe(false);
    const answer = await input.resolveDid!(did);
    expect(answer).toEqual(document);
    expect(answer).not.toBe(document);
    expect(await input.resolveDid!('did:web:unserved.example')).toBeNull();
    expect(await input.resolveDid!('__proto__')).toBeNull();
    expect(resolutions.count).toBe(3);
  });

  it('fails, in the reference suite alone, a vector refused before resolution whose adapter resolves its issuer first, by the runner\'s count, though the adapter reports the vector\'s codes', async () => {
    const id = 'entity-card/attestation-proof-created-date-only';
    const vectors = await referenceAttestationVectors();
    expect(exactOf(vectorOf(vectors, id)).didResolutions).toBe(0);
    const resolvesFirst = new (class extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        if (input.card === inputOf(vectorOf(vectors, id)).card) await input.resolveDid!(UNSERVED_WEB_ISSUER);
        return super.verifyEntityCard(input);
      }
    })();
    const report = await runConformance(resolvesFirst, vectors);
    expect(report.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card than the reference suite\'s: DID resolutions: expected 0, got 1'],
    ]);
    expect(await failedBy(resolvesFirst, await attestationVectors())).toEqual([]);
  });

  it('fails, in the reference suite alone, each vector that states how many DIDs were resolved for an adapter that resolves a DID for every Card, and only those', async () => {
    const vectors = await referenceAttestationVectors();
    const counted = vectors.filter((vector) => exactOf(vector).didResolutions !== undefined).map(({ id }) => id);
    expect(counted.length).toBeGreaterThan(0);
    const resolvesEach = new (class extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        await input.resolveDid!(UNSERVED_WEB_ISSUER);
        return super.verifyEntityCard(input);
      }
    })();
    expect(await failedBy(resolvesEach, vectors)).toEqual(counted);
    expect(await failedBy(resolvesEach, await attestationVectors())).toEqual([]);
  });

  it('passes, in the normative suite, a vector whose credential breaks two rules for an adapter that reports either rule\'s code, and fails it for one that reports a third', async () => {
    const id = 'entity-card/attestation-issuer-not-a-did';
    const vectors = await attestationVectors();
    expect(reportOf(vectorOf(vectors, id)).attestations[0]!.code).toEqual(['attestation_malformed', 'untrusted_issuer']);
    const referenceVectors = await referenceAttestationVectors();
    // The adapter changes its report of the Card of the vector it is given, one of those it is run on.
    const reporting = (code: string, of = vectors) => new ChangedReport(vectorOf(of, id), (report) => ({
      ...report,
      attestations: [{ ...report.attestations[0]!, code }],
      requiredAttestations: [{ met: false, code, transient: false }],
    }));
    expect(await failedBy(reporting('untrusted_issuer'), vectors)).toEqual([]);
    const report = await runConformance(reporting('untrusted_issuer', referenceVectors), referenceVectors);
    expect(report.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card than the reference suite\'s: attestation 0 code: expected attestation_malformed, got untrusted_issuer; requirement 0 code: expected attestation_malformed, got untrusted_issuer'],
    ]);
    const third = await runConformance(reporting('invalid_proof'), vectors);
    expect(third.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card: attestation 0 code: expected one of attestation_malformed, untrusted_issuer, got invalid_proof; requirement 0 code: expected one of attestation_malformed, untrusted_issuer, got invalid_proof'],
    ]);
  });

  it('holds a report whose code a list allows, beside no transient, to saying whether the code it gives is transient', () => {
    const expected: EntityCardExpectation = {
      attestations: [{ recognized: true, checked: true, verified: false, code: ['did_unavailable', 'untrusted_issuer'] }],
    };
    const report = (code: string, transient: boolean): EntityCardReport => ({
      attestations: [{ recognized: true, checked: true, verified: false, code, transient }],
      verifiedCapabilities: [],
    }) as unknown as EntityCardReport;
    expect(entityCardReportMismatch(report('did_unavailable', true), expected, 0)).toBeUndefined();
    expect(entityCardReportMismatch(report('untrusted_issuer', false), expected, 0)).toBeUndefined();
    expect(entityCardReportMismatch(report('did_unavailable', false), expected, 0)).toBe('attestation 0 transient: expected true, got false');
    expect(entityCardReportMismatch(report('untrusted_issuer', true), expected, 0)).toBe('attestation 0 transient: expected false, got true');
  });

  it('fails a vector whose attestation of a kind this version defines the adapter reports unrecognized, and only that one', async () => {
    const id = 'entity-card/attestation-kyb-object-v2';
    const vectors = await attestationVectors();
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({
      ...report,
      attestations: report.attestations.map((entry) => ({ ...entry, recognized: false })),
    }));
    const report = await runConformance(adapter, vectors);
    expect(report.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card: attestation 0 recognized: expected true, got false'],
    ]);
  });

  it('passes every vector for an adapter that reports no recognized, which §4.1.2 lets a verifier report and does not require', async () => {
    class Unstated extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const result = await super.verifyEntityCard(input);
        const attestations = result.report!.attestations.map(({ recognized: _recognized, ...entry }) => entry);
        return { ...result, report: { ...result.report!, attestations } };
      }
    }
    expect(await failedBy(new Unstated(), await attestationVectors())).toEqual([]);
  });

  it('fails each vector with a kind this version does not define for an adapter that reports every attestation recognized, and only those', async () => {
    const vectors = await attestationVectors();
    const unknownKinds = vectors.filter((vector) => reportOf(vector).attestations.some(({ recognized }) => recognized === false)).map(({ id }) => id);
    class AllRecognized extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const result = await super.verifyEntityCard(input);
        const attestations = result.report!.attestations.map((entry) => ({ ...entry, recognized: true }));
        return { ...result, report: { ...result.report!, attestations } };
      }
    }
    expect(unknownKinds.length).toBeGreaterThanOrEqual(3);
    expect(await failedBy(new AllRecognized(), vectors)).toEqual(unknownKinds);
  });

  it('fails a vector whose Card the adapter refuses with its code but says the code is not transient, and only that one', async () => {
    const id = 'entity-card/attestation-required-transient-first';
    const vectors = await attestationVectors();
    expect(reportOf(vectorOf(vectors, id))).toMatchObject({ code: 'status_unavailable', transient: true });
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({ ...report, transient: false }));
    const report = await runConformance(adapter, vectors);
    expect(report.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card: Card transient: expected true, got false'],
    ]);
  });

  it('fails a vector whose met requirement the adapter says does not speak for the caller', async () => {
    const id = 'entity-card/attestation-for-caller';
    const vectors = await attestationVectors();
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({ ...report, requiredAttestations: [{ met: true, forCaller: false }] }));
    expect(await failedBy(adapter, vectors)).toEqual([id]);
  });

  it('fails a vector that gives no requirement whose report lists one, and only that one', async () => {
    const id = 'entity-card/attestation-unknown-kind-alone';
    const vectors = await attestationVectors();
    expect(reportOf(vectorOf(vectors, id)).requiredAttestations).toBeUndefined();
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({ ...report, requiredAttestations: [{ met: true, forCaller: true }] }));
    expect(await failedBy(adapter, vectors)).toEqual([id]);
  });

  it('fails a vector whose verified capabilities the adapter reports as other values that join to the same text, and only that one', async () => {
    const vectors = await attestationVectors();
    for (const [id, verifiedCapabilities] of [
      ['entity-card/capability-credential-context', [['payments.transfer']]],
      ['entity-card/capability-credential-no-context', ['']],
      ['entity-card/capability-credential-no-context', [[]]],
    ] as const) {
      expect(String(reportOf(vectorOf(vectors, id)).verifiedCapabilities)).toBe(String(verifiedCapabilities));
      const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({ ...report, verifiedCapabilities: verifiedCapabilities as unknown as string[] }));
      expect(await failedBy(adapter, vectors), JSON.stringify(verifiedCapabilities)).toEqual([id]);
    }
  });
});

describe('the credentials whose context was appended after signing', () => {
  const appended = [
    ['entity-card/attestation-context-appended-v2', 'attestations'],
    ['entity-card/attestation-context-appended-v1', 'attestations'],
    ['entity-card/capability-credential-context-appended', 'capabilities'],
  ] as const;

  /** The credential the vector `id` carries, as an attestation or as a capability's. */
  async function credentialOf(id: string, where: 'attestations' | 'capabilities'): Promise<Record<string, unknown>> {
    const card = inputOf((await attestationVectors()).find((vector) => vector.id === id)!).card as {
      attestations?: [{ vc: Record<string, unknown> }];
      capabilities?: [{ attestations: [{ vc: Record<string, unknown> }] }];
    };
    return where === 'attestations' ? card.attestations![0].vc : card.capabilities![0].attestations[0].vc;
  }

  it('carry a proof that verifies over what was signed, so only the signed @context refuses them', async () => {
    for (const [id, where] of appended) {
      const vc = await credentialOf(id, where);
      expect((vc.proof as { '@context': unknown })['@context'], id).not.toEqual(vc['@context']);
      expect(await checkEddsaJcs2022Proof(vc, createDidKeyResolver(), 'assertionMethod'), id).toEqual({ valid: true });
      expect(readCredential(vc), id).toMatchObject({ refused: { code: 'attestation_malformed' } });
    }
  });
});

describe('the capability credentials that do not verify', () => {
  /** What the reference verifies of the vector `id`'s capabilities, its input changed by `change`. */
  async function verifiedOf(id: string, change: (input: EntityCardInput, card: Record<string, any>) => EntityCardInput): Promise<string[]> {
    const input = inputOf((await attestationVectors()).find((vector) => vector.id === id)!);
    return (await entityCardReport(change(input, input.card as Record<string, any>))).verifiedCapabilities;
  }

  it('each verify once the one member it changes is put right, so that member alone leaves it unverified', async () => {
    const issuerOf = (card: Record<string, any>): string => card.capabilities[0].attestations[0].vc.issuer as string;
    expect(await verifiedOf('entity-card/capability-credential-untrusted-issuer', (input, card) => ({ ...input, trustedIssuers: [...input.trustedIssuers!, issuerOf(card)] })))
      .toEqual(['payments.transfer']);
    expect(await verifiedOf('entity-card/capability-credential-other-entity', (input, card) => ({ ...input, card: { ...card, id: 'did:web:example.com:agents:other-agent' } })))
      .toEqual(['payments.transfer']);
    expect(await verifiedOf('entity-card/capability-credential-other-capability', (input, card) => ({ ...input, card: { ...card, capabilities: [{ ...card.capabilities[0], name: 'payments.refund' }] } })))
      .toEqual(['payments.refund']);
    expect(await verifiedOf('entity-card/capability-credential-expired', (input) => ({ ...input, nowMs: Date.parse('2026-05-01T00:00:00Z') })))
      .toEqual(['payments.transfer']);
  });
});

describe('the credentials from an issuer the vectors do not serve', () => {
  /** The input of the vector `id`, of either suite, its Card carrying `vc` as its one KYB attestation. */
  async function carrying(id: string, vc: unknown): Promise<EntityCardInput> {
    const input = inputOf((await referenceAttestationVectors()).find((vector) => vector.id === id)!);
    return { ...input, card: { ...(input.card as Record<string, unknown>), attestations: [{ type: 'KYBCredential', vc }] } };
  }

  // It verifies three credentials in the setting of each vector refused before it would resolve the
  // issuer no vector serves: about two seconds alone, and more under the whole suite's load, so its
  // timeout guards against a hang and bounds nothing.
  it('are did_unavailable when well formed, as an object and as a JWT, where each pre-resolution vector is refused for its proof or its form', { timeout: 60_000 }, async () => {
    const wellFormed = [unservedIssuerObject(), unservedIssuerJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: UNSERVED_WEB_ISSUER_KEY }), unservedIssuerVcJwt()];
    const vectors = await referenceAttestationVectors();
    const refusedBeforeResolution = vectors.filter((vector) => {
      const report = exactOf(vector);
      const requirements = (inputOf(vector).requireAttestations ?? []) as { issuers?: string[] }[];
      return report.didResolutions === 0 && report.attestations[0]?.checked !== false
        && requirements.some(({ issuers }) => issuers?.includes(UNSERVED_WEB_ISSUER));
    });
    // Of the vectors that state no resolution, these are not refused before it for their proof or
    // form under a requirement naming that issuer: two name a did:webvh issuer, eight a did:key
    // issuer refused from the DID alone, two the issuer the vectors serve, and two carry a
    // credential no verifier checks.
    expect(vectors
      .filter((vector) => exactOf(vector).didResolutions === 0 && !refusedBeforeResolution.includes(vector))
      .map(({ id }) => id)).toEqual([
      'entity-card/attestation-issuer-webvh-not-normal-form',
      'entity-card/attestation-issuer-webvh-no-location',
      'entity-card/attestation-issuer-did-key-p256',
      'entity-card/attestation-jwt-issuer-did-key-p256',
      'entity-card/attestation-issuer-did-key-x25519',
      'entity-card/attestation-issuer-did-key-ed25519-short',
      'entity-card/attestation-issuer-did-key-ed25519-long',
      'entity-card/attestation-issuer-did-key-not-base58',
      'entity-card/attestation-jwt-issuer-did-key-not-base58',
      'entity-card/attestation-issuer-did-key-not-base58btc',
      'entity-card/attestation-jwt-duplicate-kid-last-read',
      'entity-card/attestation-jwt-duplicate-issuer-last-read',
      'entity-card/attestation-unknown-kind-alone',
      'entity-card/attestation-legacy-identity-verification',
    ]);
    for (const { id } of refusedBeforeResolution) {
      for (const vc of wellFormed) {
        const result = await entityCardReport(await carrying(id, vc));
        expect(result.attestations[0], id).toMatchObject({ verified: false, code: 'did_unavailable' });
      }
    }
  });

  it('verify, when well formed as an object, under a DID document that lists the key', async () => {
    const issuer = fixedParty('org.kya-os/conformance/attestation/kyb-issuer');
    const document = {
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: UNSERVED_WEB_ISSUER,
      verificationMethod: [{
        id: UNSERVED_WEB_ISSUER_KEY,
        type: 'JsonWebKey2020',
        controller: UNSERVED_WEB_ISSUER,
        publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(issuer.publicKey, 'base64').toString('base64url') },
      }],
      assertionMethod: [UNSERVED_WEB_ISSUER_KEY],
    } as unknown as DIDDocument;
    const resolver: DIDResolver = { resolve: async (did) => (did === UNSERVED_WEB_ISSUER ? document : null) };
    expect(await checkEddsaJcs2022Proof(unservedIssuerObject(), resolver, 'assertionMethod')).toEqual({ valid: true });
  });
});

describe('the proof under a key of small order', () => {
  // With the key A and R the identity point and S = 0, [S]B = R + [k]A holds for every k, so the
  // signature meets RFC 8032's verification equation for every message, and only a verifier that
  // refuses a key of small order refuses it. Whether a runtime's own Ed25519 refuses one differs
  // (Node.js 22 verifies this signature, Node.js 24 does not), so the bytes are held here, and
  // conformance/attestation_proofs.py computes the equation over what the proof signs.
  const IDENTITY = Buffer.from([1, ...new Array<number>(31).fill(0)]);

  it('is the signature R = identity, S = 0 under the identity point, which meets the verification equation for every message', async () => {
    const vector = (await attestationVectors()).find(({ id }) => id === 'entity-card/attestation-key-small-order')!;
    const input = inputOf(vector);
    const [{ vc }] = (input.card as { attestations: [{ vc: { proof: { proofValue: string } } }] }).attestations;
    const [method] = (Object.values(input.didDocuments!)[0] as { verificationMethod: [{ publicKeyJwk: { x: string } }] }).verificationMethod;
    expect(Buffer.from(method.publicKeyJwk.x, 'base64url')).toEqual(IDENTITY);
    expect(Buffer.from(base58Decode(vc.proof.proofValue.slice(1)))).toEqual(Buffer.concat([IDENTITY, Buffer.alloc(32)]));
  });
});

describe('the status lists of the attestation vectors', () => {
  it('inflate, with any GZIP reader, to 16 KiB with only the bits each was made with set', async () => {
    const lists = new Map<string, Record<string, unknown>>();
    // A list secured as a compact JWT is its payload.
    const listOf = (served: unknown): Record<string, unknown> =>
      (typeof served === 'string' ? JSON.parse(Buffer.from(served.split('.')[1]!, 'base64url').toString('utf8')) : served) as Record<string, unknown>;
    for (const vector of await attestationVectors()) {
      for (const [url, list] of Object.entries(inputOf(vector).statusLists ?? {})) lists.set(url, listOf(list));
    }
    const setBits = new Map<string, number[]>();
    for (const [url, list] of lists) {
      const { encodedList } = list.credentialSubject as { encodedList: string };
      expect(encodedList.startsWith('u'), url).toBe(true);
      const bits = gunzipSync(Buffer.from(encodedList.slice(1), 'base64url'));
      expect(bits.length, url).toBe(16 * 1024);
      const set: number[] = [];
      bits.forEach((byte, at) => {
        for (let bit = 0; bit < 8; bit += 1) if (byte & (0x80 >>> bit)) set.push(at * 8 + bit);
      });
      setBits.set(url, set);
    }
    expect(Object.fromEntries(setBits)).toEqual({
      'https://attestations.example/credentials/status/1': [],
      'http://example.com/status/cards': [],
      'https://example.com/status/cards': [3],
      'http://kyb.example/credentials/status/3': [],
      'https://kyb.example/credentials/status/3': [1001],
      'https://kyb.example/credentials/status/4': [2002],
      'https://kyb.example/credentials/status/5': [],
      'https://kyb.example/credentials/status/6': [],
      'https://kyb.example/credentials/status/7': [],
    });
  });

  it('are compressed by an encoder whose output any GZIP reader inflates to its input', () => {
    const runs = new Uint8Array(70_000);
    runs.set([1, 2, 3, 3, 3, 3, 0xff], 500);
    runs.fill(7, 40_000, 40_259);
    runs.fill(9, 50_000, 50_260);
    for (const data of [new Uint8Array(0), Uint8Array.of(5), Uint8Array.of(0, 0), runs]) {
      expect(new Uint8Array(gunzipSync(gzipFixed(data)))).toEqual(data);
    }
  });
});

describe('what CONFORMANCE.md says of the attestation vectors', () => {
  const ONES = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten', 'eleven', 'twelve',
    'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen', 'nineteen'];
  const TENS = ['', '', 'twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety'];
  /** `n`, below a thousand, in words, as the document writes a count. */
  const inWords = (n: number): string => n < 20 ? ONES[n]!
    : n < 100 ? TENS[Math.floor(n / 10)]! + (n % 10 ? `-${ONES[n % 10]}` : '')
      : `${ONES[Math.floor(n / 100)]} hundred${n % 100 ? ` and ${inWords(n % 100)}` : ''}`;
  const InWords = (n: number): string => inWords(n).replace(/^./, (first) => first.toUpperCase());

  const docLines = (name: string): string[] => readFileSync(join(VECTORS_DIR, '..', '..', name), 'utf8').replace(/\r\n/g, '\n').split('\n');
  /** The lines of the attestation section of CONFORMANCE.md, from its suite's line to its Python checks. */
  function section(): string[] {
    const lines = docLines('CONFORMANCE.md');
    const first = lines.findIndex((line) => line.startsWith('Suite 1.17.0 adds the '));
    const last = lines.findIndex((line, at) => at > first && line.startsWith('The second Python check'));
    expect(first, 'the section opens').toBeGreaterThan(-1);
    expect(last, 'the section closes').toBeGreaterThan(first);
    return lines.slice(first, last);
  }
  /** The line of `lines` that opens with `opening`, which the test fails on unless there is one. */
  function lineOpening(lines: string[], opening: string): string {
    const found = lines.filter((line) => line.startsWith(opening));
    expect(found, `one line opens with "${opening}"`).toHaveLength(1);
    return found[0]!;
  }
  const shortId = (id: string): string => id.replace(/^entity-card\/(attestation-)?/, '');
  /** The vectors `text` names, of those in `ids`, each written with or without `attestation-`. */
  const named = (text: string, ids: Set<string>): Set<string> =>
    new Set([...text.matchAll(/`([a-z0-9-]+)`/g)].map(([, name]) => name!.replace(/^attestation-/, '')).filter((name) => ids.has(name)));
  const sorted = (names: Iterable<string>): string[] => [...names].sort();

  it('counts the vectors of each group in the line that opens its paragraphs, which name each of them and none of another group', async () => {
    const groups = await cardAttestationVectorGroups();
    const lines = section();
    const allIds = new Set(Object.values(groups).flat().map(({ id }) => shortId(id)));
    const paragraphs: [keyof typeof groups, string, RegExp][] = [
      ['rule1', `Rule 1 has ${inWords(groups.rule1.length)}:`, /^Rule 2 has /],
      ['rule2', `Rule 2 has ${inWords(groups.rule2.length)}:`, /^Rules 3 and 4 have /],
      ['rules3And4', `Rules 3 and 4 have ${inWords(groups.rules3And4.length)}.`, /^Rule 5 has /],
      ['rule5', `Rule 5 has ${inWords(groups.rule5.length)}.`, /^Rule 6 has /],
      ['rule6', `Rule 6 has ${inWords(groups.rule6.length)}:`, /^Rule 7 has /],
      ['rule7', `Rule 7 has ${inWords(groups.rule7.length)}:`, /^[A-Z][a-z-]* hold a capability credential /],
      ['capability', `${InWords(groups.capability.length)} hold a capability credential to §9.2`, /^[A-Z][a-z-]* hold \*\*Deciding a requirement\*\*/],
      ['decision', `${InWords(groups.decision.length)} hold **Deciding a requirement**:`, /^[A-Z][a-z-]* hold \*\*Not checked\*\*/],
      ['notChecked', `${InWords(groups.notChecked.length)} hold **Not checked**`, /^[A-Z][a-z-]* state `didResolutions: 0`/],
      ['valid', `${InWords(groups.valid.length)} are valid credentials that each meet their requirement.`, /^[A-Z][a-z-]* expect `fail`/],
    ];
    for (const [group, opening, next] of paragraphs) {
      const first = lines.indexOf(lineOpening(lines, opening));
      const end = lines.findIndex((line, at) => at > first && next.test(line));
      expect(end, `the paragraphs of ${group} end`).toBeGreaterThan(first);
      expect(sorted(named(lines.slice(first, end).join('\n'), allIds)), group).toEqual(sorted(groups[group].map(({ id }) => shortId(id))));
    }
  });

  it('counts the vectors of the seven rules, those that verify and meet their requirement and those that do not, under a requirement the Card need not meet', async () => {
    const groups = await cardAttestationVectorGroups();
    const rules = [groups.rule1, groups.rule2, groups.rules3And4, groups.rule5, groups.rule6, groups.rule7].flat();
    const verifies = (vector: ConformanceVector): boolean => reportOf(vector).attestations.every(({ verified }) => verified);
    for (const vector of rules) {
      const requirements = (inputOf(vector).requireAttestations ?? []) as { required?: boolean }[];
      expect(requirements.length, vector.id).toBeGreaterThan(0);
      if (verifies(vector)) expect(reportOf(vector).requiredAttestations?.every(({ met }) => met), vector.id).toBe(true);
      else expect(requirements.every(({ required }) => required === false), vector.id).toBe(true);
    }
    const lines = section();
    lineOpening(lines, `${InWords(rules.length)} hold the seven rules of **Checks** one case at a time.`);
    const kept = rules.filter(verifies).length;
    expect(lineOpening(lines, `${InWords(rules.length - kept)} carry a credential that does not verify, under a requirement the Card need not meet,`))
      .toContain(`, and ${inWords(kept)} carry one that verifies and meets its requirement,`);
  });

  it('counts and names the vectors that state how many DIDs were resolved, each 0, all in the reference suite', async () => {
    const groups = await cardAttestationVectorGroups();
    const all = Object.values(groups).flat();
    const ids = new Set(all.map(({ id }) => shortId(id)));
    const stated = all.filter((vector) => exactOf(vector).didResolutions !== undefined);
    expect(stated.every((vector) => exactOf(vector).didResolutions === 0)).toBe(true);
    const inReference = (await referenceAttestationVectors()).filter((vector) => exactOf(vector).didResolutions !== undefined);
    expect(sorted(inReference.map(({ id }) => id))).toEqual(sorted(stated.map(({ id }) => id)));
    const ruleOne = groups.rule1.filter((vector) => stated.includes(vector));
    const beforeResolution = groups.rule5.filter((vector) => stated.includes(vector) && vector.id.endsWith('-before-resolution'));
    const lines = section();
    const ruleOneLine = lineOpening(lines, `${InWords(ruleOne.length)} of them, `);
    expect(sorted(named(ruleOneLine, ids))).toEqual(sorted(ruleOne.map(({ id }) => shortId(id))));
    const line = lineOpening(lines, `${InWords(stated.length)} state \`didResolutions: 0\``);
    expect(line).toContain(` the ${inWords(ruleOne.length)} refused by rule 1 `);
    expect(line).toContain(` the ${inWords(beforeResolution.length)} \`-before-resolution\` vectors of rule 5.`);
    expect(sorted(new Set([...named(line, ids), ...named(ruleOneLine, ids), ...beforeResolution.map(({ id }) => shortId(id))])))
      .toEqual(sorted(stated.map(({ id }) => shortId(id))));
  });

  it('counts and names the vectors that expect fail', async () => {
    const all = Object.values(await cardAttestationVectorGroups()).flat();
    const failing = all.filter(({ expected }) => expected === 'fail');
    const line = lineOpening(section(), `${InWords(failing.length)} expect \`fail\`, `);
    expect(sorted(named(line, new Set(all.map(({ id }) => shortId(id)))))).toEqual(sorted(failing.map(({ id }) => shortId(id))));
  });

  it('counts the Cards of a human whose id is a did:key, and names those whose credential meets its requirement', async () => {
    const all = Object.values(await cardAttestationVectorGroups()).flat();
    const didKey = all.filter((vector) => String((inputOf(vector).card as { id?: unknown }).id).startsWith('did:key:'));
    const meeting = didKey.filter((vector) => (reportOf(vector).requiredAttestations ?? []).some(({ met }) => met));
    const line = lineOpening(section(), `${InWords(didKey.length)} vectors verify the Card of a human whose \`id\` is a did:key, and in ${inWords(meeting.length)}, `);
    expect(sorted(named(line, new Set(all.map(({ id }) => shortId(id)))))).toEqual(sorted(meeting.map(({ id }) => shortId(id))));
  });

  it('counts and names the vectors of the file that give a list of codes', async () => {
    const vectors = await attestationVectors();
    const listing = vectors.filter((vector) => codesOf(reportOf(vector)).some(Array.isArray));
    const line = lineOpening(section(), `${InWords(listing.length)} of the file's vectors give a list of codes: `);
    expect(sorted(named(line, new Set(vectors.map(({ id }) => shortId(id)))))).toEqual(sorted(listing.map(({ id }) => shortId(id))));
  });

  it('counts and names the cases only the reference suite holds', async () => {
    const reference = JSON.parse(readFileSync(join(REFERENCE_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8')) as ReferenceFile;
    const all = Object.values(await cardAttestationVectorGroups()).flat();
    const line = lineOpening(section(), `${InWords(reference.vectors.length)} cases are in the reference suite alone, `);
    expect(sorted(named(line, new Set(all.map(({ id }) => shortId(id)))))).toEqual(sorted(reference.vectors.map(({ id }) => shortId(id))));
  });

  it('states, while the suite is 1.17.0, the vectors it adds, the suite\'s total and the vectors of the reference suite', async () => {
    if ((SUITE_VERSION as string) !== '1.17.0') return;
    const added = (await cardAttestationVectorFile()).vectors.length;
    const total = loadVectors().length;
    const more = (await cardAttestationReferenceFile()).vectors.length;
    lineOpening(section(), `Suite 1.17.0 adds the ${added} vectors of \`entity-card-attestation.json\`, for ${total} vectors total (SPEC-ENTITY-CARD.md §4.1.2, §9.2), and the reference suite holds ${inWords(more)} more `);
    const upgrading = docLines('UPGRADING.md').join('\n');
    expect(upgrading).toContain(`The suite adds ${added} \`entity-card\` vectors in \`entity-card-attestation.json\`, for ${total} vectors:`);
    expect(upgrading).toContain(`The reference suite holds ${inWords(more)} more,`);
    expect(JSON.parse(readFileSync(join(VECTORS_DIR, '..', 'SUITE-MANIFEST.json'), 'utf8')).vectorCount).toBe(total);
  });
});
