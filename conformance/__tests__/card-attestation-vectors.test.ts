/**
 * The Entity Card attestation vectors (suite 1.17.0) hold SPEC-ENTITY-CARD.md §4.1.2 one case at a
 * time: each rule of its **Checks**, each step of **Deciding a requirement**, and the capability
 * context of §9.2. They are generated from fixed test keys at a fixed time, so the committed file is
 * exactly what `pnpm run conformance:generate:card-attestation` writes. The runner holds an
 * adapter's report of each Card to what its vector states, a refused Card's included, so an
 * adapter passes none of them by its outcome alone; here each status list is also held to the bits
 * it was made with.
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
  cardAttestationVectorFile,
  gzipFixed,
  unservedIssuerJwt,
  unservedIssuerObject,
  unservedIssuerVcJwt,
} from '../card-attestation-vectors.js';
import { VECTORS_DIR, loadVectors } from '../loader.js';
import { vectorFileText } from '../numbers-as-written.js';
import { ReferenceConformanceAdapter, entityCardReport } from '../reference-adapter.js';
import { entityCardReportMismatch, runConformance } from '../runner.js';
import type { AdapterResult, ConformanceVector, EntityCardExpectation, EntityCardInput, EntityCardReport } from '../types.js';

/** The vectors of the file, as the loader reads them. */
async function attestationVectors(): Promise<ConformanceVector[]> {
  const ids = new Set((await cardAttestationVectorFile()).vectors.map(({ id }) => id));
  return loadVectors().filter(({ id }) => ids.has(id));
}

const inputOf = (vector: ConformanceVector): EntityCardInput => vector.input as EntityCardInput;

/** What `vector` says a verifier reports of its Card. */
const reportOf = (vector: ConformanceVector): EntityCardExpectation => vector.expectedReport!;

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
  'attestation-subject-percent-encoded',
  'attestation-subject-colon-encoded',
  'attestation-kyc-about-agent',
  'attestation-kyb-about-human',
  'attestation-subject-host-kelvin-sign',
  'attestation-subject-not-utf8',
  'attestation-issuer-other-party',
  'attestation-issuer-not-normal-form',
  'attestation-issuer-webvh-not-normal-form',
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
  'attestation-proof-created-date-only',
  'attestation-proof-created-no-offset',
  'attestation-proof-created-before-resolution',
  'attestation-proof-created-offset',
  'attestation-jwt-no-kid',
  'attestation-jwt-no-kid-second-key',
  'attestation-jwt-kid-fragment-alone',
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
  'attestation-status-index-past-end',
  'attestation-status-index-not-digits-unserved',
  'attestation-status-index-not-digits-no-checker',
  'attestation-status-index-not-digits-then-clear',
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
];

describe('the committed Entity Card attestation vector file', () => {
  it('is what its generator writes, on every run', async () => {
    const committed = readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8').replace(/\r\n/g, '\n');
    expect(vectorFileText(await cardAttestationVectorFile(), CARD_ATTESTATION_VECTOR_FILE, [])).toBe(committed);
    expect(vectorFileText(await cardAttestationVectorFile(), CARD_ATTESTATION_VECTOR_FILE, [])).toBe(committed);
  });

  it('holds its integer beyond 2^53 - 1 as an integer every JSON parser reads as written', async () => {
    const committed = readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8');
    expect(committed.match(/"headcount": 9007199254740992\n/g)).toHaveLength(1);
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

  it('states as transient exactly the codes the package says are', () => {
    const codes = Object.values(REFUSAL_CODES) as string[];
    expect(codes.filter((code) => isTransientRefusal(code)).sort()).toEqual([...TRANSIENT_CODES].sort());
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

  it('holds each case of SPEC-ENTITY-CARD.md §4.1.2 in a vector of its own', async () => {
    const vectors = await attestationVectors();
    expect(vectors.map(({ id }) => id)).toEqual(CASES.map((name) => `entity-card/${name}`));
    expect(vectors.every(({ category }) => category === 'entity-card')).toBe(true);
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
    return input === this.vector.input && result.report !== undefined ? { ...result, report: this.change(result.report) } : result;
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
  it('reports what each vector states, and refuses a Card exactly when the vector expects fail', async () => {
    for (const vector of await attestationVectors()) {
      const input = inputOf(vector);
      const result = await entityCardReport(input);
      const { report } = await new ReferenceConformanceAdapter().verifyEntityCard(input);
      expect(entityCardReportMismatch(report!, reportOf(vector)), vector.id).toBeUndefined();
      expect(result.ok, vector.id).toBe(vector.expected === 'pass');
      expect(result.code, vector.id).toBe(reportOf(vector).code);
    }
  });

  it('passes every vector of the file in the runner', async () => {
    const vectors = await attestationVectors();
    expect(await failedBy(new ReferenceConformanceAdapter(), vectors)).toEqual([]);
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

  it('fails a vector refused before resolution whose verifier the adapter says resolved a DID, and only that one', async () => {
    const id = 'entity-card/attestation-proof-created-date-only';
    const vectors = await attestationVectors();
    expect(reportOf(vectorOf(vectors, id)).didResolutions).toBe(0);
    const adapter = new ChangedReport(vectorOf(vectors, id), (report) => ({ ...report, didResolutions: 1 }));
    const report = await runConformance(adapter, vectors);
    expect(report.results.filter(({ ok }) => !ok).map((result) => [result.id, result.detail])).toEqual([
      [id, 'another report of the Card: DID resolutions: expected 0, got 1'],
    ]);
  });

  it('fails each vector that states how many DIDs were resolved for an adapter that does not count them, and only those', async () => {
    const vectors = await attestationVectors();
    const counted = vectors.filter((vector) => reportOf(vector).didResolutions !== undefined).map(({ id }) => id);
    expect(counted.length).toBeGreaterThan(0);
    const uncounted = new (class extends ReferenceConformanceAdapter {
      override async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
        const result = await super.verifyEntityCard(input);
        if (result.report === undefined) return result;
        const { didResolutions: _dropped, ...report } = result.report;
        return { ...result, report };
      }
    })();
    expect(await failedBy(uncounted, vectors)).toEqual(counted);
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
  /** The input of the vector `id`, its Card carrying `vc` as its one KYB attestation. */
  async function carrying(id: string, vc: unknown): Promise<EntityCardInput> {
    const input = inputOf((await attestationVectors()).find((vector) => vector.id === id)!);
    return { ...input, card: { ...(input.card as Record<string, unknown>), attestations: [{ type: 'KYBCredential', vc }] } };
  }

  // It verifies three credentials in the setting of each of thirty vectors: about a second alone,
  // and five under the whole suite's load, so its timeout guards against a hang and bounds nothing.
  it('are did_unavailable when well formed, as an object and as a JWT, where each pre-resolution vector is refused for its proof or its form', { timeout: 30_000 }, async () => {
    const wellFormed = [unservedIssuerObject(), unservedIssuerJwt({ alg: 'EdDSA', typ: 'vc+jwt', kid: UNSERVED_WEB_ISSUER_KEY }), unservedIssuerVcJwt()];
    for (const id of [
      'entity-card/attestation-forged',
      'entity-card/attestation-forged-expired',
      'entity-card/attestation-proof-no-purpose',
      'entity-card/attestation-proof-cryptosuite-before-resolution',
      'entity-card/attestation-jwt-alg-before-resolution',
      'entity-card/attestation-jwt-kid-bare-fragment-before-resolution',
      'entity-card/attestation-jwt-crit-b64-before-resolution',
      'entity-card/attestation-jwt-signature-short-before-resolution',
      'entity-card/attestation-jwt-signature-empty-before-resolution',
      'entity-card/attestation-proof-previous-proof-before-resolution',
      'entity-card/attestation-proof-key-no-fragment-before-resolution',
      'entity-card/attestation-proof-created-date-only',
      'entity-card/attestation-proof-created-before-resolution',
      'entity-card/attestation-string-lone-surrogate',
      'entity-card/attestation-status-no-type',
      'entity-card/attestation-status-type-empty',
      'entity-card/attestation-status-no-purpose',
      'entity-card/attestation-type-no-verifiable-credential',
      'entity-card/attestation-issuer-not-a-did',
      'entity-card/attestation-subject-not-a-did',
      'entity-card/attestation-subject-array-of-two',
      'entity-card/attestation-v2-valid-until-no-offset',
      'entity-card/attestation-v1-expiration-date-no-offset',
      'entity-card/attestation-proof-expires-date-only',
      'entity-card/attestation-proof-expires-number',
      'entity-card/attestation-jwt-exp-not-numeric-date',
      'entity-card/attestation-jwt-nbf-not-numeric-date',
      'entity-card/attestation-provider-empty',
      'entity-card/attestation-issuer-percent-encoded',
      'entity-card/attestation-jwt-kid-hash-alone-before-resolution',
    ]) {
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
