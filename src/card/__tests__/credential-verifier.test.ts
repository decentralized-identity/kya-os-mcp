/**
 * The library's verifiers of the credentials a Card carries, `createAttestationVerifier` and
 * `createCapabilityVerifier` (SPEC-ENTITY-CARD §4.1.2, §9.2, §10.4), checked against credentials a
 * real did:key issuer signed, with eddsa-jcs-2022 and as EdDSA VC-JWTs, and a real Bitstring Status
 * List: each answers verified only for a credential of the expected type, about the expected
 * subject, inside its window, from a trusted issuer, whose proof verifies and whose status is read
 * and clear, and otherwise names the first rule the credential broke.
 */
import { describe, expect, it, vi } from 'vitest';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import { createDidWebResolver } from '../../delegation/did-web-resolver.js';
import type { DIDDocument, DIDResolver } from '../../delegation/vc-verifier.types.js';
import type { SafeFetch } from '../../utils/safe-fetch-types.js';
import { DeadlineExceededError } from '../../utils/deadline.js';
import {
  createAttestationVerifier,
  createCapabilityVerifier,
  signCardCredential,
  type CardCredentialVerifierOptions,
} from '../credential-verifier.js';
import { createRevocationChecker, type BitstringRevocationChecker } from '../revocation.js';
import { createStatusListProofVerifier } from '../status-list-proof.js';
import type { Attestation, Capability } from '../schema.js';
import { verifyCard, type AttestationVerdict } from '../verify.js';
import { codedAs } from '../../__tests__/utils/refusal-coding.js';
import { RefusalError } from '../../utils/refusal.js';
import type { RefusalCode } from '../../refusal-codes.js';
import {
  ATTESTATION_V1,
  CAPABILITY_V1,
  DAY_MS,
  VC_V1,
  VC_V2,
  asVc11,
  capabilityCredential,
  iso,
  jwtCredential,
  kybCredential,
  kycCredential,
  signedCredential,
  unsignedCredential,
} from './attestation-helpers.js';
import { STATUS_URL, identity, serve, serveAt, signEddsaJcs2022, statusList, type TestIdentity } from './signed-chain-helpers.js';

const didResolver = createDidKeyResolver();
const issuer = identity();
const ORG = 'did:web:example.com';
const PERSON = 'did:web:example.com:people:dana';
const ENTITY = 'did:web:example.com:agents:pay';
const ENTRY = { type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: STATUS_URL };

/** A status list checker that reads `issuer`'s list, with `revoked` bits set, verifying its proof. */
const checkerOf = (revoked: number[] = [], signer: TestIdentity = issuer): BitstringRevocationChecker =>
  createRevocationChecker({ fetch: serve(statusList(signer, revoked)), verifyStatusList: createStatusListProofVerifier({ didResolver }) });
/** A suspension checker over the issuer's list with `suspended` bits set, as `checkerOf` is a revocation one. */
const suspensionCheckerOf = (suspended: number[] = []): BitstringRevocationChecker =>
  createRevocationChecker({ fetch: serve(statusList(issuer, suspended)), statusPurpose: 'suspension', verifyStatusList: createStatusListProofVerifier({ didResolver }) });

const never = <T>(): Promise<T> => new Promise<T>(() => undefined);

/** What the attestation verifier built with `options` answers for `attestation` about `subjectDid`. */
async function verdictOf(
  attestation: Attestation,
  subjectDid: string,
  options: Partial<CardCredentialVerifierOptions> = {},
  trustedIssuers: readonly string[] = [issuer.did],
): Promise<AttestationVerdict> {
  const answer = await createAttestationVerifier({ didResolver, ...options })(attestation, { subjectDid, trustedIssuers });
  if (typeof answer === 'boolean') throw new Error('the library verifier answers a verdict, never a bare boolean');
  return answer;
}

/** A did:key resolver whose documents list each key under `authentication` alone, not `assertionMethod`. */
const authenticationOnly: DIDResolver = {
  resolve: async (did) => {
    const document = await didResolver.resolve(did);
    return document && { ...document, assertionMethod: [] };
  },
};

/** A refusal with `code`, whatever its reason. */
const refusedAs = (code: Parameters<typeof codedAs>[0]) => ({ verified: false, code, reason: expect.any(String) as string });

describe('createAttestationVerifier', () => {
  it('verifies a KYB credential about the subject, signed with eddsa-jcs-2022 by a trusted issuer', async () => {
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }, ORG)).toEqual({ verified: true });
  });

  it.each(['IAL1', 'IAL2', 'IAL3'])('verifies a KYC credential at %s', async (level) => {
    expect(await verdictOf({ type: 'KYCCredential', vc: kycCredential(issuer, PERSON, level) }, PERSON)).toEqual({ verified: true });
  });

  it('verifies one issued as a VC-JWT, with the credential in its vc claim or as its payload', async () => {
    const unsigned = unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, claims: { verificationLevel: 'IAL2' } });
    for (const form of ['vc-claim', 'payload'] as const) {
      expect(await verdictOf({ type: 'KYCCredential', vc: jwtCredential(issuer, unsigned, { form }) }, PERSON)).toEqual({ verified: true });
    }
  });

  it('verifies one the issuer signed with signCardCredential', async () => {
    const vc = await signCardCredential(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), {
      kid: issuer.method,
      alg: 'EdDSA',
      signRaw: async (data: Uint8Array) => (await import('node:crypto')).sign(null, data, issuer.privateKey).toString('base64url'),
    } as never);
    expect(vc.proof).toMatchObject({ cryptosuite: 'eddsa-jcs-2022', proofPurpose: 'assertionMethod', verificationMethod: issuer.method });
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual({ verified: true });
  });

  it('verifies one holding an integer beyond 2^53 in an embedded @context object, which RFC 8785 writes digit for digit (rule 1(h))', async () => {
    const signer = {
      kid: issuer.method,
      alg: 'EdDSA',
      signRaw: async (data: Uint8Array) => (await import('node:crypto')).sign(null, data, issuer.privateKey).toString('base64url'),
    } as never;
    const unsigned = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const contexts = [...(unsigned['@context'] as unknown[]), { ex: 'https://example.com/vocab#', revision: 2 ** 53 + 2 }];
    const vc = await signCardCredential({ ...unsigned, '@context': contexts }, signer);
    expect(vc['@context']).toEqual(contexts);
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual({ verified: true });
  });

  it('signs a VC Data Model 1.1 credential with the data integrity context listed last, and any other as it is', async () => {
    const signer = {
      kid: issuer.method,
      alg: 'EdDSA',
      signRaw: async (data: Uint8Array) => (await import('node:crypto')).sign(null, data, issuer.privateKey).toString('base64url'),
    } as never;
    const DATA_INTEGRITY = 'https://w3id.org/security/data-integrity/v2';
    const v11 = asVc11(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }));
    const signed11 = await signCardCredential(v11, signer);
    expect(signed11['@context']).toEqual([VC_V1, ATTESTATION_V1, DATA_INTEGRITY]);
    expect((signed11.proof as Record<string, unknown>)['@context']).toEqual([VC_V1, ATTESTATION_V1, DATA_INTEGRITY]);
    expect(await verdictOf({ type: 'KYBCredential', vc: signed11 }, ORG)).toEqual({ verified: true });
    const listed = { ...v11, '@context': [VC_V1, ATTESTATION_V1, DATA_INTEGRITY] };
    expect((await signCardCredential(listed, signer))['@context']).toEqual([VC_V1, ATTESTATION_V1, DATA_INTEGRITY]);
    const v2 = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    expect((await signCardCredential(v2, signer))['@context']).toEqual([VC_V2, ATTESTATION_V1]);
    // A 1.1 credential that states a BitstringStatusListEntry also lists the status context, which maps its terms.
    const STATUS = 'https://www.w3.org/ns/credentials/status/v1';
    const withStatus: Record<string, unknown> = { ...v11, credentialStatus: [{ type: 'StatusList2021Entry' }, ENTRY] };
    expect((await signCardCredential(withStatus, signer))['@context']).toEqual([VC_V1, ATTESTATION_V1, STATUS, DATA_INTEGRITY]);
    const integrityListed = { ...withStatus, '@context': [VC_V1, ATTESTATION_V1, DATA_INTEGRITY] };
    expect((await signCardCredential(integrityListed, signer))['@context']).toEqual([VC_V1, ATTESTATION_V1, DATA_INTEGRITY, STATUS]);
    const otherStatus: Record<string, unknown> = { ...v11, credentialStatus: { type: 'StatusList2021Entry' } };
    expect((await signCardCredential(otherStatus, signer))['@context']).toEqual([VC_V1, ATTESTATION_V1, DATA_INTEGRITY]);
    const v2Status: Record<string, unknown> = { ...v2, credentialStatus: ENTRY };
    expect((await signCardCredential(v2Status, signer))['@context']).toEqual([VC_V2, ATTESTATION_V1]);
    // An entry whose type is an array that lists BitstringStatusListEntry is one.
    const arrayTyped: Record<string, unknown> = { ...v11, credentialStatus: { ...ENTRY, type: ['BitstringStatusListEntry', 'ExtraStatusEntry'] } };
    expect((await signCardCredential(arrayTyped, signer))['@context']).toEqual([VC_V1, ATTESTATION_V1, STATUS, DATA_INTEGRITY]);
  });

  it('signs and verifies a credential that holds an integer beyond 2^53, which RFC 8785 writes as any finite number', async () => {
    const signer = {
      kid: issuer.method,
      alg: 'EdDSA',
      signRaw: async (data: Uint8Array) => (await import('node:crypto')).sign(null, data, issuer.privateKey).toString('base64url'),
    } as never;
    const vc = await signCardCredential(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, claims: { headcount: 2 ** 53 } }), signer);
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual({ verified: true });
    // Read back from its JSON text, as a verifier receives it, it still verifies; one integer more, written after signing, does not.
    expect(await verdictOf({ type: 'KYBCredential', vc: JSON.parse(JSON.stringify(vc)) }, ORG)).toEqual({ verified: true });
    const changed = { ...vc, credentialSubject: { ...(vc.credentialSubject as object), headcount: 2 ** 53 + 2 } };
    expect(await verdictOf({ type: 'KYBCredential', vc: changed }, ORG)).toEqual(refusedAs('invalid_proof'));
  });

  it('refuses a kind it does not check as claim_unverified', async () => {
    expect(await verdictOf({ type: 'AgentDeploymentCredential', vc: kybCredential(issuer, ORG) }, ORG)).toEqual({
      verified: false,
      code: 'claim_unverified',
      reason: '"AgentDeploymentCredential" is not an attestation kind this verifier checks',
    });
  });

  it('refuses a credential that lists both kinds, or does not list the attestation context, as attestation_malformed', async () => {
    const both = kybCredential(issuer, ORG, { type: ['VerifiableCredential', 'KYBCredential', 'KYCCredential'] });
    expect(await verdictOf({ type: 'KYBCredential', vc: both }, ORG)).toEqual({
      verified: false,
      code: 'attestation_malformed',
      reason: "the credential's type lists more than one kind, KYBCredential and KYCCredential, where a credential is of one kind",
    });
    const bare = kybCredential(issuer, ORG, { '@context': [VC_V2] });
    expect(await verdictOf({ type: 'KYBCredential', vc: bare }, ORG)).toEqual({
      verified: false,
      code: 'attestation_malformed',
      reason: expect.stringContaining('which defines KYBCredential') as string,
    });
  });

  it('refuses a credential whose type is not the attestation label as attestation_malformed', async () => {
    expect(await verdictOf({ type: 'KYCCredential', vc: kybCredential(issuer, PERSON) }, PERSON)).toEqual(refusedAs('attestation_malformed'));
  });

  it('refuses a KYC credential at a level outside IAL1 to IAL3 as attestation_malformed', async () => {
    expect(await verdictOf({ type: 'KYCCredential', vc: kycCredential(issuer, PERSON, 'basic') }, PERSON)).toEqual(refusedAs('attestation_malformed'));
  });

  it('refuses a credential about another subject, such as one copied from another Card, as attestation_subject_mismatch', async () => {
    const copied = kybCredential(issuer, 'did:web:other.example');
    expect(await verdictOf({ type: 'KYBCredential', vc: copied }, ORG)).toEqual({
      verified: false,
      code: 'attestation_subject_mismatch',
      reason: 'the credential is about "did:web:other.example", which is not the party it was expected to be about',
    });
  });

  it('refuses an expired credential as attestation_expired, and one not yet valid as attestation_not_yet_valid', async () => {
    const expired = kybCredential(issuer, ORG, { validUntil: iso(-DAY_MS) });
    const early = kybCredential(issuer, ORG, { validFrom: iso(DAY_MS) });
    expect(await verdictOf({ type: 'KYBCredential', vc: expired }, ORG)).toEqual(refusedAs('attestation_expired'));
    expect(await verdictOf({ type: 'KYBCredential', vc: early }, ORG)).toEqual(refusedAs('attestation_not_yet_valid'));
  });

  it('reads a start finer than a millisecond at the millisecond after it, and an end at the one before, so the window is never wider than stated', async () => {
    const now = Date.now();
    // 0.5 ms past the instant a millisecond date-time names, as RFC 3339 lets a fraction run on.
    const halfPast = (ms: number): string => new Date(ms).toISOString().replace('Z', '5Z');
    const at = { now: () => now };
    const tolerance = 120_000;
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { validFrom: halfPast(now + tolerance) }) }, ORG, at))
      .toEqual(refusedAs('attestation_not_yet_valid'));
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { validFrom: new Date(now + tolerance).toISOString() }) }, ORG, at))
      .toMatchObject({ verified: true });
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { validUntil: halfPast(now - tolerance - 1) }) }, ORG, at))
      .toEqual(refusedAs('attestation_expired'));
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { validUntil: new Date(now - tolerance).toISOString() }) }, ORG, at))
      .toMatchObject({ verified: true });
  });

  it('reads the window at the clock it is given', async () => {
    const vc = kybCredential(issuer, ORG);
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { now: () => Date.now() + 60 * DAY_MS })).toEqual(refusedAs('attestation_expired'));
  });

  it('refuses a clock that throws or gives no time as configuration_error', async () => {
    const vc = kybCredential(issuer, ORG);
    const throwing = () => {
      throw new Error('no clock');
    };
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { now: throwing })).toEqual({
      verified: false, code: 'configuration_error', reason: 'the clock (now) threw',
    });
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { now: () => Number.NaN })).toEqual(refusedAs('configuration_error'));
  });

  it('refuses a credential from an issuer trustedIssuers does not list as untrusted_issuer, before reading its proof', async () => {
    const resolve = vi.fn(didResolver.resolve);
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }, ORG, { didResolver: { resolve } }, [identity().did])).toEqual({
      verified: false,
      code: 'untrusted_issuer',
      reason: `the credential's issuer "${issuer.did}" is not one trustedIssuers lists`,
    });
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }, ORG, {}, [])).toEqual(refusedAs('untrusted_issuer'));
    expect(resolve).not.toHaveBeenCalled();
  });

  it('refuses a credential signed by a key its issuer does not hold: key_not_authorized naming the forger key, invalid_proof naming the issuer one', async () => {
    const forger = identity();
    const forged = signedCredential(issuer, { type: 'KYBCredential', subject: ORG }, forger);
    expect(await verdictOf({ type: 'KYBCredential', vc: forged }, ORG)).toEqual(refusedAs('key_not_authorized'));
    const claimed = signEddsaJcs2022(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), forger, { verificationMethod: issuer.method });
    expect(await verdictOf({ type: 'KYBCredential', vc: claimed }, ORG)).toEqual({
      verified: false,
      code: 'invalid_proof',
      reason: "the credential's proof does not verify: The proof's signature does not verify",
    });
    const unsigned = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const forgedJwt = jwtCredential(issuer, unsigned, { signer: forger });
    expect(await verdictOf({ type: 'KYBCredential', vc: forgedJwt }, ORG)).toEqual(refusedAs('invalid_proof'));
  });

  it('reports a forged credential by its proof, never as its issuer\'s credential gone out of date, in either form', async () => {
    const forger = identity();
    for (const members of [{ validUntil: iso(-DAY_MS) }, { validFrom: iso(DAY_MS) }]) {
      const forged = signedCredential(issuer, { type: 'KYBCredential', subject: ORG, members }, forger);
      expect(await verdictOf({ type: 'KYBCredential', vc: forged }, ORG)).toEqual(refusedAs('key_not_authorized'));
      const forgedJwt = jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG, members }), { signer: forger });
      expect(await verdictOf({ type: 'KYBCredential', vc: forgedJwt }, ORG)).toEqual(refusedAs('invalid_proof'));
    }
  });

  it('refuses a credential changed after it was signed as invalid_proof', async () => {
    const vc = kycCredential(issuer, PERSON, 'IAL1');
    const raised = { ...vc, credentialSubject: { ...(vc.credentialSubject as object), verificationLevel: 'IAL3' } };
    expect(await verdictOf({ type: 'KYCCredential', vc: raised }, PERSON)).toEqual(refusedAs('invalid_proof'));
  });

  it('refuses a credential signed by a key its issuer does not list under assertionMethod as key_not_authorized, in either form', async () => {
    const vc = kybCredential(issuer, ORG);
    const jwt = jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }));
    for (const credential of [vc, jwt]) {
      expect(await verdictOf({ type: 'KYBCredential', vc: credential }, ORG, { didResolver: authenticationOnly })).toEqual({
        verified: false,
        code: 'key_not_authorized',
        reason: expect.stringContaining('not found under assertionMethod') as string,
      });
    }
  });

  it('refuses a proof made for another purpose than assertionMethod as key_not_authorized', async () => {
    const vc = signEddsaJcs2022(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), issuer, { proofPurpose: 'authentication' });
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual({
      verified: false,
      code: 'key_not_authorized',
      reason: `the credential's proof does not verify: Proof purpose "authentication" is not assertionMethod`,
    });
  });

  it('refuses as invalid_proof a proof that states no @context but signed the credential\'s, the 1.x shape of delegations and status lists alone', async () => {
    const vc = signEddsaJcs2022(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), issuer, {}, 'legacy');
    expect(vc.proof).not.toHaveProperty('@context');
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual(refusedAs('invalid_proof'));
    const standard = signEddsaJcs2022(unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), issuer);
    expect(await verdictOf({ type: 'KYBCredential', vc: standard }, ORG)).toEqual({ verified: true });
  });

  it('refuses a JWT whose kid names a key of another DID as key_not_authorized', async () => {
    const other = identity();
    const jwt = jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), { header: { kid: other.method } });
    expect(await verdictOf({ type: 'KYBCredential', vc: jwt }, ORG)).toEqual(refusedAs('key_not_authorized'));
  });

  it('holds a proof to the details SPEC-ENTITY-CARD §4.1.2 rule 5 states', async () => {
    const unsigned = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const kyb = (vc: string | Record<string, unknown>) => verdictOf({ type: 'KYBCredential', vc }, ORG);
    // A JWT's key: the one its kid names, as a DID URL or the fragment of one, or the issuer's first assertionMethod key.
    expect(await kyb(jwtCredential(issuer, unsigned, { header: { kid: undefined } }))).toEqual({ verified: true });
    expect(await kyb(jwtCredential(issuer, unsigned, { header: { kid: `#${issuer.method.split('#')[1]}` } }))).toEqual({ verified: true });
    // Signed with EdDSA, or Ed25519, the name RFC 9864 registers for it: an Ed25519 signature under another alg is refused.
    expect(await kyb(jwtCredential(issuer, unsigned, { header: { alg: 'Ed25519' } }))).toEqual({ verified: true });
    expect(await kyb(jwtCredential(issuer, unsigned, { header: { alg: 'ES256' } }))).toEqual({
      verified: false,
      code: 'invalid_proof',
      reason: `the credential's JWT is signed with the alg "ES256", neither "EdDSA" nor "Ed25519"`,
    });
    // A JWT's iss alone names the issuer.
    const { issuer: _named, ...unnamed } = unsigned;
    expect(await kyb(jwtCredential(issuer, unnamed))).toEqual({ verified: true });
    // A Data Integrity proof made for no purpose is not one made for assertionMethod.
    const { proofPurpose: _purpose, ...purposeless } = kybCredential(issuer, ORG).proof as Record<string, unknown>;
    expect(await kyb({ ...kybCredential(issuer, ORG), proof: purposeless })).toEqual(refusedAs('key_not_authorized'));
  });

  it('refuses a JWT it can never verify, for its alg, its JWS extensions or its kid, before it resolves the issuer, so an issuer that is down changes nothing', async () => {
    const unsigned = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const resolve = vi.fn(async (): Promise<DIDDocument | null> => {
      throw new Error('ECONNRESET');
    });
    const down = { didResolver: { resolve } };
    for (const [header, code] of [
      [{ alg: 'ES256' }, 'invalid_proof'],
      [{ alg: 'none' }, 'invalid_proof'],
      [{ alg: undefined }, 'invalid_proof'],
      [{ crit: ['b64'], b64: false }, 'invalid_proof'],
      [{ b64: false }, 'invalid_proof'],
      [{ crit: ['exp'], exp: 1 }, 'invalid_proof'],
      [{ kid: identity().method }, 'key_not_authorized'],
      [{ kid: '' }, 'key_not_authorized'],
      [{ kid: '#' }, 'key_not_authorized'],
      [{ kid: issuer.method.split('#')[1] }, 'key_not_authorized'],
      [{ kid: issuer.did }, 'key_not_authorized'],
      [{ kid: `${issuer.did}#` }, 'key_not_authorized'],
      [{ kid: `${issuer.did}?versionId=1#${issuer.method.split('#')[1]}` }, 'key_not_authorized'],
      [{ kid: `${issuer.did}/keys#${issuer.method.split('#')[1]}` }, 'key_not_authorized'],
    ] as const) {
      expect(await verdictOf({ type: 'KYBCredential', vc: jwtCredential(issuer, unsigned, { header }) }, ORG, down), JSON.stringify(header)).toEqual(
        refusedAs(code),
      );
    }
    // A signature that is not 64 bytes is no Ed25519 signature, so it never waits on the issuer.
    const [head, body] = jwtCredential(issuer, unsigned).split('.') as [string, string, string];
    for (const bytes of [0, 1, 32, 63, 65]) {
      expect(await verdictOf({ type: 'KYBCredential', vc: `${head}.${body}.${Buffer.alloc(bytes, 7).toString('base64url')}` }, ORG, down), String(bytes)).toEqual({
        verified: false,
        code: 'invalid_proof',
        reason: `the credential's JWT signature is ${bytes} bytes, not the 64 of an Ed25519 signature`,
      });
    }
    expect(resolve).not.toHaveBeenCalled();
    expect(await verdictOf({ type: 'KYBCredential', vc: jwtCredential(issuer, unsigned, { header: { crit: ['b64'], b64: false } }) }, ORG, down)).toEqual({
      verified: false,
      code: 'invalid_proof',
      reason: `the credential's JWT header states "crit" and "b64", and a credential's JWT uses no JWS extension: RFC 7797 §7 forbids a JWT "b64", and "crit" names extensions this version does not define`,
    });
    expect(await verdictOf({ type: 'KYBCredential', vc: jwtCredential(issuer, unsigned, { header: { kid: issuer.did } }) }, ORG, down)).toEqual({
      verified: false,
      code: 'key_not_authorized',
      reason: `the JWT kid "${issuer.did}" is not a key of the issuer "${issuer.did}": neither the issuer's DID, then "#" and a fragment, nor "#" and a fragment alone`,
    });
    // A kid of the issuer's, as a DID URL or the fragment of one, is left to the issuer's DID document.
    for (const kid of [issuer.method, `#${issuer.method.split('#')[1]}`]) {
      expect(await verdictOf({ type: 'KYBCredential', vc: jwtCredential(issuer, unsigned, { header: { kid } }) }, ORG, down)).toEqual(
        refusedAs('did_unavailable'),
      );
    }
  });

  it('refuses a credential whose proof signs an @context other than the one it states, so an appended context is never read as signed', async () => {
    // Signed with the base context alone, then the attestation context appended: the proof states, and signs, the first.
    const signedWithout = kycCredential(issuer, PERSON, 'IAL3', { '@context': [VC_V2] });
    const appended = { ...signedWithout, '@context': [VC_V2, ATTESTATION_V1] };
    const resolve = vi.fn(didResolver.resolve.bind(didResolver));
    expect(await verdictOf({ type: 'KYCCredential', vc: appended }, PERSON, { didResolver: { resolve } })).toEqual({
      verified: false,
      code: 'attestation_malformed',
      reason: "the credential's proof signs an @context other than the one the credential states, so a context the credential lists is not signed",
    });
    expect(resolve).not.toHaveBeenCalled();
    // The same credential signed with the context it states verifies.
    expect(await verdictOf({ type: 'KYCCredential', vc: kycCredential(issuer, PERSON, 'IAL3') }, PERSON)).toEqual({ verified: true });
  });

  it('refuses a proof that states previousProof, or whose verificationMethod is not the issuer\'s DID then # and a fragment, before it resolves the issuer', async () => {
    const vc = kybCredential(issuer, ORG);
    const proof = vc.proof as Record<string, unknown>;
    const fragment = issuer.method.split('#')[1];
    const resolve = vi.fn(didResolver.resolve.bind(didResolver));
    for (const [change, code] of [
      [{ previousProof: 'urn:uuid:1' }, 'invalid_proof'],
      [{ previousProof: null }, 'invalid_proof'],
      [{ verificationMethod: issuer.did }, 'key_not_authorized'],
      [{ verificationMethod: `${issuer.did}#` }, 'key_not_authorized'],
      [{ verificationMethod: `#${fragment}` }, 'key_not_authorized'],
      [{ verificationMethod: fragment }, 'key_not_authorized'],
      [{ verificationMethod: `${issuer.did}?versionId=1#${fragment}` }, 'key_not_authorized'],
      [{ verificationMethod: `${issuer.did}/keys#${fragment}` }, 'key_not_authorized'],
    ] as const) {
      const verdict = await verdictOf({ type: 'KYBCredential', vc: { ...vc, proof: { ...proof, ...change } } }, ORG, { didResolver: { resolve } });
      expect(verdict, JSON.stringify(change)).toEqual(refusedAs(code));
    }
    expect(resolve).not.toHaveBeenCalled();
    expect(await verdictOf({ type: 'KYBCredential', vc: { ...vc, proof: { ...proof, previousProof: 'urn:uuid:1' } } }, ORG)).toEqual({
      verified: false,
      code: 'invalid_proof',
      reason: `the credential's proof does not verify: The proof states previousProof "urn:uuid:1", so it is a member of a proof chain, not one proof`,
    });
    // The same proof, unchanged, verifies.
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual({ verified: true });
  });

  it('refuses a VC Data Model 2.0 credential secured as a JWT payload that states no issuer, whatever its iss says', async () => {
    const { issuer: _named, ...unnamed } = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const vc = jwtCredential(issuer, unnamed, { form: 'payload', claims: { iss: issuer.did } });
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG)).toEqual({
      verified: false,
      code: 'attestation_malformed',
      reason: `the credential is a VC Data Model 2.0 credential, which must state its issuer (VC Data Model 2.0 §4.7), and states none: the JWT iss ("${issuer.did}") alone does not name it`,
    });
    // Stating its issuer, beside the same iss, it verifies.
    const named = jwtCredential(issuer, unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG }), { form: 'payload', claims: { iss: issuer.did } });
    expect(await verdictOf({ type: 'KYBCredential', vc: named }, ORG)).toEqual({ verified: true });
  });

  it('refuses a proof whose created is not a date as invalid_proof, before it resolves the issuer', async () => {
    const vc = kybCredential(issuer, ORG);
    const proof = vc.proof as Record<string, unknown>;
    const resolve = vi.fn(didResolver.resolve.bind(didResolver));
    for (const created of ['2026-01-01', '2026-01-01T00:00:00', '2026-02-30T00:00:00Z', 'yesterday', 1_767_225_600, null]) {
      const verdict = await verdictOf({ type: 'KYBCredential', vc: { ...vc, proof: { ...proof, created } } }, ORG, { didResolver: { resolve } });
      expect(verdict, JSON.stringify(created)).toEqual(refusedAs('invalid_proof'));
      expect((verdict as { reason: string }).reason).toMatch(/^the credential's proof does not verify: Proof created .* is not an RFC 3339 date-time with a time zone$/);
    }
    // A created whose T or Z is lower case is no xsd:dateTimeStamp, which VC-DI-EDDSA §3.3.5 requires.
    for (const created of ['2026-01-01t00:00:00Z', '2026-01-01T00:00:00z', '2026-01-01t00:00:00z']) {
      const verdict = await verdictOf({ type: 'KYBCredential', vc: { ...vc, proof: { ...proof, created } } }, ORG, { didResolver: { resolve } });
      expect(verdict, created).toEqual(refusedAs('invalid_proof'));
      expect((verdict as { reason: string }).reason).toMatch(/writes its T or Z in lower case, which an xsd:dateTimeStamp does not$/);
    }
    expect(resolve).not.toHaveBeenCalled();
    // A created with its offset from UTC is a date, and one signed so verifies.
    const signer = {
      kid: issuer.method,
      alg: 'EdDSA',
      signRaw: async (data: Uint8Array) => (await import('node:crypto')).sign(null, data, issuer.privateKey).toString('base64url'),
    } as never;
    const unsigned = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
    const offset = await signCardCredential(unsigned, signer, { created: '2026-01-01T09:00:00+09:00' });
    expect(await verdictOf({ type: 'KYBCredential', vc: offset }, ORG)).toEqual({ verified: true });
    // And one is never signed with a created that is not a date.
    await expect(signCardCredential(unsigned, signer, { created: '2026-01-01' })).rejects.toThrow(
      new TypeError('signCardCredential: created "2026-01-01" is not an RFC 3339 date-time with a time zone'),
    );
    await expect(signCardCredential(unsigned, signer, { created: '2026-01-01t00:00:00z' })).rejects.toThrow(
      new TypeError('signCardCredential: created "2026-01-01t00:00:00z" writes its T or Z in lower case, which an xsd:dateTimeStamp does not'),
    );
  });

  it('refuses a proof that is not one eddsa-jcs-2022 proof as invalid_proof', async () => {
    const vc = kybCredential(issuer, ORG);
    const proof = vc.proof as Record<string, unknown>;
    for (const odd of [{ ...proof, cryptosuite: 'ecdsa-rdfc-2019' }, [], [{ ...proof, cryptosuite: 'ecdsa-rdfc-2019' }], [proof, 'a proof'], 'a proof', { ...proof, proofValue: 'not-multibase' }]) {
      expect(await verdictOf({ type: 'KYBCredential', vc: { ...vc, proof: odd } }, ORG), JSON.stringify(odd)).toEqual(refusedAs('invalid_proof'));
    }
  });

  describe('a proof set (rule 5(a))', () => {
    const signer = {
      kid: issuer.method,
      alg: 'EdDSA',
      signRaw: async (data: Uint8Array) => (await import('node:crypto')).sign(null, data, issuer.privateKey).toString('base64url'),
    } as never;
    /** The issuer's credential about ORG with a proof set of `proofs`, each made over it without a proof. */
    const withProofs = (document: Record<string, unknown>, proofs: unknown[]): Record<string, unknown> => ({ ...document, proof: proofs });
    const twoProofs = async () => {
      const unsigned = unsignedCredential(issuer, { type: 'KYBCredential', subject: ORG });
      const { proof: first, ...document } = await signCardCredential(unsigned, signer, { created: '2026-01-01T00:00:00Z' });
      const { proof: second } = await signCardCredential(unsigned, signer, { created: '2026-01-02T00:00:00Z' });
      return { document, first: first as Record<string, unknown>, second: second as Record<string, unknown> };
    };
    /** A proof of a cryptosuite this version does not define, whose every member a read would refuse. */
    const otherSuite = {
      type: 'DataIntegrityProof',
      cryptosuite: 'ecdsa-rdfc-2019',
      verificationMethod: 'did:example:someone-else#key-1',
      proofPurpose: 'authentication',
      created: 'yesterday',
      expires: '2000-01-01T00:00:00Z',
      '@context': ['https://example.com/another-context'],
      proofValue: 'not-multibase',
    };

    it('verifies a set of one proof, a set of two proofs of the issuer, and a set beside a proof of another suite, which it does not read', async () => {
      const { document, first, second } = await twoProofs();
      const resolve = vi.fn(didResolver.resolve.bind(didResolver));
      for (const proofs of [[first], [first, second], [second, first], [otherSuite, first], [first, otherSuite, second]]) {
        expect(await verdictOf({ type: 'KYBCredential', vc: withProofs(document, proofs) }, ORG, { didResolver: { resolve } })).toEqual({ verified: true });
      }
      // One resolution of the issuer for each credential, however many of its proofs are read.
      expect(resolve).toHaveBeenCalledTimes(5);
    });

    it('refuses a set in which a proof it reads does not verify, whichever place it holds', async () => {
      const { document, first, second } = await twoProofs();
      const forged = { ...second, proofValue: first.proofValue };
      for (const proofs of [[first, forged], [forged, first]]) {
        expect(await verdictOf({ type: 'KYBCredential', vc: withProofs(document, proofs) }, ORG)).toEqual(refusedAs('invalid_proof'));
      }
    });

    it('gives the code of the check rule 5 names first that a proof fails, whatever the order of the set', async () => {
      const { document, first, second } = await twoProofs();
      const resolve = vi.fn(didResolver.resolve.bind(didResolver));
      // (b) before (d), each before the issuer is resolved.
      const otherPurpose = { ...first, proofPurpose: 'authentication' };
      const notBase58 = { ...second, proofValue: 'not-multibase' };
      for (const proofs of [[otherPurpose, notBase58], [notBase58, otherPurpose]]) {
        expect(await verdictOf({ type: 'KYBCredential', vc: withProofs(document, proofs) }, ORG, { didResolver: { resolve } })).toEqual(refusedAs('key_not_authorized'));
      }
      // A proof that fails before resolution decides though another would pass every check.
      expect(await verdictOf({ type: 'KYBCredential', vc: withProofs(document, [first, { ...second, created: 'yesterday' }]) }, ORG, { didResolver: { resolve } }))
        .toEqual(refusedAs('invalid_proof'));
      expect(resolve).not.toHaveBeenCalled();
      // (k) before (m): a key the document does not list decides before any signature is checked.
      const unlisted = { ...first, verificationMethod: `${issuer.did}#another-key` };
      const forged = { ...second, proofValue: first.proofValue };
      for (const proofs of [[forged, unlisted], [unlisted, forged]]) {
        expect(await verdictOf({ type: 'KYBCredential', vc: withProofs(document, proofs) }, ORG)).toEqual(refusedAs('key_not_authorized'));
      }
    });
  });

  it('refuses a credential that names a trusted issuer but carries another issuer signature, whichever it names', async () => {
    const trusted = identity();
    const impostor = signedCredential(trusted, { type: 'KYBCredential', subject: ORG }, issuer);
    expect(await verdictOf({ type: 'KYBCredential', vc: impostor }, ORG, {}, [trusted.did])).toEqual(refusedAs('key_not_authorized'));
  });

  it('refuses with the code of why the issuer DID document could not be read', async () => {
    const vc = kybCredential(issuer, ORG);
    const down: DIDResolver = { resolve: async () => { throw new Error('ECONNRESET'); } };
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { didResolver: down })).toEqual(refusedAs('did_unavailable'));
    expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { didResolver: { resolve: never }, dependencyTimeoutMs: 20 })).toMatchObject({
      verified: false,
      code: 'deadline_exceeded',
    });
  });

  it('refuses a did:key issuer that decodes to no Ed25519 key as did_invalid from the DID alone, never asking a resolver that says no why', async () => {
    const asked: string[] = [];
    const sayingNoWhy: DIDResolver = { resolve: async (did) => { asked.push(did); return null; } };
    const p256 = 'did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169';
    for (const did of [p256, `${issuer.did.slice(0, -1)}0`, `did:key:u${issuer.did.slice('did:key:z'.length)}`]) {
      const vc = kybCredential({ ...issuer, did, method: `${did}#key-1` }, ORG);
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { didResolver: sayingNoWhy }, [did])).toEqual({
        verified: false,
        code: 'did_invalid',
        reason: `Could not resolve issuer DID: "${did}" (the DID is not an Ed25519 did:key whose public key decodes)`,
      });
    }
    expect(asked).toEqual([]);
    // A did:key that decodes is asked for, and a resolver that finds it no document and says no why leaves it unavailable.
    expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }, ORG, { didResolver: sayingNoWhy })).toEqual(refusedAs('did_unavailable'));
    expect(asked).toEqual([issuer.did]);
  });

  describe('a credential that states a status', () => {
    const withStatus = kybCredential(issuer, ORG, { credentialStatus: ENTRY });

    it('is verified when the status list its issuer signed has its bit clear', async () => {
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: checkerOf() })).toEqual({ verified: true });
    });

    it('is refused as status_signer_untrusted, which asking again will not change, when its list is secured as a JWT, and as status_unavailable when its list is not JSON', async () => {
      const list = statusList(issuer, []);
      const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
      const jwt = `${encode({ alg: 'EdDSA', typ: 'vc+jwt' })}.${encode(list)}.${Buffer.alloc(64).toString('base64url')}`;
      const answering = (text: string): SafeFetch => async () => ({ ok: true, status: 200, json: async () => JSON.parse(text) as unknown, text: async () => text });
      const verifying = (text: string) => createRevocationChecker({ fetch: answering(text), verifyStatusList: createStatusListProofVerifier({ didResolver }) });
      for (const served of [jwt, `${jwt}\n`, JSON.stringify(jwt)]) {
        expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: verifying(served) }), served).toEqual(refusedAs('status_signer_untrusted'));
      }
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: verifying('<html>busy</html>') })).toEqual(refusedAs('status_unavailable'));
      // The same list as an object, served as text, is read.
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: verifying(JSON.stringify(list)) })).toEqual({ verified: true });
      // A checker that authenticates no list reads a JWT as it did, a body it cannot decode.
      expect(await createRevocationChecker({ fetch: answering(jwt) })(ENTRY, { credentialIssuer: issuer.did })).toMatchObject({ code: 'status_unavailable' });
    });

    it('is refused as attestation_revoked when its bit is set', async () => {
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: checkerOf([7]) })).toEqual({
        verified: false,
        code: 'attestation_revoked',
        reason: expect.stringMatching(/revoked/),
      });
    });

    it('is refused as status_signer_untrusted when the list is signed by another issuer than the credential', async () => {
      const verdict = await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: checkerOf([], identity()) });
      expect(verdict).toEqual(refusedAs('status_signer_untrusted'));
    });

    it('does not say a status bit is set when the checker revokes with no code or reason', async () => {
      const bare: BitstringRevocationChecker = async () => ({ revoked: true, fresh: false });
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: bare })).toEqual({
        verified: false,
        code: 'attestation_revoked',
        reason: 'the status list checker reports the credential revoked',
      });
    });

    it('is refused as configuration_error with no checker to read it', async () => {
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG)).toEqual({
        verified: false,
        code: 'configuration_error',
        reason: 'the credential states a status and no statusListChecker was supplied to read it',
      });
    });

    it('gives a code a checker throws as the credential\'s, as one it answers: a malformed entry as attestation_malformed, and never a bit it did not read', async () => {
      const throwing = (code: RefusalCode): BitstringRevocationChecker => async () => { throw new RefusalError(code, 'refused'); };
      const answering = (code: RefusalCode): BitstringRevocationChecker => async () => ({ revoked: true, fresh: false, code, reason: 'refused' });
      for (const checker of [throwing, answering]) {
        expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: checker('delegation_malformed') })).toMatchObject({ verified: false, code: 'attestation_malformed' });
      }
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: throwing('delegation_revoked') })).toMatchObject({ verified: false, code: 'status_unavailable' });
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: answering('delegation_revoked') })).toMatchObject({ verified: false, code: 'attestation_revoked' });
    });

    it('is refused as status_unavailable when the checker throws, and deadline_exceeded when it never answers', async () => {
      const throwing: BitstringRevocationChecker = async () => { throw new Error('boom'); };
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: throwing })).toEqual(refusedAs('status_unavailable'));
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: never, dependencyTimeoutMs: 20 })).toEqual(
        refusedAs('deadline_exceeded'),
      );
    });

    it('is refused as attestation_malformed when the checker cannot read the entry', async () => {
      const odd = kybCredential(issuer, ORG, { credentialStatus: { ...ENTRY, statusListIndex: 'seven' } });
      expect(await verdictOf({ type: 'KYBCredential', vc: odd }, ORG, { statusListChecker: checkerOf() })).toEqual(refusedAs('attestation_malformed'));
    });

    it('is refused as status_unavailable when the checker answers what is not a status', async () => {
      const odd: BitstringRevocationChecker = async () => 'clear' as never;
      expect(await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: odd })).toEqual(refusedAs('status_unavailable'));
    });

    it('asks the checker only once the proof verifies, naming the credential issuer', async () => {
      const checker = vi.fn(checkerOf());
      const forged = signedCredential(issuer, { type: 'KYBCredential', subject: ORG, members: { credentialStatus: ENTRY } }, identity());
      await verdictOf({ type: 'KYBCredential', vc: forged }, ORG, { statusListChecker: checker });
      expect(checker).not.toHaveBeenCalled();
      await verdictOf({ type: 'KYBCredential', vc: withStatus }, ORG, { statusListChecker: checker });
      expect(checker).toHaveBeenCalledWith(ENTRY, { credentialIssuer: issuer.did });
    });

    it.each<[string, Record<string, unknown>]>([
      ['is a BitstringStatusListEntry that states no statusPurpose', { type: 'BitstringStatusListEntry', statusListIndex: '7', statusListCredential: STATUS_URL }],
      ['is a BitstringStatusListEntry whose statusPurpose is not a string', { ...ENTRY, statusPurpose: ['revocation'] }],
      ['states no type', { statusPurpose: 'revocation', statusListIndex: '7', statusListCredential: STATUS_URL }],
      ['states a type that is not a string', { ...ENTRY, type: 7 }],
    ])('is refused as attestation_malformed, before its issuer is resolved or a list read, when an entry %s', async (_name, entry) => {
      const resolve = vi.fn(didResolver.resolve.bind(didResolver));
      const checker = vi.fn(checkerOf());
      const vc = kybCredential(issuer, ORG, { credentialStatus: [ENTRY, entry] });
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { didResolver: { resolve }, statusListChecker: checker })).toEqual(
        refusedAs('attestation_malformed'),
      );
      expect(resolve).not.toHaveBeenCalled();
      expect(checker).not.toHaveBeenCalled();
    });

    it('waits dependencyTimeoutMs in all on one credential, its resolution and each status read together', async () => {
      const after = <T>(ms: number, answer: () => Promise<T> | T): Promise<T> =>
        new Promise<T>((resolve, reject) => setTimeout(() => Promise.resolve().then(answer).then(resolve, reject), ms));
      const slowResolver: DIDResolver = { resolve: (did) => after(60, () => didResolver.resolve(did)) };
      const slowChecker: BitstringRevocationChecker = () => after(60, () => ({ revoked: false, fresh: true }));
      const vc = kybCredential(issuer, ORG, { credentialStatus: [ENTRY, { ...ENTRY, statusListIndex: '9' }] });
      const options = { didResolver: slowResolver, statusListChecker: slowChecker };
      // Each wait fits in 150 ms; the three together, 180 ms, do not.
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { ...options, dependencyTimeoutMs: 150 })).toEqual(refusedAs('deadline_exceeded'));
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { ...options, dependencyTimeoutMs: 600 })).toEqual({ verified: true });
    });

    it('reads each entry of an array of entries', async () => {
      const second = { ...ENTRY, statusListIndex: '9' };
      const vc = kybCredential(issuer, ORG, { credentialStatus: [ENTRY, second] });
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { statusListChecker: checkerOf([9]) })).toEqual(refusedAs('attestation_revoked'));
    });

    it('takes a set bit as the verdict though an entry before it could not be read, and the first read that failed only when no bit is set', async () => {
      const DOWN_URL = 'https://kyb.example/credentials/status/down';
      const down = { ...ENTRY, statusListIndex: '3', statusListCredential: DOWN_URL };
      const malformed = { ...ENTRY, statusListIndex: 'seven' };
      const set = { ...ENTRY, statusListIndex: '9' };
      const clear = { ...ENTRY, statusListIndex: '11' };
      const unsigned = { ...ENTRY, statusListIndex: '5', statusListCredential: 'https://kyb.example/credentials/status/other' };
      const fetch = serveAt({ [STATUS_URL]: statusList(issuer, [9]), 'https://kyb.example/credentials/status/other': statusList(identity(), [5]) });
      const options = { statusListChecker: createRevocationChecker({ fetch, verifyStatusList: createStatusListProofVerifier({ didResolver }) }) };
      const verdict = (...entries: Record<string, unknown>[]) => verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: entries }) }, ORG, options);
      // A list that answers for the credential showed it revoked: asking again cannot change that.
      expect(await verdict(down, set)).toEqual(refusedAs('attestation_revoked'));
      expect(await verdict(set, down)).toEqual(refusedAs('attestation_revoked'));
      expect(await verdict(unsigned, set)).toEqual(refusedAs('attestation_revoked'));
      // An entry no list could answer is decided before any list is read, a set bit's included.
      expect(await verdict(malformed, set)).toEqual(refusedAs('attestation_malformed'));
      // No bit set: the first entry in the credential's order that could not be read decides.
      expect(await verdict(down, clear)).toEqual(refusedAs('status_unavailable'));
      expect(await verdict(clear, down, unsigned)).toEqual(refusedAs('status_unavailable'));
      expect(await verdict(clear, down, malformed)).toEqual(refusedAs('attestation_malformed'));
      expect(await verdict(malformed, down)).toEqual(refusedAs('attestation_malformed'));
      expect(await verdict(unsigned, down)).toEqual(refusedAs('status_signer_untrusted'));
      // A checker that throws, or answers what no checker may, is a read that failed, and a later set bit still decides.
      const throws: BitstringRevocationChecker = async (entry, context) => {
        if ((entry as { statusListIndex?: string }).statusListIndex === '3') throw new Error('status host down');
        return options.statusListChecker(entry, context);
      };
      const answering = { statusListChecker: throws };
      expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [down, set] }) }, ORG, answering)).toEqual(refusedAs('attestation_revoked'));
      expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [down, clear] }) }, ORG, answering)).toEqual(refusedAs('status_unavailable'));
      const unreadable: BitstringRevocationChecker = async (entry, context) =>
        (entry as { statusListIndex?: string }).statusListIndex === '3' ? ({ revoked: 'maybe' } as never) : options.statusListChecker(entry, context);
      const unclear = { statusListChecker: unreadable };
      expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [down, set] }) }, ORG, unclear)).toEqual(refusedAs('attestation_revoked'));
      expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [down, clear] }) }, ORG, unclear)).toEqual(refusedAs('status_unavailable'));
    });

    it('reads the entry before its list, so an entry no list could answer is attestation_malformed even where its list cannot be read', async () => {
      const DOWN_URL = 'https://kyb.example/credentials/status/down';
      const fetch = vi.fn(serveAt({ [STATUS_URL]: statusList(issuer, [9]) }));
      const options = { statusListChecker: createRevocationChecker({ fetch, verifyStatusList: createStatusListProofVerifier({ didResolver }) }) };
      const verdict = (...entries: Record<string, unknown>[]) => verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: entries }) }, ORG, options);
      const down = { ...ENTRY, statusListCredential: DOWN_URL };
      for (const entry of [
        { ...down, statusListIndex: 'x' },
        { ...down, statusListIndex: 5 },
        { ...down, statusListCredential: 42 },
        { ...down, statusListCredential: '/credentials/status/down' },
        { ...down, id: DOWN_URL },
      ]) {
        fetch.mockClear();
        expect(await verdict(entry), JSON.stringify(entry)).toEqual(refusedAs('attestation_malformed'));
        expect(fetch).not.toHaveBeenCalled();
        // Not transient, so it decides before a later entry whose bit is clear.
        expect(await verdict(entry, { ...ENTRY, statusListIndex: '11' })).toEqual(refusedAs('attestation_malformed'));
        // Decided for every entry before any list is read, so after an entry whose list cannot be read too.
        fetch.mockClear();
        expect(await verdict(down, entry), JSON.stringify(entry)).toEqual(refusedAs('attestation_malformed'));
        expect(fetch).not.toHaveBeenCalled();
      }
      // An index that opens with zeros names the bit of its value.
      expect(await verdict({ ...ENTRY, statusListIndex: '0009' })).toEqual(refusedAs('attestation_revoked'));
    });

    it('takes a read that ran out of time as the verdict only when no entry it read before has a set bit, reading no entry once the wait is spent', async () => {
      const set = { ...ENTRY, statusListIndex: '9' };
      let signal = (): void => undefined;
      const read = (): Promise<void> => new Promise((resolve) => (signal = resolve));
      const reads = vi.fn<BitstringRevocationChecker>(async (entry) => {
        signal();
        return (entry as { statusListIndex?: string }).statusListIndex === '9' ? { revoked: true, fresh: true, code: 'delegation_revoked' } : never();
      });
      const options = { statusListChecker: reads, dependencyTimeoutMs: 50 };
      const stalled = (): Promise<AttestationVerdict> =>
        verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [ENTRY, set] }) }, ORG, options);
      // The clocks and timers move only when the test moves them, so resolving the issuer and
      // checking the proof spend none of the wait, however long a loaded machine takes over them.
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date', 'performance'] });
      try {
        expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [set, ENTRY] }) }, ORG, options)).toEqual(refusedAs('attestation_revoked'));
        reads.mockClear();
        const reading = read();
        const verdict = stalled();
        await reading;
        await vi.advanceTimersByTimeAsync(50);
        expect(await verdict).toEqual(refusedAs('deadline_exceeded'));
        expect(reads).toHaveBeenCalledTimes(1);
      } finally {
        vi.useRealTimers();
      }
      // A timer may fire a little before a clock shows its time gone, so a read the wait's own timer
      // ended spent the wait whatever the clock says: held still, the clocks show all of it left.
      vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
      const clocks = [vi.spyOn(Date, 'now').mockReturnValue(Date.now()), vi.spyOn(performance, 'now').mockReturnValue(performance.now())];
      try {
        reads.mockClear();
        const reading = read();
        const verdict = stalled();
        await reading;
        await vi.advanceTimersByTimeAsync(50);
        expect(await verdict).toEqual(refusedAs('deadline_exceeded'));
        expect(reads).toHaveBeenCalledTimes(1);
      } finally {
        for (const clock of clocks) clock.mockRestore();
        vi.useRealTimers();
      }
    });

    it('reads a later entry after a checker that threw a deadline of its own, since the wait it was given is not spent', async () => {
      const set = { ...ENTRY, statusListIndex: '9' };
      const reads = vi.fn<BitstringRevocationChecker>(async (entry) => {
        if ((entry as { statusListIndex?: string }).statusListIndex === '9') return { revoked: true, fresh: true, code: 'delegation_revoked' };
        throw new DeadlineExceededError('the status list host did not answer within its own deadline');
      });
      const options = { statusListChecker: reads, dependencyTimeoutMs: 5_000 };
      expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [ENTRY, set] }) }, ORG, options)).toEqual(refusedAs('attestation_revoked'));
      expect(reads).toHaveBeenCalledTimes(2);
      reads.mockClear();
      expect(await verdictOf({ type: 'KYBCredential', vc: kybCredential(issuer, ORG, { credentialStatus: [ENTRY, { ...ENTRY, statusListIndex: '4' }] }) }, ORG, options)).toEqual(refusedAs('deadline_exceeded'));
    });

    it('is refused as deadline_exceeded, reading no later entry, when an entry read clear spends the wait', async () => {
      const set = { ...ENTRY, statusListIndex: '9' };
      const reads = vi.fn<BitstringRevocationChecker>(async (entry) => {
        if ((entry as { statusListIndex?: string }).statusListIndex === '9') return { revoked: true, fresh: true, code: 'delegation_revoked' };
        // The read answers clear just as the check's wait, measured on the monotonic clock, is spent.
        const spent = performance.now() + 1_000;
        vi.spyOn(performance, 'now').mockReturnValue(spent);
        return { revoked: false, fresh: true };
      });
      try {
        const vc = kybCredential(issuer, ORG, { credentialStatus: [ENTRY, set] });
        expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { statusListChecker: reads, dependencyTimeoutMs: 500 })).toEqual(refusedAs('deadline_exceeded'));
        expect(reads).toHaveBeenCalledTimes(1);
      } finally {
        vi.restoreAllMocks();
      }
    });

    it('keeps the code of an entry that could not be read when its read spends the wait, reading no later entry', async () => {
      const reads = vi.fn<BitstringRevocationChecker>(async () => {
        // The read refuses the list just as the check's wait, measured on the monotonic clock, is spent.
        const spent = performance.now() + 1_000;
        vi.spyOn(performance, 'now').mockReturnValue(spent);
        return { revoked: true, fresh: false, code: 'status_signer_untrusted', reason: 'the list was signed by another party' };
      });
      try {
        const vc = kybCredential(issuer, ORG, { credentialStatus: [ENTRY, { ...ENTRY, statusListIndex: '9' }] });
        expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { statusListChecker: reads, dependencyTimeoutMs: 500 })).toEqual(refusedAs('status_signer_untrusted'));
        expect(reads).toHaveBeenCalledTimes(1);
      } finally {
        vi.restoreAllMocks();
      }
    });
  });

  describe('a credential that states a revocation and a suspension entry, as Bitstring Status List v1.0 Example 1 does', () => {
    const REVOCATION_URL = 'https://kyb.example/credentials/status/3';
    const SUSPENSION_URL = 'https://kyb.example/credentials/status/4';
    const revocation = { id: `${REVOCATION_URL}#94567`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: '94567', statusListCredential: REVOCATION_URL };
    const suspension = { id: `${SUSPENSION_URL}#23452`, type: 'BitstringStatusListEntry', statusPurpose: 'suspension', statusListIndex: '23452', statusListCredential: SUSPENSION_URL };
    const vc = kybCredential(issuer, ORG, { credentialStatus: [revocation, suspension] });
    const listAt = (url: string, purpose: string, set: number[]) =>
      statusList(issuer, set, { id: url, credentialSubject: { id: `${url}#list`, statusPurpose: purpose } });
    /** The two checkers, over the issuer's revocation and suspension lists with `revoked` and `suspended` bits set. */
    const checkers = (revoked: number[], suspended: number[]): Partial<CardCredentialVerifierOptions> => {
      const fetch = serveAt({ [REVOCATION_URL]: listAt(REVOCATION_URL, 'revocation', revoked), [SUSPENSION_URL]: listAt(SUSPENSION_URL, 'suspension', suspended) });
      const verifyStatusList = createStatusListProofVerifier({ didResolver });
      return {
        statusListChecker: createRevocationChecker({ fetch, verifyStatusList }),
        suspensionChecker: createRevocationChecker({ fetch, verifyStatusList, statusPurpose: 'suspension' }),
      };
    };

    it('is verified when both bits are clear, each entry read by the checker of its purpose', async () => {
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, checkers([23452], [94567]))).toEqual({ verified: true });
    });

    it('is refused as attestation_suspended when its suspension bit is set, and as attestation_revoked when its revocation bit is', async () => {
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, checkers([], [23452]))).toEqual({
        verified: false,
        code: 'attestation_suspended',
        reason: 'the credential is suspended: its suspension status bit is set',
      });
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, checkers([94567], []))).toEqual({
        verified: false,
        code: 'attestation_revoked',
        reason: 'the credential is revoked: its revocation status bit is set',
      });
      // Both set: the entries are read in the order the credential states them, and the first set bit is the verdict.
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, checkers([94567], [23452]))).toEqual(refusedAs('attestation_revoked'));
      const suspensionFirst = kybCredential(issuer, ORG, { credentialStatus: [suspension, revocation] });
      expect(await verdictOf({ type: 'KYBCredential', vc: suspensionFirst }, ORG, checkers([94567], [23452]))).toEqual(refusedAs('attestation_suspended'));
    });

    it('says a checker that suspends with no code reports it suspended', async () => {
      const clear: BitstringRevocationChecker = async () => ({ revoked: false, fresh: true });
      const bare: BitstringRevocationChecker = async () => ({ revoked: true, fresh: true });
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { statusListChecker: clear, suspensionChecker: bare })).toEqual({
        verified: false,
        code: 'attestation_suspended',
        reason: 'the status list checker reports the credential suspended',
      });
    });

    it('is refused as configuration_error with no suspensionChecker, before any list is read', async () => {
      const reads = vi.fn(checkerOf());
      expect(await verdictOf({ type: 'KYBCredential', vc }, ORG, { statusListChecker: reads })).toEqual({
        verified: false,
        code: 'configuration_error',
        reason: 'the credential states a suspension status and no suspensionChecker was supplied to read it',
      });
      expect(reads).not.toHaveBeenCalled();
    });

    // SPEC-ENTITY-CARD.md §4.1.2 rule 7: each entry is held to (b), a checker for it, before (c), that the checker can read it.
    it('is refused as configuration_error, not attestation_malformed, for an entry it has no checker for and could not read', async () => {
      const reads = vi.fn(checkerOf());
      const unreadable = kybCredential(issuer, ORG, { credentialStatus: [revocation, { ...suspension, statusListIndex: 'x' }] });
      expect(await verdictOf({ type: 'KYBCredential', vc: unreadable }, ORG, { statusListChecker: reads })).toEqual({
        verified: false,
        code: 'configuration_error',
        reason: 'the credential states a suspension status and no suspensionChecker was supplied to read it',
      });
      expect(reads).not.toHaveBeenCalled();
    });

    it('does not read a refresh or a message entry, which says nothing of whether the credential holds', async () => {
      const refresh = { ...revocation, statusPurpose: 'refresh' };
      const message = { ...suspension, statusPurpose: 'message', statusSize: 2, statusMessage: [{ status: '0x0', message: 'pending' }] };
      const reads = vi.fn(checkerOf());
      const readsSuspension = vi.fn(suspensionCheckerOf());
      const unread = kybCredential(issuer, ORG, { credentialStatus: [refresh, message] });
      expect(await verdictOf({ type: 'KYBCredential', vc: unread }, ORG)).toEqual({ verified: true });
      expect(await verdictOf({ type: 'KYBCredential', vc: unread }, ORG, { statusListChecker: reads, suspensionChecker: readsSuspension })).toEqual({ verified: true });
      expect(reads).not.toHaveBeenCalled();
      expect(readsSuspension).not.toHaveBeenCalled();
    });

    it('is refused as configuration_error, no list read, for an entry of a purpose Bitstring Status List v1.0 lets an issuer name beyond the four it defines', async () => {
      const reads = vi.fn(checkerOf());
      const readsSuspension = vi.fn(suspensionCheckerOf());
      for (const statusPurpose of ['hold', 'Suspension', '']) {
        const other = kybCredential(issuer, ORG, { credentialStatus: [revocation, { ...suspension, statusPurpose }] });
        expect(await verdictOf({ type: 'KYBCredential', vc: other }, ORG, { statusListChecker: reads, suspensionChecker: readsSuspension })).toEqual({
          verified: false,
          code: 'configuration_error',
          reason: `the credential states a status entry of the purpose ${JSON.stringify(statusPurpose)}, which this verifier has no checker to read`,
        });
      }
      expect(reads).not.toHaveBeenCalled();
      expect(readsSuspension).not.toHaveBeenCalled();
    });

    it('is refused as configuration_error, no list read, for an entry of another type than BitstringStatusListEntry, which it has no checker to read', async () => {
      const reads = vi.fn(checkerOf());
      const readsSuspension = vi.fn(suspensionCheckerOf());
      for (const [type, named] of [
        ['StatusList2021Entry', '"StatusList2021Entry"'],
        [['StatusList2021Entry', 'ExtraStatusEntry'], '["StatusList2021Entry", "ExtraStatusEntry"]'],
        [['A', 'B', 'C', 'D'], '["A", "B", "C", ...]'],
      ] as const) {
        const other = kybCredential(issuer, ORG, { credentialStatus: [revocation, { ...revocation, type }] });
        expect(await verdictOf({ type: 'KYBCredential', vc: other }, ORG, { statusListChecker: reads, suspensionChecker: readsSuspension })).toEqual({
          verified: false,
          code: 'configuration_error',
          reason: `the credential states a status entry of the type ${named}, which this verifier has no checker to read`,
        });
      }
      expect(reads).not.toHaveBeenCalled();
      expect(readsSuspension).not.toHaveBeenCalled();
    });

    it('reads an entry whose type is an array that lists BitstringStatusListEntry, wherever it lists it, as one', async () => {
      for (const type of [['BitstringStatusListEntry'], ['BitstringStatusListEntry', 'ExtraStatusEntry'], ['ExtraStatusEntry', 'BitstringStatusListEntry']]) {
        const typed = kybCredential(issuer, ORG, { credentialStatus: [{ ...revocation, type }, suspension] });
        expect(await verdictOf({ type: 'KYBCredential', vc: typed }, ORG, checkers([23452], [94567])), JSON.stringify(type)).toEqual({ verified: true });
        expect(await verdictOf({ type: 'KYBCredential', vc: typed }, ORG, checkers([94567], []))).toEqual(refusedAs('attestation_revoked'));
      }
    });
  });

  it.each<[string, unknown, string]>([
    ['options that are not an object', null, 'createAttestationVerifier: options (a value of type null) is not an object'],
    ['no didResolver', {}, 'createAttestationVerifier: didResolver (a value of type undefined) is not a DIDResolver, an object with a resolve method'],
    ['a statusListChecker that is not a function', { didResolver, statusListChecker: {} }, 'createAttestationVerifier: statusListChecker (a value of type object) is not a function'],
    ['a suspensionChecker that is not a function', { didResolver, suspensionChecker: 'yes' }, 'createAttestationVerifier: suspensionChecker (a value "yes") is not a function'],
    ['a now that is not a function', { didResolver, now: 5 }, 'createAttestationVerifier: now (5) is not a function'],
  ])('throws a TypeError for %s', (_name, options, message) => {
    expect(() => createAttestationVerifier(options as CardCredentialVerifierOptions)).toThrow(new TypeError(`[kya-os] ${message}`));
  });

  it('throws a TypeError for a createRevocationChecker with no verifyStatusList, which would read a list nobody signed, and takes one with it or a checker of the host\'s own', async () => {
    const unauthenticated = createRevocationChecker({ fetch: serve(statusList(issuer, [7])) });
    const words = (factory: string, name: string): string =>
      `[kya-os] ${factory}: ${name} is a createRevocationChecker with no verifyStatusList, which reads a status list whoever serves it at the entry's URL, so a list nobody signed could show a revoked credential as clear; give it verifyStatusList, which reads each list only from its keeper (SPEC.md §6.6)`;
    for (const name of ['statusListChecker', 'suspensionChecker'] as const) {
      expect(() => createAttestationVerifier({ didResolver, [name]: unauthenticated })).toThrow(new TypeError(words('createAttestationVerifier', name)));
      expect(() => createCapabilityVerifier({ didResolver, [name]: unauthenticated })).toThrow(new TypeError(words('createCapabilityVerifier', name)));
      const statusPurpose = name === 'suspensionChecker' ? 'suspension' : 'revocation';
      expect(() => createAttestationVerifier({ didResolver, [name]: createRevocationChecker({ fetch: serve(statusList(issuer)), statusPurpose, verifyStatusList: createStatusListProofVerifier({ didResolver }) }) })).not.toThrow();
    }
    // The checker built with verifyStatusList reads the same list, signed by the issuer, and finds the credential revoked.
    const revoked = kybCredential(issuer, ORG, { credentialStatus: ENTRY });
    expect(await verdictOf({ type: 'KYBCredential', vc: revoked }, ORG, { statusListChecker: checkerOf([7]) })).toEqual(refusedAs('attestation_revoked'));
    // A checker the host writes is its own to hold to each list's keeper.
    const own: BitstringRevocationChecker = async () => ({ revoked: false, fresh: true });
    expect(() => createAttestationVerifier({ didResolver, statusListChecker: own })).not.toThrow();
  });

  // A credential's revocation entries are asked of statusListChecker and its suspension ones of
  // suspensionChecker, so a checker built for the other purpose would refuse each as malformed.
  it('throws a TypeError for a createRevocationChecker built for the other purpose than the one it is asked about', () => {
    const words = (factory: string, name: string, built: string, asked: string): string =>
      `[kya-os] ${factory}: ${name} is a createRevocationChecker built with statusPurpose "${built}", and it is asked about ${asked} entries alone, which it would refuse every one of as malformed; build it with statusPurpose "${asked}"`;
    for (const factory of [createAttestationVerifier, createCapabilityVerifier]) {
      expect(() => factory({ didResolver, statusListChecker: suspensionCheckerOf() })).toThrow(
        new TypeError(words(factory.name, 'statusListChecker', 'suspension', 'revocation')),
      );
      expect(() => factory({ didResolver, suspensionChecker: checkerOf() })).toThrow(new TypeError(words(factory.name, 'suspensionChecker', 'revocation', 'suspension')));
      const other = createRevocationChecker({ fetch: serve(statusList(issuer)), statusPurpose: 'refresh', verifyStatusList: createStatusListProofVerifier({ didResolver }) });
      expect(() => factory({ didResolver, statusListChecker: other })).toThrow(new TypeError(words(factory.name, 'statusListChecker', 'refresh', 'revocation')));
      expect(() => factory({ didResolver, statusListChecker: checkerOf(), suspensionChecker: suspensionCheckerOf() })).not.toThrow();
    }
  });

  it('refuses as configuration_error, and does not throw, when asked with no subject DID', async () => {
    const verifier = createAttestationVerifier({ didResolver });
    const attestation: Attestation = { type: 'KYBCredential', vc: kybCredential(issuer, ORG) };
    for (const ctx of [undefined, {}, { subjectDid: 7, trustedIssuers: [issuer.did] }]) {
      expect(await verifier(attestation, ctx as never)).toEqual(refusedAs('configuration_error'));
    }
  });

  it('refuses as untrusted_issuer when asked with trustedIssuers that is not an array', async () => {
    const verifier = createAttestationVerifier({ didResolver });
    const answer = await verifier({ type: 'KYBCredential', vc: kybCredential(issuer, ORG) }, { subjectDid: ORG, trustedIssuers: issuer.did as never });
    expect(answer).toEqual(refusedAs('untrusted_issuer'));
  });
});

describe('createCapabilityVerifier', () => {
  const verify = (capabilities: Capability[], options: Partial<CardCredentialVerifierOptions> = {}, trustedIssuers = [issuer.did]) =>
    createCapabilityVerifier({ didResolver, ...options })(capabilities, { subjectDid: ENTITY, trustedIssuers });

  it('leaves a bare capability name unverified', async () => {
    expect(await verify(['handshake'])).toEqual({ verified: [], unverified: ['handshake'] });
  });

  it('verifies a capability attested by a trusted credential about the Entity that names it', async () => {
    const capabilities: Capability[] = [
      'handshake',
      { name: 'payments.transfer', attestations: [{ vc: capabilityCredential(issuer, ENTITY, 'payments.transfer') }] },
    ];
    expect(await verify(capabilities)).toEqual({ verified: ['payments.transfer'], unverified: ['handshake'] });
  });

  it('verifies one issued as a VC-JWT', async () => {
    const unsigned = unsignedCredential(issuer, { type: 'CapabilityAttestationCredential', subject: ENTITY, claims: { capability: 'plan' } });
    expect(await verify([{ name: 'plan', attestations: [{ vc: jwtCredential(issuer, unsigned) }] }])).toEqual({ verified: ['plan'], unverified: [] });
  });

  it.each<[string, () => Record<string, unknown>, string[]?]>([
    ['names another capability', () => capabilityCredential(issuer, ENTITY, 'payments.refund')],
    ['is about another Entity', () => capabilityCredential(issuer, 'did:web:example.com:agents:other', 'payments.transfer')],
    ['is of another type', () => kybCredential(issuer, ENTITY)],
    ['has expired', () => capabilityCredential(issuer, ENTITY, 'payments.transfer', { validUntil: iso(-DAY_MS) })],
    ['is from an untrusted issuer', () => capabilityCredential(identity(), ENTITY, 'payments.transfer')],
    ['is forged', () => signedCredential(issuer, { type: 'CapabilityAttestationCredential', subject: ENTITY, claims: { capability: 'payments.transfer' } }, identity())],
    ['lists no capability context', () => capabilityCredential(issuer, ENTITY, 'payments.transfer', { '@context': [VC_V2] })],
    [
      'lists the capability context its issuer did not sign, appended after signing',
      () => ({ ...capabilityCredential(issuer, ENTITY, 'payments.transfer', { '@context': [VC_V2] }), '@context': [VC_V2, CAPABILITY_V1] }),
    ],
    ['lists the attestation context in its place', () => capabilityCredential(issuer, ENTITY, 'payments.transfer', { '@context': [VC_V2, ATTESTATION_V1] })],
    ['lists the capability context after another', () => capabilityCredential(issuer, ENTITY, 'payments.transfer', { '@context': [VC_V2, 'https://example.com/ns/v1', CAPABILITY_V1] })],
  ])('leaves a capability unverified when its one credential %s', async (_name, vc) => {
    expect(await verify([{ name: 'payments.transfer', attestations: [{ vc: vc() }] }])).toEqual({ verified: [], unverified: ['payments.transfer'] });
  });


  it('verifies a capability when any one of its credentials verifies', async () => {
    const attestations = [
      { vc: capabilityCredential(issuer, ENTITY, 'payments.refund') },
      { vc: capabilityCredential(issuer, ENTITY, 'payments.transfer') },
    ];
    expect(await verify([{ name: 'payments.transfer', attestations }])).toEqual({ verified: ['payments.transfer'], unverified: [] });
  });

  it('reports fresh when the status of a verified capability was read live, and omits it when none states one', async () => {
    const live = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: ENTRY });
    expect(await verify([{ name: 'plan', attestations: [{ vc: live }] }], { statusListChecker: checkerOf() })).toEqual({
      verified: ['plan'], unverified: [], fresh: true,
    });
    const timeless = capabilityCredential(issuer, ENTITY, 'plan');
    expect(await verify([{ name: 'plan', attestations: [{ vc: timeless }] }])).not.toHaveProperty('fresh');
  });

  it('reports fresh false when a verified capability status was not read live', async () => {
    const cached: BitstringRevocationChecker = async () => ({ revoked: false, fresh: false });
    const vc = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: ENTRY });
    const live = capabilityCredential(issuer, ENTITY, 'audit', { credentialStatus: { ...ENTRY, statusListIndex: '8' } });
    const mixed: BitstringRevocationChecker = async (entry) => ({ revoked: false, fresh: entry.statusListIndex === '8' });
    expect(await verify([{ name: 'plan', attestations: [{ vc }] }], { statusListChecker: cached })).toEqual({ verified: ['plan'], unverified: [], fresh: false });
    expect(await verify([{ name: 'plan', attestations: [{ vc }] }, { name: 'audit', attestations: [{ vc: live }] }], { statusListChecker: mixed })).toMatchObject({
      verified: ['plan', 'audit'],
      fresh: false,
    });
  });

  it('counts a capability fresh when one credential that attests it was read live', async () => {
    const stale = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: ENTRY });
    const fresh = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: { ...ENTRY, statusListIndex: '8' } });
    const checker: BitstringRevocationChecker = async (entry) => ({ revoked: false, fresh: entry.statusListIndex === '8' });
    expect(await verify([{ name: 'plan', attestations: [{ vc: stale }, { vc: fresh }] }], { statusListChecker: checker })).toEqual({
      verified: ['plan'], unverified: [], fresh: true,
    });
  });

  it('leaves a capability whose credential is revoked unverified', async () => {
    const vc = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: ENTRY });
    expect(await verify([{ name: 'plan', attestations: [{ vc }] }], { statusListChecker: checkerOf([7]) })).toEqual({ verified: [], unverified: ['plan'] });
  });

  it('leaves a capability whose credential is suspended unverified, and verifies it once the suspension is lifted', async () => {
    const vc = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: { ...ENTRY, statusPurpose: 'suspension' } });
    const suspensionOf = (set: number[]) =>
      createRevocationChecker({
        fetch: serve(statusList(issuer, set, { credentialSubject: { statusPurpose: 'suspension' } })),
        verifyStatusList: createStatusListProofVerifier({ didResolver }),
        statusPurpose: 'suspension',
      });
    expect(await verify([{ name: 'plan', attestations: [{ vc }] }], { suspensionChecker: suspensionOf([7]) })).toEqual({ verified: [], unverified: ['plan'] });
    expect(await verify([{ name: 'plan', attestations: [{ vc }] }], { suspensionChecker: suspensionOf([]) })).toEqual({ verified: ['plan'], unverified: [], fresh: true });
  });

  it('leaves a capability whose attestations are not an array of objects unverified', async () => {
    const odd = [{ name: 'plan', attestations: 'jwt' }, { name: 'pay', attestations: [null] }] as unknown as Capability[];
    expect(await verify(odd)).toEqual({ verified: [], unverified: ['plan', 'pay'] });
  });

  it.each<[string, unknown, unknown, string]>([
    ['capabilities that are not an array', 'plan', { subjectDid: ENTITY, trustedIssuers: [] }, 'with capabilities "plan", which are not an array'],
    ['no subject DID', [], {}, 'with no subject DID: ctx.subjectDid is of type undefined'],
    ['a capability with no name', [{ attestations: [] }], { subjectDid: ENTITY, trustedIssuers: [] }, 'with capability 0 of type object, which is neither a name nor an object with a string name'],
    ['a capability that is null', [null], { subjectDid: ENTITY, trustedIssuers: [] }, 'with capability 0 of type null, which is neither a name nor an object with a string name'],
  ])('rejects with a TypeError when asked with %s', async (_name, capabilities, ctx, words) => {
    const verifier = createCapabilityVerifier({ didResolver });
    await expect(verifier(capabilities as never, ctx as never)).rejects.toThrow(
      new TypeError(`[kya-os] createCapabilityVerifier: the verifier was asked ${words}`),
    );
  });

  it('throws a TypeError, naming itself, for options it cannot use', () => {
    expect(() => createCapabilityVerifier({} as CardCredentialVerifierOptions)).toThrow(
      new TypeError('[kya-os] createCapabilityVerifier: didResolver (a value of type undefined) is not a DIDResolver, an object with a resolve method'),
    );
  });
});

describe('issuer lookups that run at once', () => {
  /** A did:key resolver that counts the resolutions it is asked for, and shares none. */
  const counting = () => {
    const resolver = { asked: 0, resolve: async (did: string) => { resolver.asked += 1; return didResolver.resolve(did); } };
    return resolver;
  };
  const kyb = { type: 'KYBCredential', vc: kybCredential(issuer, ORG) };
  const context = { subjectDid: ORG, trustedIssuers: [issuer.did] };

  it('share one resolution of an issuer, however many credentials a Card carries from it', async () => {
    const resolver = counting();
    const forged = (name: string) =>
      signedCredential(issuer, { type: 'CapabilityAttestationCredential', subject: ENTITY, claims: { capability: name } }, identity());
    const capabilities: Capability[] = Array.from({ length: 50 }, (_, index) => ({
      name: `tool.${index}`,
      attestations: [{ vc: forged(`tool.${index}`) }, ...(index % 2 === 0 ? [{ vc: capabilityCredential(issuer, ENTITY, `tool.${index}`) }] : [])],
    }));
    const result = await createCapabilityVerifier({ didResolver: resolver })(capabilities, { subjectDid: ENTITY, trustedIssuers: [issuer.did] });
    expect(result.verified).toHaveLength(25);
    expect(result.unverified).toHaveLength(25);
    expect(resolver.asked).toBe(1);
  });

  it('share one resolution across calls of one verifier that run at once, and keep nothing once it settles', async () => {
    const resolver = counting();
    const verify = createAttestationVerifier({ didResolver: resolver });
    expect(await Promise.all([verify(kyb, context), verify(kyb, context), verify(kyb, context)])).toEqual(Array(3).fill({ verified: true }));
    expect(resolver.asked).toBe(1);
    expect(await verify(kyb, context)).toEqual({ verified: true });
    expect(resolver.asked).toBe(2);
  });

  it('resolve a did:web issuer once, however its credentials spell it, trusting only the spelling didNormalForm writes', async () => {
    const issuerDid = 'did:web:example.com';
    /** A real did:web resolver over a host that serves the issuer's document, and the URLs it fetched. */
    const fetching = () => {
      const urls: string[] = [];
      const document = { '@context': ['https://www.w3.org/ns/did/v1'], id: issuerDid, verificationMethod: [], assertionMethod: [] };
      const fetch = async (url: string | URL): Promise<Response> => {
        urls.push(String(url));
        return new Response(JSON.stringify(document), { status: 200, headers: { 'content-type': 'application/json' } });
      };
      return { urls, resolver: createDidWebResolver({ fetch, allowPrivateNetworkHosts: false } as never) };
    };
    // Each of the first five letters of the host in either case, and one percent-encoded letter.
    const spellings = Array.from({ length: 32 }, (_, mask) => `did:web:${[...'examp'].map((c, i) => ((mask >> i) & 1 ? c.toUpperCase() : c)).join('')}le.com`);
    spellings.push('did:web:%65xample.com');
    const attestationFrom = (iss: string): Attestation => ({
      type: 'KYCCredential',
      vc: signEddsaJcs2022(
        unsignedCredential(issuer, { type: 'KYCCredential', subject: PERSON, claims: { verificationLevel: 'IAL3' }, members: { issuer: iss } }),
        issuer,
        { verificationMethod: `${iss}#key-1` },
      ),
    });
    const misspelt = (iss: string) => ({
      verified: false,
      code: 'untrusted_issuer',
      reason: `the credential spells its issuer "${iss}", and an issuer is trusted only as "${issuerDid}"`,
    });

    const viaCard = fetching();
    const card = { id: PERSON, entityType: 'human' as const, name: 'Dana', attestations: spellings.map(attestationFrom) };
    const result = await verifyCard(card, {
      attestationVerifier: createAttestationVerifier({ didResolver: viaCard.resolver }),
      requireAttestations: [{ type: 'KYCCredential', subject: 'entity', issuers: ['did:web:EXAMPLE.com'] }],
    });
    expect(result.attestations.slice(1)).toEqual(spellings.slice(1).map((iss) => expect.objectContaining({ ...misspelt(iss), transient: false })));
    expect(result.attestations[0]).toMatchObject({ verified: false, issuer: issuerDid, code: 'key_not_authorized' });
    expect(viaCard.urls).toEqual(['https://example.com/.well-known/did.json']);

    const direct = fetching();
    const verify = createAttestationVerifier({ didResolver: direct.resolver });
    const answers = await Promise.all(spellings.map((iss) => verify(attestationFrom(iss), { subjectDid: PERSON, trustedIssuers: ['did:web:Example.COM'] })));
    expect(answers.slice(1)).toEqual(spellings.slice(1).map(misspelt));
    expect(direct.urls).toHaveLength(1);
  });

  it('check a credential once in a call of the capability verifier, however many times the capabilities carry it, member order aside, and keep nothing between calls', async () => {
    const reads = vi.fn(checkerOf());
    const live = capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: ENTRY });
    const reordered = Object.fromEntries(Object.entries(live).reverse());
    const capabilities: Capability[] = [
      ...Array.from({ length: 50 }, () => ({ name: 'plan', attestations: [{ vc: live }] })),
      { name: 'plan', attestations: [{ vc: live }, { vc: reordered }] },
    ];
    const verify = createCapabilityVerifier({ didResolver, statusListChecker: reads });
    const ctx = { subjectDid: ENTITY, trustedIssuers: [issuer.did] };
    expect(await verify(capabilities, ctx)).toMatchObject({ unverified: [] });
    expect(reads).toHaveBeenCalledTimes(1);
    await verify(capabilities, ctx);
    expect(reads).toHaveBeenCalledTimes(2);
  });

  it('check each distinct credential on its own, and a credential under each capability name it is listed for', async () => {
    const reads = vi.fn(checkerOf([8]));
    const at = (statusListIndex: string) => capabilityCredential(issuer, ENTITY, 'plan', { credentialStatus: { ...ENTRY, statusListIndex } });
    const seven = at('7');
    const verified = await createCapabilityVerifier({ didResolver, statusListChecker: reads })(
      [
        { name: 'plan', attestations: [{ vc: seven }, { vc: at('8') }, { vc: seven }] },
        { name: 'refund', attestations: [{ vc: seven }] },
      ],
      { subjectDid: ENTITY, trustedIssuers: [issuer.did] },
    );
    expect(verified).toMatchObject({ verified: ['plan'], unverified: ['refund'] });
    expect(reads).toHaveBeenCalledTimes(2);
  });

  it('read why a resolution failed from the resolver given', async () => {
    const refusing: DIDResolver = { resolve: async () => null, lastFailure: () => ({ cause: 'host_refused', detail: 'a private address' }) };
    expect(await verdictOf(kyb, ORG, { didResolver: refusing })).toEqual(refusedAs('host_refused'));
  });

  it('refuse, and keep nothing, when the resolver throws before it answers', async () => {
    let asked = 0;
    const throwing: DIDResolver = {
      resolve: () => {
        asked += 1;
        throw new Error('ECONNRESET');
      },
    };
    const verify = createAttestationVerifier({ didResolver: throwing });
    expect(await verify(kyb, context)).toEqual(refusedAs('did_unavailable'));
    expect(await verify(kyb, context)).toEqual(refusedAs('did_unavailable'));
    expect(asked).toBe(2);
  });

  it('drop a resolution that outlives the deadline, so a later one asks anew and a late answer displaces nothing', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const held: Array<() => Promise<void>> = [];
      let calls = 0;
      let signal = (): void => undefined;
      const asked = (): Promise<void> => new Promise((resolve) => (signal = resolve));
      // The first two resolutions wait to be answered; any later one answers at once.
      const resolver: DIDResolver = {
        resolve: (did) =>
          new Promise<DIDDocument | null>((settle) => {
            calls += 1;
            if (held.length < 2) held.push(() => didResolver.resolve(did).then(settle));
            else void didResolver.resolve(did).then(settle);
            signal();
          }),
      };
      const verify = createAttestationVerifier({ didResolver: resolver, dependencyTimeoutMs: 20 });

      let waiting = asked();
      const first = verify(kyb, context);
      await waiting;
      await vi.advanceTimersByTimeAsync(20);
      expect(await first).toMatchObject({ verified: false, code: 'deadline_exceeded' });

      waiting = asked();
      const second = verify(kyb, context);
      await waiting;
      expect(held).toHaveLength(2);

      await held[0]?.();
      const third = verify(kyb, context);
      await held[1]?.();
      expect(await Promise.all([second, third])).toEqual([{ verified: true }, { verified: true }]);
      expect(calls).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });
});
