/**
 * Test helpers: credentials a Card carries, a person's KYC credential, an organisation's KYB
 * credential and a capability's credential, issued by a real Ed25519 did:key identity and signed
 * with `eddsa-jcs-2022` or as an EdDSA VC-JWT. The signing is written out independently of the
 * module under test, as in `./signed-chain-helpers`, so a verifier bug cannot hide behind a
 * matching signer bug. Times are set from the real clock, which `verifyCard` reads.
 */

import { sign } from 'node:crypto';
import { identity, signEddsaJcs2022, type TestIdentity } from './signed-chain-helpers.js';

export const DAY_MS = 86_400_000;

/** The instant `offsetMs` from now, as an RFC 3339 date-time in UTC. */
export function iso(offsetMs: number): string {
  return new Date(Date.now() + offsetMs).toISOString();
}

/** The VC 2.0 base context. */
export const VC_V2 = 'https://www.w3.org/ns/credentials/v2';

/** The VC 1.1 base context. */
export const VC_V1 = 'https://www.w3.org/2018/credentials/v1';

/** The context a KYC or KYB credential lists after the base context, written out rather than imported. */
export const ATTESTATION_V1 = 'https://kya-os.org/ns/attestation/v1';

/** The context a capability credential lists after the base context, written out rather than imported. */
export const CAPABILITY_V1 = 'https://kya-os.org/ns/capability/v1';

/** The context a credential of `type` lists after the base context: the one that defines its type, if any. */
const contextOf = (type: string): string[] =>
  ['KYCCredential', 'KYBCredential'].includes(type) ? [ATTESTATION_V1] : type === 'CapabilityAttestationCredential' ? [CAPABILITY_V1] : [];

/** What a credential states: its type after `VerifiableCredential`, its subject, and any members to add or replace. */
export interface CredentialOptions {
  type: string;
  subject: string;
  /** Members of the subject beside its `id`. */
  claims?: Record<string, unknown>;
  /** Top-level members to add or replace, `validUntil` and `credentialStatus` among them. */
  members?: Record<string, unknown>;
}

/**
 * The unsigned credential `options` describes, issued by `issuer`, valid from a day ago to thirty
 * days on, listing the attestation context when it is a KYC or KYB credential, and the capability
 * context when it is a capability credential.
 */
export function unsignedCredential(issuer: TestIdentity, options: CredentialOptions): Record<string, unknown> {
  return {
    '@context': [VC_V2, ...contextOf(options.type)],
    type: ['VerifiableCredential', options.type],
    issuer: issuer.did,
    validFrom: iso(-DAY_MS),
    validUntil: iso(30 * DAY_MS),
    credentialSubject: { id: options.subject, ...options.claims },
    ...options.members,
  };
}

/** The credential `options` describes, signed by `signer` (by default its issuer) with eddsa-jcs-2022. */
export function signedCredential(issuer: TestIdentity, options: CredentialOptions, signer: TestIdentity = issuer): Record<string, unknown> {
  return signEddsaJcs2022(unsignedCredential(issuer, options), signer);
}

/** A person's KYC credential about `subject`, at `level`, listing the attestation context. */
export function kycCredential(issuer: TestIdentity, subject: string, level: unknown = 'IAL2', members?: Record<string, unknown>): Record<string, unknown> {
  return signedCredential(issuer, { type: 'KYCCredential', subject, claims: { verificationLevel: level, provider: 'kyc.example' }, members });
}

/** An organisation's KYB credential about `subject`, listing the attestation context. */
export function kybCredential(issuer: TestIdentity, subject: string, members?: Record<string, unknown>): Record<string, unknown> {
  return signedCredential(issuer, { type: 'KYBCredential', subject, claims: { provider: 'kyb.example' }, members });
}

/** A credential that `subject` may exercise `capability`. */
export function capabilityCredential(
  issuer: TestIdentity,
  subject: string,
  capability: string,
  members?: Record<string, unknown>,
): Record<string, unknown> {
  return signedCredential(issuer, { type: 'CapabilityAttestationCredential', subject, claims: { capability }, members });
}

/** `credential` signed again by `signer`, its old proof dropped, so a member changed since it was signed is signed too. */
export function resigned(credential: Record<string, unknown>, signer: TestIdentity): Record<string, unknown> {
  const { proof: _dropped, ...unsigned } = credential;
  return signEddsaJcs2022(unsigned, signer);
}

const base64url = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/**
 * `credential`, a VC Data Model 2.0 credential, as VC Data Model 1.1 states it: its base context
 * the 1.1 one, and its window as `issuanceDate` and `expirationDate`.
 */
export function asVc11(credential: Record<string, unknown>): Record<string, unknown> {
  const { validFrom, validUntil, '@context': context, ...rest } = credential;
  return {
    '@context': Array.isArray(context) ? context.map((entry) => (entry === VC_V2 ? VC_V1 : entry)) : context,
    ...rest,
    ...(validFrom === undefined ? {} : { issuanceDate: validFrom }),
    ...(validUntil === undefined ? {} : { expirationDate: validUntil }),
  };
}

/**
 * `credential` as an EdDSA VC-JWT signed by `signer` (by default the identity `issuer`): as VC Data
 * Model 1.1 states it ({@link asVc11}), unless `asGiven`, in its `vc` claim, with `iss`, `sub` and
 * `exp` beside it (VC Data Model 1.1 §6.3.1), or, with `form: 'payload'`, as the payload itself
 * (VC-JOSE-COSE). `header` and `claims` add or replace header members and payload claims.
 */
export function jwtCredential(
  issuer: TestIdentity,
  credential: Record<string, unknown>,
  options: { form?: 'vc-claim' | 'payload'; asGiven?: boolean; header?: Record<string, unknown>; claims?: Record<string, unknown>; signer?: TestIdentity } = {},
): string {
  const header = { alg: 'EdDSA', typ: 'JWT', kid: issuer.method, ...options.header };
  const subject = (credential.credentialSubject as { id?: string } | undefined)?.id;
  const vc = options.asGiven ? credential : asVc11(credential);
  const end = vc.expirationDate ?? vc.validUntil;
  const exp = typeof end === 'string' ? Math.floor(Date.parse(end) / 1000) : undefined;
  const payload =
    options.form === 'payload'
      ? { ...credential, ...options.claims }
      : {
          iss: issuer.did,
          ...(subject === undefined ? {} : { sub: subject }),
          ...(exp === undefined ? {} : { exp }),
          vc,
          ...options.claims,
        };
  const signingInput = `${base64url(header)}.${base64url(payload)}`;
  const signature = sign(null, Buffer.from(signingInput), (options.signer ?? issuer).privateKey).toString('base64url');
  return `${signingInput}.${signature}`;
}

/** A fresh did:key issuer, and a KYB credential it issued about `subject`. */
export function issuedKyb(subject: string): { issuer: TestIdentity; vc: Record<string, unknown> } {
  const issuer = identity();
  return { issuer, vc: kybCredential(issuer, subject) };
}
