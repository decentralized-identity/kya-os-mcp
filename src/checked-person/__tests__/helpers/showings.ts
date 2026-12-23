/**
 * Test helper: a person whose identity an issuer checked, the credential that says so, and showings of
 * it made by hand, by the steps REFERENCE-IMPLEMENTATION.md states and not by `makeShowing`, so a case
 * can change one member before the person signs or before it is encrypted.
 */
import { createHash } from 'node:crypto';
import { CompactEncrypt, importJWK } from 'jose';
import { jwtCredential, unsignedCredential } from '../../../card/__tests__/attestation-helpers.js';
import { webIdentity, published, type TestIdentity } from '../../../card/__tests__/signed-chain-helpers.js';
import type { ShowingKey } from '../../../delegation/attestations-asked.js';
import type { DIDDocument, DIDResolver } from '../../../delegation/vc-verifier.types.js';
import { segment, signedBy } from '../../../delegation/__tests__/helpers/grant-requests.js';
import { keyOf } from '../../../__tests__/utils/delegation-credentials.js';
import { issuerDidDocument, methodOf } from '../../../__tests__/utils/did-documents.js';
import type { AgentIdentity } from '../../../providers/base.js';

export const PERSON = 'did:web:wallet.example:u:quiet-river-4821';
export const ISSUER = 'did:web:checks.example';

/** A person, with the `#presentation` key their DID document lists under `assertionMethod` beside their `#key-1`. */
export interface CheckedPerson {
  readonly did: string;
  readonly presentation: AgentIdentity;
  readonly document: DIDDocument;
}

export async function checkedPersonAt(did: string = PERSON, other?: AgentIdentity): Promise<CheckedPerson> {
  const presentation = await keyOf(did, 'presentation');
  const keys = other === undefined ? [presentation] : [other, presentation];
  const document = { id: did, verificationMethod: keys.map((key) => methodOf(key)), assertionMethod: keys.map((key) => key.kid) } as DIDDocument;
  return { did, presentation, document };
}

/** An issuer of checks, and its DID document. */
export function issuerAt(did: string = ISSUER): { readonly issuer: TestIdentity; readonly document: DIDDocument } {
  const issuer = webIdentity(did);
  return { issuer, document: issuerDidDocument(methodOf(published(issuer))) };
}

/** A resolver that answers `documents`, and says which DIDs it was asked for. */
export function answering(...documents: readonly DIDDocument[]): DIDResolver & { readonly asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    resolve: async (did) => {
      asked.push(did);
      return documents.find(({ id }) => id === did) ?? null;
    },
  };
}

/** What a case changes of a credential: its level, its kind, its form, and members of its own. */
export interface CredentialChanges {
  readonly level?: string;
  readonly type?: string;
  /** `vc-claim`, the form of data model 1.1, or `payload`, that of 2.0. */
  readonly form?: 'vc-claim' | 'payload';
  readonly members?: Record<string, unknown>;
  readonly claims?: Record<string, unknown>;
  readonly signer?: TestIdentity;
}

/** The credential by which `issuer` says that `subject`'s identity was checked, as a JWT. */
export function checkedIdentity(issuer: TestIdentity, subject: string, changes: CredentialChanges = {}): string {
  const { level = 'IAL2', type = 'KYCCredential', form = 'vc-claim', members, claims, signer } = changes;
  const credential = unsignedCredential(issuer, { type, subject, claims: { verificationLevel: level, provider: 'checks.example' }, members });
  return jwtCredential(issuer, credential, { form, claims, signer });
}

/** The SHA-256 of a grant's JWT, in base64url. */
export const sha256Of = (grant: string): string => createHash('sha256').update(grant).digest('base64url');

/** What a case changes of a showing: a member of the header, of the payload or of the envelope, or who signs. */
export interface ShowingChanges {
  readonly header?: Record<string, unknown>;
  readonly payload?: Record<string, unknown>;
  readonly envelope?: Record<string, unknown>;
  readonly signer?: AgentIdentity;
}

/** What a showing is made of: whose, to which server, for which request and grant, and of which credentials. */
export interface Shown {
  readonly person: Pick<CheckedPerson, 'did' | 'presentation'>;
  readonly server: string;
  readonly requestId: string;
  readonly encryptTo: ShowingKey;
  readonly grant: string;
  readonly credentials: readonly unknown[];
}

/** The JWT inside a showing, which a case may change before the person signs it. */
export function presentationBy(shown: Omit<Shown, 'encryptTo'>, changes: ShowingChanges = {}): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const signer = changes.signer ?? shown.person.presentation;
  return signedBy(
    signer,
    { alg: 'EdDSA', typ: 'kya-presentation+jwt', kid: `${shown.person.did}#presentation`, ...changes.header },
    {
      iss: shown.person.did,
      aud: shown.server,
      nonce: shown.requestId,
      grantSha256: sha256Of(shown.grant),
      iat: now,
      exp: now + 3600,
      vp: { '@context': ['https://www.w3.org/2018/credentials/v1'], type: ['VerifiablePresentation'], verifiableCredential: shown.credentials },
      pad: '',
      ...changes.payload,
    },
  );
}

/** `text` encrypted to `encryptTo` for the request `requestId`. */
export async function encryptedTo(encryptTo: ShowingKey, requestId: string, text: string, envelope: Record<string, unknown> = {}): Promise<string> {
  return new CompactEncrypt(new TextEncoder().encode(text))
    .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', kid: requestId, cty: 'JWT', ...envelope })
    .encrypt(await importJWK({ ...encryptTo }, 'ECDH-ES'));
}

/** A showing, by hand. */
export async function showingOf(shown: Shown, changes: ShowingChanges = {}): Promise<string> {
  return encryptedTo(shown.encryptTo, shown.requestId, await presentationBy(shown, changes), changes.envelope);
}

/** A grant's JWT as far as a showing reads one: its text, and its end. */
export const grantEnding = (exp: unknown, more: Record<string, unknown> = {}): string =>
  `${segment({ alg: 'EdDSA' })}.${segment({ iss: PERSON, exp, ...more })}.${segment('signature')}`;
