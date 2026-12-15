/**
 * A delegation credential names its issuer as `issuer`, whose key signs it, and
 * as `delegation.issuerDid`, which a reader of the delegation takes for the
 * party that gave it. A host that calls `DelegationCredentialVerifier` with no
 * chain walk is told of a credential whose two differ, in either wire form.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { DelegationCredentialVerifier, type DelegationCredential, type DIDResolver } from '../../index.js';
import { createRealCryptoProvider, createRealSignatureVerifier } from '../../__tests__/audit/helpers/crypto-helpers.js';
import { ACME, OTHER, acmeDocument } from '../../__tests__/utils/did-documents.js';
import { credentialJwt, credentialNaming, delegationRecord, keyOf } from '../../__tests__/utils/delegation-credentials.js';
import type { AgentIdentity } from '../../providers/base.js';

let login: AgentIdentity;
let assert: AgentIdentity;

beforeAll(async () => {
  login = await keyOf(ACME, 'login-1');
  assert = await keyOf(ACME, 'assert-1');
});

const acme: DIDResolver = { resolve: async (did) => (did === ACME ? acmeDocument(login, assert) : null) };

const verifier = (): DelegationCredentialVerifier =>
  new DelegationCredentialVerifier({ didResolver: acme, signatureVerifier: createRealSignatureVerifier(createRealCryptoProvider()) });

/** A credential Acme signs, with `issuer` as its issuer, for a delegation by `issuerDid`. */
const signedByAcme = (issuer: unknown, issuerDid: string): Promise<DelegationCredential> =>
  credentialNaming(assert, issuer, assert.kid, delegationRecord(issuerDid));

const FORMS: [string, (credential: DelegationCredential) => ReturnType<DelegationCredentialVerifier['verifyDelegationCredential']>][] = [
  ['with a Data Integrity proof', (credential) => verifier().verifyDelegationCredential(credential, { skipCache: true })],
  ['as a VC-JWT', async (credential) => verifier().verifyDelegationJwt(await credentialJwt(credential, assert), { skipCache: true })],
];

describe.each(FORMS)('a credential %s', (_form, verify) => {
  it.each<[string, unknown]>([
    ['a string', ACME],
    ['an object', { id: ACME, name: 'Acme' }],
  ])('is refused where its issuer, %s, is not the issuerDid of its delegation', async (_name, issuer) => {
    const { valid, stage, code, transient, reason } = await verify(await signedByAcme(issuer, OTHER));
    expect({ valid, stage, code, transient, reason }).toEqual({
      valid: false,
      stage: 'basic',
      code: 'delegation_malformed',
      transient: false,
      reason: 'Credential issuer "did:web:acme.example" is not the delegation\'s issuerDid "did:web:other.example"',
    });
  });

  it('is refused where the two differ in one character, or only in what a reader does not see', async () => {
    for (const issuerDid of [`${ACME}/`, 'did:web:ACME.example', ACME + String.fromCharCode(0x200b)]) {
      expect((await verify(await signedByAcme(ACME, issuerDid))).code, JSON.stringify(issuerDid)).toBe('delegation_malformed');
    }
  });

  it.each<[string, unknown]>([
    ['a string', ACME],
    ['an object', { id: ACME, name: 'Acme' }],
  ])('is taken where its issuer, %s, is the issuerDid of its delegation', async (_name, issuer) => {
    expect(await verify(await signedByAcme(issuer, ACME))).toMatchObject({ valid: true, stage: 'complete' });
  });
});
