import { describe, expect, it } from 'vitest';
import { isDidDocument, verifyDidLinkage } from '../did-linkage.js';

const DID = 'did:web:agent.example.com';
const METHOD = { id: `${DID}#key-1`, type: 'Ed25519VerificationKey2020', controller: DID, publicKeyMultibase: 'z6Mk' };

describe('a DID document, as every reader of this package reads one', () => {
  it.each<[string, unknown]>([
    ['an id alone', { id: DID }],
    ['other names', { id: DID, alsoKnownAs: ['did:cheqd:testnet:1', 'https://agent.example.com'] }],
    ['no other names', { id: DID, alsoKnownAs: [] }],
    ['verification methods, each with an id', { id: DID, verificationMethod: [METHOD, { id: `${DID}#key-2` }] }],
    ['no verification methods', { id: DID, verificationMethod: [] }],
    ['members it does not read', { id: DID, service: 7, authentication: 'anything' }],
  ])('is a record with %s', (_name, value) => {
    expect(isDidDocument(value)).toBe(true);
  });

  it.each<[string, unknown]>([
    ['nothing', undefined],
    ['null', null],
    ['text', DID],
    ['a list', [{ id: DID }]],
    ['a record with no id', { alsoKnownAs: [] }],
    ['an id that is not text', { id: 7 }],
    ['an empty id', { id: '' }],
    ['a blank id', { id: '   ' }],
    ['other names in no list', { id: DID, alsoKnownAs: 'did:cheqd:testnet:1' }],
    ['another name that is not text', { id: DID, alsoKnownAs: ['did:cheqd:testnet:1', 7] }],
    ['verification methods in no list', { id: DID, verificationMethod: METHOD }],
    ['a verification method that is no record', { id: DID, verificationMethod: [METHOD, `${DID}#key-2`] }],
    ['a verification method with no id', { id: DID, verificationMethod: [{ type: 'Multikey' }] }],
    ['a verification method whose id is not text', { id: DID, verificationMethod: [{ id: 42 }] }],
    ['a verification method whose id is empty', { id: DID, verificationMethod: [METHOD, { id: '' }] }],
    ['a hole among its verification methods', { id: DID, verificationMethod: [, METHOD] }],
  ])('is not %s', (_name, value) => {
    expect(isDidDocument(value)).toBe(false);
  });
});

describe('a DID linkage', () => {
  it('is refused when a document lists its verification methods in a way no reader takes', () => {
    const other = 'did:cheqd:testnet:11111111-1111-4111-8111-111111111111';
    const linked = { primaryDid: DID, secondaryDid: other, secondaryDidDocument: { id: other, alsoKnownAs: [DID] } };
    expect(verifyDidLinkage({ ...linked, primaryDidDocument: { id: DID, alsoKnownAs: [other], verificationMethod: [METHOD] } }).valid).toBe(true);
    const broken = { id: DID, alsoKnownAs: [other], verificationMethod: [{ id: 42 }] } as never;
    expect(verifyDidLinkage({ ...linked, primaryDidDocument: broken })).toMatchObject({ valid: false, reason: 'Primary DID Document is missing or malformed' });
  });
});
