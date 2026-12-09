/**
 * How the Entity Card compares DIDs, and the one spelling it trusts an issuer in (SPEC-ENTITY-CARD
 * §4.1.2 rule 4): a did:web DID's host, or a did:webvh DID's after its SCID, in lower case and
 * each segment percent-encoded as DID syntax writes it, so the normal form of a DID is always a DID, and every spelling of one DID has
 * one normal form.
 */
import { describe, expect, it } from 'vitest';
import { isDid } from '../../utils/did-syntax.js';
import { issuerTrust, didNormalForm, sameDid, untrustedIssuerReason } from '../same-did.js';
import * as card from '../index.js';

/** A did:webvh SCID, which is case-sensitive base58 and is compared as written. */
const SCID = 'QmfGEUAcMpzo25kF2Rhn8L5FAXysfGnkzjwdKoNPi615XQ';

describe('didNormalForm', () => {
  it.each([
    ['did:web:Example.COM', 'did:web:example.com'],
    ['did:web:example.com%3a8443:a', 'did:web:example.com%3A8443:a'],
    ['did:web:example.com:%61lice', 'did:web:example.com:alice'],
    ['did:web:example.com:%7ealice', 'did:web:example.com:%7Ealice'],
    ['did:web:example.com:%21%27%28%29%2a', 'did:web:example.com:%21%27%28%29%2A'],
    ['did:web:example.com:users:alice%3Aagent', 'did:web:example.com:users:alice%3Aagent'],
    ['did:web:example.com:%C3%A9', 'did:web:example.com:%C3%A9'],
    // A DNS name is case-insensitive in its ASCII letters alone (RFC 4343): K (U+212A KELVIN SIGN) and É stay as they are.
    ['did:web:%E2%84%AAyb.example', 'did:web:%E2%84%AAyb.example'],
    ['did:web:%C3%89xample.COM', 'did:web:%C3%89xample.com'],
    ['did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'],
    [`did:webvh:${SCID}:Example.COM:%7ealice`, `did:webvh:${SCID}:example.com:%7Ealice`],
    [`did:webvh:${SCID}:example.com%3a8443:%61gents`, `did:webvh:${SCID}:example.com%3A8443:agents`],
  ])('writes %s as %s, a DID it writes as itself', (spelling, normal) => {
    expect(didNormalForm(spelling)).toBe(normal);
    expect(isDid(normal)).toBe(true);
    expect(didNormalForm(normal)).toBe(normal);
  });

  it('writes every spelling of a DID, whichever character a segment percent-encodes, as a DID', () => {
    for (let code = 0x20; code <= 0x7e; code += 1) {
      const hex = code.toString(16).padStart(2, '0');
      for (const spelling of [`did:web:example.com:a%${hex}b`, `did:web:example.com:a%${hex.toUpperCase()}b`]) {
        expect(isDid(spelling)).toBe(true);
        expect(isDid(didNormalForm(spelling)), spelling).toBe(true);
        expect(sameDid(spelling, didNormalForm(spelling))).toBe(true);
      }
    }
  });
});

describe('a did:webvh DID with no location after its SCID', () => {
  it('has no normal form, so it is the same DID as none, its own spelling included, and is never trusted', () => {
    const noLocation = `did:webvh:${SCID}`;
    expect(isDid(noLocation)).toBe(true);
    expect(() => didNormalForm(noLocation)).toThrow(URIError);
    expect(sameDid(noLocation, noLocation)).toBe(false);
    expect(issuerTrust([noLocation], noLocation)).toBe('untrusted');
  });
});

describe('sameDid', () => {
  it('folds the case of a did:web host in its ASCII letters alone', () => {
    expect(sameDid('did:web:KYB.example', 'did:web:kyb.example')).toBe(true);
    expect(sameDid('did:web:%E2%84%AAyb.example', 'did:web:kyb.example')).toBe(false);
    expect(sameDid('did:web:%C3%89xample.com', 'did:web:%C3%A9xample.com')).toBe(false);
  });
});

describe('the card module', () => {
  it('exports didNormalForm and sameDid, the comparison verifyCard makes', () => {
    expect(card.didNormalForm).toBe(didNormalForm);
    expect(card.sameDid).toBe(sameDid);
  });
});

describe('issuerTrust', () => {
  it('trusts an issuer listed in any spelling only as the normal form spells it', () => {
    expect(issuerTrust(['did:web:example.com:%7ekyc'], 'did:web:example.com:%7Ekyc')).toBe('trusted');
    expect(issuerTrust(['did:web:example.com:%7Ekyc'], 'did:web:example.com:%7ekyc')).toBe('misspelt');
    expect(issuerTrust(['did:web:Example.com'], 'did:web:EXAMPLE.com')).toBe('misspelt');
    expect(issuerTrust(['did:web:other.example'], 'did:web:example.com')).toBe('untrusted');
    expect(issuerTrust('did:web:example.com', 'did:web:example.com')).toBe('untrusted');
  });

  it('trusts a did:webvh issuer only with its SCID as written and its location in normal form', () => {
    const issuer = `did:webvh:${SCID}:example.com:kyc`;
    expect(issuerTrust([`did:webvh:${SCID}:Example.com:%6byc`], issuer)).toBe('trusted');
    expect(issuerTrust([issuer], `did:webvh:${SCID}:EXAMPLE.com:kyc`)).toBe('misspelt');
    expect(issuerTrust([issuer], `did:webvh:${SCID.toLowerCase()}:example.com:kyc`)).toBe('untrusted');
    expect(issuerTrust([issuer], 'did:web:example.com:kyc')).toBe('untrusted');
  });

  it('names, for a misspelt issuer, the spelling it trusts, which is a DID', () => {
    expect(untrustedIssuerReason(['did:web:example.com:%7Ekyc'], 'did:web:example.com:%7ekyc', 'trustedIssuers lists')).toBe(
      'the credential spells its issuer "did:web:example.com:%7ekyc", and an issuer is trusted only as "did:web:example.com:%7Ekyc"',
    );
  });
});
