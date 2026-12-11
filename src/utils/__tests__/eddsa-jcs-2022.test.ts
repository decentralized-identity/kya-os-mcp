import { describe, expect, it } from 'vitest';
import {
  DATA_INTEGRITY_PROOF_TYPE,
  EDDSA_JCS_2022_CRYPTOSUITE,
  decodeEddsaJcs2022Signature,
  eddsaJcs2022EmbeddedProofRefusal,
  eddsaJcs2022HashData,
  encodeEddsaJcs2022Signature,
  isEddsaJcs2022Proof,
  namesIssuerKey,
  prepareEddsaJcs2022Verification,
  proofContextStartsDocumentContext,
  sha256BytesFromProvider,
  webCryptoSha256Bytes,
} from '../eddsa-jcs-2022.js';
import { base64urlEncodeFromBytes } from '../base64.js';
import { parseXsdDateTimeStamp } from '../rfc3339.js';
import { NodeCryptoProvider } from '../../providers/node-crypto.js';

describe('eddsa-jcs-2022 shared cryptosuite primitives', () => {
  const sampleSig = Uint8Array.from({ length: 64 }, (_, i) => (i * 7 + 13) & 0xff);
  const sampleProofValue = encodeEddsaJcs2022Signature(sampleSig);

  it('identifies DataIntegrityProof with cryptosuite eddsa-jcs-2022 exclusively', () => {
    expect(isEddsaJcs2022Proof({ type: DATA_INTEGRITY_PROOF_TYPE, cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE })).toBe(true);
    expect(isEddsaJcs2022Proof({ type: DATA_INTEGRITY_PROOF_TYPE })).toBe(false);
    expect(isEddsaJcs2022Proof({ type: DATA_INTEGRITY_PROOF_TYPE, cryptosuite: 'eddsa-rdfc-2022' })).toBe(false);
    expect(isEddsaJcs2022Proof({ type: 'Ed25519Signature2020', cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE })).toBe(false);
    expect(isEddsaJcs2022Proof(null)).toBe(false);
    expect(isEddsaJcs2022Proof('proof')).toBe(false);
  });

  it('encodes and decodes 64-byte multibase z+base58btc signatures and rejects invalid forms', () => {
    expect(sampleProofValue.startsWith('z')).toBe(true);
    expect(decodeEddsaJcs2022Signature(sampleProofValue)).toEqual(sampleSig);

    // Non-multibase / base64url / wrong lengths / invalid base58 characters / oversized
    expect(decodeEddsaJcs2022Signature(base64urlEncodeFromBytes(sampleSig))).toBeUndefined();
    expect(decodeEddsaJcs2022Signature(sampleProofValue.slice(1))).toBeUndefined();
    expect(decodeEddsaJcs2022Signature('z' + '1'.repeat(63))).toBeUndefined();
    expect(decodeEddsaJcs2022Signature('z' + '1'.repeat(65))).toBeUndefined();
    expect(decodeEddsaJcs2022Signature('z0OIl' + '1'.repeat(80))).toBeUndefined();
    expect(decodeEddsaJcs2022Signature('z' + '1'.repeat(120))).toBeUndefined();
    expect(decodeEddsaJcs2022Signature(12345)).toBeUndefined();
    expect(() => encodeEddsaJcs2022Signature(new Uint8Array(63))).toThrow(/64-byte/);
  });

  it('enforces xsd:dateTimeStamp rules with upper-case T and Z', () => {
    expect(parseXsdDateTimeStamp('2026-12-10T18:00:00Z')).toBe(Date.UTC(2026, 11, 10, 18));
    expect(parseXsdDateTimeStamp('2026-12-10T18:00:00.1234+05:30')).toBe(Date.UTC(2026, 11, 10, 12, 30, 0, 123));
    expect(parseXsdDateTimeStamp('2026-12-10T18:00:00+14:00')).toBe(Date.UTC(2026, 11, 10, 4));
    expect(parseXsdDateTimeStamp('2026-12-10T18:00:00-14:00')).toBe(Date.UTC(2026, 11, 11, 8));
    for (const invalid of [
      '2026-12-10t18:00:00Z', '2026-12-10T18:00:00z', '2026-12-10T18:00:00',
      '2026-02-30T18:00:00Z', '2026-12-10T18:00:00+14:01', '2026-12-10T18:00:00-15:00', null,
    ]) {
      expect(parseXsdDateTimeStamp(invalid)).toBeUndefined();
    }
  });

  it('matches proof @context prefixes entry-for-entry in canonical form', () => {
    const docCtx = [
      'https://www.w3.org/2018/credentials/v1',
      'https://schema.kya-os.org/v1/protocol/delegation/context/v1.0.0',
      'https://w3id.org/security/data-integrity/v2',
    ];
    expect(proofContextStartsDocumentContext(docCtx, docCtx)).toBe(true);
    expect(proofContextStartsDocumentContext(docCtx, docCtx.slice(0, 2))).toBe(true);
    expect(proofContextStartsDocumentContext(docCtx, [docCtx[1], docCtx[0]])).toBe(false);
    expect(proofContextStartsDocumentContext(docCtx.slice(0, 2), docCtx)).toBe(false);
    expect(proofContextStartsDocumentContext('https://example.org/ctx', 'https://example.org/ctx')).toBe(true);
    expect(proofContextStartsDocumentContext('https://example.org/ctx', ['https://example.org/other'])).toBe(false);
    expect(proofContextStartsDocumentContext(undefined, ['https://example.org/other'])).toBe(false);
    expect(proofContextStartsDocumentContext('https://example.org/ctx', undefined)).toBe(true);
  });

  it('computes identical 64-byte hash data under WebCrypto and NodeCryptoProvider', async () => {
    const crypto = new NodeCryptoProvider();
    const doc = {
      '@context': ['https://www.w3.org/2018/credentials/v1', 'https://w3id.org/security/data-integrity/v2'],
      id: 'urn:uuid:test-1',
      issuer: 'did:web:issuer.example',
      proof: {
        type: DATA_INTEGRITY_PROOF_TYPE,
        cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE,
        created: '2026-12-10T18:00:00Z',
        verificationMethod: 'did:web:issuer.example#key-1',
        proofPurpose: 'assertionMethod',
        '@context': ['https://www.w3.org/2018/credentials/v1'],
        proofValue: sampleProofValue,
      },
    };
    const viaWebCrypto = await eddsaJcs2022HashData(doc, doc.proof, { sha256: webCryptoSha256Bytes });
    const viaNode = await eddsaJcs2022HashData(doc, doc.proof, { sha256: sha256BytesFromProvider(crypto) });
    expect(viaWebCrypto).toBeInstanceOf(Uint8Array);
    expect(viaWebCrypto?.length).toBe(64);
    expect(viaNode).toEqual(viaWebCrypto);

    // Non-prefix @context returns undefined
    const mismatched = await eddsaJcs2022HashData(doc, { ...doc.proof, '@context': ['https://other.example/v1'] });
    expect(mismatched).toBeUndefined();
  });

  it('preserves own __proto__ data properties and rejects accessors during hashing', async () => {
    const withProto = JSON.parse('{"__proto__":{"a":1},"id":"urn:test"}') as Record<string, unknown>;
    const withoutProto = { id: 'urn:test' };
    const proof = {
      type: DATA_INTEGRITY_PROOF_TYPE,
      cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE,
      created: '2026-12-10T18:00:00Z',
      verificationMethod: 'did:web:issuer.example#key-1',
      proofPurpose: 'assertionMethod',
      proofValue: sampleProofValue,
    };
    const h1 = await eddsaJcs2022HashData({ ...withProto, proof }, proof);
    const h2 = await eddsaJcs2022HashData({ ...withoutProto, proof }, proof);
    expect(h1).toBeDefined();
    expect(h2).toBeDefined();
    // Spread drops own __proto__; use Object.defineProperty to verify preservation
    const explicitProto: Record<string, unknown> = { id: 'urn:test', proof };
    Object.defineProperty(explicitProto, '__proto__', { value: { a: 1 }, enumerable: true, configurable: true, writable: true });
    const h3 = await eddsaJcs2022HashData(explicitProto, proof);
    expect(h3).not.toEqual(h2);

    const withGetter: Record<string, unknown> = { id: 'urn:test', proof };
    Object.defineProperty(withGetter, 'dynamic', { get: () => 'x', enumerable: true });
    await expect(eddsaJcs2022HashData(withGetter, proof)).rejects.toThrow();
  });

  it('rejects malformed digests from a broken CryptoProvider.hash', async () => {
    const broken = sha256BytesFromProvider({ hash: async () => 'not-a-hex-digest' });
    await expect(broken(new Uint8Array([1, 2, 3]))).rejects.toThrow(/32-byte SHA-256/);
  });

  it('runs all key-free preflight checks in eddsaJcs2022EmbeddedProofRefusal and prepareEddsaJcs2022Verification', async () => {
    const issuer = 'did:web:issuer.example';
    const baseProof: Record<string, unknown> = {
      type: DATA_INTEGRITY_PROOF_TYPE,
      cryptosuite: EDDSA_JCS_2022_CRYPTOSUITE,
      created: '2026-12-10T18:00:00Z',
      verificationMethod: `${issuer}#key-1`,
      proofPurpose: 'assertionMethod',
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      proofValue: sampleProofValue,
    };
    const baseDoc: Record<string, unknown> = {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      issuer,
      proof: baseProof,
    };

    expect(namesIssuerKey(`${issuer}#key-1`, issuer, false)).toBe(true);
    expect(namesIssuerKey('#key-1', issuer, true)).toBe(true);
    expect(namesIssuerKey('#key-1', issuer, false)).toBe(false);
    expect(namesIssuerKey(`${issuer}#bad fragment`, issuer, true)).toBe(false);

    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, baseProof, issuer)).toBeUndefined();
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, verificationMethod: '#key-1' }, issuer)).toBeUndefined();

    const prepared = await prepareEddsaJcs2022Verification(baseDoc, baseProof, { issuerDid: issuer });
    expect('data' in prepared && prepared.data.length === 64 && prepared.signature.length === 64).toBe(true);

    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, previousProof: 'urn:prev' }, issuer)?.code).toBe('invalid_proof');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, proofPurpose: undefined }, issuer)?.code).toBe('key_not_authorized');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, proofPurpose: 'authentication' }, issuer)?.code).toBe('key_not_authorized');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, verificationMethod: 'did:web:other.example#key-1' }, issuer)?.code).toBe('key_not_authorized');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, verificationMethod: '#' }, issuer)?.code).toBe('key_not_authorized');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, proofValue: base64urlEncodeFromBytes(sampleSig) }, issuer)?.code).toBe('invalid_proof');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, created: '2026-12-10t18:00:00z' }, issuer)?.code).toBe('invalid_proof');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, expires: 'not-a-date' }, issuer)?.code).toBe('delegation_malformed');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, expires: '2020-01-01T00:00:00Z' }, issuer, { nowMs: Date.parse('2026-12-10T18:00:00Z') })?.code).toBe('delegation_expired');
    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, '@context': ['https://other.example/v1'] }, issuer)?.code).toBe('invalid_proof');

    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < 66; i += 1) deep = { nested: deep };
    expect(eddsaJcs2022EmbeddedProofRefusal({ ...baseDoc, deep }, baseProof, issuer)?.code).toBe('invalid_proof');

    expect(eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, '@context': [Number.NaN] }, issuer)?.code).toBe('invalid_proof');
    const badContext = new Proxy([], { get() { throw new Error('boom'); } });
    expect(() => eddsaJcs2022EmbeddedProofRefusal(baseDoc, { ...baseProof, '@context': badContext }, issuer)).toThrow('boom');

    const badBody = await prepareEddsaJcs2022Verification({ ...baseDoc, bad: Number.NaN }, baseProof, { issuerDid: issuer });
    expect('code' in badBody && badBody.code === 'invalid_proof').toBe(true);
    await expect(
      prepareEddsaJcs2022Verification(baseDoc, baseProof, {
        issuerDid: issuer,
        sha256: async () => { throw new Error('hash failed'); },
      }),
    ).rejects.toThrow('hash failed');
  });
});
