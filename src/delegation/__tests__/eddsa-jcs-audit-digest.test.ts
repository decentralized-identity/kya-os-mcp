import { describe, expect, it, vi } from 'vitest';
import { issuerDidDocument, methodOf } from '../../__tests__/utils/did-documents.js';
import { verifyEddsaJcs2022 } from '../../card/data-integrity.js';
import { NodeCryptoProvider } from '../../providers/node-crypto.js';
import type { DelegationCredential } from '../../types/protocol.js';
import { webCryptoSha256 } from '../../utils/domain-digest.js';
import { digestDelegationChain } from '../chain-digest.js';
import { embeddedSignatureVerifier } from '../embedded-signature.js';
import { parentCredentialDigestOf } from '../parent-commitment.js';
import { DelegationCredentialVerifier } from '../vc-verifier.js';

const issuer = 'did:web:issuer.example';
const agent = 'did:web:agent.example';
const key = methodOf({
  did: issuer,
  kid: issuer + '#key-1',
  publicKey: '1pv_cj2BTmYjlxPXzmlr6x2X-dAiHUnA3n8_KOqimFE',
});
const context = [
  'https://www.w3.org/2018/credentials/v1',
  'https://schema.kya-os.org/v1/protocol/delegation/context/v1.0.0',
  'https://w3id.org/security/data-integrity/v2',
];
// Fixed outside the SDK using Node's Ed25519 and SHA-256. For §7.8, read the wire
// proofValue by its base64 rule, serialize the signed form in JCS, and prefix its domain and NUL.
const parent: DelegationCredential = {
  '@context': context,
  id: 'urn:example:audit-parent',
  type: ['VerifiableCredential', 'DelegationCredential'],
  issuer,
  issuanceDate: '2025-01-01T00:00:00Z',
  credentialSubject: {
    id: agent,
    delegation: { id: 'audit-parent', issuerDid: issuer, subjectDid: agent, constraints: { scopes: ['tool:read'] }, status: 'active' },
  },
  proof: {
    '@context': context,
    created: '2025-01-01T00:00:00Z',
    cryptosuite: 'eddsa-jcs-2022',
    proofPurpose: 'assertionMethod',
    type: 'DataIntegrityProof',
    verificationMethod: key.id,
    proofValue: 'z5TygjMEUHukfoivtAYodPBa6F8e3RiN8RAhYyRK4YXxL3YPRwE7PyfmK2t85a1kfB76vEL2CRvZjmNse3WNuhRyU',
  },
};
const expectedParent = 'sha256:801b99b8d5be48cbc9b727f1b31fb8cf96fb710476b8295c66d91aa0e63fbdb8';
const expectedChain = 'sha256:d818566e1955852d084cb80afe78e0a4cb3bb1c5c137bd7c9a0314aef07af6d2';
const checkSignature = embeddedSignatureVerifier(new NodeCryptoProvider());
const resolve = async () => issuerDidDocument(key);

describe('§6.2 verified document and §7.8 audit digest', () => {
  it('verifies the archived parent and reproduces the reference digests after JSON reserialization', async () => {
    const verifier = new DelegationCredentialVerifier({ didResolver: { resolve }, signatureVerifier: checkSignature, cacheTtl: 0 });
    const archived = JSON.parse(JSON.stringify(Object.fromEntries(Object.entries(parent).reverse()), null, 2)) as DelegationCredential;
    for (const credential of [parent, archived]) {
      expect((await verifier.verifyDelegationCredential(credential)).valid).toBe(true);
      expect(await parentCredentialDigestOf(credential)).toBe(expectedParent);
      expect(await digestDelegationChain([credential], webCryptoSha256)).toEqual({
        credentials: [expectedParent],
        chain: expectedChain,
      });
    }
  });

  it('requires the entire presented context for a §6.2 commitment, including with a custom verifier', async () => {
    const presented = { ...parent, '@context': [...context, 'https://example.org/extra-context'] };
    // The general W3C reader still accepts a context prefix. §6.2 commits to the presented body.
    expect(await verifyEddsaJcs2022(presented, { resolve }, 'assertionMethod')).toBe(true);
    expect(await parentCredentialDigestOf(presented)).not.toBe(expectedParent);
    expect(await checkSignature(presented, key.publicKeyJwk)).toMatchObject({ valid: false, code: 'invalid_proof' });
    const resolver = { resolve: vi.fn(resolve) };
    const custom = vi.fn(checkSignature);
    const verifier = new DelegationCredentialVerifier({ didResolver: resolver, signatureVerifier: custom });
    expect(await verifier.verifyDelegationCredential(presented)).toMatchObject({ valid: false, code: 'invalid_proof' });
    expect(resolver.resolve).not.toHaveBeenCalled();
    expect(custom).not.toHaveBeenCalled();
  });
});
