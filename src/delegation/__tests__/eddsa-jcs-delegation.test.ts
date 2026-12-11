import { describe, expect, it, vi } from 'vitest';
import {
  DATA_INTEGRITY_V2_CONTEXT,
  DelegationCredentialVerifier,
  MemoryStatusListStorage,
  createDelegationIssuer,
  createEddsaJcs2022SigningFunction,
  createStatusListManager,
  embeddedSignatureVerifier,
  isSupportedCredentialProof,
  type DIDDocument,
  type DIDResolver,
  type DelegationCredential,
  type VCSigningFunction,
} from '../index.js';
import { validateDelegationChain } from '../chain-enforcement.js';
import { delegationChainDigest, delegationCredentialDigest } from '../chain-digest.js';
import { NodeCryptoProvider } from '../../providers/node-crypto.js';
import { base64ToBytes, base64urlEncodeFromBytes } from '../../utils/base64.js';
import { webCryptoSha256 } from '../../utils/domain-digest.js';
import { createRealIdentity, createRealStatusListManager } from '../../__tests__/audit/helpers/crypto-helpers.js';
import { issuerDidDocument, methodOf } from '../../__tests__/utils/did-documents.js';
import { signEddsaJcs2022, verifyEddsaJcs2022 } from '../../card/data-integrity.js';
import { ed25519SignerFromJwk } from '../../card/proof/signer.js';
import { createStatusListProofVerifier } from '../../card/status-list-proof.js';
import { createKyaOsMiddleware } from '../../middleware/with-kya-os.js';
import { serveInProcess } from '../../middleware/serve-in-process.js';
import { generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import type { AgentIdentity } from '../../providers/base.js';

const FUTURE_EXPIRATION = '2099-01-01T00:00:00Z';
const SERVER_DID = 'did:web:mcp-server.example';

function legacySigningFunction(crypto: NodeCryptoProvider, privateKey: string): VCSigningFunction {
  return async (canonicalVC, _issuerDid, kid) => {
    const signature = await crypto.sign(new TextEncoder().encode(canonicalVC), privateKey);
    return {
      type: 'Ed25519Signature2020',
      created: '2026-12-10T18:00:00Z',
      verificationMethod: kid,
      proofPurpose: 'assertionMethod',
      proofValue: base64urlEncodeFromBytes(signature),
    };
  };
}

function identityProviderOf(identity: AgentIdentity) {
  return {
    getDid: () => identity.did,
    getKeyId: () => identity.kid,
    getPrivateKey: () => identity.privateKey,
  };
}

function resolverFor(docs: Record<string, DIDDocument>): DIDResolver & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async resolve(did: string) {
      calls.push(did);
      return docs[did] ?? null;
    },
  };
}

function makeEddsaIssuer(
  crypto: NodeCryptoProvider,
  identity: AgentIdentity,
  options?: Parameters<typeof createEddsaJcs2022SigningFunction>[1],
) {
  return createDelegationIssuer(
    identityProviderOf(identity),
    createEddsaJcs2022SigningFunction({ crypto, privateKey: identity.privateKey }, options),
  );
}

function makeLegacyIssuer(crypto: NodeCryptoProvider, identity: AgentIdentity) {
  return createDelegationIssuer(identityProviderOf(identity), legacySigningFunction(crypto, identity.privateKey));
}

describe('Dual-format delegation credential verification (eddsa-jcs-2022 + legacy)', () => {
  const crypto = new NodeCryptoProvider();

  it('classifies proof suites unambiguously via isSupportedCredentialProof', () => {
    expect(isSupportedCredentialProof({ type: 'DataIntegrityProof', cryptosuite: 'eddsa-jcs-2022' })).toEqual({
      supported: true,
      suite: 'eddsa-jcs-2022',
    });
    expect(isSupportedCredentialProof({ type: 'Ed25519Signature2020' })).toEqual({
      supported: true,
      suite: 'legacy',
    });
    expect(isSupportedCredentialProof({ type: 'DataIntegrityProof' })).toEqual({
      supported: true,
      suite: 'legacy',
    });
    expect(isSupportedCredentialProof({ type: 'DataIntegrityProof', cryptosuite: 'eddsa-rdfc-2022' }).supported).toBe(false);
    expect(isSupportedCredentialProof({ type: 'DataIntegrityProof', cryptosuite: null }).supported).toBe(false);
    expect(isSupportedCredentialProof({ type: 'DataIntegrityProof', cryptosuite: '' }).supported).toBe(false);
    expect(isSupportedCredentialProof({ type: 'Ed25519Signature2020', cryptosuite: 'eddsa-jcs-2022' }).supported).toBe(false);
    expect(isSupportedCredentialProof({ type: 'JsonWebSignature2020' }).supported).toBe(false);
    expect(isSupportedCredentialProof(null).supported).toBe(false);
  });

  it('verifies both eddsa-jcs-2022 and legacy Ed25519Signature2020 credentials with the same verifier', async () => {
    const issuer = await createRealIdentity(crypto);
    const agent = await createRealIdentity(crypto);
    const didResolver = resolverFor({ [issuer.did]: issuerDidDocument(methodOf(issuer)) });
    const verifier = new DelegationCredentialVerifier({
      didResolver,
      signatureVerifier: embeddedSignatureVerifier(crypto),
    });

    const eddsaIssuer = makeEddsaIssuer(crypto, issuer, { created: '2026-12-10T18:00:00Z' });
    const eddsaVc = await eddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-eddsa-1',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true },
    );

    expect(eddsaVc['@context']).toContain(DATA_INTEGRITY_V2_CONTEXT);
    expect(eddsaVc.proof?.type).toBe('DataIntegrityProof');
    expect(eddsaVc.proof?.cryptosuite).toBe('eddsa-jcs-2022');
    expect(eddsaVc.proof?.proofValue?.startsWith('z')).toBe(true);

    const legacyIssuer = makeLegacyIssuer(crypto, issuer);
    const legacyVc = await legacyIssuer.createAndIssueDelegation(
      {
        id: 'del-legacy-1',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION },
    );

    // Bare DataIntegrityProof without cryptosuite stays accepted on the legacy path
    const bareDiVc: DelegationCredential = {
      ...legacyVc,
      proof: { ...legacyVc.proof!, type: 'DataIntegrityProof' },
    };

    const r1 = await verifier.verifyDelegationCredential(eddsaVc);
    const r2 = await verifier.verifyDelegationCredential(legacyVc);
    const r3 = await verifier.verifyDelegationCredential(bareDiVc);

    expect(r1.valid).toBe(true);
    expect(r2.valid).toBe(true);
    expect(r3.valid).toBe(true);
  });

  it('expands a raw signer’s relative key ID so the same proof verifies with both readers', async () => {
    const issuer = await createRealIdentity(crypto);
    const agent = await createRealIdentity(crypto);
    const fragment = issuer.kid.slice(issuer.did.length); // '#<multibase>'
    const didResolver = resolverFor({ [issuer.did]: issuerDidDocument(methodOf(issuer)) });
    const verifier = new DelegationCredentialVerifier({
      didResolver,
      signatureVerifier: embeddedSignatureVerifier(crypto),
    });

    const eddsaIssuer = createDelegationIssuer(
      { getDid: () => issuer.did, getKeyId: () => fragment, getPrivateKey: () => '' },
      createEddsaJcs2022SigningFunction({
        signRaw: (data) => crypto.sign(data, issuer.privateKey),
      }),
    );

    const vc = await eddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-signraw-1',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION },
    );
    expect(vc.proof?.verificationMethod).toBe(issuer.kid);
    const result = await verifier.verifyDelegationCredential(vc);
    expect(result.valid).toBe(true);
    expect(await verifyEddsaJcs2022(vc as unknown as Record<string, unknown>, didResolver, 'assertionMethod')).toBe(true);

    const signFn = createEddsaJcs2022SigningFunction({ crypto, privateKey: issuer.privateKey });
    await expect(signFn('{}', issuer.did, 'did:web:other.example#key-1')).rejects.toThrow(/is not a verification method/);
    await expect(signFn('{}', issuer.did, '#bad key')).rejects.toThrow(/is not a verification method/);
    const noContextProof = await signFn('{"id":"urn:test"}', issuer.did, issuer.kid);
    expect(noContextProof['@context']).toBeUndefined();
  });

  it.each(['created', 'expires'] as const)('validates the signed %s timestamp on issuance and verification', async (field) => {
    const issuer = await createRealIdentity(crypto);
    const agent = await createRealIdentity(crypto);
    const didResolver = resolverFor({ [issuer.did]: issuerDidDocument(methodOf(issuer)) });
    const verifier = new DelegationCredentialVerifier({ didResolver, signatureVerifier: embeddedSignatureVerifier(crypto) });
    const vc = await makeEddsaIssuer(crypto, issuer, {
      created: '2026-12-10T00:00:00-14:00', expires: '2099-01-01T00:00:00+14:00',
    }).createAndIssueDelegation({
      id: 'del-proof-time', issuerDid: issuer.did, subjectDid: agent.did, constraints: { scopes: ['tool:read'] },
    }, { expirationDate: FUTURE_EXPIRATION });
    expect((await verifier.verifyDelegationCredential(vc)).valid).toBe(true);
    didResolver.calls.length = 0;

    for (const invalid of ['2099-01-01t00:00:00Z', '2099-01-01T00:00:00z', '2099-01-01T00:00:00+14:01']) {
      expect(() => makeEddsaIssuer(crypto, issuer, { [field]: invalid })).toThrow(`${field} must be an xsd:dateTimeStamp`);
      const checked = await verifier.verifyDelegationCredential({ ...vc, proof: { ...vc.proof!, [field]: invalid } });
      expect(checked).toMatchObject({ valid: false, code: field === 'expires' ? 'delegation_malformed' : 'invalid_proof' });
    }
    expect(didResolver.calls).toEqual([]);
  });

  it('achieves bidirectional parity with @kya-os/mcp/card verifyEddsaJcs2022 and signEddsaJcs2022', async () => {
    const issuer = await createRealIdentity(crypto);
    const agent = await createRealIdentity(crypto);
    const didResolver = resolverFor({ [issuer.did]: issuerDidDocument(methodOf(issuer)) });

    const eddsaIssuer = makeEddsaIssuer(crypto, issuer);
    const issuedByDelegation = await eddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-parity-1',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'] },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true },
    );
    expect(
      await verifyEddsaJcs2022(
        issuedByDelegation as unknown as Record<string, unknown>,
        didResolver,
        'assertionMethod',
      ),
    ).toBe(true);

    // 2. Signed by card signEddsaJcs2022 -> verified by DelegationCredentialVerifier + embeddedSignatureVerifier
    const signer = await ed25519SignerFromJwk({
      did: issuer.did,
      kid: issuer.kid,
      privateJwk: {
        kty: 'OKP',
        crv: 'Ed25519',
        x: base64urlEncodeFromBytes(base64ToBytes(issuer.publicKey)),
        d: base64urlEncodeFromBytes(base64ToBytes(issuer.privateKey)),
      },
    });
    const { proof: _drop, ...unsigned } = issuedByDelegation;
    const signedByCard = await signEddsaJcs2022(
      unsigned as unknown as Record<string, unknown>,
      signer,
      { proofPurpose: 'assertionMethod' },
    );
    const verifier = new DelegationCredentialVerifier({
      didResolver,
      signatureVerifier: embeddedSignatureVerifier(crypto),
    });
    const checked = await verifier.verifyDelegationCredential(signedByCard as unknown as DelegationCredential);
    expect(checked.valid).toBe(true);
  });

  it('rejects tampered proof metadata, suite confusion, expired proof.expires, and fails fast before DID resolution', async () => {
    const issuer = await createRealIdentity(crypto);
    const secondKey = await crypto.generateKeyPair();
    const secondKid = `${issuer.did}#key-2`;
    const agent = await createRealIdentity(crypto);

    const issuerDoc: DIDDocument = {
      id: issuer.did,
      verificationMethod: [
        methodOf(issuer),
        {
          id: secondKid,
          type: 'JsonWebKey2020',
          controller: issuer.did,
          publicKeyJwk: {
            kty: 'OKP',
            crv: 'Ed25519',
            x: base64urlEncodeFromBytes(base64ToBytes(secondKey.publicKey)),
          },
        },
      ],
      assertionMethod: [issuer.kid, secondKid],
    };

    const eddsaIssuer = makeEddsaIssuer(crypto, issuer, {
      created: '2026-12-10T18:00:00Z',
      expires: FUTURE_EXPIRATION,
    });
    const validVc = await eddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-tamper-1',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true },
    );

    const check = async (vc: DelegationCredential) => {
      const didResolver = resolverFor({ [issuer.did]: issuerDoc });
      const verifier = new DelegationCredentialVerifier({
        didResolver,
        signatureVerifier: embeddedSignatureVerifier(crypto),
      });
      const result = await verifier.verifyDelegationCredential(vc);
      return { result, resolvedCount: didResolver.calls.length };
    };

    // Baseline valid
    expect((await check(validVc)).result.valid).toBe(true);

    // Tampered proof.created (proves proof metadata is covered by the signature)
    const tamperedCreated = await check({
      ...validVc,
      proof: { ...validVc.proof!, created: '2026-12-10T18:00:01Z' },
    });
    expect(tamperedCreated.result.valid).toBe(false);
    expect(tamperedCreated.result.code).toBe('invalid_proof');

    // Tampered proof.verificationMethod to another valid assertionMethod key of the same issuer
    const tamperedVm = await check({
      ...validVc,
      proof: { ...validVc.proof!, verificationMethod: secondKid },
    });
    expect(tamperedVm.result.valid).toBe(false);
    expect(tamperedVm.result.code).toBe('invalid_proof');

    // Pre-resolution failures MUST NOT call didResolver.resolve()
    const preResolutionCases: Array<[string, DelegationCredential, string]> = [
      [
        'missing proofPurpose',
        { ...validVc, proof: { ...validVc.proof!, proofPurpose: undefined } },
        'key_not_authorized',
      ],
      [
        'wrong proofPurpose',
        { ...validVc, proof: { ...validVc.proof!, proofPurpose: 'authentication' } },
        'key_not_authorized',
      ],
      [
        'foreign verificationMethod',
        { ...validVc, proof: { ...validVc.proof!, verificationMethod: `${agent.did}#key-1` } },
        'key_not_authorized',
      ],
      [
        'expired proof.expires (despite future expirationDate)',
        { ...validVc, proof: { ...validVc.proof!, expires: '2020-01-01T00:00:00Z' } },
        'delegation_expired',
      ],
      [
        'malformed proof.expires',
        { ...validVc, proof: { ...validVc.proof!, expires: 'not-a-date' } },
        'delegation_malformed',
      ],
      [
        'lowercase t/z in proof.created',
        { ...validVc, proof: { ...validVc.proof!, created: '2026-12-10t18:00:00z' } },
        'invalid_proof',
      ],
      [
        'previousProof proof-chain member',
        { ...validVc, proof: { ...validVc.proof!, previousProof: 'urn:prev' } },
        'invalid_proof',
      ],
      [
        'mismatched proof @context',
        { ...validVc, proof: { ...validVc.proof!, '@context': ['https://other.example/ctx'] } },
        'invalid_proof',
      ],
      [
        'unknown DataIntegrityProof cryptosuite',
        { ...validVc, proof: { ...validVc.proof!, cryptosuite: 'eddsa-rdfc-2022' } },
        'invalid_proof',
      ],
      [
        'Ed25519Signature2020 stating a cryptosuite',
        { ...validVc, proof: { ...validVc.proof!, type: 'Ed25519Signature2020', cryptosuite: 'eddsa-jcs-2022' } },
        'invalid_proof',
      ],
      [
        'base64url proofValue under eddsa-jcs-2022',
        {
          ...validVc,
          proof: { ...validVc.proof!, proofValue: base64urlEncodeFromBytes(new Uint8Array(64)) },
        },
        'invalid_proof',
      ],
    ];

    for (const [label, mutated, expectedCode] of preResolutionCases) {
      const { result, resolvedCount } = await check(mutated);
      expect(result.valid, label).toBe(false);
      expect(result.code, label).toBe(expectedCode);
      expect(resolvedCount, `${label} should fail before DID resolution`).toBe(0);
    }

    // Suite confusion in the opposite direction: multibase z+base58btc under Ed25519Signature2020 fails
    const multibaseUnderLegacy = await check({
      ...validVc,
      proof: {
        type: 'Ed25519Signature2020',
        created: validVc.proof!.created,
        verificationMethod: validVc.proof!.verificationMethod,
        proofPurpose: 'assertionMethod',
        proofValue: validVc.proof!.proofValue,
      },
    });
    expect(multibaseUnderLegacy.result.valid).toBe(false);
    expect(multibaseUnderLegacy.result.code).toBe('invalid_proof');

    // Small-order Ed25519 public key (identity point) rejected as did_invalid
    const smallOrderBytes = new Uint8Array(32);
    smallOrderBytes[0] = 1;
    const smallOrderResolver = resolverFor({
      [issuer.did]: {
        id: issuer.did,
        verificationMethod: [
          {
            id: issuer.kid,
            type: 'JsonWebKey2020',
            controller: issuer.did,
            publicKeyJwk: {
              kty: 'OKP',
              crv: 'Ed25519',
              x: base64urlEncodeFromBytes(smallOrderBytes),
            },
          },
        ],
        assertionMethod: [issuer.kid],
      },
    });
    const smallOrderVerifier = new DelegationCredentialVerifier({
      didResolver: smallOrderResolver,
      signatureVerifier: embeddedSignatureVerifier(crypto),
    });
    const smallOrderResult = await smallOrderVerifier.verifyDelegationCredential(validVc);
    expect(smallOrderResult.valid).toBe(false);
    expect(smallOrderResult.code).toBe('did_invalid');
  });

  it('validates two-hop eddsa-jcs-2022 and mixed legacy/eddsa-jcs-2022 chains with §7.8 parentCredentialDigest', async () => {
    const rootParty = await createRealIdentity(crypto);
    const agentA = await createRealIdentity(crypto);
    const agentB = await createRealIdentity(crypto);
    const didResolver = resolverFor({
      [rootParty.did]: issuerDidDocument(methodOf(rootParty)),
      [agentA.did]: issuerDidDocument(methodOf(agentA)),
    });
    const verifier = new DelegationCredentialVerifier({
      didResolver,
      signatureVerifier: embeddedSignatureVerifier(crypto),
    });

    const rootEddsaIssuer = makeEddsaIssuer(crypto, rootParty, { created: '2026-12-10T18:00:00Z' });
    const rootLegacyIssuer = makeLegacyIssuer(crypto, rootParty);
    const agentAEddsaIssuer = makeEddsaIssuer(crypto, agentA, { created: '2026-12-10T18:01:00Z' });
    const agentALegacyIssuer = makeLegacyIssuer(crypto, agentA);

    const rootEddsa = await rootEddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-root-eddsa',
        issuerDid: rootParty.did,
        subjectDid: agentA.did,
        constraints: { scopes: ['tool:read', 'tool:write'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true },
    );
    const rootLegacy = await rootLegacyIssuer.createAndIssueDelegation(
      {
        id: 'del-root-legacy',
        issuerDid: rootParty.did,
        subjectDid: agentA.did,
        constraints: { scopes: ['tool:read', 'tool:write'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION },
    );

    // 1. eddsa-jcs-2022 root -> eddsa-jcs-2022 leaf
    const leafEddsaUnderEddsa = await agentAEddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-leaf-1',
        parentId: 'del-root-eddsa',
        issuerDid: agentA.did,
        subjectDid: agentB.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true, parent: rootEddsa },
    );

    // 2. legacy root -> eddsa-jcs-2022 leaf
    const leafEddsaUnderLegacy = await agentAEddsaIssuer.createAndIssueDelegation(
      {
        id: 'del-leaf-2',
        parentId: 'del-root-legacy',
        issuerDid: agentA.did,
        subjectDid: agentB.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true, parent: rootLegacy },
    );

    // 3. eddsa-jcs-2022 root -> legacy leaf
    const leafLegacyUnderEddsa = await agentALegacyIssuer.createAndIssueDelegation(
      {
        id: 'del-leaf-3',
        parentId: 'del-root-eddsa',
        issuerDid: agentA.did,
        subjectDid: agentB.did,
        constraints: { scopes: ['tool:read'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, parent: rootEddsa },
    );

    const byId = new Map<string, DelegationCredential>([
      ['del-root-eddsa', rootEddsa],
      ['del-root-legacy', rootLegacy],
    ]);
    const resolveDelegationChain = async (leaf: DelegationCredential) => {
      const parentId = leaf.credentialSubject.delegation.parentId;
      return parentId && byId.has(parentId) ? [byId.get(parentId)!, leaf] : [leaf];
    };

    for (const leaf of [leafEddsaUnderEddsa, leafEddsaUnderLegacy, leafLegacyUnderEddsa]) {
      const result = await validateDelegationChain(leaf, {
        serverDid: SERVER_DID,
        verifier,
        trustedRootIssuers: [rootParty.did],
        resolveDelegationChain,
      });
      expect(result.valid).toBe(true);
    }

    const reissuedRoot = await makeEddsaIssuer(crypto, rootParty, { created: '2026-12-10T18:05:00Z' }).createAndIssueDelegation(
      {
        id: 'del-root-eddsa',
        issuerDid: rootParty.did,
        subjectDid: agentA.did,
        constraints: { scopes: ['tool:read', 'tool:write'], audience: SERVER_DID },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true },
    );
    const reissuedCheck = await validateDelegationChain(leafEddsaUnderEddsa, {
      serverDid: SERVER_DID,
      verifier,
      trustedRootIssuers: [rootParty.did],
      resolveDelegationChain: async (leaf) => [reissuedRoot, leaf],
    });
    expect(reissuedCheck.valid).toBe(false);
    expect(reissuedCheck.code).toBe('chain_invalid');

    // §7.8 chain digest works identically across mixed chains
    const digest = await delegationChainDigest(
      await Promise.all([
        delegationCredentialDigest(rootLegacy, webCryptoSha256),
        delegationCredentialDigest(leafEddsaUnderLegacy, webCryptoSha256),
      ]),
      webCryptoSha256,
    );
    expect(digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('authorizes both eddsa-jcs-2022 and legacy credentials in the MCP middleware gate', async () => {
    const serverKeys = await crypto.generateKeyPair();
    const serverDid = generateDidKeyFromBase64(serverKeys.publicKey);
    const serverIdentity: AgentIdentity = {
      did: serverDid,
      kid: `${serverDid}#${serverDid.slice('did:key:'.length)}`,
      publicKey: serverKeys.publicKey,
      privateKey: serverKeys.privateKey,
      createdAt: new Date().toISOString(),
      type: 'development',
    };
    const rootParty = await createRealIdentity(crypto);
    const agent = await createRealIdentity(crypto);
    const didResolver = resolverFor({
      [rootParty.did]: issuerDidDocument(methodOf(rootParty)),
      [agent.did]: issuerDidDocument(methodOf(agent)),
    });

    const kyaos = createKyaOsMiddleware(
      {
        identity: serverIdentity,
        autoSession: true,
        delegation: {
          didResolver,
          trustedRootIssuers: [rootParty.did],
        },
      },
      crypto,
    );
    const local = serveInProcess(kyaos);
    try {
      const handler = vi.fn(async () => ({ content: [{ type: 'text' as const, text: 'ok' }] }));
      const callTool = local.tool(
        'read_secret',
        kyaos.wrapWithDelegation(
          'read_secret',
          { scopeId: 'tool:read_secret', consentUrl: 'https://consent.example/approve' },
          handler,
        ),
      );

      const eddsaVc = await makeEddsaIssuer(crypto, rootParty, { created: '2026-12-10T18:00:00Z' }).createAndIssueDelegation(
        {
          id: 'del-mw-eddsa',
          issuerDid: rootParty.did,
          subjectDid: agent.did,
          constraints: { scopes: ['tool:read_secret'], audience: serverDid },
        },
        { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true },
      );

      const legacyVc = await makeLegacyIssuer(crypto, rootParty).createAndIssueDelegation(
        {
          id: 'del-mw-legacy',
          issuerDid: rootParty.did,
          subjectDid: agent.did,
          constraints: { scopes: ['tool:read_secret'], audience: serverDid },
        },
        { expirationDate: FUTURE_EXPIRATION },
      );

      const eddsaResp = await callTool({ _kyaos_delegation: eddsaVc });
      expect(eddsaResp.isError).not.toBe(true);

      const legacyResp = await callTool({ _kyaos_delegation: legacyVc });
      expect(legacyResp.isError).not.toBe(true);

      // Mutating proof.created on the eddsa-jcs-2022 credential is refused by the middleware gate
      const tamperedResp = await callTool({
        _kyaos_delegation: {
          ...eddsaVc,
          proof: { ...eddsaVc.proof!, created: '2026-12-10T18:00:01Z' },
        },
      });
      expect(tamperedResp.isError).toBe(true);
      expect(handler).toHaveBeenCalledTimes(2);
    } finally {
      await local.close();
    }
  });

  it('verifies legacy StatusList2021 lists for both legacy and eddsa-jcs-2022 credentials, and supports eddsa-jcs-2022 status lists', async () => {
    const issuer = await createRealIdentity(crypto);
    const agent = await createRealIdentity(crypto);
    const didResolver = resolverFor({ [issuer.did]: issuerDidDocument(methodOf(issuer)) });

    // 1. Legacy StatusList2021Manager (Ed25519Signature2020) backing BOTH legacy and eddsa-jcs-2022 credentials
    const legacyStatus = createRealStatusListManager(crypto, issuer, {
      statusListBaseUrl: 'https://status.example',
    });
    const entryForLegacy = await legacyStatus.manager.allocateStatusEntry('revocation');
    const entryForEddsa = await legacyStatus.manager.allocateStatusEntry('revocation');

    const verifier = new DelegationCredentialVerifier({
      didResolver,
      signatureVerifier: embeddedSignatureVerifier(crypto),
      statusListResolver: legacyStatus.manager,
    });

    const legacyVc = await makeLegacyIssuer(crypto, issuer).createAndIssueDelegation(
      {
        id: 'del-status-legacy',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'] },
      },
      { expirationDate: FUTURE_EXPIRATION, credentialStatus: entryForLegacy },
    );

    const eddsaVc = await makeEddsaIssuer(crypto, issuer).createAndIssueDelegation(
      {
        id: 'del-status-eddsa',
        issuerDid: issuer.did,
        subjectDid: agent.did,
        constraints: { scopes: ['tool:read'] },
      },
      { expirationDate: FUTURE_EXPIRATION, includeDataIntegrityContext: true, credentialStatus: entryForEddsa },
    );

    expect((await verifier.verifyDelegationCredential(legacyVc)).valid).toBe(true);
    expect((await verifier.verifyDelegationCredential(eddsaVc)).valid).toBe(true);

    // Revoking both entries on the legacy StatusList2021 denies both credentials
    await legacyStatus.manager.updateStatus(entryForLegacy, true);
    await legacyStatus.manager.updateStatus(entryForEddsa, true);

    const revokedLegacy = await verifier.verifyDelegationCredential(legacyVc);
    const revokedEddsa = await verifier.verifyDelegationCredential(eddsaVc);
    expect(revokedLegacy.valid).toBe(false);
    expect(revokedLegacy.code).toBe('delegation_revoked');
    expect(revokedEddsa.valid).toBe(false);
    expect(revokedEddsa.code).toBe('delegation_revoked');

    // 2. StatusList2021Manager using createEddsaJcs2022SigningFunction (both StatusList2021 and BitstringStatusList)
    //    verifies cleanly under @kya-os/mcp/card's createStatusListProofVerifier
    const statusProofVerifier = createStatusListProofVerifier({ didResolver });
    for (const format of ['StatusList2021', 'BitstringStatusList'] as const) {
      const storage = new MemoryStatusListStorage();
      const manager = createStatusListManager(
        storage,
        { getDid: () => issuer.did, getKeyId: () => issuer.kid },
        createEddsaJcs2022SigningFunction({ crypto, privateKey: issuer.privateKey }),
        undefined,
        undefined,
        { statusListBaseUrl: `https://status.example/${format.toLowerCase()}`, format },
      );
      const entry = await manager.allocateStatusEntry('revocation');
      const storedList = await storage.getStatusList(entry.statusListCredential);
      expect(storedList).not.toBeNull();
      expect(storedList?.proof?.['type']).toBe('DataIntegrityProof');
      expect(storedList?.proof?.['cryptosuite']).toBe('eddsa-jcs-2022');
      expect(await statusProofVerifier(storedList as unknown as Record<string, unknown>)).toBe(true);
    }
  });
});
