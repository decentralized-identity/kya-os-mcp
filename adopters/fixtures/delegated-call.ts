/** A complete local call and a separate reader of its exported evidence. See adopters/README.md. */
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import {
  MemoryNonceCacheProvider, ProofVerifier, RuntimeFetchProvider, SystemClockProvider,
  base64ToBytes, base64urlEncodeFromBytes, createDidKeyResolver,
} from '@kya-os/mcp';
import { CryptoProviderAuditHasher, Rfc9162MerkleTree } from '@kya-os/mcp/audit';
import {
  InMemoryNonceCache, KYA_OS_CARD_PROOF_META_KEY, buildCardProof, createDelegationProofVerifier,
  createResponseProofSigner, requireDelegation, requireProof, toDelegationChainMeta,
} from '@kya-os/mcp/card';
import { runCases } from './shared/cases.js';
import { signCardHop } from './shared/credentials.js';
import { crypto, didKeyParty, type Party } from './shared/keys.js';

function publicKey(party: Party) {
  return { kty: 'OKP', crv: 'Ed25519', x: base64urlEncodeFromBytes(base64ToBytes(party.publicKey)), kid: party.kid } as const;
}

await runCases('delegated-call', 'one delegated call, a bound response and independently checked exported evidence', [{
  name: 'an offline reader detects a different invocation or changed response',
  run: async () => {
    // 1. Create identities and pin the public keys independently of the evidence.
    const owner = await didKeyParty();
    const agent = await didKeyParty();
    const server = await didKeyParty();
    const agentKey = publicKey(agent);
    const serverKey = publicKey(server);
    const call = { method: 'tools/call', params: { name: 'notes.read', arguments: { id: 'n1' } } };
    const hop = await signCardHop(owner, {
      id: 'urn:example:notes-reader', invoker: agent.did, invocationTarget: server.did,
      parentCapability: server.did, allowedAction: ['notes.read'],
    });
    const delegationChain = [hop];

    // 2. Sign a fresh invocation under this grant, even if the arguments are identical.
    const signRequest = () => buildCardProof(call, agent.signer, {
      audience: server.did, nonce: randomBytes(16).toString('base64url'), delegation: hop,
    });
    const meta = { ...toDelegationChainMeta(delegationChain), ...await signRequest() };
    const request = { ...call, params: { ...call.params, _meta: meta } };
    const requestProof = meta[KYA_OS_CARD_PROOF_META_KEY];

    // 3. Authenticate the caller and separately check the delegation for this resource and action.
    const guard = requireProof({
      expectedAudience: server.did, consumeNonceIfFresh: new InMemoryNonceCache().consume,
      resolveKey: (kid) => {
        if (kid !== agentKey.kid) throw new Error('unexpected key');
        return agentKey;
      },
      resolveDidKeys: (did) => did === agent.did ? [agentKey] : [],
    });
    const verified = await guard(request, meta);
    assert.ok(verified.ok);
    const authorize = requireDelegation({
      resource: server.did, trustedRootIssuers: [owner.did], requestBinding: 'require',
      verifyHopProof: createDelegationProofVerifier({ didResolver: createDidKeyResolver() }),
      checkRevocation: async () => { throw new Error('this example issues no status entries'); },
    });
    const grant = await authorize({
      meta, proofDid: verified.did, statedDelegation: verified.statedDelegation, action: request.params.name,
    });
    assert.ok(grant.ok);
    assert.equal(grant.responsibleParty, owner.did);

    // 4. Run the authorized tool and sign the exact result, invocation and chain.
    const notes = new Map([['n1', 'the first note']]);
    const response = { data: [{ type: 'text', text: notes.get(request.params.arguments.id) }] };
    const signer = createResponseProofSigner({ crypto, identity: server, bindResponseProofs: true });
    const proof = await signer.sign({ request, verified, response, delegationChain });
    const reader = () => new ProofVerifier({
      cryptoProvider: crypto, clockProvider: new SystemClockProvider(),
      nonceCacheProvider: new MemoryNonceCacheProvider(), fetchProvider: new RuntimeFetchProvider(),
    });
    const expected = { request, requestProof, response, delegationChain };
    assert.ok((await reader().verifyProof(proof, serverKey, expected)).valid);

    // 5. Keep the root separately from the exported bytes. A production journal signs its checkpoint.
    const hash = new CryptoProviderAuditHasher(crypto);
    const digest = (text: string) => hash.sha256(new TextEncoder().encode(text));
    const tree = new Rfc9162MerkleTree(hash);
    const payload = JSON.stringify({ proof, expected });
    const leaves = [await digest(JSON.stringify(request)), await digest(payload)];
    const root = await tree.root(leaves);
    const exported = JSON.stringify({ payload, auditPath: await tree.inclusionProof(leaves, 1) });

    // 6. A new verifier uses the independently held server key and root. No secret keys are exported.
    const entry = JSON.parse(exported);
    assert.ok(await tree.verifyInclusion({
      leaf: await digest(entry.payload), leafIndex: 1, treeSize: 2, root, auditPath: entry.auditPath,
    }));
    const saved = JSON.parse(entry.payload);
    const offline = reader();
    const check = (content: typeof expected) => offline.verifyProofArtifact(saved.proof, serverKey, content);
    assert.ok((await check(saved.expected)).valid);
    const other = (await signRequest())[KYA_OS_CARD_PROOF_META_KEY];
    assert.equal((await check({ ...saved.expected, requestProof: other })).valid, false);
    assert.equal((await check({ ...saved.expected, response: { data: [] } })).valid, false);
  },
}]);
