import { beforeAll, describe, expect, it, vi } from 'vitest';
import { nodeCrypto, nodeHash } from '../../__tests__/utils/node-crypto-provider.js';
import { digestDelegationChain } from '../../delegation/chain-digest.js';
import { anAgent, entryOn, grantBy, personAt, proofBy, type GrantPayload } from '../../middleware/__tests__/helpers/entry-notes.js';
import { KYA_OS_DELEGATION_META_KEY as GRANT, KYA_OS_HOLDER_PROOF_META_KEY as HOLDER } from '../../middleware/request-meta.js';
import { jwkFor, makeIdentity, makeSession, makeVerifier } from '../../proof/__tests__/helpers/chain-bound-proofs.js';
import { KYA_OS_PROOF_META_KEY as RESPONSE, ProofGenerator, type ProofOptions } from '../../proof/generator.js';
import { requestProofDigest } from '../../proof/request-proof-digest.js';
import { RESPONSE_PROOF_PROFILE_ENVELOPE as ENVELOPE } from '../../types/protocol.js';
import { verifiedUsage, type UsageTrust } from '../verified-usage.js';

const name = 'orders.place';
const args = { item: 'tea', quantity: 2 };
const result = { content: [{ type: 'text', text: 'accepted' }], structuredContent: { order: 12 } };

async function exchange(options: {
  claims?: ProofOptions;
  body?: boolean;
  audience?: string;
  holderAudience?: string;
  holderGrant?: string;
  change?: (payload: GrantPayload) => void;
} = {}) {
  const [server, agent, person] = await Promise.all([makeIdentity(), anAgent(), personAt('did:web:person.example')]);
  const grant = await grantBy(person, agent.did, entryOn('https://wallet.example/list'), server.did, options.change);
  const holder = await proofBy(agent, { args, audience: options.holderAudience ?? server.did, grant: options.holderGrant ?? grant.jwt });
  const request = { method: 'tools/call', params: { name, arguments: args, _meta: { [GRANT]: grant.jwt, [HOLDER]: holder } } };
  const id = await requestProofDigest(holder, nodeHash);
  const { chain } = await digestDelegationChain([grant.jwt], nodeHash);
  const response = await new ProofGenerator(server, nodeCrypto).generateProof(
    { method: name, params: args },
    options.body === false ? undefined : { data: options.claims?.profile === ENVELOPE ? result : result.content },
    { ...makeSession(), audience: options.audience ?? server.did },
    { requestProofDigest: id, delegationRef: grant.payload.jti, delegationChainDigest: chain, ...options.claims },
  );
  const trust: UsageTrust = {
    agentDid: agent.did, serverDid: server.did, serverKey: jwkFor(server), verifier: makeVerifier(),
  };
  const answer = { ...result, _meta: { [RESPONSE]: response } };
  return { request, answer, trust, response, agent, expected: { id, grant: grant.payload.jti, at: response.meta.ts, outcome: options.claims?.outcome ?? 'allowed' } };
}

describe('local usage from bound response proofs', () => {
  let call: Awaited<ReturnType<typeof exchange>>;
  beforeAll(async () => { call = await exchange(); });

  it('keeps just the decision and stable identifiers, with no live verification or key resolution', async () => {
    const { request, answer, trust, expected } = call;
    const live = vi.spyOn(trust.verifier, 'verifyProof');
    const resolve = vi.spyOn(trust.verifier, 'fetchPublicKeyFromDID');
    expect(await verifiedUsage(request, answer, trust)).toStrictEqual(expected);
    expect(await verifiedUsage(request, answer, trust)).toStrictEqual(expected);
    expect(live).not.toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });

  it('checks the whole envelope when the signed profile calls for it', async () => {
    const { request, answer, trust, expected } = await exchange({ claims: { profile: ENVELOPE } });
    expect(await verifiedUsage(request, answer, trust)).toEqual(expected);
    expect(await verifiedUsage(request, { ...answer, structuredContent: { order: 13 } }, trust)).toBeUndefined();
  });

  it('keeps a signed denial with no body hash, never an unsigned error message', async () => {
    const { request, answer, trust, expected } = await exchange({ claims: { outcome: 'denied', reason: 'scope' }, body: false });
    expect(await verifiedUsage(request, { ...answer, isError: true }, trust)).toEqual(expected);
  });

  it('requires matching tool, arguments, response, holder proof and credential', async () => {
    const { request, answer, trust, agent } = call;
    const { params } = request;
    const fresh = await proofBy(agent, { args, audience: trust.serverDid, grant: params._meta[GRANT] });
    const other = await exchange();
    for (const changes of [
      { name: 'orders.read' }, { arguments: { ...args, quantity: 1 } }, { _meta: {} },
      { _meta: { ...params._meta, [HOLDER]: fresh } }, { _meta: { ...params._meta, [GRANT]: other.request.params._meta[GRANT] } },
    ]) {
      expect(await verifiedUsage({ ...request, params: { ...params, ...changes } }, answer, trust)).toBeUndefined();
    }
    expect(await verifiedUsage(request, { ...answer, content: [] }, trust)).toBeUndefined();
  });

  it('checks the caller-pinned key and identities and ignores a tampered outcome', async () => {
    const { request, answer, trust, response } = call;
    const other = await exchange();
    for (const changed of [
      { agentDid: other.trust.agentDid }, { serverDid: 'did:web:other.example' },
      { serverKey: other.trust.serverKey }, { serverKey: { ...trust.serverKey, kid: `${trust.serverDid}#other` } },
    ]) {
      expect(await verifiedUsage(request, answer, { ...trust, ...changed })).toBeUndefined();
    }
    const edited = { ...response, meta: { ...response.meta, outcome: 'denied' } };
    expect(await verifiedUsage(request, { ...answer, _meta: { [RESPONSE]: edited } }, trust)).toBeUndefined();
  });

  it.each<[string, Parameters<typeof exchange>[0]]>([
    ['unbound response', { claims: { requestProofDigest: undefined } }],
    ['missing grant digest', { claims: { delegationChainDigest: undefined } }],
    ['wrong grant digest', { claims: { delegationChainDigest: 'sha256:' + 'f'.repeat(64) } }],
    ['missing grant reference', { claims: { delegationRef: undefined } }],
    ['another request audience', { holderAudience: 'did:web:other.example' }],
    ['another response audience', { audience: 'did:web:other.example' }],
    ['holder proof naming no grant', { holderGrant: 'none' }],
    ['allow without a response hash', { body: false }],
    ['step up', { claims: { outcome: 'step_up_required' } }],
    ['challenge', { claims: { outcome: 'needs_authorization' } }],
    ['grant for another server', { change(p) { p.vc.credentialSubject.delegation.constraints.audience = 'did:web:other.example'; } }],
    ['grant for another agent', { change(p) { p.vc.credentialSubject.delegation.subjectDid = 'did:key:other'; } }],
    ['unrecognized grant ID', { change(p) { p.jti = p.vc.id = 'other'; } }],
    ['grant past expiry', { change(p) {
      p.exp = p.vc.credentialSubject.delegation.constraints.notAfter = Math.floor(Date.now() / 1000) - 1;
      p.vc.expirationDate = new Date(Number(p.exp) * 1000).toISOString();
    } }],
  ])('omits signed but unsupported evidence for %s', async (_reason, options) => {
    const { request, answer, trust } = await exchange(options);
    expect(await verifiedUsage(request, answer, trust)).toBeUndefined();
  });

  it('ignores missing evidence and contains verification failures', async () => {
    const { request, answer, trust } = call;
    for (const other of [null, {}, { _meta: {} }, { _meta: { [RESPONSE]: {} } }]) {
      expect(await verifiedUsage(request, other, trust)).toBeUndefined();
    }
    expect(await verifiedUsage({ ...request, method: 'tools/list' }, answer, trust)).toBeUndefined();
    vi.spyOn(trust.verifier, 'verifyProofArtifact').mockRejectedValueOnce(new Error('offline'));
    expect(await verifiedUsage(request, answer, trust)).toBeUndefined();
  });
});
