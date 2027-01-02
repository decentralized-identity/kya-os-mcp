import { describe, expect, it } from 'vitest';
import { nodeCrypto } from '../../../__tests__/utils/node-crypto-provider.js';
import { buildCardProof, requireProof } from '../../../card/index.js';
import { DID, NONCE, PROOF_KEY, deps, keypair } from '../../../card/__tests__/proof-helpers.js';
import { hop, identity, signEddsaJcs2022 } from '../../../card/__tests__/signed-chain-helpers.js';
import { createDelegationProofVerifier } from '../../../card/delegation-proof.js';
import { DelegationCredentialSchema, type Caveat } from '../../../card/delegation.js';
import { createDidKeyResolver } from '../../../delegation/did-key-resolver.js';
import { ProofGenerator } from '../../../proof/generator.js';
import { jwkFor, makeIdentity, makeVerifier } from '../../../proof/__tests__/helpers/chain-bound-proofs.js';
import {
  CROP_PROFILE, CROP_RECTANGLE_PARAMETER, createCropAssertion, parseCropAssertion, createCropResult, cropProofOptions, findCropBindingMismatch, parseCropEvidence,
  type CropManifest,
} from '@kya-os/mcp/c2pa';

const source = 'urn:example:photo:17';
const story = 'urn:example:story:42';
const rectangle = { x: 20, y: 10, width: 640, height: 480 };
const cropped = (value: unknown) => ({ action: 'c2pa.cropped', parameters: { [CROP_RECTANGLE_PARAMETER]: value } });
const manifest: CropManifest = {
  dataHash: 'sha256:' + '1'.repeat(64),
  actionsDigest: 'sha256:' + '2'.repeat(64),
  actions: [{ action: 'c2pa.opened' }, cropped(rectangle)],
};

async function fixture(requestedStory = story, allowedAction = ['newsroom.crop'], limits: { validFrom?: string; validUntil?: string; caveats?: Caveat[] } = {}) {
  const server = await makeIdentity();
  const service = server.did;
  const newsroom = identity();
  const { signer, publicJwk } = await keypair();
  const request = {
    method: 'tools/call',
    params: { name: 'newsroom.crop', arguments: { source, story: requestedStory, ...rectangle } },
  };
  const makeRequest = async (nonce: string) => buildCardProof(request, signer, { audience: service, nonce });
  const carrier = await makeRequest(NONCE);
  const requestProof = carrier[PROOF_KEY];
  const guard = requireProof(deps(publicJwk, { expectedAudience: service, now: Date.now }));
  expect((await guard(request, carrier)).ok).toBe(true);

  const root = hop({
    issuer: newsroom, invoker: DID, id: 'urn:zcap:crop', parentCapability: service,
    invocationTarget: service, allowedAction, validUntil: '2099-01-01T00:00:00Z',
  });
  const { proof: _proof, ...unsigned } = root;
  const { caveats, ...window } = limits;
  const credentialSubject = { ...unsigned.credentialSubject, ...(caveats && { caveats }) };
  const issue = (validUntil: string) => DelegationCredentialSchema.parse(
    signEddsaJcs2022({ ...unsigned, ...window, credentialSubject, id: 'urn:example:grant:1', validUntil }, newsroom),
  );
  const grant = issue(limits.validUntil ?? '2099-01-01T00:00:00Z');
  const options = await cropProofOptions(requestProof, grant);
  const result = createCropResult(manifest, 1);
  const responseProof = await new ProofGenerator(server, nodeCrypto).generateProof(
    request, { data: result }, { audience: service }, options,
  );
  const evidence = parseCropEvidence(JSON.parse(JSON.stringify({
    profile: CROP_PROFILE, chain: [grant], request, requestProof, result, responseProof,
  })));
  const policy = { issuer: newsroom.did, service, source, story, delegationChainDigest: options.delegationChainDigest! };
  return { evidence, policy, server, issue, makeRequest };
}

describe('SPEC-C2PA crop evidence', () => {
  it('round trips an envelope and checks signatures separately from the content comparison', async () => {
    const { evidence, policy, server } = await fixture();
    const { request, requestProof, result, responseProof, chain } = evidence;
    const verifyGrant = createDelegationProofVerifier({ didResolver: createDidKeyResolver() });
    expect(await verifyGrant(chain[0])).toBe(true);
    const check = await makeVerifier().verifyProofArtifact(responseProof, jwkFor(server), {
      request, requestProof, response: { data: result }, delegationChain: chain,
    });
    expect(check.valid).toBe(true);
    expect(await findCropBindingMismatch(evidence, manifest, policy)).toBeUndefined();
  });

  it('requires separate signature verification even when the content matches', async () => {
    const { evidence, policy, server } = await fixture();
    const { responseProof } = evidence;
    const wrongSigner = await makeIdentity();
    expect(await findCropBindingMismatch(evidence, manifest, policy)).toBeUndefined();
    const verifier = makeVerifier();
    expect((await verifier.verifyProofArtifact(responseProof, jwkFor(wrongSigner))).valid).toBe(false);
    expect((await verifier.verifyProofArtifact(responseProof, jwkFor(server))).valid).toBe(true);
  });

  it('refuses a signing request for a different service and a signed denial', async () => {
    const { evidence, policy, server } = await fixture();
    const { requestProof, chain, request, result } = evidence;
    await expect(cropProofOptions({ ...requestProof, audience: DID }, chain[0])).rejects.toThrow();
    const options = await cropProofOptions(requestProof, chain[0]);
    const responseProof = await new ProofGenerator(server, nodeCrypto).generateProof(
      request, undefined, { audience: server.did }, { ...options, outcome: 'denied', reason: 'outside scope' },
    );
    const denied = { ...evidence, result, responseProof };
    expect(await findCropBindingMismatch(denied, manifest, policy)).toBe('outcome');
  });

  it('distinguishes output substitution, action reordering and an invalid selector', async () => {
    const { evidence, policy } = await fixture();
    const compare = (patch: Partial<CropManifest>) => findCropBindingMismatch(evidence, { ...manifest, ...patch }, policy);
    expect(await compare({ dataHash: manifest.actionsDigest })).toBe('output');
    expect(await compare({ actionsDigest: manifest.dataHash })).toBe('actions');
    expect(await compare({ actions: [...manifest.actions].reverse() })).toBe('action-index');
    expect(await compare({ actions: [] })).toBe('action-index');
  });

  it('requires a signed envelope covering the selected crop', async () => {
    const { evidence, policy } = await fixture();
    evidence.result.structuredContent.edit.index = 0;
    expect(await findCropBindingMismatch(evidence, manifest, policy)).toBe('response');
    delete evidence.responseProof.meta.prf;
    expect(await findCropBindingMismatch(evidence, manifest, policy)).toBe('profile');
  });

  it('detects a new grant with the same id and another request with the same arguments', async () => {
    const { evidence, policy, issue, makeRequest } = await fixture();
    const other = issue('2098-01-01T00:00:00Z');
    expect(await findCropBindingMismatch({ ...evidence, chain: [other] }, manifest, policy)).toBe('delegation-chain');
    const requestProof = (await makeRequest(NONCE + 'x'))[PROOF_KEY];
    expect(await findCropBindingMismatch({ ...evidence, requestProof }, manifest, policy)).toBe('request-proof');
  });

  it('applies the publisher policy even when the service signed success', async () => {
    const { evidence, policy } = await fixture('urn:example:story:43');
    expect(await findCropBindingMismatch(evidence, manifest, policy)).toBe('scope');
    expect(await findCropBindingMismatch(evidence, manifest, { ...policy, issuer: DID })).toBe('parties');
  });

  it('refuses a grant whose window or caveats do not cover the time the service states', async () => {
    const check = async (limits: Parameters<typeof fixture>[2]) => {
      const { evidence, policy } = await fixture(story, undefined, limits);
      return findCropBindingMismatch(evidence, manifest, policy);
    };
    const past = '2020-01-01T00:00:00Z';
    const future = '2098-01-01T00:00:00Z';
    expect(await check({ validUntil: past })).toBe('grant-window');
    expect(await check({ validFrom: future })).toBe('grant-window');
    expect(await check({ caveats: [{ type: 'ValidUntil', date: past }] })).toBe('grant-window');
    expect(await check({ caveats: [{ type: 'ValidUntil', date: future }] })).toBeUndefined();
    expect(await check({ caveats: [{ type: 'OnlyStory', story }] })).toBe('grant-caveats');
    expect(await check({ caveats: [{ type: 'MaxAmount', amount: '5', currency: 'USD' }] })).toBe('grant-caveats');
  });

  it('requires the selected action to record the requested rectangle', async () => {
    const { evidence, policy } = await fixture();
    const compare = (action: CropManifest['actions'][number]) =>
      findCropBindingMismatch(evidence, { ...manifest, actions: [manifest.actions[0]!, action] }, policy);
    for (const member of ['x', 'y', 'width', 'height'] as const) {
      expect(await compare(cropped({ ...rectangle, [member]: rectangle[member] + 1 }))).toBe('rectangle');
    }
    const { height: _height, ...partial } = rectangle;
    for (const value of [undefined, partial, { ...rectangle, unit: 'percent' }]) {
      expect(await compare(cropped(value))).toBe('rectangle');
      expect(() => createCropResult({ ...manifest, actions: [cropped(value)] }, 0)).toThrow(TypeError);
    }
    expect(await compare({ action: 'c2pa.cropped' })).toBe('rectangle');
  });

  it('rejects unknown profiles, hidden metadata, extra grants and failed results', async () => {
    const { evidence } = await fixture();
    for (const patch of [
      { profile: 'next' }, { chain: [...evidence.chain, ...evidence.chain] },
      { result: { ...evidence.result, isError: true } }, { result: { ...evidence.result, _meta: {} } },
      { request: { ...evidence.request, params: { ...evidence.request.params, _meta: {} } } },
    ]) expect(() => parseCropEvidence({ ...evidence, ...patch })).toThrow();
  });

  it('matches an authorized crop without carrying a publication decision', async () => {
    // Even a grant that also allows publishing only evidences the crop that was requested.
    const { evidence, policy } = await fixture(story, ['newsroom.crop', 'newsroom.publish']);
    expect(await findCropBindingMismatch(evidence, manifest, policy)).toBeUndefined();
    const assertion = createCropAssertion(evidence);
    expect(assertion.operation).toBe('newsroom.crop');

    const { result } = evidence;
    const publication = 'approved';
    const structuredContent = { ...result.structuredContent, publication };
    expect(() => parseCropEvidence({ ...evidence, publication })).toThrow(/publication/);
    expect(() => parseCropEvidence({ ...evidence, result: { ...result, structuredContent } })).toThrow(/publication/);
    expect(() => parseCropAssertion({ ...assertion, publication })).toThrow(/publication/);
  });

  it('rejects invalid output digests and non-crop selectors before signing', () => {
    for (const i of [-1, 0, 1.1, 2]) expect(() => createCropResult(manifest, i)).toThrow();
    expect(() => createCropResult({ ...manifest, dataHash: 'sha256:123' }, 1)).toThrow();
  });
});

it('binds the shared CAWG selectors to the native crop and rejects profile substitution', async () => {
  const { evidence } = await fixture();
  const assertion = createCropAssertion(evidence);
  expect(parseCropAssertion(JSON.parse(JSON.stringify(assertion))).evidence).toEqual(evidence);
  expect(() => parseCropAssertion(evidence)).toThrow();
  for (const patch of [
    { version: 2 }, { profile: 'zcap-0.4.0-di-crop-v1' }, { delegate: 'did:example:other' },
    { target: 'did:example:other' }, { operation: 'newsroom.publish' },
    { action: { ...assertion.action, index: assertion.action.index + 1 } },
    { action: { ...assertion.action, label: 'c2pa.actions' } }, { unexpected: true },
  ]) expect(() => parseCropAssertion({ ...assertion, ...patch })).toThrow();
});

it('rejects disagreeing indices although every native proof verifies, naming what covers each', async () => {
  const { evidence, policy, server } = await fixture();
  const assertion = createCropAssertion(evidence);
  const { request, requestProof, result, responseProof, chain } = evidence;
  const check = await makeVerifier().verifyProofArtifact(responseProof, jwkFor(server), {
    request, requestProof, response: { data: result }, delegationChain: chain,
  });
  expect(check.valid).toBe(true);
  expect(await findCropBindingMismatch(evidence, manifest, policy)).toBeUndefined();
  const disagreeing = { ...assertion, action: { ...assertion.action, index: 0 } };
  expect(() => parseCropAssertion(disagreeing))
    .toThrow(/action\.index 0 \(covered by the C2PA claim signature.*edit\.index 1 \(covered by the service response proof\)/);
});

it('treats a missing evidence member as invalid', async () => {
  const { evidence } = await fixture();
  const assertion = createCropAssertion(evidence);
  for (const member of Object.keys(evidence)) {
    const partial: Record<string, unknown> = { ...evidence };
    delete partial[member];
    expect(() => parseCropAssertion({ ...assertion, evidence: partial })).toThrow(new RegExp(member));
  }
});
