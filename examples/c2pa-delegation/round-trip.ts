/** Local interoperability fixture. Run via the commands in README.md. */
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import {
  buildCardProof, createDelegationProofVerifier, DELEGATION_CONTEXT_V2, ed25519SignerFromJwk,
  InMemoryNonceCache, KYA_OS_CARD_PROOF_META_KEY, KYA_OS_DELEGATION_CONTEXT,
  signDelegationCredential, verifyCardProof, ZCAP_CONTEXT,
} from '@kya-os/mcp/card';
import {
  CROP_PROFILE, CROP_RECTANGLE_PARAMETER, createCropAssertion, parseCropAssertion, createCropResult, cropProofOptions, findCropBindingMismatch, parseCropEvidence,
  type CropManifest, type CropPolicy,
} from '@kya-os/mcp/c2pa';
import { ProofGenerator, ProofVerifier } from '@kya-os/mcp/proof';
import { MemoryNonceCacheProvider, NodeCryptoProvider, RuntimeFetchProvider, SystemClockProvider } from '@kya-os/mcp/providers';
import { createDidKeyResolver } from '../../src/delegation/did-key-resolver.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../src/utils/did-helpers.js';

const crypto = new NodeCryptoProvider();
const fixtures = resolve('../c2pa-rs-dynamic-assertions/sdk/tests/fixtures');
const binary = resolve('examples/c2pa-delegation/rust/target/debug/kya-crop');
const source = 'urn:example:earth-apollo17';
const story = 'urn:example:story:42';
const args = { source, story, x: 20, y: 10, width: 320, height: 240 };
const rectangle = { x: args.x, y: args.y, width: args.width, height: args.height };
const request = { method: 'tools/call', params: { name: 'newsroom.crop', arguments: args } };

function key(publicKey: string) {
  const did = generateDidKeyFromBase64(publicKey);
  const kid = did + '#' + didKeyFragment(did);
  const jwk = { kty: 'OKP' as const, crv: 'Ed25519' as const, kid, x: Buffer.from(publicKey, 'base64').toString('base64url') };
  return { did, kid, jwk };
}

async function party() {
  const pair = await crypto.generateKeyPair();
  const { did, kid, jwk } = key(pair.publicKey);
  const privateJwk = { ...jwk, d: Buffer.from(pair.privateKey, 'base64').toString('base64url') };
  const signer = await ed25519SignerFromJwk({ did, kid, privateJwk });
  return { ...pair, did, kid, signer };
}

interface Pins {
  agentCertificate: string;
  policy: CropPolicy;
  agentKey: string;
  serviceKey: string;
  observedAt: number;
}

const verifyGrant = createDelegationProofVerifier({ didResolver: createDidKeyResolver() });

async function checkRequest(proof: unknown, pins: Omit<Pins, 'agentCertificate'>) {
  const agent = key(pins.agentKey);
  // A private cache for this fixture only. A repeat inspection cannot consume a live nonce.
  const checked = await verifyCardProof(proof, request, {
    resolveKey: () => agent.jwk,
    resolveDidKeys: did => did === agent.did ? [agent.jwk] : [],
    expectedAudience: pins.policy.service,
    consumeNonceIfFresh: new InMemoryNonceCache().consume,
    now: () => pins.observedAt,
  });
  assert(checked.ok, checked.reasons.join(', '));
}

async function issue(file: string, otherEndorser?: Awaited<ReturnType<typeof party>>): Promise<Pins> {
  const [issuer, agent, server] = await Promise.all([party(), party(), party()]);
  const endorser = otherEndorser ?? agent;
  const grant = await signDelegationCredential({
    '@context': [DELEGATION_CONTEXT_V2, ZCAP_CONTEXT, KYA_OS_DELEGATION_CONTEXT],
    id: 'urn:uuid:' + randomUUID(),
    type: ['VerifiableCredential', 'DelegationCredential'],
    issuer: issuer.did,
    validUntil: new Date(Date.now() + 3600_000).toISOString(),
    credentialSubject: {
      id: 'urn:uuid:' + randomUUID(), invoker: agent.did,
      parentCapability: server.did, invocationTarget: server.did, allowedAction: [request.params.name],
    },
  }, issuer.signer);
  assert(await verifyGrant(grant));
  const carrier = await buildCardProof(request, agent.signer, {
    audience: server.did, nonce: randomBytes(24).toString('base64url'),
  });
  const requestProof = carrier[KYA_OS_CARD_PROOF_META_KEY];
  const options = await cropProofOptions(requestProof, grant);
  assert(options.delegationChainDigest);
  const pins = {
    policy: { issuer: issuer.did, service: server.did, source, story, delegationChainDigest: options.delegationChainDigest },
    agentKey: agent.publicKey, serviceKey: server.publicKey, observedAt: Date.now(),
  };
  await checkRequest(requestProof, pins);

  // The local SDK supplies the frozen action hash, then the COSE Sig_structure.
  // Both processes are part of this trusted fixture. No private key is exported.
  const child = spawn(binary, ['sign', fixtures, file], { stdio: ['pipe', 'pipe', 'inherit'] });
  const closed = once(child, 'close');
  const lines = createInterface({ input: child.stdout });
  try {
    child.stdin.write(JSON.stringify([[args.x, args.y, args.width, args.height], endorser.publicKey]) + '\n');
    const messages = lines[Symbol.asyncIterator]();
    const line = await messages.next();
    assert(!line.done, 'No signing challenge from Rust');
    const hashes = JSON.parse(line.value);
    const result = createCropResult({ ...hashes, actions: [
      { action: 'c2pa.opened' },
      { action: 'c2pa.cropped', parameters: { [CROP_RECTANGLE_PARAMETER]: rectangle } },
    ] }, 1);
    const responseProof = await new ProofGenerator(server, crypto).generateProof(
      request, { data: result }, { audience: server.did }, options,
    );
    const evidence = parseCropEvidence({ profile: CROP_PROFILE, chain: [grant], request, requestProof, result, responseProof });
    child.stdin.write(JSON.stringify(createCropAssertion(evidence)) + '\n');
    const next = await messages.next();
    assert(!next.done, 'No CAWG signing challenge from Rust');
    const { certificate, cose } = JSON.parse(next.value);
    checkAgentCertificate(certificate, endorser.publicKey);
    const toSign = Buffer.from(cose, 'base64');
    const signature = await crypto.sign(toSign, endorser.privateKey);
    child.stdin.end(Buffer.from(signature).toString('base64') + '\n');
    const [code] = await closed;
    assert.equal(code, 0, 'C2PA signing failed');
    return { ...pins, agentCertificate: certificate };
  } finally {
    lines.close();
    if (child.exitCode === null) child.kill();
  }
}

function checkAgentCertificate(der: string, publicKey: string) {
  const bytes = Buffer.from(der, 'base64');
  const cert = new X509Certificate(bytes);
  assert.deepEqual(cert.raw, bytes, 'Expected one DER certificate');
  const actual = cert.publicKey.export({ format: 'jwk' });
  assert.equal(actual.crv, 'Ed25519');
  assert.equal(actual.x, key(publicKey).jwk.x, 'CAWG leaf must identify the request signer');
}

async function inspect(file: string, pins: Pins) {
  const bytes = execFileSync(binary, ['inspect', fixtures, file], {
    encoding: 'utf8', stdio: 'pipe', input: pins.agentCertificate,
  });
  const decoded: { evidence: unknown; manifest: CropManifest } = JSON.parse(bytes);
  const assertion = parseCropAssertion(decoded.evidence);
  const { evidence } = assertion;
  assert.deepEqual(evidence.request, request);
  assert.equal(await findCropBindingMismatch(evidence, decoded.manifest, pins.policy), undefined);
  assert(await verifyGrant(evidence.chain[0]), 'Invalid grant signature');
  await checkRequest(evidence.requestProof, pins);
  const service = key(pins.serviceKey);
  assert.equal(service.did, pins.policy.service);
  const verifier = new ProofVerifier({
    cryptoProvider: crypto, clockProvider: new SystemClockProvider(),
    nonceCacheProvider: new MemoryNonceCacheProvider(), fetchProvider: new RuntimeFetchProvider(),
  });
  const result = await verifier.verifyProofArtifact(evidence.responseProof, service.jwk, {
    request, requestProof: evidence.requestProof, response: { data: evidence.result }, delegationChain: evidence.chain,
  });
  assert(result.valid, 'Invalid service proof');
  // The reader has validated the CAWG signature under this exact leaf.
  // Independently require its public key to be the Card proof signer's.
  checkAgentCertificate(pins.agentCertificate, pins.agentKey);
  assert.equal(evidence.requestProof.did, key(pins.agentKey).did);
  console.log('Verified JPEG, pinned test certificate, crop action and rectangle, grant, request and service signatures.');
  console.log("The grant window covers the service's stated time. Current credential status not checked.");
  console.log('Agent CAWG endorsement verified under a local pin. Historical authority undetermined.');
  // The profile has no field for a publication decision. Absence is not a refusal.
  console.log('Publication authorization not evaluated.');
  return assertion;
}

const [mode, file, policy] = process.argv.slice(2);
if (mode === 'verify' && file && policy) {
  await inspect(file, JSON.parse(readFileSync(policy, 'utf8')));
} else if (!mode) {
  const dir = mkdtempSync(join(tmpdir(), 'kya-crop-'));
  const jpeg = join(dir, 'crop.jpg');
  const pins = await issue(jpeg);
  writeFileSync(join(dir, 'pins.json'), JSON.stringify(pins, null, 2));
  const assertion = await inspect(jpeg, pins);
  writeFileSync(join(dir, 'delegation.json'), JSON.stringify(assertion, null, 2) + '\n');
  const tampered = readFileSync(jpeg);
  tampered[tampered.length - 20]! ^= 1;
  const changed = join(dir, 'changed.jpg');
  writeFileSync(changed, tampered);
  await assert.rejects(inspect(changed, pins), /assertion.dataHash.mismatch/);
  const altered = readFileSync(jpeg);
  const offset = altered.indexOf(story);
  assert(offset >= 0);
  altered[offset + story.length - 1] = '3'.charCodeAt(0);
  const changedEvidence = join(dir, 'changed-evidence.jpg');
  writeFileSync(changedEvidence, altered);
  await assert.rejects(inspect(changedEvidence, pins), /assertion.hashedURI.mismatch/);
  await assert.rejects(inspect(jpeg, { ...pins, policy: { ...pins.policy, story: 'urn:example:story:43' } }),
    { actual: 'scope' });
  // A genuine COSE signature under a locally pinned leaf is insufficient
  // if the signer is unrelated to the agent that requested the crop.
  const unrelated = join(dir, 'other-endorser.jpg');
  const other = await issue(unrelated, await party());
  await assert.rejects(inspect(unrelated, other), /CAWG leaf must identify the request signer/);
  await assert.rejects(inspect(jpeg, { ...pins, agentCertificate: other.agentCertificate }),
    /cawg.x509.credential.untrusted|missing cawg.x509/);
  console.log('Rejected altered pixels, altered evidence, wrong story, unrelated endorser and wrong CAWG pin.');
  console.log('Files in', dir);
} else {
  throw new Error('Expected no arguments or verify JPEG PINS');
}
