#!/usr/bin/env node
/**
 * Deterministic generator for the did:webvh conformance vectors (SPEC-ENTITY-CARD.md §5.5, suite
 * 1.16.0): `did-webvh-resolution.json`, `delegation-chain-webvh.json`, `card-proof-webvh.json` and
 * `entity-card-webvh.json`.
 *
 * Every log is made with the DIF reference implementation, `didwebvh-ts`, from TEST-ONLY keys whose
 * seeds are the SHA-256 of their labels, at fixed times, and Ed25519 signs deterministically, so the
 * generator writes the same bytes on every run. Each negative breaks one check of the method and
 * keeps every other: the entries after the one changed are given the hash and proof they would have
 * had (`resealed`), so only the check a vector names fails.
 *
 *   run:  tsx conformance/webvh-vectors.ts   (npm run conformance:generate:webvh)
 */

import { pathToFileURL } from 'node:url';
import { buildCardProof, ed25519SignerFromJwk, KYA_OS_CARD_PROOF_META_KEY, type CardProofMeta } from '../src/card/index.js';
import {
  createWebvhLog,
  deactivateWebvhLog,
  resealed,
  signedAgain,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhWitnessFile,
  type WebvhKey,
  type WebvhLog,
} from '../src/delegation/__tests__/helpers/webvh-logs.js';
import { AUDIENCE, REQUEST, T0_MS } from './card-fixtures.js';
import { fixedParty, type SigningParty } from './crypto-kit.js';
import { credential, SERVER_DID } from './request-binding-kit.js';
import type { ConformanceVector, VectorFile } from './types.js';
import { SUITE_VERSION, writeVectorFile } from './vector-files.js';

/** The keys of the vectors: who updates each log, the keys its documents list, and a witness. */
const UPDATE_1 = webvhKey('conformance/update-1');
const UPDATE_2 = webvhKey('conformance/update-2');
const UPDATE_3 = webvhKey('conformance/update-3');
const UPDATE_4 = webvhKey('conformance/update-4');
const DOCUMENT_1 = webvhKey('conformance/document-1');
const DOCUMENT_2 = webvhKey('conformance/document-2');
const DOCUMENT_3 = webvhKey('conformance/document-3');
const WITNESS = webvhKey('conformance/witness-1');

/** When each entry of a log was made: one a month, from the start of 2026. */
const MONTH = ['2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z', '2026-03-01T00:00:00Z', '2026-04-01T00:00:00Z'] as const;

/** The location of the main DID, and the did:web DID of the same location, another DID. */
const LOCATION = { host: 'agent.example.com', paths: ['agents', 'pay-1'] } as const;
const DID_WEB_OF_LOCATION = 'did:web:agent.example.com:agents:pay-1';
const CARD_URL = 'https://agent.example.com/agents/pay-1/card.json';

/** The logs every vector is made from. */
interface Logs {
  /** The main DID: entry 1 lists DOCUMENT_1, entry 2 (February) rotates it to DOCUMENT_2. */
  rotated: WebvhLog;
  /** A DID at a bare host, with one entry listing DOCUMENT_1. */
  bare: WebvhLog;
  /** A DID whose first entry commits its next update keys to UPDATE_2, and whose second honours it and commits the next to UPDATE_4. */
  committed: WebvhLog;
  /** A DID whose first entry names WITNESS, threshold 1. */
  witnessed: WebvhLog;
}

async function makeLogs(): Promise<Logs> {
  const created = await createWebvhLog({
    location: LOCATION,
    updateKey: UPDATE_1,
    documentKey: DOCUMENT_1,
    created: MONTH[0],
    extra: { service: [{ id: '#kya-os-card', type: 'KyaOsEntityCard', serviceEndpoint: CARD_URL }] },
  });
  const rotated = await updateWebvhLog(created, { signer: UPDATE_1, updated: MONTH[1], documentKey: DOCUMENT_2 });
  const bare = await createWebvhLog({ location: { host: 'org.example.com' }, updateKey: UPDATE_1, documentKey: DOCUMENT_1, created: MONTH[0] });
  const firstCommitted = await createWebvhLog({
    location: { host: 'committed.example.com' },
    updateKey: UPDATE_1,
    documentKey: DOCUMENT_1,
    created: MONTH[0],
    nextKeys: [UPDATE_2],
  });
  const committed = await updateWebvhLog(firstCommitted, { signer: UPDATE_2, updated: MONTH[1], updateKeys: [UPDATE_2], nextKeys: [UPDATE_4] });
  const witnessed = await createWebvhLog({
    location: { host: 'witnessed.example.com' },
    updateKey: UPDATE_1,
    documentKey: DOCUMENT_1,
    created: MONTH[0],
    witnesses: { keys: [WITNESS], threshold: 1 },
  });
  return { rotated, bare, committed, witnessed };
}

/** The did:web document of the main DID's location, listing `key`, and naming the did:webvh DID as `alsoKnownAs`. */
function didWebDocumentListing(key: WebvhKey, alsoKnownAs: string): Record<string, unknown> {
  const id = DID_WEB_OF_LOCATION;
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id,
    alsoKnownAs: [alsoKnownAs],
    verificationMethod: [{ id: `${id}#key-1`, type: 'Multikey', controller: id, publicKeyMultibase: key.multikey }],
    authentication: [`${id}#key-1`],
    assertionMethod: [`${id}#key-1`],
  };
}

/** A `did-webvh-resolution` vector. */
function resolution(
  name: string,
  expected: 'pass' | 'fail',
  description: string,
  reason: string,
  input: Record<string, unknown>,
): ConformanceVector {
  return { id: `did-webvh-resolution/${name}`, category: 'did-webvh-resolution', description, expected, reason, input };
}

export async function didWebvhResolutionVectorFile(logs: Logs): Promise<VectorFile> {
  const { rotated, bare, committed, witnessed } = logs;
  const did = rotated.did;
  const log = webvhLogText(rotated.log);

  const genesisChanged = structuredClone(rotated.log);
  (genesisChanged[0]!.state as unknown as Record<string, unknown>).alsoKnownAs = ['https://elsewhere.example'];
  const badScid = await resealed(genesisChanged, 0, [UPDATE_1]);

  const brokenChain = structuredClone(rotated.log);
  brokenChain[1] = await signedAgain({ ...brokenChain[1]!, versionTime: '2026-02-02T00:00:00Z' }, UPDATE_1);

  const badProof = structuredClone(rotated.log);
  badProof[1]!.proof![0]!.proofValue = badProof[0]!.proof![0]!.proofValue;

  const unauthorized = structuredClone(rotated.log);
  unauthorized[1] = await signedAgain(unauthorized[1]!, UPDATE_2);

  const handedOver = await updateWebvhLog(rotated, { signer: UPDATE_1, updated: MONTH[2], updateKeys: [UPDATE_2] });
  const afterHandover = await updateWebvhLog(handedOver, { signer: UPDATE_2, updated: MONTH[3] });
  const rotatedOutSigner = structuredClone(afterHandover.log);
  rotatedOutSigner[3] = await signedAgain(rotatedOutSigner[3]!, UPDATE_1);

  const notCommitted = structuredClone(committed.log);
  notCommitted[1]!.parameters.updateKeys = [UPDATE_3.multikey];
  const breaksCommitment = await resealed(notCommitted, 1, [UPDATE_3]);

  const backwards = structuredClone(rotated.log);
  backwards[1] = { ...backwards[1]!, versionTime: '2025-12-31T00:00:00Z' };
  const timeBackwards = await resealed(backwards, 1, [UPDATE_1]);

  const fork = await updateWebvhLog({ did, log: rotated.log.slice(0, 1) }, { signer: UPDATE_1, updated: '2026-02-02T00:00:00Z' });
  const deactivated = await deactivateWebvhLog(rotated, UPDATE_1, MONTH[2]);
  const witnessFile = await webvhWitnessFile(witnessed.log, [WITNESS]);

  const vectors: ConformanceVector[] = [
    resolution('valid', 'pass', 'A log of two entries whose second rotates the document key, resolved live', 'The SCID, the hash chain and each proof hold, so the DID resolves to its last entry, which lists the key', { did, log, key: DOCUMENT_2.multikey }),
    resolution('valid-bare-host', 'pass', 'A DID at a bare host, its log read under /.well-known', 'did:webvh v1.0 maps a bare host to /.well-known/did.jsonl, and the log holds', { did: bare.did, log: webvhLogText(bare.log), key: DOCUMENT_1.multikey }),
    resolution('bad-scid', 'fail', 'A log whose first entry was changed after the SCID was derived, every hash and proof recomputed', 'The first entry no longer hashes to the SCID the DID names, so the log is refused whatever else holds', { did, log: webvhLogText(badScid), key: DOCUMENT_2.multikey }),
    resolution('scid-of-another-did', 'fail', "The main DID's log served for a DID that names another DID's SCID at the same location", "The SCID a DID names must be its log's", { did: `did:webvh:${bare.did.split(':')[2]}:agent.example.com:agents:pay-1`, log, key: DOCUMENT_2.multikey }),
    resolution('broken-hash-chain', 'fail', "A second entry changed after it was made and signed again by an update key in force, its versionId left", 'The entry no longer hashes to its versionId from the entry before it: the hash chain is broken', { did, log: webvhLogText(brokenChain), key: DOCUMENT_2.multikey }),
    resolution('bad-entry-proof', 'fail', "A second entry whose proof value is the first entry's", "The entry's proof does not verify over it", { did, log: webvhLogText(badProof), key: DOCUMENT_2.multikey }),
    resolution('update-key-not-in-force', 'fail', 'A second entry signed by a key that is not an update key of the log', 'An entry is signed by an update key in force when it is made, or the log is refused', { did, log: webvhLogText(unauthorized), key: DOCUMENT_2.multikey }),
    resolution('update-key-rotated-out', 'fail', 'A fourth entry signed by the update key the third entry replaced', 'An update key the log rotated out signs no later entry', { did, log: webvhLogText(rotatedOutSigner), key: DOCUMENT_2.multikey }),
    resolution('prerotation-honoured', 'pass', 'A log whose first entry commits its next update key, and whose second entry is signed by it and commits the one after it', 'The new update key hashes to one the entry before it committed to, and the entry states its own nextKeyHashes, as did:webvh v1.0 requires of each entry while pre-rotation is active', { did: committed.did, log: webvhLogText(committed.log), key: DOCUMENT_1.multikey }),
    resolution('prerotation-broken', 'fail', 'A second entry that names, and is signed by, an update key the first entry did not commit to', 'Under pre-rotation, an entry names only update keys the entry before it committed to', { did: committed.did, log: webvhLogText(breaksCommitment), key: DOCUMENT_1.multikey }),
    resolution('version-time-not-increasing', 'fail', 'A second entry made before the first, its hash and proof recomputed', "Each entry's versionTime is later than the one before it", { did, log: webvhLogText(timeBackwards), key: DOCUMENT_1.multikey }),
    resolution('rotated-key-live', 'fail', 'The key the second entry rotated out, asked of a live resolution', 'A live request verifies against the last entry, which no longer lists the key', { did, log, key: DOCUMENT_1.multikey }),
    resolution('rotated-key-signed-before', 'pass', 'The rotated-out key, for evidence the verifier knows was signed before the rotation', 'Evidence verified later resolves to the entry in force when it was signed, which lists the key', { did, log, key: DOCUMENT_1.multikey, signedAt: '2026-01-15T00:00:00Z' }),
    resolution('rotated-key-signed-after', 'fail', 'The rotated-out key, for evidence signed after the rotation', 'A key rotated out verifies nothing signed after it was rotated out', { did, log, key: DOCUMENT_1.multikey, signedAt: '2026-02-15T00:00:00Z' }),
    resolution('signed-before-genesis', 'fail', 'Evidence signed before the DID existed', 'No entry of the log was in force when the evidence was signed', { did, log, key: DOCUMENT_1.multikey, signedAt: '2025-12-01T00:00:00Z' }),
    resolution('rollback', 'fail', 'A log that ends at its first entry, served after the verifier resolved the log of two', 'A verifier never takes an older version of a log than one it has seen', { did, previousLog: log, log: webvhLogText(rotated.log.slice(0, 1)), key: DOCUMENT_1.multikey }),
    resolution('fork', 'fail', 'A log holding another second entry than the one the verifier has seen, served after it', 'A log rewritten at a version already seen is refused', { did, previousLog: log, log: webvhLogText(fork.log), key: DOCUMENT_1.multikey }),
    resolution('rollback-signed-at', 'fail', 'The log cut back to its first entry, read at a signing time after the rotation, by a verifier that has read the log of two', 'A verifier holds a log to the last version it has seen at any signing time: the cut log would put the rotated-out key back in force', { did, previousLog: log, log: webvhLogText(rotated.log.slice(0, 1)), key: DOCUMENT_1.multikey, signedAt: '2026-02-15T00:00:00Z' }),
    resolution('log-blank-line', 'fail', 'The valid log of two entries with a blank line between them', 'Each line of a log is one entry: a blank line is none, and the method refuses the log', { did, log: `${JSON.stringify(rotated.log[0])}\n\n${JSON.stringify(rotated.log[1])}\n`, key: DOCUMENT_2.multikey }),
    resolution('log-too-long', 'fail', 'A log of more than 1,000 entries: its first entry, and 1,000 more lines', 'A verifier refuses a log of more than 1,000 entries before checking any of them (SPEC.md 4.4.2)', { did: bare.did, log: `${[JSON.stringify(bare.log[0]), ...Array.from({ length: 1_000 }, () => '{}')].join('\n')}\n`, key: DOCUMENT_1.multikey }),
    resolution('deactivated-rolled-back', 'fail', 'The log from before the deactivation, served after the verifier read the log that deactivates the DID', 'A deactivation once seen stays seen: the log from before it is older than a version the verifier has seen', { did, previousLog: webvhLogText(deactivated.log), log, key: DOCUMENT_2.multikey }),
    resolution('extends-seen', 'pass', 'The log of two entries, served after the verifier resolved its first entry alone', 'A log that extends the version seen is taken', { did, previousLog: webvhLogText(rotated.log.slice(0, 1)), log, key: DOCUMENT_2.multikey }),
    resolution('witnessed', 'pass', 'A log naming a witness whose approval the witness file holds, for a verifier that requires witnesses', 'The threshold of approvals is met, and the entry in force names witnesses', { did: witnessed.did, log: webvhLogText(witnessed.log), witness: witnessFile, requireWitnesses: true, key: DOCUMENT_1.multikey }),
    resolution('witness-approval-missing', 'fail', 'A log naming a witness, beside a witness file that holds no approval', 'A log that names witnesses is held to their threshold whatever the policy', { did: witnessed.did, log: webvhLogText(witnessed.log), witness: [], key: DOCUMENT_1.multikey }),
    resolution('witness-file-missing', 'fail', 'A log naming a witness, with no witness file served', 'With no approvals to read, the threshold is not met', { did: witnessed.did, log: webvhLogText(witnessed.log), key: DOCUMENT_1.multikey }),
    resolution('require-witnesses-unwitnessed', 'fail', 'A log that names no witnesses, for a verifier that requires them by policy', 'A verifier may require witnesses; a DID whose entry in force names none is then refused', { did: bare.did, log: webvhLogText(bare.log), requireWitnesses: true, key: DOCUMENT_1.multikey }),
    resolution('deactivated', 'fail', 'A log whose last entry deactivates the DID, resolved live', 'A deactivated DID verifies no live request', { did, log: webvhLogText(deactivated.log), key: DOCUMENT_2.multikey }),
    resolution('deactivated-signed-before', 'pass', 'The deactivated DID, for evidence signed before the deactivation', 'The entry in force when the evidence was signed was not deactivated', { did, log: webvhLogText(deactivated.log), key: DOCUMENT_2.multikey, signedAt: '2026-02-15T00:00:00Z' }),
    resolution('deactivated-signed-after', 'fail', 'The deactivated DID, for evidence signed after the deactivation', 'A DID deactivated when the evidence was signed verifies nothing', { did, log: webvhLogText(deactivated.log), key: DOCUMENT_2.multikey, signedAt: '2026-03-15T00:00:00Z' }),
    resolution('parallel-did-web-only', 'fail', 'No log served; the did:web document of the same location names the DID as alsoKnownAs and lists the key', 'A did:webvh DID resolves from its log alone, never from the did:web DID of its location', { did, didWebDocument: didWebDocumentListing(DOCUMENT_2, did), key: DOCUMENT_2.multikey }),
    resolution('also-known-as-joins-nothing', 'fail', 'The log, beside a did:web document of the same location that lists another key and names the DID as alsoKnownAs', 'alsoKnownAs joins nothing: the key the did:web document lists is not a key of the did:webvh DID', { did, log, didWebDocument: didWebDocumentListing(DOCUMENT_3, did), key: DOCUMENT_3.multikey }),
  ];
  return { version: SUITE_VERSION, category: 'did-webvh-resolution', vectors };
}

/** The party a did:webvh DID signs a credential as: its key under `#key-1` of its document. */
function issuerAs(did: string, key: WebvhKey, kid = `${did}#key-1`): SigningParty {
  return { did, kid, privateKey: Buffer.from(key.seedHex, 'hex').toString('base64') };
}

export async function delegationChainWebvhVectorFile(logs: Logs): Promise<VectorFile> {
  const { rotated } = logs;
  const agent = fixedParty('org.kya-os/conformance/webvh/agent');
  const scopes = ['records.read'];
  const leaf = (issuer: SigningParty, id: string) => credential({ issuer, subjectDid: agent.did, id, scopes });
  const tampered = structuredClone(rotated.log);
  tampered[1]!.proof![0]!.proofValue = tampered[0]!.proof![0]!.proofValue;
  const base = { serverDid: SERVER_DID, didDocuments: {}, didLogs: { [rotated.did]: webvhLogText(rotated.log) } };

  const vector = (name: string, expected: 'pass' | 'fail', description: string, reason: string, input: unknown): ConformanceVector => ({
    id: `delegation-chain/did-webvh-${name}`,
    category: 'delegation-chain',
    description,
    expected,
    reason,
    input,
  });
  const vectors: ConformanceVector[] = [
    vector('issuer', 'pass', 'A delegation issued by a did:webvh DID, signed with the key its log lists now', 'The issuer resolves from its verified log, whose last entry lists the signing key under assertionMethod', {
      ...base,
      leaf: await leaf(issuerAs(rotated.did, DOCUMENT_2), 'webvh-issuer'),
    }),
    vector('issuer-rotated-key', 'fail', 'A delegation issued by the did:webvh DID, signed with the key its log has rotated out', 'A delegation verified live resolves its issuer to the last entry, which does not list the key that signed it', {
      ...base,
      leaf: await leaf(issuerAs(rotated.did, DOCUMENT_1), 'webvh-rotated'),
    }),
    vector('issuer-tampered-log', 'fail', "A delegation signed with the key the issuer's log lists, beside a log whose second entry's proof does not verify", 'A log that fails any check refuses the DID, so the issuer does not resolve', {
      ...base,
      didLogs: { [rotated.did]: webvhLogText(tampered) },
      leaf: await leaf(issuerAs(rotated.did, DOCUMENT_2), 'webvh-tampered'),
    }),
    vector('issuer-signed-as-did-web', 'fail', "A delegation the did:webvh DID issues, signed under the did:web DID of its location, whose document names it as alsoKnownAs", 'A did:webvh DID and the did:web DID of its location are two DIDs: a key of one signs nothing for the other', {
      ...base,
      didDocuments: { [DID_WEB_OF_LOCATION]: didWebDocumentListing(DOCUMENT_2, rotated.did) },
      leaf: await leaf(issuerAs(rotated.did, DOCUMENT_2, `${DID_WEB_OF_LOCATION}#key-1`), 'webvh-as-did-web'),
    }),
  ];
  return { version: SUITE_VERSION, category: 'delegation-chain', vectors };
}

/** A card proof of the main DID's key, as `did` and `kid` say, over the card fixtures' request at their time. */
async function cardProof(did: string, kid: string, nonce: string): Promise<CardProofMeta> {
  const privateJwk = { kty: 'OKP' as const, crv: 'Ed25519' as const, x: DOCUMENT_2.publicJwk.x, d: Buffer.from(DOCUMENT_2.seedHex, 'hex').toString('base64url') };
  const signer = await ed25519SignerFromJwk({ did, kid, privateJwk });
  const env = await buildCardProof(REQUEST, signer, { audience: AUDIENCE, nonce, now: () => T0_MS });
  return env[KYA_OS_CARD_PROOF_META_KEY];
}

export async function cardProofWebvhVectorFile(logs: Logs): Promise<VectorFile> {
  const did = logs.rotated.did;
  const kid = `${did}#key-1`;
  const parallelKid = `${DID_WEB_OF_LOCATION}#key-1`;
  const input = (proof: CardProofMeta, kids: readonly string[]) => ({
    proof,
    request: REQUEST,
    jwks: { keys: kids.map((k) => ({ kty: 'OKP', crv: 'Ed25519', x: DOCUMENT_2.publicJwk.x, kid: k })) },
    expectedAudience: AUDIENCE,
    nowMs: T0_MS,
    skewSeconds: 5,
  });
  const vectors: ConformanceVector[] = [
    {
      id: 'card-proof/did-webvh-kid',
      category: 'card-proof',
      description: "A proof whose did is a did:webvh DID and whose kid names the key its log's last entry lists",
      expected: 'pass',
      reason: 'A proof kid may be a did:webvh DID URL, and its DID part is the proof did',
      input: input(await cardProof(did, kid, 'n-did-webvh-kid-000000000000000000'), [kid]),
    },
    {
      id: 'card-proof/did-webvh-kid-of-parallel-did-web',
      category: 'card-proof',
      description: 'A proof whose did is the did:webvh DID and whose kid names the same key under the did:web DID of its location',
      expected: 'fail',
      reason: 'The kid must name a key of the proof did; the did:web DID of the same location is another DID (kid_did_mismatch)',
      input: input(await cardProof(did, parallelKid, 'n-did-webvh-parallel-000000000000000'), [kid, parallelKid]),
    },
  ];
  return { version: SUITE_VERSION, category: 'card-proof', vectors };
}

export function entityCardWebvhVectorFile(logs: Logs): VectorFile {
  const did = logs.rotated.did;
  const card = { id: did, entityType: 'agent', name: 'Pay Agent', kid: `${did}#key-1`, proofProfile: 'org.kya-os/proof.v1' };
  const vectors: ConformanceVector[] = [
    {
      id: 'entity-card/did-webvh-agent',
      category: 'entity-card',
      description: 'An agent card whose id is a did:webvh DID',
      expected: 'pass',
      reason: 'A Card takes a did:webvh DID wherever it takes a did:web DID (SPEC-ENTITY-CARD §5.1)',
      input: { card },
    },
    {
      id: 'entity-card/did-webvh-id-is-did-url',
      category: 'entity-card',
      description: 'An agent card whose id is a did:webvh DID URL, a key id with a #fragment',
      expected: 'fail',
      reason: 'A Card member holds a DID, never a DID URL, whatever its method',
      input: { card: { ...card, id: `${did}#key-1` } },
    },
  ];
  return { version: SUITE_VERSION, category: 'entity-card', vectors };
}

/** The four did:webvh vector files, each with the name it is committed under. */
export async function webvhVectorFiles(): Promise<ReadonlyArray<readonly [string, VectorFile]>> {
  const logs = await makeLogs();
  return [
    ['did-webvh-resolution.json', await didWebvhResolutionVectorFile(logs)],
    ['delegation-chain-webvh.json', await delegationChainWebvhVectorFile(logs)],
    ['card-proof-webvh.json', await cardProofWebvhVectorFile(logs)],
    ['entity-card-webvh.json', entityCardWebvhVectorFile(logs)],
  ];
}

export async function generateWebvhVectors(): Promise<void> {
  for (const [name, file] of await webvhVectorFiles()) writeVectorFile(file, name);
  console.log('did:webvh conformance vectors generated (deterministic).');
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  generateWebvhVectors().catch((error) => {
    console.error(error);
    process.exit(1);
  });
}
