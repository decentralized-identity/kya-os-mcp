#!/usr/bin/env node
/**
 * Lightweight p50/p95/p99 latency benchmark for KYA-OS hot paths (Evolution Plan Phase 3).
 *
 * Requires `pnpm build` (`dist/`). Run via:
 *   npm run bench
 */
import { performance } from 'node:perf_hooks';
import {
  NodeCryptoProvider,
  ProofGenerator,
  ProofVerifier,
  SystemClockProvider,
  publicKeyToJwk,
} from '../dist/index.js';
import { canonicalizeJson } from '../dist/utils/canonical-json.js';
import { computeRequestHash } from '../dist/card/index.js';
import { canonicalPayloadBytes } from '../dist/card/proof/canonical.js';
import { CryptoProviderAuditHasher, Rfc9162MerkleProver, Rfc9162MerkleTree } from '../dist/audit/index.js';

function stats(samples) {
  const sorted = [...samples].sort((a, b) => a - b);
  const at = (p) => sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))];
  const total = sorted.reduce((acc, v) => acc + v, 0);
  return {
    opsPerSec: Math.round((sorted.length / total) * 1000),
    p50Ms: Number(at(50).toFixed(4)),
    p95Ms: Number(at(95).toFixed(4)),
    p99Ms: Number(at(99).toFixed(4)),
  };
}

async function measure(name, iterations, fn) {
  for (let i = 0; i < Math.min(20, Math.floor(iterations / 5)); i += 1) await fn();
  const samples = [];
  for (let i = 0; i < iterations; i += 1) {
    const t0 = performance.now();
    await fn();
    samples.push(performance.now() - t0);
  }
  const s = stats(samples);
  console.log(
    `${name.padEnd(42)}  ${String(s.opsPerSec).padStart(8)} ops/s   ` +
      `p50=${s.p50Ms.toFixed(3)}ms  p95=${s.p95Ms.toFixed(3)}ms  p99=${s.p99Ms.toFixed(3)}ms`,
  );
  return { name, ...s };
}

const crypto = new NodeCryptoProvider();
const keyPair = await crypto.generateKeyPair();
const did = 'did:web:bench.example';
const kid = `${did}#key-1`;
const pubJwk = { ...publicKeyToJwk(new Uint8Array(Buffer.from(keyPair.publicKey, 'base64'))), kid };
const session = {
  sessionId: 'sess-bench-1',
  audience: 'https://mcp.bench.example',
  createdAt: Math.floor(Date.now() / 1000),
  expiresAt: Math.floor(Date.now() / 1000) + 3600,
  ttlMinutes: 60,
};
const sampleRequest = {
  method: 'tools/call',
  params: { name: 'payments.transfer', arguments: { to: 'acct_42', amount: 12.5, currency: 'USD' } },
};
const sampleResponse = { data: [{ type: 'text', text: '{"status":"settled","txId":"tx_991"}' }] };
const generator = new ProofGenerator({ did, kid, privateKey: keyPair.privateKey }, crypto);
const verifier = new ProofVerifier({
  cryptoProvider: crypto,
  clockProvider: new SystemClockProvider(),
  nonceCacheProvider: {
    has: async () => false,
    set: async () => undefined,
    delete: async () => undefined,
    consume: async () => true,
  },
  fetchProvider: {
    resolveDID: async () => ({
      id: did,
      verificationMethod: [{ id: kid, type: 'JsonWebKey2020', controller: did, publicKeyJwk: pubJwk }],
      assertionMethod: [kid],
    }),
    fetchStatusList: async () => null,
  },
});
const sampleProof = await generator.generateProof(sampleRequest, sampleResponse, session);
const requestHash = await computeRequestHash(sampleRequest);
const sampleCardMeta = {
  prf: 'org.kya-os/proof.v1',
  alg: 'EdDSA',
  did,
  kid,
  audience: session.audience,
  nonce: 'bench-nonce-1',
  created: session.createdAt,
  expires: session.expiresAt,
  requestHash,
};

const hasher = new CryptoProviderAuditHasher(crypto);
const tree = new Rfc9162MerkleTree(hasher);
const leaves = await Promise.all(
  Array.from({ length: 64 }, (_, i) => crypto.hash(new TextEncoder().encode(`leaf-${i}`))),
);
const root = await tree.root(leaves);
const inclusion = await tree.inclusionProof(leaves, 31);

console.log(`KYA-OS hot-path latency benchmark (Node ${process.version})`);
await measure('RFC 8785 canonicalizeJson (nested req)', 2000, () => {
  canonicalizeJson(sampleRequest);
});
await measure('Card computeRequestHash + payload', 1000, async () => {
  await computeRequestHash(sampleRequest);
  canonicalPayloadBytes(sampleCardMeta);
});
await measure('Ed25519 ProofGenerator.generateProof', 500, async () => {
  await generator.generateProof(sampleRequest, sampleResponse, session);
});
await measure('Ed25519 ProofVerifier.verifyProof', 500, async () => {
  const verdict = await verifier.verifyProof(
    sampleProof,
    pubJwk,
    { request: sampleRequest, response: sampleResponse },
    { audience: session.audience, did },
  );
  if (!verdict.valid) throw new Error(`verifyProof failed: ${verdict.reason}`);
});
await measure('RFC 9162 Merkle root (64 leaves)', 300, async () => {
  await tree.root(leaves);
});
await measure('RFC 9162 Merkle verifyInclusion (64)', 500, async () => {
  await tree.verifyInclusion({ leaf: leaves[31], leafIndex: 31, treeSize: 64, root, auditPath: inclusion });
});

// One export per sample. Share the prover across the batch and rebuild it for the next export.
// Include the wire encoding and a simultaneous proof check. No external storage or network I/O.
const batch = await Promise.all(Array.from({ length: 1000 }, (_, i) => crypto.hash(new TextEncoder().encode(`event-${i}`))));
const concurrent = [];
let bytes = 0;
const baselineRss = process.memoryUsage().rss;
let maxRss = baselineRss;
await measure('RFC 9162 export (1,000 paths + JSON)', 30, async () => {
  const prover = new Rfc9162MerkleProver(hasher, batch);
  const paths = [];
  for (let i = 0; i < batch.length; i++) {
    paths.push(await prover.inclusionProof(i));
    if (i % 100 === 0) maxRss = Math.max(maxRss, process.memoryUsage().rss);
  }
  const start = performance.now();
  const check = verifier.verifyProofArtifact(sampleProof, pubJwk, { request: sampleRequest, response: sampleResponse });
  bytes = Buffer.byteLength(JSON.stringify({ root: await prover.root(), paths }));
  if (!(await check).valid) throw new Error('artifact check failed during export');
  concurrent.push(performance.now() - start);
  maxRss = Math.max(maxRss, process.memoryUsage().rss);
});
console.log('Encoded bytes per export', bytes, 'sampled process RSS increase (bytes)', maxRss - baselineRss);
console.log('Proof check overlapping JSON export (ms, last 30 samples)', stats(concurrent.slice(-30)));
