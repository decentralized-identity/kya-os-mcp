#!/usr/bin/env node
/**
 * Suite-hash tool for the KYA-OS conformance vector set.
 *
 * Recipe (KYA-OS Conformance Attestation Program):
 *   1. SHA-256 of each vector file's raw committed bytes.
 *   2. Array of [filename, hex] pairs, sorted by filename.
 *   3. RFC 8785 (JCS) canonicalization of that array.
 *   4. vectorSetHash = "sha256:" + SHA-256 hex of the canonical form.
 *
 * JCS note: this script must run under plain `node` in CI, so it cannot import
 * the repo's TypeScript `canonicalizeJSON`. For an array of [string, string]
 * pairs, `JSON.stringify` IS the JCS serialization: RFC 8785 preserves array
 * order and defines string serialization exactly as ECMAScript
 * `JSON.stringify` (RFC 8785 section 3.2.2.2), and the only constructs where
 * JCS can differ from a naive serializer (object member sorting, number
 * formatting) cannot occur in this shape. The vitest immutability test
 * recomputes the hash through the library's real `canonicalizeJSON`, so any
 * divergence here would fail CI.
 *
 * Usage:
 *   node conformance/suite-hash.mjs           # print the vectorSetHash
 *   node conformance/suite-hash.mjs --json    # print the manifest: {suiteVersion, vectorSetHash, vectorCount, files, pinnedAt}
 *   node conformance/suite-hash.mjs --check   # exit non-zero if SUITE-MANIFEST.json does not match
 */
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = join(HERE, 'SUITE-MANIFEST.json');
const CORE_TIER_PATH = join(HERE, 'core-tier.json');

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** RFC 8785 (JCS) canonicalizer for committed JSON vector data (UTF-16 code-unit key order). */
function jcs(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(jcs).join(',')}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${jcs(value[k])}`).join(',')}}`;
}

export function computeSuite(vectorsDir = join(HERE, 'vectors'), coreTierPath = CORE_TIER_PATH) {
  const names = readdirSync(vectorsDir)
    .filter((name) => name.endsWith('.json'))
    .sort();
  let vectorCount = 0;
  const versions = new Set();
  const vectorsById = new Map();
  const files = names.map((name) => {
    const bytes = readFileSync(join(vectorsDir, name));
    const parsed = JSON.parse(bytes.toString('utf8'));
    vectorCount += parsed.vectors.length;
    versions.add(parsed.version);
    for (const vector of parsed.vectors) {
      vectorsById.set(vector.id, vector);
    }
    return [name, sha256(bytes)];
  });
  if (versions.size !== 1) {
    throw new Error(`vector files disagree on version: ${[...versions].join(', ')}`);
  }
  const suiteVersion = [...versions][0];
  // JCS-equivalent for an array of string pairs; see header comment.
  const vectorSetHash = `sha256:${sha256(JSON.stringify(files))}`;

  const coreTier = JSON.parse(readFileSync(coreTierPath, 'utf8'));
  if (coreTier.suiteVersion !== suiteVersion) {
    throw new Error(`core-tier.json suiteVersion (${coreTier.suiteVersion}) disagrees with vector files (${suiteVersion})`);
  }
  const coreIds = [...coreTier.vectorIds].sort();
  const corePairs = coreIds.map((id) => {
    const vector = vectorsById.get(id);
    if (!vector) {
      throw new Error(`core-tier.json references unknown vector id "${id}"`);
    }
    return [id, sha256(jcs(vector))];
  });
  const coreVectorSetHash = `sha256:${sha256(JSON.stringify(corePairs))}`;
  const coreVectorCount = coreIds.length;
  const adversarialVectorCount = vectorCount - coreVectorCount;

  return {
    suiteVersion,
    vectorSetHash,
    fullVectorSetHash: vectorSetHash,
    coreVectorSetHash,
    vectorCount,
    coreVectorCount,
    adversarialVectorCount,
    files,
  };
}

// Node 20 lacks import.meta.main. Resolve checkout links before comparing the entry point.
const entry = process.argv[1];
const isMain = import.meta.main ?? (entry && existsSync(entry) && realpathSync(entry) === fileURLToPath(import.meta.url));
if (isMain) {
  const mode = process.argv[2] ?? '';
  const computed = computeSuite();
  if (mode === '--json') {
    // pinnedAt names the release that ships the manifest; `changie merge` moves it to each release.
    const pkg = JSON.parse(readFileSync(join(HERE, '..', 'package.json'), 'utf8'));
    const pinnedAt = { package: pkg.name, packageVersion: pkg.version };
    console.log(JSON.stringify({ ...computed, pinnedAt }, null, 2));
  } else if (mode === '--check') {
    const manifest = JSON.parse(readFileSync(MANIFEST_PATH, 'utf8'));
    const pinnedKeys = [
      'suiteVersion',
      'vectorSetHash',
      'fullVectorSetHash',
      'coreVectorSetHash',
      'vectorCount',
      'coreVectorCount',
      'adversarialVectorCount',
      'files',
    ];
    const mismatched = pinnedKeys.filter(
      (key) => JSON.stringify(manifest[key]) !== JSON.stringify(computed[key]),
    );
    if (mismatched.length > 0) {
      console.error(`suite-hash: MISMATCH with SUITE-MANIFEST.json on: ${mismatched.join(', ')}`);
      console.error(`  committed full: ${manifest.vectorSetHash} (${manifest.vectorCount} vectors)`);
      console.error(`  computed  full: ${computed.vectorSetHash} (${computed.vectorCount} vectors)`);
      console.error(`  committed core: ${manifest.coreVectorSetHash} (${manifest.coreVectorCount} vectors)`);
      console.error(`  computed  core: ${computed.coreVectorSetHash} (${computed.coreVectorCount} vectors)`);
      console.error(
        'Conformance vectors are immutable at a suiteVersion. If this change is intentional,',
      );
      console.error(
        'bump suiteVersion and regenerate the manifest with `node conformance/suite-hash.mjs --json`.',
      );
      process.exit(1);
    }
    console.log(
      `suite-hash: OK full=${computed.vectorSetHash} core=${computed.coreVectorSetHash} ` +
        `(suiteVersion ${computed.suiteVersion}, ${computed.coreVectorCount} core + ` +
        `${computed.adversarialVectorCount} adversarial = ${computed.vectorCount} vectors)`,
    );
  } else if (mode === '') {
    console.log(computed.vectorSetHash);
  } else {
    console.error(`suite-hash: unknown flag "${mode}" (expected --json or --check)`);
    process.exit(2);
  }
}
