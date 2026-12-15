/**
 * Vector loader for the KYA-OS conformance harness.
 *
 * Reads every `*.json` under `conformance/vectors/`, validates each file's shape
 * (version + category + vectors), and returns a flat, deduplicated list of
 * {@link ConformanceVector}. Fails loudly on a malformed vector file so a typo in
 * a vector never silently weakens the suite. `loadReferenceVectors` adds the
 * reference suite of `conformance/reference/`, which is not normative.
 *
 * This file, `types.ts` and `runner.ts` are what an implementer of another library copies beside
 * the vectors, so the three import only Node.js built-ins and each other, never the package's
 * source: whatever the loader checks, it checks with code of its own
 * (`__tests__/standalone-harness.test.ts`).
 */

import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import type { ConformanceVector, ReferenceFile, VectorCategory, VectorFile, VectorTier } from './types.js';

const HERE = dirname(fileURLToPath(import.meta.url));

/** Absolute path to the bundled `conformance/vectors/` directory. */
export const VECTORS_DIR = join(HERE, 'vectors');

/** Absolute path to the Tier-A (`core`) vector classification manifest. */
export const CORE_TIER_PATH = join(HERE, 'core-tier.json');

const VALID_CATEGORIES: readonly VectorCategory[] = [
  'signed-proof',
  'delegation-chain',
  'status-list',
  'did-key-resolution',
  'did-web-resolution',
  'did-webvh-resolution',
  'card-proof',
  'entity-card',
  'audit-integrity',
  'negotiation',
  'agent-deployment',
  'workload-identity',
];

/** The categories of the workload identity profile, each of whose vectors states an `expectedReport` (suite 1.18.0 or later). */
const WORKLOAD_CATEGORIES: readonly VectorCategory[] = ['agent-deployment', 'workload-identity'];

/** A JSON object, or one built in code as an object literal: not an array, a `Map` or a class instance. */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * A binding written as an origin with a host in any case, and perhaps a `/` after it: the `/` is its
 * one group. SPEC.md §6.6 reads only `https://`, a lower-case host and an optional port, with nothing
 * after, as an origin.
 */
const ORIGIN_IN_ANY_FORM = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(\/?)$/;

/**
 * The words a binding SPEC.md §6.6 says a verifier should refuse is refused in, or `undefined` for
 * any other: an origin followed by `/`, an origin whose host has an upper-case letter `A` to `Z`, and
 * any other binding that ends in `/`. Read as written, each is an exact URL, but it is almost always
 * an origin or a prefix written in a form §6.6 does not read as one. The rule is on the string as
 * written, with no URL parsing, as the library's `assertStatusListIssuers` applies it.
 */
function mistakenBinding(binding: string): string | undefined {
  const written = ORIGIN_IN_ANY_FORM.exec(binding);
  if (written !== null && written[1] === '/') return 'statusListIssuers binds an origin followed by "/"';
  if (written !== null && /[A-Z]/.test(binding)) return 'statusListIssuers binds an origin whose host is not in lower case';
  if (binding.endsWith('/')) return 'statusListIssuers binds a URL that ends in "/"';
  return undefined;
}

/**
 * Throw a `TypeError` unless the verifier configuration a status-list input states (SPEC.md §6.6)
 * is well formed: a `trustedRootIssuer` and a `trustedRootStatusList`, when present, are non-empty
 * strings, and a `statusListIssuers`, when present, is a plain object that maps each status-list
 * issuer, a non-empty key, to an array of the status-list URLs and `https:` origins it keeps, each
 * a string that starts with `https://` or `http://`, none of them one {@link mistakenBinding}
 * refuses, and none under two issuers, checked binding by binding in that order.
 * `conformance/status_list.py` refuses the same inputs in the same words, so the suite's two
 * readers refuse the same malformed vector, and the reference adapter calls this too.
 */
export function assertStatusListConfiguration(input: unknown): void {
  const fields: Record<string, unknown> = isPlainObject(input) ? input : {};
  for (const member of ['trustedRootIssuer', 'trustedRootStatusList']) {
    const value = fields[member];
    if (value !== undefined && (typeof value !== 'string' || value.length === 0)) {
      throw new TypeError(`${member} is not a non-empty string`);
    }
  }
  const issuers = fields['statusListIssuers'];
  if (issuers === undefined) return;
  if (!isPlainObject(issuers)) {
    throw new TypeError('statusListIssuers does not map issuers to lists of URLs');
  }
  const keeperOf = new Map<string, string>();
  for (const [keeper, bindings] of Object.entries(issuers)) {
    if (keeper === '' || !Array.isArray(bindings)) {
      throw new TypeError('statusListIssuers does not map issuers to lists of URLs');
    }
    for (const binding of bindings as unknown[]) {
      if (typeof binding !== 'string' || !/^https?:\/\//.test(binding)) {
        throw new TypeError('statusListIssuers does not map issuers to lists of URLs');
      }
      const mistaken = mistakenBinding(binding);
      if (mistaken !== undefined) throw new TypeError(mistaken);
      if ((keeperOf.get(binding) ?? keeper) !== keeper) {
        throw new TypeError('statusListIssuers binds one URL to two issuers');
      }
      keeperOf.set(binding, keeper);
    }
  }
}

function assertVectorFile(file: unknown, source: string): asserts file is VectorFile {
  if (typeof file !== 'object' || file === null) {
    throw new Error(`Vector file ${source} is not an object`);
  }
  const f = file as Record<string, unknown>;
  if (typeof f['version'] !== 'string') {
    throw new Error(`Vector file ${source} is missing a string "version"`);
  }
  if (!VALID_CATEGORIES.includes(f['category'] as VectorCategory)) {
    throw new Error(
      `Vector file ${source} has invalid "category": ${String(f['category'])}`,
    );
  }
  if (!Array.isArray(f['vectors'])) {
    throw new Error(`Vector file ${source} is missing a "vectors" array`);
  }
  for (const v of f['vectors'] as unknown[]) {
    assertVector(v, f['category'] as VectorCategory, source);
  }
}

function assertVector(
  vector: unknown,
  fileCategory: VectorCategory,
  source: string,
): asserts vector is ConformanceVector {
  if (typeof vector !== 'object' || vector === null) {
    throw new Error(`A vector in ${source} is not an object`);
  }
  const v = vector as Record<string, unknown>;
  for (const field of ['id', 'description', 'reason'] as const) {
    if (typeof v[field] !== 'string' || (v[field] as string).length === 0) {
      throw new Error(`Vector in ${source} is missing string "${field}"`);
    }
  }
  if (v['expected'] !== 'pass' && v['expected'] !== 'fail') {
    throw new Error(
      `Vector ${String(v['id'])} in ${source} has invalid "expected": ${String(v['expected'])}`,
    );
  }
  // A vector may omit category and inherit the file's; if present it must match.
  const category = (v['category'] as VectorCategory | undefined) ?? fileCategory;
  if (category !== fileCategory) {
    throw new Error(
      `Vector ${String(v['id'])} category "${category}" does not match file category "${fileCategory}" in ${source}`,
    );
  }
  if (!('input' in v)) {
    throw new Error(`Vector ${String(v['id'])} in ${source} is missing "input"`);
  }
  if (WORKLOAD_CATEGORIES.includes(category)) {
    const why = whyNotWorkloadExpectation(v['expectedReport'], v['expected']);
    if (why !== undefined) throw new Error(`Vector ${String(v['id'])} in ${source}: ${why}`);
  } else if ('expectedReport' in v) {
    const report = v['expectedReport'];
    if (category !== 'entity-card' || typeof report !== 'object' || report === null || Array.isArray(report)) {
      throw new Error(`Vector ${String(v['id'])} in ${source} has an "expectedReport" that is not an entity-card vector's object`);
    }
    const why = whyNotCodes(report as Record<string, unknown>);
    if (why !== undefined) throw new Error(`Vector ${String(v['id'])} in ${source}: ${why}`);
  }
  if ('referenceReport' in v) {
    // The reference suite gives it beside the vector, in conformance/reference/, never in the vector.
    throw new Error(`Vector ${String(v['id'])} in ${source} states "referenceReport", which only a reference suite file gives`);
  }
  const input = v['input'];
  if ((category === 'entity-card' || WORKLOAD_CATEGORIES.includes(category)) && typeof input === 'object' && input !== null && 'expected' in input) {
    // What a verifier must report is the vector's own, never part of what the adapter is given.
    throw new Error(`Vector ${String(v['id'])} in ${source} states "expected" in its input; an entity-card vector states it as "expectedReport"`);
  }
  if (category === 'did-webvh-resolution') {
    const why = whyNotDidWebvhInput(v['input']);
    if (why !== undefined) throw new Error(`Vector ${String(v['id'])} in ${source}: ${why}`);
  }
  if (category === 'status-list') {
    try {
      assertStatusListConfiguration(v['input']);
    } catch (error) {
      throw new Error(
        `Vector ${String(v['id'])} in ${source}: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
  }
}

/**
 * Why a code an entity-card or workload profile expectation gives as a list is not one, or `undefined` when each is:
 * a list holds two or more codes, each a non-empty string, in code-point order with none twice, so
 * a code that is the only one allowed is always written as a string, and one list has one spelling.
 */
function whyNotCodes(report: Record<string, unknown>): string | undefined {
  const entries = (member: string): unknown[] => (Array.isArray(report[member]) ? (report[member] as unknown[]) : []);
  const coded: [string, unknown][] = [
    ...entries('attestations').map((entry, index): [string, unknown] => [`attestation ${index}`, isPlainObject(entry) ? entry['code'] : undefined]),
    ...entries('requiredAttestations').map((entry, index): [string, unknown] => [`requirement ${index}`, isPlainObject(entry) ? entry['code'] : undefined]),
    ['the Card', report['code']],
  ];
  for (const [what, code] of coded) {
    if (!Array.isArray(code)) continue;
    const listed = code as unknown[];
    const inOrder = listed.every((each, place) => typeof each === 'string' && each.length > 0 && (place === 0 || (listed[place - 1] as string) < each));
    if (listed.length < 2 || !inOrder) {
      return `the codes ${what} may give are two or more non-empty strings in code-point order, none twice`;
    }
  }
  return undefined;
}

/**
 * Why `report` is no expectation of an `agent-deployment` or `workload-identity` vector expected to
 * end as `expected`, or `undefined` when it is one: an object, whose `code`, a string or a list as
 * {@link whyNotCodes} says, is given exactly when the vector is expected to fail, and whose
 * `transient`, where given, is a boolean.
 */
function whyNotWorkloadExpectation(report: unknown, expected: unknown): string | undefined {
  if (!isPlainObject(report)) return 'a workload profile vector states an "expectedReport" object';
  if (expected === 'fail' && report['code'] === undefined) return 'a workload profile vector expected to fail gives its "code"';
  if (expected === 'pass' && (report['code'] !== undefined || report['transient'] !== undefined)) {
    return 'a workload profile vector expected to pass gives no "code" and no "transient"';
  }
  if (report['code'] !== undefined && typeof report['code'] !== 'string' && !Array.isArray(report['code'])) {
    return 'a workload profile vector gives its "code" as a string or a list of strings';
  }
  if (report['transient'] !== undefined && typeof report['transient'] !== 'boolean') return 'a workload profile vector gives "transient" as a boolean';
  return whyNotCodes(report);
}

/**
 * Why `input` is no did:webvh resolution input, or `undefined` when it is one: `did` and `key` are
 * non-empty strings, `log`, `previousLog` and `signedAt` strings when present, `signedAt` a date-time
 * in UTC, and `requireWitnesses` a boolean when present.
 */
function whyNotDidWebvhInput(input: unknown): string | undefined {
  if (!isPlainObject(input)) return 'a did-webvh-resolution input is an object';
  for (const member of ['did', 'key']) {
    const value = input[member];
    if (typeof value !== 'string' || value.length === 0) return `a did-webvh-resolution input gives "${member}" as a non-empty string`;
  }
  for (const member of ['log', 'previousLog', 'signedAt']) {
    if (input[member] !== undefined && typeof input[member] !== 'string') return `a did-webvh-resolution input gives "${member}" as a string`;
  }
  if (typeof input['signedAt'] === 'string' && !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(input['signedAt'])) {
    return 'a did-webvh-resolution input gives "signedAt" as an RFC 3339 date-time in UTC';
  }
  if (input['requireWitnesses'] !== undefined && typeof input['requireWitnesses'] !== 'boolean') {
    return 'a did-webvh-resolution input gives "requireWitnesses" as a boolean';
  }
  return undefined;
}

/**
 * Load and validate all conformance vectors from {@link VECTORS_DIR}.
 *
 * @returns Flat list of vectors with `category` always populated.
 * @throws if a vector file is malformed or two vectors share an id.
 */
export function loadVectors(dir: string = VECTORS_DIR): ConformanceVector[] {
  const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
  const vectors: ConformanceVector[] = [];
  const seenIds = new Set<string>();

  for (const fileName of files) {
    const source = join(dir, fileName);
    const raw = readFileSync(source, 'utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (error) {
      throw new Error(
        `Vector file ${source} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
        { cause: error },
      );
    }
    assertVectorFile(parsed, source);

    for (const vector of parsed.vectors) {
      const normalized: ConformanceVector = {
        ...vector,
        category: vector.category ?? parsed.category,
      };
      if (seenIds.has(normalized.id)) {
        throw new Error(`Duplicate vector id "${normalized.id}" (in ${source})`);
      }
      seenIds.add(normalized.id);
      vectors.push(normalized);
    }
  }

  if (vectors.length === 0) {
    throw new Error(`No conformance vectors found in ${dir}`);
  }

  return vectors;
}

/** The JSON text of `source`, parsed, or an error that names it. */
function readJsonFile(source: string, what: string): unknown {
  try {
    return JSON.parse(readFileSync(source, 'utf8'));
  } catch (error) {
    throw new Error(`${what} ${source} is not valid JSON: ${error instanceof Error ? error.message : String(error)}`, { cause: error });
  }
}

/**
 * Assert that `file`, read from `source`, is a reference suite file: of the version and category of
 * the vector file of `vectorsDir` it names as `overlays`, each report an id and a `referenceReport`
 * whose code lists are well formed, and each vector one {@link loadVectors} would load.
 */
function assertReferenceFile(file: unknown, source: string, vectorsDir: string): asserts file is ReferenceFile {
  if (!isPlainObject(file)) throw new Error(`Reference file ${source} is not an object`);
  if (typeof file['version'] !== 'string') throw new Error(`Reference file ${source} is missing a string "version"`);
  if (!VALID_CATEGORIES.includes(file['category'] as VectorCategory)) {
    throw new Error(`Reference file ${source} has invalid "category": ${String(file['category'])}`);
  }
  const overlays = file['overlays'];
  if (typeof overlays !== 'string' || !readdirSync(vectorsDir).includes(overlays)) {
    throw new Error(`Reference file ${source} does not name a vector file of ${vectorsDir} as "overlays"`);
  }
  const overlaid = readJsonFile(join(vectorsDir, overlays), 'Vector file');
  assertVectorFile(overlaid, join(vectorsDir, overlays));
  if (file['version'] !== overlaid.version || file['category'] !== overlaid.category) {
    throw new Error(`Reference file ${source} is of version ${String(file['version'])} and category ${String(file['category'])}, and ${overlays} of ${overlaid.version} and ${overlaid.category}`);
  }
  if (!Array.isArray(file['reports']) || !Array.isArray(file['vectors'])) {
    throw new Error(`Reference file ${source} is missing a "reports" array or a "vectors" array`);
  }
  for (const entry of file['reports'] as unknown[]) {
    if (!isPlainObject(entry) || typeof entry['id'] !== 'string' || !isPlainObject(entry['referenceReport'])) {
      throw new Error(`Reference file ${source} has a report that is not an id and a "referenceReport" object`);
    }
    const why = whyNotCodes(entry['referenceReport']);
    if (why !== undefined) throw new Error(`Reference report of ${entry['id']} in ${source}: ${why}`);
  }
  for (const v of file['vectors'] as unknown[]) {
    assertVector(v, file['category'] as VectorCategory, source);
  }
}

/** Load the pinned set of Tier-A (`core`) vector IDs from {@link CORE_TIER_PATH}. */
export function loadCoreVectorIds(coreTierPath: string = CORE_TIER_PATH): ReadonlySet<string> {
  const parsed = readJsonFile(coreTierPath, 'Core tier manifest');
  if (!isPlainObject(parsed) || !Array.isArray(parsed['vectorIds'])) {
    throw new Error(`Core tier manifest ${coreTierPath} is missing a "vectorIds" array`);
  }
  const ids = new Set<string>();
  for (const id of parsed['vectorIds'] as unknown[]) {
    if (typeof id !== 'string' || id.length === 0) {
      throw new Error(`Core tier manifest ${coreTierPath} contains a non-string vector id`);
    }
    ids.add(id);
  }
  return ids;
}

/** Filter conformance vectors by tier (`core`, `adversarial`, or `all`). */
export function filterVectorsByTier(
  vectors: readonly ConformanceVector[],
  tier: VectorTier,
  coreIds: ReadonlySet<string> = loadCoreVectorIds(),
): ConformanceVector[] {
  if (tier === 'all') return [...vectors];
  if (tier === 'core') return vectors.filter((v) => coreIds.has(v.id));
  return vectors.filter((v) => !coreIds.has(v.id));
}

/** Absolute path to the bundled `conformance/reference/` directory, the reference suite, which is not normative. */
export const REFERENCE_DIR = join(HERE, 'reference');

/**
 * Load the vectors of {@link loadVectors}, with the reference suite of `referenceDir` (CONFORMANCE.md,
 * "The normative suite and the reference suite"): each vector a reference file reports on given that
 * report as its `referenceReport`, and each vector a reference file holds whole added after them. The
 * suite this gives holds an implementation to what the reference implementation does where
 * SPEC-ENTITY-CARD.md leaves the Verifier a choice, so a library that differs there still conforms.
 *
 * @throws as {@link loadVectors} does, and if a reference file is malformed, is of another version
 *   or category than the vector file it overlays, reports on a vector that file does not hold or on
 *   one twice, or holds a vector whose id another vector has.
 */
export function loadReferenceVectors(vectorsDir: string = VECTORS_DIR, referenceDir: string = REFERENCE_DIR): ConformanceVector[] {
  const vectors = loadVectors(vectorsDir);
  const byId = new Map(vectors.map((vector) => [vector.id, vector]));
  const reported = new Set<string>();
  const added: ConformanceVector[] = [];
  for (const fileName of readdirSync(referenceDir).filter((f) => f.endsWith('.json')).sort()) {
    const source = join(referenceDir, fileName);
    const file = readJsonFile(source, 'Reference file');
    assertReferenceFile(file, source, vectorsDir);
    const overlaid = new Set((readJsonFile(join(vectorsDir, file.overlays), 'Vector file') as VectorFile).vectors.map(({ id }) => id));
    for (const { id, referenceReport } of file.reports) {
      const vector = byId.get(id);
      if (vector === undefined || !overlaid.has(id)) {
        throw new Error(`Reference file ${source} reports on ${id}, which ${file.overlays} does not hold`);
      }
      if (reported.has(id)) throw new Error(`Reference file ${source} reports on ${id} twice`);
      reported.add(id);
      byId.set(id, { ...vector, referenceReport });
    }
    for (const vector of file.vectors) {
      if (byId.has(vector.id)) throw new Error(`Duplicate vector id "${vector.id}" (in ${source})`);
      const normalized: ConformanceVector = { ...vector, category: vector.category ?? file.category };
      byId.set(vector.id, normalized);
      added.push(normalized);
    }
  }
  return [...vectors.map((vector) => byId.get(vector.id) as ConformanceVector), ...added];
}
