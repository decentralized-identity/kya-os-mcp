#!/usr/bin/env node
/**
 * A differential check of SPEC-ENTITY-CARD.md §4.1.2 and §11.1 on Cards no vector holds. The
 * vectors of `entity-card-attestation.json` hold each case one or two at a time; this draws, from
 * a seed, Cards that hold them together:
 *
 * - a vector's Card and inputs, its attestations replaced by one to four drawn from any vector,
 *   each served the DID documents and status lists its own vector serves, under none to three
 *   requirements drawn from any vector; and
 * - a KYB credential of the Entity, signed for the draw, that states one to three status entries
 *   drawn from those the vectors' credentials state, in any order, each served its list.
 *
 * The reference verifier reports each Card, through the runner's `resolveDid` as the conformance
 * runner serves it, and `attestation_codes.py`, the second implementation written from the spec
 * text alone, must give the same report for each, field for field, as it does for the vectors: the
 * outcome, each attestation's `recognized`, `checked`, `verified`, `code` and `transient`, each
 * requirement, the verified capabilities, the Card's code, and, where the reference resolved no
 * DID, that it resolved none. A Card on which they differ is one where the spec text and the
 * reference read two ways, so the check fails and names it, with the vectors it was drawn from.
 *
 *   run:  tsx conformance/card-attestation-differential.ts [--seed N] [--count N] [--keep PATH]
 *         (pnpm run conformance:differential)
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { CARD_ATTESTATION_VECTOR_FILE, kybAttestationWithStatus } from './card-attestation-vectors.js';
import { VECTORS_DIR } from './loader.js';
import { ReferenceConformanceAdapter } from './reference-adapter.js';
import { servedEntityCardInput } from './runner.js';
import type { ConformanceVector, EntityCardExpectation, EntityCardInput, EntityCardRequirement, VectorFile } from './types.js';
import { SUITE_VERSION } from './vector-files.js';

/** The seed and number of Cards CI checks; any other seed draws other Cards. */
export const DEFAULT_SEED = 1;
export const DEFAULT_COUNT = 2000;

/** The Python implementation the reference is compared with. */
export const ATTESTATION_CODES = fileURLToPath(new URL('./attestation_codes.py', import.meta.url));

/** The vector whose Card and requirement a credential signed for the draw is checked on. */
const STATUS_BASE_ID = 'entity-card/attestation-kyb-object-v2';

type Served = Record<string, unknown>;

interface Source {
  readonly id: string;
  readonly input: EntityCardInput;
}

interface DrawnAttestation {
  readonly from: string;
  readonly entry: unknown;
  readonly documents: Served;
  readonly lists: Served;
}

/** A PRNG of 32-bit state (Mulberry32), so a seed draws the same Cards on every run and platform. */
function random(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  };
}

/** `count` members of `pool` drawn with `next`, each at most once. */
function draw<T>(pool: readonly T[], count: number, next: () => number): T[] {
  const left = [...pool];
  const drawn: T[] = [];
  while (drawn.length < count && left.length > 0) drawn.push(left.splice(Math.floor(next() * left.length), 1)[0]!);
  return drawn;
}

/** A whole number from `low` to `high`, both included. */
function between(low: number, high: number, next: () => number): number {
  return low + Math.floor(next() * (high - low + 1));
}

/** `base` with each member of `more` it does not state, so what a Card's own vector serves wins. */
function served(base: Served | undefined, ...more: (Served | undefined)[]): Served {
  const all: Served = { ...base };
  for (const each of more) for (const [key, value] of Object.entries(each ?? {})) if (!(key in all)) all[key] = value;
  return all;
}

/** Each distinct member of `values`, by its JSON, in the order first met. */
function distinct<T>(values: readonly T[]): T[] {
  const seen = new Set<string>();
  return values.filter((value) => {
    const key = JSON.stringify(value);
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

/** The status entries a credential as an object states, each an object. */
function statusEntriesOf(entry: unknown): Record<string, unknown>[] {
  const vc = (entry as { vc?: unknown } | null)?.vc;
  if (typeof vc !== 'object' || vc === null) return [];
  const status = (vc as { credentialStatus?: unknown }).credentialStatus;
  const entries = Array.isArray(status) ? status : [status];
  return entries.filter((each): each is Record<string, unknown> => typeof each === 'object' && each !== null && !Array.isArray(each));
}

/** What the committed vectors hold, for the draws to take from. */
function pools(vectors: readonly ConformanceVector[]) {
  const sources: Source[] = vectors.map(({ id, input }) => ({ id, input: input as EntityCardInput }));
  const attestations: DrawnAttestation[] = [];
  const lists = new Map<string, { list: unknown; documents: Served }>();
  for (const { id, input } of sources) {
    const card = input.card as { attestations?: unknown[] };
    for (const entry of card.attestations ?? []) {
      attestations.push({ from: id, entry, documents: input.didDocuments ?? {}, lists: input.statusLists ?? {} });
    }
    for (const [url, list] of Object.entries(input.statusLists ?? {})) {
      if (!lists.has(url)) lists.set(url, { list, documents: input.didDocuments ?? {} });
    }
  }
  return {
    sources,
    attestations,
    lists,
    requirements: distinct(sources.flatMap(({ input }) => input.requireAttestations ?? [])),
    entries: distinct(attestations.flatMap(({ entry }) => statusEntriesOf(entry))),
  };
}

/** What the reference reports of `input`, as a vector states it, with `didResolutions: 0` where it resolved no DID. */
async function reported(id: string, input: EntityCardInput): Promise<Pick<ConformanceVector, 'expected' | 'expectedReport'>> {
  const resolutions = { count: 0 };
  const { outcome, report, detail } = await new ReferenceConformanceAdapter().verifyEntityCard(servedEntityCardInput(input, resolutions));
  if (report === undefined || (outcome !== 'pass' && outcome !== 'fail')) {
    throw new Error(`${id}: the reference reported no Card (${outcome}${detail === undefined ? '' : `: ${detail}`})`);
  }
  const expectedReport: EntityCardExpectation = { ...report, ...(resolutions.count === 0 ? { didResolutions: 0 } : {}) };
  return { expected: outcome, expectedReport };
}

/** The Cards seed `seed` draws, `count` of them, each with what the reference reports of it. */
export async function differentialVectorFile(seed = DEFAULT_SEED, count = DEFAULT_COUNT): Promise<VectorFile> {
  const committed = JSON.parse(readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8')) as VectorFile;
  const pool = pools(committed.vectors);
  const statusBase = pool.sources.find(({ id }) => id === STATUS_BASE_ID);
  if (statusBase === undefined) throw new Error(`the vector file holds no ${STATUS_BASE_ID}`);
  const next = random(seed);
  const vectors: ConformanceVector[] = [];
  for (let index = 0; index < count; index += 1) {
    const id = `entity-card/differential-${seed}-${index}`;
    let input: EntityCardInput;
    let description: string;
    if (index % 3 === 2) {
      const entries = draw(pool.entries, between(1, 3, next), next);
      const status = entries.length === 1 && next() < 0.5 ? entries[0] : entries;
      const urls = entries.map(({ statusListCredential }) => statusListCredential).filter((url): url is string => typeof url === 'string');
      const listed = urls.map((url) => pool.lists.get(url)).filter((each) => each !== undefined);
      const [requirement] = statusBase.input.requireAttestations!;
      const required = [undefined, true, false][between(0, 2, next)];
      const rest: EntityCardRequirement = { ...requirement! };
      delete rest.required;
      input = {
        ...statusBase.input,
        card: { ...(statusBase.input.card as object), attestations: [kybAttestationWithStatus(status)] },
        requireAttestations: [required === undefined ? rest : { ...rest, required }],
        statusLists: Object.fromEntries(urls.flatMap((url) => (pool.lists.has(url) ? [[url, pool.lists.get(url)!.list]] : []))),
        didDocuments: served(statusBase.input.didDocuments, ...listed.map(({ documents }) => documents)),
      };
      description = `A KYB credential signed for the draw, stating the status entries ${JSON.stringify(status)}, on the Card of ${STATUS_BASE_ID}`;
    } else {
      const base = pool.sources[Math.floor(next() * pool.sources.length)]!;
      const attestations = draw(pool.attestations, between(1, 4, next), next);
      const requirements: EntityCardRequirement[] = draw(pool.requirements, between(0, 3, next), next);
      const rest: EntityCardInput = { ...base.input };
      delete rest.requireAttestations;
      input = {
        ...rest,
        card: { ...(base.input.card as object), attestations: attestations.map(({ entry }) => entry) },
        ...(requirements.length > 0 ? { requireAttestations: requirements } : {}),
        statusLists: served(base.input.statusLists, ...attestations.map(({ lists }) => lists)),
        didDocuments: served(base.input.didDocuments, ...attestations.map(({ documents }) => documents)),
      };
      description = `The Card of ${base.id} with the attestations of ${attestations.map(({ from }) => from).join(', ')}, under ${requirements.length} requirements drawn from the vectors`;
    }
    const reason = 'attestation_codes.py, the second reading of SPEC-ENTITY-CARD.md §4.1.2 and §11.1, gives the report the reference gives';
    vectors.push({ id, category: 'entity-card', description, reason, input, ...(await reported(id, input)) });
  }
  return { version: SUITE_VERSION, category: 'entity-card', vectors };
}

/** Run `attestation_codes.py` on `file` with `python`, giving its exit status and what it printed. */
export function runAttestationCodes(file: VectorFile, python: readonly [string, ...string[]]): { status: number | null; output: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kya-os-differential-'));
  try {
    const path = join(dir, 'differential.json');
    writeFileSync(path, JSON.stringify(file));
    const [command, ...args] = python;
    const run = spawnSync(command, [...args, '-B', ATTESTATION_CODES, '--vectors', path], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    return { status: run.status, output: `${run.stdout}${run.stderr}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const { values } = parseArgs({ options: { seed: { type: 'string' }, count: { type: 'string' }, keep: { type: 'string' } } });
  const seed = values.seed === undefined ? DEFAULT_SEED : Number(values.seed);
  const count = values.count === undefined ? DEFAULT_COUNT : Number(values.count);
  if (!Number.isSafeInteger(seed) || !Number.isSafeInteger(count) || count < 1) {
    console.error('--seed is a whole number and --count a whole number of at least 1');
    process.exit(2);
  }
  const file = await differentialVectorFile(seed, count);
  if (values.keep !== undefined) writeFileSync(values.keep, JSON.stringify(file, null, 2));
  const { status, output } = runAttestationCodes(file, [process.env['PYTHON'] ?? 'python3']);
  process.stdout.write(`seed ${seed}, ${count} Cards\n${output}`);
  process.exit(status ?? 1);
}
