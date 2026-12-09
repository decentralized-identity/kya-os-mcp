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
 *   drawn from those the vectors' credentials state, in any order, each served its list; and
 * - a KYB credential, signed for the draw, from an issuer DID and about a subject DID drawn from
 *   spellings no vector holds together: did:key DIDs of other multicodec headers, key lengths and
 *   multibase encodings, and did:web and did:webvh DIDs whose hosts, ports and path segments are
 *   spelled in other cases and percent-encodings, malformed, empty or not UTF-8, or that name no
 *   location, under a requirement naming another spelling of the issuer or the same one, its
 *   issuer's DID document served, withheld or naming another DID.
 *
 * The reference verifier reports each Card, through the runner's `resolveDid` as the conformance
 * runner serves it, and `attestation_codes.py`, the second implementation written from the spec
 * text alone, must give the same report for each, field for field, as it does for the reference
 * suite (`--reference`): the outcome, each attestation's `recognized`, `checked`, `verified`, `code`
 * and `transient`, each requirement, the verified capabilities, the Card's code, and, where the
 * reference resolved no DID, that it resolved none. The draws take from the vectors of both suites. A Card on which they differ is one where the spec text and the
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
import { base58Decode, base58Encode } from '../src/utils/base58.js';
import { isDid } from '../src/utils/did-syntax.js';
import { CARD_ATTESTATION_VECTOR_FILE, kybAttestationNaming, kybAttestationWithStatus } from './card-attestation-vectors.js';
import { REFERENCE_DIR, VECTORS_DIR } from './loader.js';
import { ReferenceConformanceAdapter } from './reference-adapter.js';
import { servedEntityCardInput } from './runner.js';
import type { ConformanceVector, EntityCardExpectation, EntityCardInput, EntityCardRequirement, ReferenceFile, VectorFile } from './types.js';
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

/** One member of `pool`, drawn with `next`. */
function pick<T>(pool: readonly T[], next: () => number): T {
  return pool[Math.floor(next() * pool.length)]!;
}

// ── Issuer and subject spellings ────────────────────────────────────────────────────────────────

/**
 * Parts of a did:web DID, or of a did:webvh DID's location, each the spellings of one part: a
 * credential's issuer and its requirement's each take one of each part's spellings, so they spell
 * one DID in two ways, or two DIDs, as rule 4 reads them. Some spellings are no DID at all.
 */
const HOSTS: readonly (readonly string[])[] = [
  ['kyb.example', 'KYB.example', 'Kyb.example', '%6byb.example', '%6Byb.example', '%E2%84%AAyb.example'],
  ['kyb.example%3A8443', 'kyb.example%3a8443', 'KYB.EXAMPLE%3A8443'],
  ['%C3%A9xample.com', '%C3%89xample.com', '%c3%a9xample.com'],
  [''],
];
const SEGMENTS: readonly (readonly string[])[] = [
  ['issuers', '%69ssuers', '%69%73suers', 'Issuers'],
  ['a%3Ab', 'a%3ab'],
  ['a%FFb', 'a%ffb'],
  ['a%G1b', 'a%2'],
  [''],
  ['~x', '%7Ex', '%7ex'],
];
/** The SCID of the did:webvh DIDs drawn, which is case-sensitive base58, and its lower-case spelling. */
const SCIDS = ['QmQMUhfnw2CVdT78AMNctNhispT5Y3XVHryT5ceEZfZgTS', 'qmqmuhfnw2cvdt78amnctnhispt5y3xvhryt5ceezfzgts'];
/** Multicodec headers a did:key may open with: Ed25519, P-256, X25519, secp256k1, and two that are none. */
const KEY_HEADERS: readonly (readonly number[])[] = [[0xed, 0x01], [0x80, 0x24], [0xec, 0x01], [0xe7, 0x01], [0xed], [0x01, 0xed]];
/** The Card ids drawn beside the base vector's: did:webvh DIDs with and without a location, and one with no normal form. */
const CARD_IDS = (id: string): string[] => [
  `did:webvh:${SCIDS[0]!}:example.com:agents:acme-pay`,
  `did:webvh:${SCIDS[0]!}`,
  id.replace(':acme-pay', ':acme%FFpay'),
];
/** A subject's spellings: the Card's id in normal form, other spellings of it, and other DIDs. */
const SUBJECT_SPELLINGS = (id: string): string[] => [
  id.replace('did:web:example.com', 'did:web:Example.com'),
  id.replace('did:web:example.com', 'did:web:%65xample.com'),
  id.replace(':acme-pay', ':acme%2Dpay'),
  id.replace(':acme-pay', ':acme%2dpay'),
  id.replace(':agents:', ':%61gents:'),
  id.replace(':agents:', ':Agents:'),
  id.replace(':agents:acme-pay', ':agents%3Aacme-pay'),
  id.replace(':acme-pay', ':acme%FFpay'),
  `${id}:`,
];

/**
 * `document` with the key it lists changed in its first byte: another point, or 32 bytes that encode
 * none, under which the signature does not verify, and which is of small order only for bytes no
 * draw holds, so a credential it is served for is `invalid_proof` (rule 5(l), Appendix D.6).
 */
function otherKey(document: Record<string, unknown>): Record<string, unknown> {
  const [method] = document['verificationMethod'] as { publicKeyJwk: { x: string } }[];
  const x = Buffer.from(method!.publicKeyJwk.x, 'base64url');
  x[0] = x[0]! ^ 1;
  return { ...document, verificationMethod: [{ ...method, publicKeyJwk: { ...method!.publicKeyJwk, x: x.toString('base64url') } }] };
}

/**
 * A did:web DID, or a did:webvh DID's location, as `skeleton` names its parts, each spelled as
 * drawn: its first spelling seven times in ten, so that most draws are trusted and reach the issuer.
 */
function spelled(skeleton: readonly (readonly string[])[], next: () => number): string {
  return skeleton.map((part) => (next() < 0.7 ? part[0]! : pick(part, next))).join(':');
}

/**
 * An issuer DID drawn with `next`, and the DID its requirement names: two spellings of one
 * did:web or did:webvh DID's parts, or a did:key, which `ed25519` decodes as, with another header,
 * length or encoding, and the requirement naming it as written or, now and then, `ed25519`.
 */
function drawnIssuers(ed25519: string, next: () => number): [string, string] {
  const family = between(0, 2, next);
  if (family === 2) {
    const decoded = base58Decode(ed25519.slice('did:key:z'.length));
    const key = [...decoded.slice(2)];
    const bytes = [...pick(KEY_HEADERS, next), ...pick([key, key.slice(0, 31), [...key, 0], []], next)];
    const base58 = base58Encode(new Uint8Array(bytes));
    const did = `did:key:${pick([`z${base58}`, `z${base58}`, `z${base58}`, `u${Buffer.from(bytes).toString('base64url')}`, `z${base58.slice(0, -1)}0`, `Z${base58}`], next)}`;
    return [did, next() < 0.75 ? did : ed25519];
  }
  const skeleton = [pick(HOSTS, next), ...draw(SEGMENTS, between(0, 2, next), next)];
  const scid = SCIDS[0]!;
  const location = family === 1 && next() < 0.2 ? [] : skeleton;
  const spell = (): string => family === 0
    ? `did:web:${spelled(skeleton, next)}`
    : [`did:webvh:${next() < 0.85 ? scid : pick(SCIDS, next)}`, ...(location.length > 0 ? [spelled(location, next)] : [])].join(':');
  const issuer = spell();
  return [issuer, next() < 0.5 ? issuer : spell()];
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

/** `input` with a Card given as its JSON text parsed, so a draw can take its attestations and build on its Card. */
const withParsedCard = (input: EntityCardInput): EntityCardInput =>
  typeof input.card === 'string' ? { ...input, card: JSON.parse(input.card) as unknown } : input;

/** What the committed vectors hold, of the normative suite and of the reference suite, for the draws to take from. */
function pools(vectors: readonly ConformanceVector[]) {
  const sources: Source[] = vectors.map(({ id, input }) => ({ id, input: withParsedCard(input as EntityCardInput) }));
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
  const normative = JSON.parse(readFileSync(join(VECTORS_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8')) as VectorFile;
  const reference = JSON.parse(readFileSync(join(REFERENCE_DIR, CARD_ATTESTATION_VECTOR_FILE), 'utf8')) as ReferenceFile;
  const pool = pools([...normative.vectors, ...reference.vectors]);
  const statusBase = pool.sources.find(({ id }) => id === STATUS_BASE_ID);
  if (statusBase === undefined) throw new Error(`the vector file holds no ${STATUS_BASE_ID}`);
  const next = random(seed);
  const vectors: ConformanceVector[] = [];
  for (let index = 0; index < count; index += 1) {
    const id = `entity-card/differential-${seed}-${index}`;
    let input: EntityCardInput;
    let description: string;
    if (index % 3 === 1) {
      const [requirement] = statusBase.input.requireAttestations!;
      const baseId = String((statusBase.input.card as { id: unknown }).id);
      const cardId = next() < 0.6 ? baseId : pick(CARD_IDS(baseId), next);
      const ed25519 = requirement!.issuers[0]!;
      let [issuer, named] = drawnIssuers(ed25519, next);
      // A requirement names DIDs alone (§4.1.2 Required kinds), so one drawn that is none is drawn again.
      for (let again = 0; !isDid(named) && again < 8; again += 1) [issuer, named] = drawnIssuers(ed25519, next);
      if (!isDid(named)) named = ed25519;
      const subject = next() < 0.7 ? cardId : pick(SUBJECT_SPELLINGS(cardId), next);
      const kid = `${issuer}#${issuer.startsWith('did:key:') ? issuer.slice('did:key:'.length) : 'key-1'}`;
      const form = next() < 0.67 ? 'object' : 'jwt';
      const { attestation, document } = kybAttestationNaming(issuer, kid, subject, form);
      const served = between(0, 9, next);
      const rest: EntityCardRequirement = { ...requirement!, issuers: [named] };
      delete rest.required;
      const required = [undefined, true, false][between(0, 2, next)];
      input = {
        ...statusBase.input,
        card: { ...(statusBase.input.card as object), id: cardId, kid: `${cardId}#key-1`, attestations: [attestation] },
        requireAttestations: [required === undefined ? rest : { ...rest, required }],
        statusLists: {},
        // Served as signed half the time, withheld one time in five, naming another DID as its id one in ten, and listing another key one in five.
        didDocuments: served <= 4 ? { [issuer]: document } : served <= 6 ? {} : { [issuer]: served === 7 ? { ...document, id: named === issuer ? ed25519 : named } : otherKey(document) },
      };
      description = `A KYB credential from the drawn issuer ${issuer}, as ${form === 'object' ? 'an object' : 'a JWT'}, about ${subject}, on the Card of ${cardId}, under a requirement naming ${named}, its issuer's DID document ${['served', 'served', 'served', 'served', 'served', 'withheld', 'withheld', 'naming another DID', 'listing another key', 'listing another key'][served]!}`;
    } else if (index % 3 === 2) {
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
    const reason = 'attestation_codes.py, the second reading of SPEC-ENTITY-CARD.md §4.1.2, §11.1 and Appendix D.6, gives the report the reference gives';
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
    const run = spawnSync(command, [...args, '-B', ATTESTATION_CODES, '--reference', '--vectors', path], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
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
