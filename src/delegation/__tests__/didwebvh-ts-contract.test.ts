/**
 * What `./did-webvh-method` and `./did-webvh-witness` take on trust from `didwebvh-ts` 3.2.1,
 * pinned against the library itself, so a bump of the library fails here before it changes a
 * verdict.
 *
 * The wrapper names the check a log fails by matching the words the library gives back in
 * `didResolutionMetadata.message`, the first of its patterns to match winning. Each case below drives
 * the library, through its own `resolveDID` with no wrapper, into one of those checks, asserts that it
 * answers rather than throws, that its words match the pattern the wrapper names that check by, and
 * that the wrapper's reading of those words is that check.
 *
 * The wrapper also checks witness proofs itself, to choose one of each witness before the library
 * sees the file. The last cases pin what that check assumes of the library: the form of proof it
 * verifies, the bytes a proof signs, that an approval of a version approves every version before
 * it, and that it checks each kept proof once for each entry the proof can approve.
 *
 * A bump of `didwebvh-ts` needs every case here green, and the witness check in `./did-webvh-witness`
 * read again against the library's `verifyWitnessProofs`.
 */

import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import * as didwebvh from 'didwebvh-ts';
import type { DIDLogEntry } from 'didwebvh-ts';
import { ed25519VerifyRaw } from '../../card/proof/canonical.js';
import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { resolveWebvhLog } from '../did-webvh-log.js';
import { logRefusal } from '../did-webvh-method.js';
import { WebvhVersionsSeen } from '../did-webvh-seen.js';
import {
  createWebvhLog,
  deactivateWebvhLog,
  resealed,
  signedAgain,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhSigner,
  webvhLogUrl,
  webvhWitnessUrl,
  type WebvhLog,
} from './helpers/webvh-logs.js';

const updateKey = webvhKey('contract-update-1');
const otherKey = webvhKey('contract-update-2');
const nextKey = webvhKey('contract-update-3');
const documentKey = webvhKey('contract-document-1');
const witnessKey = webvhKey('contract-witness-1');

const JANUARY = '2026-01-01T00:00:00Z';
const FEBRUARY = '2026-02-01T00:00:00Z';
const MARCH = '2026-03-01T00:00:00Z';

/** The verifier the wrapper hands the library, without its count. */
const verifier = {
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> =>
    ed25519VerifyRaw({ kty: 'OKP', crv: 'Ed25519', x: base64urlEncodeFromBytes(publicKey) }, signature, message),
};

/** A `fetch` serving `files`, URL to body, and 404 for any other URL. */
function serving(files: Record<string, string>): (url: string) => Promise<Response> {
  return async (url) => {
    const body = files[String(url)];
    return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
  };
}

/** What the library itself answers for `did` served `files`, at `versionTime` where given: its words, or what it threw. */
async function libraryAnswer(did: string, files: Record<string, string>, versionTime?: Date): Promise<{ error?: string; message: string; threw?: unknown }> {
  try {
    const { didResolutionMetadata } = await didwebvh.resolveDID(did, { fetch: serving(files) as never, verifier, ...(versionTime ? { versionTime } : {}) });
    // As the wrapper reads them: the message, or the error code where there is none.
    const error = didResolutionMetadata.error;
    return { ...(error === undefined ? {} : { error }), message: String(didResolutionMetadata.message ?? error ?? '') };
  } catch (threw) {
    return { message: '', threw };
  }
}

/** What the wrapper decides of `did` served `files`, at `signedAt` where given. */
async function wrapperReason(did: string, files: Record<string, string>, signedAt?: Date): Promise<string | undefined> {
  const read = async (url: string): Promise<string> => files[url] ?? Promise.reject(new Error(`${url} is not served`));
  const resolution = await resolveWebvhLog(did, read, { versionsSeen: new WebvhVersionsSeen(), timeoutMs: 60_000, ...(signedAt ? { signedAt } : {}) });
  return resolution.ok ? undefined : resolution.failure.reason;
}

/** The log of `fixture`, served where its DID names it. */
const logOf = (fixture: { did: string; log: readonly DIDLogEntry[] }): Record<string, string> => ({ [webvhLogUrl(fixture.did)]: webvhLogText(fixture.log) });

let rotated: WebvhLog;
let bare: WebvhLog;
let witnessed: WebvhLog;

beforeAll(async () => {
  const created = await createWebvhLog({ location: { host: 'contract.example.com', paths: ['agents', 'one'] }, updateKey, documentKey, created: JANUARY });
  rotated = await updateWebvhLog(created, { signer: updateKey, updated: FEBRUARY, documentKey: webvhKey('contract-document-2') });
  bare = await createWebvhLog({ location: { host: 'bare-contract.example.com' }, updateKey, documentKey, created: JANUARY });
  witnessed = await createWebvhLog({
    location: { host: 'witnessed-contract.example.com' },
    updateKey,
    documentKey,
    created: JANUARY,
    witnesses: { keys: [witnessKey], threshold: 1 },
  });
});

describe('the didwebvh-ts the wrapper is built against', () => {
  it('is 3.2.1, installed and declared exactly, as an optional dependency', () => {
    const require = createRequire(import.meta.url);
    let directory = dirname(require.resolve('didwebvh-ts'));
    while (!directory.endsWith('didwebvh-ts')) directory = dirname(directory);
    const installed = JSON.parse(readFileSync(join(directory, 'package.json'), 'utf8')) as { version: string };
    const own = JSON.parse(readFileSync(new URL('../../../package.json', import.meta.url), 'utf8')) as Record<string, Record<string, string> | undefined>;
    expect(installed.version).toBe('3.2.1');
    // Optional, so yarn 1 on a Node it does not support skips it rather than refusing the install.
    expect(own['optionalDependencies']?.['didwebvh-ts']).toBe('3.2.1');
    expect(own['dependencies']?.['didwebvh-ts']).toBeUndefined();
  });
});

describe('the words of each check the wrapper names', { timeout: 30_000 }, () => {
  /** The case of each check: the DID, the files served, and the signing time, where one is asked. */
  const cases: ReadonlyArray<{
    readonly check: string;
    readonly words: RegExp;
    readonly reason: RegExp;
    readonly make: () => Promise<{ did: string; files: Record<string, string>; at?: Date }>;
  }> = [
    {
      check: 'a DID that names another SCID than its log',
      words: /SCID in DID .* does not match SCID in log/,
      reason: /the SCID the DID names is not its log's SCID/,
      make: async () => {
        const did = `did:webvh:${bare.did.split(':')[2]}:contract.example.com:agents:one`;
        return { did, files: logOf({ did, log: rotated.log }) };
      },
    },
    {
      check: "an entry whose id names another SCID than its log's",
      words: /SCID in state\.id .* does not match SCID in log/,
      reason: /an entry's id names another SCID than its log's/,
      make: async () => {
        const changed = structuredClone(rotated.log);
        (changed[1]!.state as unknown as Record<string, unknown>).id = `did:webvh:${bare.did.split(':')[2]}:contract.example.com:agents:one`;
        return { did: rotated.did, files: logOf({ did: rotated.did, log: await resealed(changed, 1, [updateKey]) }) };
      },
    },
    {
      check: 'a first entry that does not hash to the SCID',
      words: /\bSCID\b/,
      reason: /its first entry does not hash to the SCID the DID names/,
      make: async () => {
        const changed = structuredClone(rotated.log);
        (changed[0]!.state as unknown as Record<string, unknown>).alsoKnownAs = ['https://elsewhere.example'];
        return { did: rotated.did, files: logOf({ did: rotated.did, log: await resealed(changed, 0, [updateKey]) }) };
      },
    },
    {
      check: 'an entry that does not hash to its versionId',
      words: /Hash chain broken/,
      reason: /an entry does not hash to its versionId from the entry before it/,
      make: async () => {
        const changed = structuredClone(rotated.log);
        changed[1] = await signedAgain({ ...changed[1]!, versionTime: '2026-02-02T00:00:00Z' }, updateKey);
        return { did: rotated.did, files: logOf({ did: rotated.did, log: changed }) };
      },
    },
    {
      check: 'an entry signed by a key that is not an update key in force',
      words: /not authorized to update/,
      reason: /an entry is signed by a key that is not an update key in force/,
      make: async () => {
        const changed = structuredClone(rotated.log);
        changed[1] = await signedAgain(changed[1]!, otherKey);
        return { did: rotated.did, files: logOf({ did: rotated.did, log: changed }) };
      },
    },
    {
      check: "an entry whose proof does not verify",
      words: /failed verification/,
      reason: /an entry's proof does not verify/,
      make: async () => {
        const changed = structuredClone(rotated.log);
        changed[1]!.proof![0]!.proofValue = changed[0]!.proof![0]!.proofValue;
        return { did: rotated.did, files: logOf({ did: rotated.did, log: changed }) };
      },
    },
    {
      check: 'an entry naming update keys the entry before it did not commit to',
      words: /nextKeyHashes/,
      reason: /an entry names update keys the entry before it did not commit to/,
      make: async () => {
        const committed = await createWebvhLog({ location: { host: 'committed-contract.example.com' }, updateKey, documentKey, created: JANUARY, nextKeys: [otherKey] });
        const honoured = await updateWebvhLog(committed, { signer: otherKey, updated: FEBRUARY, updateKeys: [otherKey], nextKeys: [nextKey] });
        const broken = structuredClone(honoured.log);
        broken[1]!.parameters.updateKeys = [witnessKey.multikey];
        return { did: committed.did, files: logOf({ did: committed.did, log: await resealed(broken, 1, [witnessKey]) }) };
      },
    },
    {
      check: 'an entry without the witness approvals its threshold requires',
      words: /Witness threshold not met/,
      reason: /an entry lacks the witness approvals its threshold requires/,
      make: async () => ({ did: witnessed.did, files: { ...logOf(witnessed), [webvhWitnessUrl(witnessed.did)]: '[]' } }),
    },
    {
      check: 'a log no entry of which names the DID as its id',
      words: /does not match state\.id/,
      reason: /no entry of its log names the DID as its id/,
      make: async () => {
        // The log of the DID, served at another location: no entry names the DID resolved there.
        const did = rotated.did.replace('contract.example.com', 'moved-contract.example.com');
        return { did, files: logOf({ did, log: rotated.log }) };
      },
    },
    {
      check: 'an entry after the one that deactivated the DID',
      words: /follows a deactivation entry/,
      reason: /an entry follows the entry that deactivated it/,
      make: async () => {
        const deactivated = await deactivateWebvhLog(rotated, updateKey, MARCH);
        const after = { ...structuredClone(rotated.log[1]!), versionTime: '2026-04-01T00:00:00Z' } as DIDLogEntry;
        return { did: rotated.did, files: logOf({ did: rotated.did, log: await resealed([...deactivated.log, after], deactivated.log.length, [updateKey]) }) };
      },
    },
    {
      check: "an entry whose versionTime is not after the one before it",
      words: /versionTime/,
      reason: /an entry's versionTime is not after the one before it, or is in the future/,
      make: async () => {
        const changed = structuredClone(rotated.log);
        changed[1] = { ...changed[1]!, versionTime: '2025-12-01T00:00:00Z' };
        return { did: rotated.did, files: logOf({ did: rotated.did, log: await resealed(changed, 1, [updateKey]) }) };
      },
    },
    {
      check: 'a signing time before the first entry',
      words: /version selector did not match/,
      reason: /^no entry of its log was in force when the evidence was signed$/,
      make: async () => ({ did: rotated.did, files: logOf(rotated), at: new Date('2025-06-01T00:00:00Z') }),
    },
  ];

  it.each(cases)('$check: the library says so in words the wrapper reads as that check', async ({ words, reason, make }) => {
    const { did, files, at } = await make();
    const answer = await libraryAnswer(did, files, at);
    expect(answer.threw).toBeUndefined();
    expect(answer.error).toBeDefined();
    expect(answer.message).toMatch(words);
    expect(logRefusal(answer.message)).toMatch(reason);
    expect(await wrapperReason(did, files, at)).toMatch(reason);
  });
});

/** `log` grown to `entries` entries, each after the first a month later and stating the same document, resealed. */
async function grown(log: WebvhLog, entries: number): Promise<WebvhLog> {
  const genesis = log.log[0]!;
  const later = Array.from({ length: entries - 1 }, (_, index) => ({
    versionId: '',
    versionTime: `2026-0${index + 2}-01T00:00:00Z`,
    parameters: {},
    state: structuredClone(genesis.state),
    proof: [],
  })) as unknown as DIDLogEntry[];
  return { did: log.did, log: await resealed([genesis, ...later], 1, [updateKey]) };
}

/** A witness proof by `witness` over `{ versionId }`, in the form `template` changes, signed as the library signs one. */
async function witnessProof(versionId: string, template: Record<string, unknown> = {}, signedVersionId = versionId): Promise<Record<string, unknown>> {
  const proof = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    verificationMethod: `${witnessKey.didKey}#${witnessKey.multikey}`,
    created: JANUARY,
    proofPurpose: 'assertionMethod',
    ...template,
  };
  const { proofValue } = await webvhSigner(witnessKey).sign({ document: { versionId: signedVersionId } as never, proof: proof as never });
  return { ...proof, proofValue };
}

/** What the library's own `verifyWitnessProofs` decides of `log` with `file`, and how many signatures it checked. */
async function libraryWitnessCheck(log: readonly DIDLogEntry[], file: unknown[]): Promise<{ verified: boolean; checks: number }> {
  let checks = 0;
  const counting = { verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => ((checks += 1), verifier.verify(signature, message, publicKey)) };
  const { verified } = await didwebvh.verifyWitnessProofs({ log: [...log], witnessProofs: file as never, verifier: counting });
  return { verified, checks };
}

describe('what the wrapper\'s witness check assumes of the library', { timeout: 30_000 }, () => {
  let three: WebvhLog;
  beforeAll(async () => {
    three = await grown(witnessed, 3);
  });

  it('verifies a witness proof over its entry\'s { versionId } as prepareDataForSigning makes the bytes', async () => {
    const versionId = three.log[2]!.versionId;
    const proof = await witnessProof(versionId);
    const { proofValue, ...unsigned } = proof;
    const input = await didwebvh.prepareDataForSigning({ versionId }, unsigned as never);
    const signature = didwebvh.multibaseDecode(proofValue as string).bytes;
    expect(await verifier.verify(signature, input, didwebvh.multibaseDecode(witnessKey.multikey).bytes.slice(2))).toBe(true);
    expect((await libraryWitnessCheck(three.log, [{ versionId, proof: [proof] }])).verified).toBe(true);
    const otherBytes = await witnessProof(versionId, {}, three.log[1]!.versionId);
    expect((await libraryWitnessCheck(three.log, [{ versionId, proof: [otherBytes] }])).verified).toBe(false);
  });

  it.each([
    ['another proof type', { type: 'Ed25519Signature2020' }],
    ['another cryptosuite', { cryptosuite: 'eddsa-rdfc-2022' }],
    ['another proof purpose', { proofPurpose: 'authentication' }],
    ['a did:key whose fragment names another key', { verificationMethod: `${witnessKey.didKey}#${otherKey.multikey}` }],
    ['a verification method that is not a did:key', { verificationMethod: 'did:web:witness.example.com#key-1' }],
  ])('takes no proof with %s, which the wrapper drops unverified', async (_form, template) => {
    const versionId = three.log[2]!.versionId;
    const proof = await witnessProof(versionId, template);
    expect((await libraryWitnessCheck(three.log, [{ versionId, proof: [proof] }])).verified).toBe(false);
  });

  it('takes an approval of a version as an approval of every version before it, and none after', async () => {
    const [first, , last] = three.log;
    expect((await libraryWitnessCheck(three.log, [{ versionId: last!.versionId, proof: [await witnessProof(last!.versionId)] }])).verified).toBe(true);
    expect((await libraryWitnessCheck(three.log, [{ versionId: first!.versionId, proof: [await witnessProof(first!.versionId)] }])).verified).toBe(false);
  });

  it('checks a kept proof once for each entry it can approve, its own and every one before it', async () => {
    const baseline = await libraryWitnessCheck(three.log, []);
    for (const number of [1, 2, 3]) {
      const versionId = three.log[number - 1]!.versionId;
      const { checks } = await libraryWitnessCheck(three.log, [{ versionId, proof: [await witnessProof(versionId)] }]);
      expect(checks - baseline.checks).toBe(number);
    }
  });
});
