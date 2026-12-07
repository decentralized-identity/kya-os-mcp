/**
 * How much work a did:webvh resolution may be made to do (SPEC.md §4.4.2): a log of at most 1,000
 * entries; a witness file read for one proof of each witness the log names, at the latest version
 * of the log it approves, and refused when the proofs kept would ask more than 8,192 witness proof
 * checks; at most 8,192 signature checks in all; and one deadline over the reads and the checks
 * together, after which nothing more is verified. A refusal is remembered briefly, so the same
 * hostile log is not verified again at once. Every signature check is counted here.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { multibaseEncode, type DIDLogEntry } from 'didwebvh-ts';
import type { FetchProvider } from '../../providers/base.js';
import { logger } from '../../logging/index.js';
import { DID_DOCUMENT_JSON } from '../did-resource-policy.js';
import { WEBVH_REFUSAL_TTL_MS } from '../did-webvh-caches.js';
import { DidWebvhResolver } from '../did-webvh-resolver.js';
import { resolveWebvhLog } from '../did-webvh-log.js';
import { WebvhVersionsSeen, type CheckedWebvhLog, type WebvhAdmitOptions, type WebvhStoreCallOptions } from '../did-webvh-seen.js';
import {
  createWebvhLog,
  resealed,
  webvhKey,
  webvhLogText,
  webvhLogUrl,
  webvhWitnessFile,
  webvhWitnessUrl,
  type WebvhKey,
  type WebvhLog,
} from './helpers/webvh-logs.js';

/** How many Ed25519 signatures the library has checked, and what to do once each check is done. */
const checked: { count: number; after?: () => void } = { count: 0 };

vi.mock('../../card/proof/canonical.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../card/proof/canonical.js')>();
  return {
    ...actual,
    ed25519VerifyRaw: (...args: Parameters<typeof actual.ed25519VerifyRaw>) => {
      checked.count += 1;
      return actual.ed25519VerifyRaw(...args).then((verified) => {
        checked.after?.();
        return verified;
      });
    },
  };
});

const updateKey = webvhKey('work-update-1');
const documentKey = webvhKey('work-document-1');
const witnessKeys = Array.from({ length: 90 }, (_, index) => webvhKey(`work-witness-${index}`));
const GENESIS = Date.parse('2026-01-01T00:00:00Z');

/** A provider serving `files`, URL to body, and 404 for any other URL, counting each request. */
function serving(files: Record<string, string>): FetchProvider & { requests: string[] } {
  const requests: string[] = [];
  return {
    requests,
    fetch: async (url: string) => {
      requests.push(url);
      const body = files[url];
      return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
    },
  } as unknown as FetchProvider & { requests: string[] };
}

/**
 * A log of `entries` entries at `host`, each after the first a second later and stating a document
 * of its id alone, so that a thousand of them fit in a log's byte limit, the first naming
 * `witnesses`, threshold 1, when there are any.
 */
async function longLog(host: string, entries: number, witnesses: readonly WebvhKey[] = []): Promise<WebvhLog> {
  const created = await createWebvhLog({
    location: { host },
    updateKey,
    documentKey,
    created: '2026-01-01T00:00:00Z',
    ...(witnesses.length > 0 ? { witnesses: { keys: witnesses, threshold: 1 } } : {}),
  });
  const genesis = created.log[0]!;
  const later = Array.from({ length: entries - 1 }, (_, index) => ({
    versionId: '',
    versionTime: new Date(GENESIS + (index + 1) * 1000).toISOString().replace('.000Z', 'Z'),
    parameters: {},
    state: { '@context': ['https://www.w3.org/ns/did/v1'], id: created.did },
    proof: [],
  })) as unknown as DIDLogEntry[];
  return { did: created.did, log: await resealed([genesis, ...later], 1, [updateKey]) };
}

/** A witness file approving the last entry of `log`, by a proof of each of `witnesses` that does not verify, `copies` times over. */
function failingApprovals(log: WebvhLog, witnesses: readonly WebvhKey[], copies = 1): string {
  const last = log.log[log.log.length - 1]!;
  const proofValue = log.log[0]!.proof![0]!.proofValue;
  const proof = witnesses.flatMap((witness) =>
    Array.from({ length: copies }, () => ({
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      verificationMethod: `${witness.didKey}#${witness.multikey}`,
      created: last.versionTime,
      proofPurpose: 'assertionMethod',
      proofValue,
    })),
  );
  return JSON.stringify([{ versionId: last.versionId, proof }]);
}

/** The witness file approving the last entry of `log`, by each of `witnesses`, with proofs that verify. */
async function approvals(log: WebvhLog, witnesses: readonly WebvhKey[]): Promise<string> {
  return JSON.stringify(await webvhWitnessFile(log.log.slice(-1), witnesses));
}

/** A deadline long enough that a busy machine reaches the bound under test first. */
const UNHURRIED = { dependencyTimeoutMs: 60_000 };

/** Resolve `log`'s DID once, beside `witnessFile` where given, with a fresh resolver, counting the signatures checked. */
async function resolveCounting(log: WebvhLog, witnessFile?: string, options = {}) {
  const files = { [webvhLogUrl(log.did)]: webvhLogText(log.log), ...(witnessFile === undefined ? {} : { [webvhWitnessUrl(log.did)]: witnessFile }) };
  const resolver = new DidWebvhResolver(serving(files), { cacheTtl: 0, versionsSeen: new WebvhVersionsSeen(), ...options });
  checked.count = 0;
  const document = await resolver.resolve(log.did);
  return { document, failure: resolver.lastFailure(log.did), checks: checked.count };
}

describe('the work of a did:webvh resolution', { timeout: 30_000 }, () => {
  let witnessed: WebvhLog;
  beforeAll(async () => {
    witnessed = await longLog('witnessed-work.example.com', 40, witnessKeys.slice(0, 1));
  });

  it('hands the method one proof of each witness, however many times its witness file repeats it', async () => {
    const [valid] = JSON.parse(await approvals(witnessed, witnessKeys.slice(0, 1))) as [{ versionId: string; proof: unknown[] }];
    const repeated = JSON.stringify([{ versionId: valid.versionId, proof: Array.from({ length: 300 }, () => valid.proof[0]) }]);
    const { document, checks } = await resolveCounting(witnessed, repeated, UNHURRIED);
    expect(document).not.toBeNull();
    expect(checks).toBeLessThanOrEqual(40 + 1 + 40);
  });

  it('checks each witness proof that does not verify against the signature budget', async () => {
    const { document, failure, checks } = await resolveCounting(witnessed, failingApprovals(witnessed, witnessKeys.slice(0, 1), 300), UNHURRIED);
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/witness approvals its threshold requires/);
    expect(checks).toBe(40 + 300);
  });

  it('takes a witness\'s proof that verifies, listed after one of its proofs that does not', async () => {
    const [valid] = JSON.parse(await approvals(witnessed, witnessKeys.slice(0, 1))) as [{ versionId: string; proof: unknown[] }];
    const [failing] = JSON.parse(failingApprovals(witnessed, witnessKeys.slice(0, 1))) as [{ versionId: string; proof: unknown[] }];
    const file = JSON.stringify([{ versionId: valid.versionId, proof: [failing.proof[0], valid.proof[0]] }]);
    expect((await resolveCounting(witnessed, file, UNHURRIED)).document).not.toBeNull();
  });

  it('takes a witness\'s proof of the latest version it approves, listed after a proof of an earlier one', async () => {
    const both = JSON.stringify(await webvhWitnessFile(witnessed.log.slice(-2), witnessKeys.slice(0, 1)));
    expect((await resolveCounting(witnessed, both, UNHURRIED)).document).not.toBeNull();
  });

  it('takes a witness\'s proof that verifies at an earlier version, when its proof at a later one does not', async () => {
    const created = await createWebvhLog({
      location: { host: 'witness-withdrawn.example.com' },
      updateKey,
      documentKey,
      created: '2026-01-01T00:00:00Z',
      witnesses: { keys: witnessKeys.slice(0, 1), threshold: 1 },
    });
    const genesis = created.log[0]!;
    const later = [{ witness: {} }, {}].map((parameters, index) => ({
      versionId: '',
      versionTime: new Date(GENESIS + (index + 1) * 1000).toISOString().replace('.000Z', 'Z'),
      parameters,
      state: structuredClone(genesis.state),
      proof: [],
    })) as unknown as DIDLogEntry[];
    const withdrawn = { did: created.did, log: await resealed([genesis, ...later], 1, [updateKey]) };
    const [earlier] = await webvhWitnessFile(withdrawn.log.slice(1, 2), witnessKeys.slice(0, 1));
    const [latest] = JSON.parse(failingApprovals(withdrawn, witnessKeys.slice(0, 1))) as [unknown];
    expect((await resolveCounting(withdrawn, JSON.stringify([earlier, latest]), UNHURRIED)).document).not.toBeNull();
    expect((await resolveCounting(withdrawn, JSON.stringify([latest]), UNHURRIED)).document).toBeNull();
  });

  it('refuses a witness file whose proofs kept would ask more than 8,192 witness proof checks, before the method checks any', async () => {
    const log = await longLog('many-witnesses.example.com', 100, witnessKeys);
    const { document, failure, checks } = await resolveCounting(log, await approvals(log, witnessKeys), UNHURRIED);
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/more witness proof checks than the 8,192 a resolution makes/);
    expect(checks).toBe(100 + 90);
  });

  it('refuses a DID once its resolution has checked 8,192 signatures, a witness file inside the witness bound included', async () => {
    const log = await longLog('many-checks.example.com', 100, witnessKeys.slice(0, 81));
    const { document, failure, checks } = await resolveCounting(log, await approvals(log, witnessKeys.slice(0, 81)), UNHURRIED);
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/more than the 8,192 signature checks a resolution makes/);
    expect(checks).toBe(8_192);
  }, 60_000);

  it('refuses a log of more than 1,000 entries before checking any of them', async () => {
    const log = await longLog('long.example.com', 1_001);
    const { document, failure, checks } = await resolveCounting(log, undefined, UNHURRIED);
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/holds more than 1,000 entries/);
    expect(checks).toBe(0);
  });

  it('stops checking once its deadline has passed, and checks nothing after it is refused', async () => {
    const log = await longLog('slow.example.com', 1_000);
    const { document, failure } = await resolveCounting(log, undefined, { dependencyTimeoutMs: 20 });
    expect(document).toBeNull();
    expect(failure?.cause).toBe('deadline_exceeded');
    const after = checked.count;
    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(checked.count).toBe(after);
    expect(after).toBeLessThan(1_000);
  });

  it('remembers a refusal briefly, so the same log is not read and checked again at once', async () => {
    const tampered = structuredClone(witnessed.log.slice(0, 2));
    tampered[1]!.proof![0]!.proofValue = tampered[0]!.proof![0]!.proofValue;
    const provider = serving({ [webvhLogUrl(witnessed.did)]: webvhLogText(tampered) });
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: new WebvhVersionsSeen() });
    expect(await resolver.resolve(witnessed.did)).toBeNull();
    expect(await resolver.resolve(witnessed.did)).toBeNull();
    expect(resolver.lastFailure(witnessed.did)?.detail).toMatch(/proof does not verify/);
    expect(provider.requests).toHaveLength(1);
    resolver.clearCacheEntry(witnessed.did);
    expect(await resolver.resolve(witnessed.did)).toBeNull();
    expect(provider.requests).toHaveLength(2);
    const uncached = new DidWebvhResolver(provider, { cacheTtl: 0, versionsSeen: new WebvhVersionsSeen() });
    await uncached.resolve(witnessed.did);
    await uncached.resolve(witnessed.did);
    expect(provider.requests).toHaveLength(4);
  });

  it('drops, unchecked, every approval it cannot place and every proof the method would refuse unverified', async () => {
    const [valid] = JSON.parse(await approvals(witnessed, witnessKeys.slice(0, 1))) as [{ versionId: string; proof: Record<string, unknown>[] }];
    const good = valid.proof[0]!;
    const [witness, unnamed] = [witnessKeys[0]!, witnessKeys[1]!];
    /** A did:key of 34 bytes whose multicodec is not Ed25519's. */
    const notEd25519 = multibaseEncode(new Uint8Array([0xe7, 0x01, ...new Uint8Array(32).fill(7)]), 'z' as never);
    const hostile = [
      'not an approval',
      { proof: [good] },
      { versionId: valid.versionId, proof: good },
      { versionId: '99-not-in-the-log', proof: [good] },
      {
        versionId: valid.versionId,
        proof: [
          'not a proof',
          { ...good, type: 'Ed25519Signature2020' },
          { ...good, proofPurpose: 'authentication' },
          { ...good, cryptosuite: 'eddsa-rdfc-2022' },
          { ...good, proofValue: 42 },
          { ...good, proofValue: 'z0-not-base58' },
          { ...good, verificationMethod: 'did:web:witness.example#key-1' },
          { ...good, verificationMethod: `${witness.didKey}#${unnamed.multikey}` },
          { ...good, verificationMethod: 'did:key:z0-not-base58' },
          { ...good, verificationMethod: `did:key:${notEd25519}` },
          { ...good, verificationMethod: `${unnamed.didKey}#${unnamed.multikey}` },
        ],
      },
    ];
    const clean = await resolveCounting(witnessed, JSON.stringify([valid]), UNHURRIED);
    const { document, checks } = await resolveCounting(witnessed, JSON.stringify([...hostile, valid]), UNHURRIED);
    expect(clean.document).not.toBeNull();
    expect(document).not.toBeNull();
    expect(checks).toBe(clean.checks);
  });

  it('refuses a witness file that is not a list of approvals, or is nested deeper than a DID document may be', async () => {
    const notAList = await resolveCounting(witnessed, JSON.stringify({ versionId: witnessed.log[0]!.versionId, proof: [] }), UNHURRIED);
    expect(notAList.document).toBeNull();
    expect(notAList.failure?.detail).toMatch(/its witness file is not a list of approvals/);
    const depth = DID_DOCUMENT_JSON.maxDepth + 1;
    const deep = await resolveCounting(witnessed, `${'['.repeat(depth)}${']'.repeat(depth)}`, UNHURRIED);
    expect(deep.document).toBeNull();
    expect(deep.failure?.detail).toMatch(/its witness file is refused: /);
  });
});

describe('the bounds an operator sets on a did:webvh resolution', { timeout: 30_000 }, () => {
  it('stops at the signature bound where the clock does not advance during the checks, as on Cloudflare Workers', async () => {
    const log = await longLog('frozen-clock.example.com', 40);
    const files: Record<string, string> = { [webvhLogUrl(log.did)]: webvhLogText(log.log) };
    const read = async (url: string): Promise<string> => files[url] ?? Promise.reject(new Error('not found'));
    const now = vi.spyOn(performance, 'now').mockReturnValue(1_000);
    try {
      checked.count = 0;
      const frozen = await resolveWebvhLog(log.did, read, { versionsSeen: new WebvhVersionsSeen(), timeoutMs: 1, maxSignatureChecks: 20 });
      expect(frozen).toMatchObject({ ok: false, failure: { kind: 'refused', reason: expect.stringMatching(/more than the 20 signature checks/) } });
      expect(checked.count).toBe(20);
      checked.count = 0;
      const unbounded = await resolveWebvhLog(log.did, read, { versionsSeen: new WebvhVersionsSeen(), timeoutMs: 1 });
      expect(unbounded.ok).toBe(true);
      expect(checked.count).toBe(40);
    } finally {
      now.mockRestore();
    }
  });

  it('refuses a log longer than `maxLogEntries` before checking any of it', async () => {
    const log = await longLog('lowered-entries.example.com', 11);
    const { document, failure, checks } = await resolveCounting(log, undefined, { ...UNHURRIED, maxLogEntries: 10 });
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/holds more than 10 entries/);
    expect(checks).toBe(0);
    expect((await resolveCounting(log, undefined, { ...UNHURRIED, maxLogEntries: 11 })).document).not.toBeNull();
  });

  it('takes a log longer than the default when `maxLogEntries` is raised', async () => {
    const log = await longLog('raised-entries.example.com', 1_001);
    expect((await resolveCounting(log, undefined, { ...UNHURRIED, maxLogEntries: 1_001 })).document).not.toBeNull();
  }, 60_000);

  it('stops at `maxSignatureChecks` signatures', async () => {
    const log = await longLog('lowered-checks.example.com', 40);
    const { document, failure, checks } = await resolveCounting(log, undefined, { ...UNHURRIED, maxSignatureChecks: 20 });
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/more than the 20 signature checks a resolution makes/);
    expect(checks).toBe(20);
    expect((await resolveCounting(log, undefined, { ...UNHURRIED, maxSignatureChecks: 40 })).document).not.toBeNull();
  });

  it('refuses a witness file that would ask more witness proof checks than `maxSignatureChecks`, before the method checks any', async () => {
    const log = await longLog('lowered-witness-checks.example.com', 100, witnessKeys.slice(0, 2));
    const { document, failure, checks } = await resolveCounting(log, await approvals(log, witnessKeys.slice(0, 2)), { ...UNHURRIED, maxSignatureChecks: 150 });
    expect(document).toBeNull();
    expect(failure?.detail).toMatch(/more witness proof checks than the 150 a resolution makes/);
    expect(checks).toBe(100 + 2);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, '10', null])('refuses %s as either bound, naming the option', (value) => {
    for (const name of ['maxLogEntries', 'maxSignatureChecks'] as const) {
      expect(() => new DidWebvhResolver(serving({}), { [name]: value as unknown as number })).toThrow(
        new RegExp(`^\\[kya-os\\] DidWebvhResolverOptions\\.${name} must be a whole number greater than 0 \\(got `),
      );
    }
  });
});

describe('evidence signed at many times, against one log', { timeout: 30_000 }, () => {
  let log: WebvhLog;
  let witnessedLog: WebvhLog;
  beforeAll(async () => {
    log = await longLog('batch.example.com', 6);
    witnessedLog = await longLog('witnessed-batch.example.com', 6, witnessKeys.slice(0, 1));
  });

  /** The instant `seconds` after the log's first entry. */
  const at = (seconds: number): Date => new Date(GENESIS + seconds * 1000);

  it('reads and verifies the log once, however many signing times it answers', async () => {
    const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(log.log) });
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    checked.count = 0;
    for (const seconds of [0.5, 1.5, 2.5, 3.5, 4.5, 5.5]) {
      expect((await resolver.resolve(log.did, { signedAt: at(seconds) }))?.id).toBe(log.did);
    }
    expect(await resolver.resolve(log.did)).not.toBeNull();
    expect(await resolver.resolve(log.did, { signedAt: at(-1) })).toBeNull();
    expect(resolver.lastFailure(log.did)?.detail).toMatch(/no entry of its log was in force when the evidence was signed/);
    expect(provider.requests).toHaveLength(1);
    expect(checked.count).toBe(6);
  });

  it('shares one verification between resolutions of the DID at different signing times that run at once', async () => {
    const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(log.log) });
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    checked.count = 0;
    const documents = await Promise.all([0.5, 1.5, 2.5, 3.5, 4.5, 5.5].map((seconds) => resolver.resolve(log.did, { signedAt: at(seconds) })));
    expect(documents.every((document) => document?.id === log.did)).toBe(true);
    expect(provider.requests).toHaveLength(1);
    expect(checked.count).toBe(6);
  });

  it('keeps a log it verified for a signing time before any of its entries', async () => {
    const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(log.log) });
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    checked.count = 0;
    expect(await resolver.resolve(log.did, { signedAt: at(-1) })).toBeNull();
    expect(resolver.lastFailure(log.did)?.detail).toMatch(/no entry of its log was in force when the evidence was signed/);
    expect(await resolver.resolve(log.did, { signedAt: at(2.5) })).not.toBeNull();
    expect(provider.requests).toHaveLength(1);
    expect(checked.count).toBe(6);
  });

  it('gives every resolution waiting on one verification its refusal of the log', async () => {
    const broken = { did: log.did, log: [log.log[0]!, { ...log.log[1]!, proof: log.log[2]!.proof }, ...log.log.slice(2)] };
    const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(broken.log) });
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    const documents = await Promise.all([0.5, 1.5, 2.5, 3.5].map((seconds) => resolver.resolve(log.did, { signedAt: at(seconds) })));
    expect(documents).toEqual([null, null, null, null]);
    expect(resolver.lastFailure(log.did)?.cause).toBe('invalid_document');
    expect(provider.requests).toHaveLength(1);
  });

  it('reads the log again, at a new signing time, once a later version of it has been seen', async () => {
    const versionsSeen = new WebvhVersionsSeen();
    const shorter = { did: log.did, log: log.log.slice(0, 5) };
    const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(shorter.log) });
    const resolver = new DidWebvhResolver(provider, { versionsSeen, ...UNHURRIED });
    expect(await resolver.resolve(log.did, { signedAt: at(0.5) })).not.toBeNull();
    await new DidWebvhResolver(serving({ [webvhLogUrl(log.did)]: webvhLogText(log.log) }), { versionsSeen, ...UNHURRIED }).resolve(log.did);
    expect(await resolver.resolve(log.did, { signedAt: at(1.5) })).toBeNull();
    expect(resolver.lastFailure(log.did)?.detail).toMatch(/ends at version 5, before version 6/);
    expect(provider.requests).toHaveLength(2);
  });

  it('answers a witnessed log at another signing time from the files it was given, reading and checking nothing again', async () => {
    const provider = serving({
      [webvhLogUrl(witnessedLog.did)]: webvhLogText(witnessedLog.log),
      [webvhWitnessUrl(witnessedLog.did)]: await approvals(witnessedLog, witnessKeys.slice(0, 1)),
    });
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    expect(await resolver.resolve(witnessedLog.did)).not.toBeNull();
    checked.count = 0;
    expect((await resolver.resolve(witnessedLog.did, { signedAt: at(2.5) }))?.id).toBe(witnessedLog.did);
    expect(provider.requests).toEqual([webvhLogUrl(witnessedLog.did), webvhWitnessUrl(witnessedLog.did)]);
    expect(checked.count).toBe(0);
  });

  it('verifies the log again, at a new signing time, once cacheTtl has passed since it was verified', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(log.log) });
      const resolver = new DidWebvhResolver(provider, { cacheTtl: 1_000, versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
      expect(await resolver.resolve(log.did, { signedAt: at(0.5) })).not.toBeNull();
      expect(await resolver.resolve(log.did, { signedAt: at(1.5) })).not.toBeNull();
      expect(provider.requests).toHaveLength(1);
      vi.setSystemTime(Date.now() + 1_000);
      expect(await resolver.resolve(log.did, { signedAt: at(2.5) })).not.toBeNull();
      expect(provider.requests).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it('verifies the log again once its cache entry is cleared, or when it caches nothing', async () => {
    const provider = serving({ [webvhLogUrl(log.did)]: webvhLogText(log.log) });
    const resolver = new DidWebvhResolver(provider, { versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    await resolver.resolve(log.did, { signedAt: at(0.5) });
    resolver.clearCacheEntry(log.did);
    await resolver.resolve(log.did, { signedAt: at(1.5) });
    expect(provider.requests).toHaveLength(2);
    const uncached = new DidWebvhResolver(provider, { cacheTtl: 0, versionsSeen: new WebvhVersionsSeen(), ...UNHURRIED });
    checked.count = 0;
    await uncached.resolve(log.did, { signedAt: at(0.5) });
    await uncached.resolve(log.did, { signedAt: at(1.5) });
    expect(provider.requests).toHaveLength(4);
    expect(checked.count).toBe(12);
  });
});

describe('what a did:webvh resolver remembers of a failure', () => {
  let plain: WebvhLog;
  beforeAll(async () => {
    plain = await longLog('transient.example.com', 2);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** A provider that answers `trouble` for the log while `failing.now`, and the log after. */
  function flaky(trouble: () => Promise<Response>) {
    const failing = { now: true, requests: 0 };
    const provider = {
      fetch: async (url: string) => {
        failing.requests += 1;
        if (url !== webvhLogUrl(plain.did)) return new Response('not found', { status: 404 });
        return failing.now ? trouble() : new Response(webvhLogText(plain.log), { status: 200 });
      },
    } as unknown as FetchProvider;
    return { provider, failing };
  }

  it('remembers no failed read: the next call reads the log again', async () => {
    const { provider, failing } = flaky(async () => new Response('busy', { status: 503 }));
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: new WebvhVersionsSeen() });
    expect(await resolver.resolve(plain.did)).toBeNull();
    expect(resolver.lastFailure(plain.did)?.cause).toBe('unavailable');
    failing.now = false;
    expect(await resolver.resolve(plain.did)).not.toBeNull();
  });

  it('remembers no missed deadline', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const { provider, failing } = flaky(() => new Promise((resolve) => setTimeout(() => resolve(new Response('late', { status: 200 })), 400)));
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: new WebvhVersionsSeen(), dependencyTimeoutMs: 100 });
    const resolution = resolver.resolve(plain.did);
    await vi.advanceTimersByTimeAsync(100);
    expect(await resolution).toBeNull();
    expect(resolver.lastFailure(plain.did)?.cause).toBe('deadline_exceeded');
    failing.now = false;
    expect(await resolver.resolve(plain.did)).not.toBeNull();
  });

  it('forgets a refusal of the log once WEBVH_REFUSAL_TTL_MS has passed, so a log put right is taken', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const tampered = structuredClone(plain.log);
    tampered[1]!.proof![0]!.proofValue = tampered[0]!.proof![0]!.proofValue;
    const files = { [webvhLogUrl(plain.did)]: webvhLogText(tampered) };
    const provider = serving(files);
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: new WebvhVersionsSeen() });
    expect(await resolver.resolve(plain.did)).toBeNull();
    files[webvhLogUrl(plain.did)] = webvhLogText(plain.log);
    vi.setSystemTime(Date.now() + WEBVH_REFUSAL_TTL_MS - 1);
    expect(await resolver.resolve(plain.did)).toBeNull();
    expect(provider.requests).toHaveLength(1);
    vi.setSystemTime(Date.now() + 1);
    expect(await resolver.resolve(plain.did)).not.toBeNull();
    expect(provider.requests).toHaveLength(2);
  });

  it('refuses, at its own deadline, a resolution waiting on another\'s verification of the log, which never reads the log itself', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const { provider, failing } = flaky(() => new Promise((resolve) => setTimeout(() => resolve(new Response('late', { status: 200 })), 400)));
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: new WebvhVersionsSeen(), dependencyTimeoutMs: 100 });
    const reading = resolver.resolve(plain.did, { signedAt: new Date(GENESIS + 500) });
    const waiting = resolver.resolve(plain.did, { signedAt: new Date(GENESIS + 1_500) });
    await vi.advanceTimersByTimeAsync(100);
    expect(await Promise.all([reading, waiting])).toEqual([null, null]);
    expect(resolver.lastFailure(plain.did)?.cause).toBe('deadline_exceeded');
    expect(failing.requests).toBe(1);
  });

  it('remembers no failed store', async () => {
    const { provider } = flaky(async () => new Response(webvhLogText(plain.log), { status: 200 }));
    const versionsSeen = new WebvhVersionsSeen();
    const blip = { now: true };
    const store = {
      admit: (did: string, log: Parameters<WebvhVersionsSeen['admit']>[1]) => {
        if (blip.now) throw new Error('the store is down');
        return versionsSeen.admit(did, log);
      },
      lastSeen: (did: string) => versionsSeen.lastSeen(did),
    };
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: store });
    expect(await resolver.resolve(plain.did)).toBeNull();
    expect(resolver.lastFailure(plain.did)?.cause).toBe('unavailable');
    blip.now = false;
    expect(await resolver.resolve(plain.did)).not.toBeNull();
  });
});

describe('a store of the operator\'s that never answers', () => {
  let plain: WebvhLog;
  beforeAll(async () => {
    plain = await longLog('hung-store.example.com', 2);
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  /** Whether `work` has settled, once the microtasks queued so far have run. */
  async function isSettled(work: Promise<unknown>): Promise<boolean> {
    let settled = false;
    void work.then(() => (settled = true), () => (settled = true));
    await vi.advanceTimersByTimeAsync(0);
    return settled;
  }

  /** A store over `versionsSeen` whose `admit` and `lastSeen` never answer while `hang` says so, recording the options of each call. */
  function hanging(versionsSeen = new WebvhVersionsSeen()) {
    const hang = { admit: false, lastSeen: false };
    const calls = { admit: [] as (WebvhAdmitOptions | undefined)[], lastSeen: [] as (WebvhStoreCallOptions | undefined)[] };
    let admitted!: () => void;
    const asked = new Promise<void>((resolve) => (admitted = resolve));
    const store = {
      admit: (did: string, log: CheckedWebvhLog, options?: WebvhAdmitOptions) => {
        calls.admit.push(options);
        if (!hang.admit) return versionsSeen.admit(did, log);
        admitted();
        return new Promise<undefined>(() => undefined);
      },
      lastSeen: (did: string, options?: WebvhStoreCallOptions) => {
        calls.lastSeen.push(options);
        return hang.lastSeen ? new Promise<undefined>(() => undefined) : versionsSeen.lastSeen(did);
      },
    };
    return { store, hang, calls, asked };
  }

  it('is refused as unavailable at the deadline when it is asked to keep a version, and told so through its signal', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const { store, hang, calls, asked } = hanging();
    hang.admit = true;
    const resolver = new DidWebvhResolver(serving({ [webvhLogUrl(plain.did)]: webvhLogText(plain.log) }), {
      cacheTtl: 0,
      versionsSeen: store,
      dependencyTimeoutMs: 300,
    });
    const resolution = resolver.resolve(plain.did);
    await asked;
    await vi.advanceTimersByTimeAsync(299);
    expect(await isSettled(resolution)).toBe(false);
    expect(calls.admit[0]?.signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await isSettled(resolution)).toBe(true);
    expect(await resolution).toBeNull();
    expect(resolver.lastFailure(plain.did)?.cause).toBe('unavailable');
    expect(calls.admit[0]?.signal?.aborted).toBe(true);
  });

  it('shares the deadline of the call between its answer for a cached document and the reads after it', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const versionsSeen = new WebvhVersionsSeen();
    const slow = { now: false };
    const later = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
    const store = {
      admit: (did: string, log: CheckedWebvhLog) => versionsSeen.admit(did, log),
      // Slow, and naming a version the cached document is not of, so the log is read again.
      lastSeen: async (did: string) => {
        if (!slow.now) return versionsSeen.lastSeen(did);
        await later(700);
        return { number: 2, versionId: 'another', deactivated: false };
      },
    };
    const provider = {
      fetch: async (url: string) => {
        if (slow.now) await later(700);
        return url === webvhLogUrl(plain.did) ? new Response(webvhLogText(plain.log), { status: 200 }) : new Response('not found', { status: 404 });
      },
    } as unknown as FetchProvider;
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: store, dependencyTimeoutMs: 1_000 });
    expect(await resolver.resolve(plain.did)).not.toBeNull();
    slow.now = true;
    const resolution = resolver.resolve(plain.did);
    await vi.advanceTimersByTimeAsync(999);
    expect(await isSettled(resolution)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await isSettled(resolution)).toBe(true);
    expect(await resolution).toBeNull();
    expect(resolver.lastFailure(plain.did)?.cause).toBe('deadline_exceeded');
  });

  it('is refused as unavailable at the deadline when it is asked whether a cached document is current', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const { store, hang } = hanging();
    const provider = serving({ [webvhLogUrl(plain.did)]: webvhLogText(plain.log) });
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: store, dependencyTimeoutMs: 300 });
    expect(await resolver.resolve(plain.did)).not.toBeNull();
    hang.lastSeen = true;
    const resolution = resolver.resolve(plain.did);
    await vi.advanceTimersByTimeAsync(299);
    expect(await isSettled(resolution)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(await isSettled(resolution)).toBe(true);
    expect(await resolution).toBeNull();
    expect(resolver.lastFailure(plain.did)?.cause).toBe('unavailable');
    hang.lastSeen = false;
    expect(await resolver.resolve(plain.did)).not.toBeNull();
  });

  it('is refused as unavailable at the deadline when it is asked whether a verified log is current, and the log is not read again', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const { store, hang } = hanging();
    const provider = serving({ [webvhLogUrl(plain.did)]: webvhLogText(plain.log) });
    const resolver = new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: store, dependencyTimeoutMs: 300 });
    expect(await resolver.resolve(plain.did, { signedAt: new Date(GENESIS + 500) })).not.toBeNull();
    hang.lastSeen = true;
    // No document is cached for this signing time, so the verified log is what the store is asked about.
    const resolution = resolver.resolve(plain.did, { signedAt: new Date(GENESIS + 1_500) });
    await vi.advanceTimersByTimeAsync(300);
    expect(await resolution).toBeNull();
    expect(resolver.lastFailure(plain.did)).toEqual({
      cause: 'unavailable',
      detail: 'The DID could not be resolved: the store of the versions of did:webvh logs this verifier has seen did not answer within the 300 ms of the resolution',
    });
    expect(provider.requests).toHaveLength(1);
  });

  it('is asked once whether a cached document is current, however many resolutions wait, and told through its signal when none does', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    const { store, hang, calls } = hanging();
    const provider = serving({ [webvhLogUrl(plain.did)]: webvhLogText(plain.log) });
    const resolvers = [1, 2, 3].map(() => new DidWebvhResolver(provider, { cacheTtl: 60_000, versionsSeen: store, dependencyTimeoutMs: 300 }));
    for (const resolver of resolvers) expect(await resolver.resolve(plain.did)).not.toBeNull();
    hang.lastSeen = true;
    calls.lastSeen.length = 0;
    const resolutions = resolvers.map((resolver) => resolver.resolve(plain.did));
    await vi.advanceTimersByTimeAsync(300);
    expect(await Promise.all(resolutions)).toEqual([null, null, null]);
    expect(calls.lastSeen).toHaveLength(1);
    expect(calls.lastSeen[0]?.signal?.aborted).toBe(true);
  });
});

describe('a log whose checks finish after the deadline', () => {
  let plain: WebvhLog;
  beforeAll(async () => {
    plain = await longLog('late-checks.example.com', 2);
  });
  afterEach(() => {
    checked.after = undefined;
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  /** Resolve `plain`'s DID with `store`, the deadline passing as its last signature is checked. */
  async function resolvedLate(store: ConstructorParameters<typeof DidWebvhResolver>[1]['versionsSeen']) {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
    checked.count = 0;
    checked.after = () => {
      if (checked.count === plain.log.length) vi.advanceTimersByTime(1_000);
    };
    const resolver = new DidWebvhResolver(serving({ [webvhLogUrl(plain.did)]: webvhLogText(plain.log) }), {
      cacheTtl: 0,
      versionsSeen: store,
      dependencyTimeoutMs: 500,
    });
    const document = await resolver.resolve(plain.did);
    await vi.advanceTimersByTimeAsync(0);
    return { document, failure: resolver.lastFailure(plain.did) };
  }

  it('is refused at the deadline, and its version is still kept, so an older log of the DID is refused after', async () => {
    const versionsSeen = new WebvhVersionsSeen();
    const { document, failure } = await resolvedLate(versionsSeen);
    expect(document).toBeNull();
    expect(failure?.cause).toBe('deadline_exceeded');
    expect(versionsSeen.lastSeen(plain.did)?.number).toBe(plain.log.length);
  });

  it('has a store that fails to keep it logged, and is refused at the deadline all the same', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const failing = { admit: () => Promise.reject(new Error('the database is down')), lastSeen: () => undefined };
    const { document, failure } = await resolvedLate(failing);
    expect(document).toBeNull();
    expect(failure?.cause).toBe('deadline_exceeded');
    expect(warn.mock.calls.map(([line]) => String(line))).toContainEqual(expect.stringMatching(/failed for did:webvh:.*database is down/));
  });
});
