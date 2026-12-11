/**
 * How many did:webvh logs the process checks at once (SPEC.md §4.4.2): at most
 * MAX_CONCURRENT_WEBVH_VERIFICATIONS, each from the read of its log to the end of its checks;
 * at most MAX_WAITING_WEBVH_VERIFICATIONS more wait for one to end, within their own deadlines, and
 * any beyond them is refused as unavailable before it checks a signature. A root the operator pins
 * is checked in a slot kept back for pinned roots, at most MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS
 * at once, whatever the other DIDs hold. Every signature check here waits on a gate the test opens,
 * so the checks under way can be held and counted, but for the checks under a key the test lets
 * through.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { FetchProvider } from '../../providers/base.js';
import { DidWebvhResolver } from '../did-webvh-resolver.js';
import { MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS, MAX_CONCURRENT_WEBVH_VERIFICATIONS, MAX_WAITING_WEBVH_VERIFICATIONS } from '../did-webvh-slots.js';
import { WebvhVersionsSeen } from '../did-webvh-seen.js';
import { createWebvhLog, webvhKey, webvhLogText, webvhLogUrl, webvhWitnessFile, webvhWitnessUrl, type WebvhLog } from './helpers/webvh-logs.js';

/** The signature checks begun, what each waits on before it is made, and the keys whose checks are neither counted nor held. */
const gate: { started: number; held: Promise<void>; readonly passing: Set<string> } = { started: 0, held: Promise.resolve(), passing: new Set() };

vi.mock('../../card/proof/canonical.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../card/proof/canonical.js')>();
  return {
    ...actual,
    ed25519VerifyRaw: async (...args: Parameters<typeof actual.ed25519VerifyRaw>) => {
      if (!gate.passing.has(args[0].x)) {
        gate.started += 1;
        await gate.held;
      }
      return actual.ed25519VerifyRaw(...args);
    },
  };
});

const updateKey = webvhKey('concurrency-update-1');
/** The update key of a log whose checks the gate lets through. */
const passingKey = webvhKey('concurrency-passing-update-1');
const witnessKey = webvhKey('concurrency-witness-1');
const documentKey = webvhKey('concurrency-document-1');

/** Hold every signature check until the function given back is called. */
function hold(): () => void {
  let open!: () => void;
  gate.held = new Promise((resolve) => (open = resolve));
  return open;
}

/** A provider serving `logs`, each at its own URL, counting each request. */
function serving(logs: readonly WebvhLog[]): FetchProvider & { requests: string[] } {
  const files = new Map(logs.map((log) => [webvhLogUrl(log.did), webvhLogText(log.log)]));
  const requests: string[] = [];
  return {
    requests,
    fetch: async (url: string) => {
      requests.push(url);
      const body = files.get(url);
      return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
    },
  } as unknown as FetchProvider & { requests: string[] };
}

/** A resolver of `logs` that caches nothing, with a deadline of `dependencyTimeoutMs`, whose operator pins `trustedRootIssuers`. */
function resolverOf(provider: FetchProvider, dependencyTimeoutMs = 60_000, trustedRootIssuers: readonly string[] = []): DidWebvhResolver {
  return new DidWebvhResolver(provider, { cacheTtl: 0, dependencyTimeoutMs, versionsSeen: new WebvhVersionsSeen(), trustedRootIssuers });
}

/** Let every resolution started run until it waits on the gate or on a slot. */
const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

let logs: WebvhLog[];
/** A log whose checks the gate lets through. */
let passing: WebvhLog;
beforeAll(async () => {
  passing = await createWebvhLog({ location: { host: 'pinned-root.example.com' }, updateKey: passingKey, documentKey, created: '2026-01-01T00:00:00Z' });
  const count = MAX_CONCURRENT_WEBVH_VERIFICATIONS + MAX_WAITING_WEBVH_VERIFICATIONS + 2;
  logs = await Promise.all(
    Array.from({ length: count }, (_, index) =>
      createWebvhLog({ location: { host: `concurrent-${index}.example.com` }, updateKey, documentKey, created: '2026-01-01T00:00:00Z' }),
    ),
  );
}, 60_000);

afterEach(() => {
  gate.started = 0;
  gate.held = Promise.resolve();
  gate.passing.clear();
});

describe('how many did:webvh logs the process checks at once', { timeout: 30_000 }, () => {
  it('checks at most MAX_CONCURRENT_WEBVH_VERIFICATIONS logs at once, and lets the others wait their turn', async () => {
    const open = hold();
    const provider = serving(logs);
    const resolver = resolverOf(provider);
    const some = logs.slice(0, MAX_CONCURRENT_WEBVH_VERIFICATIONS + 3);
    const documents = Promise.all(some.map((log) => resolver.resolve(log.did)));
    await vi.waitFor(() => expect(provider.requests).toHaveLength(some.length));
    await settle();
    expect(gate.started).toBe(MAX_CONCURRENT_WEBVH_VERIFICATIONS);
    open();
    expect((await documents).map((document) => document?.id)).toEqual(some.map((log) => log.did));
    expect(gate.started).toBe(some.length);
  });

  it('refuses as unavailable a resolution beyond those waiting, before it checks a signature', async () => {
    const open = hold();
    const provider = serving(logs);
    const resolver = resolverOf(provider);
    const admitted = logs.slice(0, MAX_CONCURRENT_WEBVH_VERIFICATIONS + MAX_WAITING_WEBVH_VERIFICATIONS);
    const documents = Promise.all(admitted.map((log) => resolver.resolve(log.did)));
    await vi.waitFor(() => expect(provider.requests).toHaveLength(admitted.length));
    await settle();
    const beyond = logs[admitted.length]!;
    expect(await resolver.resolve(beyond.did)).toBeNull();
    expect(resolver.lastFailure(beyond.did)).toMatchObject({ cause: 'unavailable' });
    expect(resolver.lastFailure(beyond.did)?.detail).toMatch(/checking as many did:webvh logs as it checks at once/);
    expect(gate.started).toBe(MAX_CONCURRENT_WEBVH_VERIFICATIONS);
    open();
    expect((await documents).every((document) => document !== null)).toBe(true);
    // Unavailable is not remembered: once the flood has passed, the same DID resolves.
    expect(await resolver.resolve(beyond.did)).not.toBeNull();
  });

  it('refuses as unavailable a resolution whose deadline passes while it waits, before it checks a signature', async () => {
    const open = hold();
    const provider = serving(logs);
    const busy = Promise.all(logs.slice(0, MAX_CONCURRENT_WEBVH_VERIFICATIONS).map((log) => resolverOf(provider).resolve(log.did)));
    await vi.waitFor(() => expect(gate.started).toBe(MAX_CONCURRENT_WEBVH_VERIFICATIONS));
    const waiting = logs[MAX_CONCURRENT_WEBVH_VERIFICATIONS]!;
    const hurried = resolverOf(provider, 200);
    expect(await hurried.resolve(waiting.did)).toBeNull();
    expect(hurried.lastFailure(waiting.did)).toMatchObject({ cause: 'unavailable' });
    expect(hurried.lastFailure(waiting.did)?.detail).toMatch(/no check of a did:webvh log ended within 200 ms/);
    expect(gate.started).toBe(MAX_CONCURRENT_WEBVH_VERIFICATIONS);
    open();
    expect((await busy).every((document) => document !== null)).toBe(true);
  });

  it('holds no slot while it reads a witness file', async () => {
    const witnessed = await Promise.all(
      Array.from({ length: MAX_CONCURRENT_WEBVH_VERIFICATIONS }, (_, index) =>
        createWebvhLog({
          location: { host: `witnessed-${index}.example.com` },
          updateKey,
          documentKey,
          created: '2026-01-01T00:00:00Z',
          witnesses: { keys: [witnessKey], threshold: 1 },
        }),
      ),
    );
    let answer!: () => void;
    const answered = new Promise<void>((resolve) => (answer = resolve));
    const witnessFiles = new Map(await Promise.all(witnessed.map(async (log) => [webvhWitnessUrl(log.did), JSON.stringify(await webvhWitnessFile(log.log, [witnessKey]))] as const)));
    const plain = serving([...witnessed, logs[0]!]);
    const slow = {
      requests: plain.requests,
      fetch: async (url: string, init?: RequestInit) => {
        const file = witnessFiles.get(url);
        if (file === undefined) return plain.fetch(url, init);
        plain.requests.push(url);
        await answered;
        return new Response(file, { status: 200 });
      },
    } as unknown as FetchProvider & { requests: string[] };
    const reading = Promise.all(witnessed.map((log) => resolverOf(slow).resolve(log.did)));
    await vi.waitFor(() => expect(slow.requests.filter((url) => witnessFiles.has(url))).toHaveLength(MAX_CONCURRENT_WEBVH_VERIFICATIONS));
    expect(await resolverOf(slow, 1_000).resolve(logs[0]!.did)).not.toBeNull();
    answer();
    expect((await reading).map((document) => document?.id)).toEqual(witnessed.map((log) => log.did));
  });

  it('frees the slot of a check that refuses its log or misses its deadline', async () => {
    const provider = serving(logs);
    const broken = logs.slice(0, MAX_CONCURRENT_WEBVH_VERIFICATIONS + 1).map((log) => ({
      did: log.did,
      log: [{ ...log.log[0]!, proof: [{ ...log.log[0]!.proof![0]!, proofValue: logs[logs.length - 1]!.log[0]!.proof![0]!.proofValue }] }],
    }));
    const refusing = serving(broken);
    for (const log of broken) {
      const resolver = resolverOf(refusing, 1_000);
      expect(await resolver.resolve(log.did)).toBeNull();
      expect(resolver.lastFailure(log.did)?.cause).toBe('invalid_document');
    }
    gate.started = 0;
    const open = hold();
    const late = Promise.all(logs.slice(0, MAX_CONCURRENT_WEBVH_VERIFICATIONS).map((log) => resolverOf(provider, 100).resolve(log.did)));
    await vi.waitFor(() => expect(gate.started).toBe(MAX_CONCURRENT_WEBVH_VERIFICATIONS));
    await new Promise((resolve) => setTimeout(resolve, 150));
    open();
    expect(await late).toEqual(Array.from({ length: MAX_CONCURRENT_WEBVH_VERIFICATIONS }, () => null));
    const after = logs.slice(MAX_CONCURRENT_WEBVH_VERIFICATIONS, 2 * MAX_CONCURRENT_WEBVH_VERIFICATIONS + 1);
    const documents = await Promise.all(after.map((log) => resolverOf(provider, 1_000).resolve(log.did)));
    expect(documents.map((document) => document?.id)).toEqual(after.map((log) => log.did));
  });

  it('checks a root the operator pins at once, while every other slot is taken and as many others wait as may', async () => {
    const open = hold();
    gate.passing.add(passingKey.publicJwk.x);
    const provider = serving([...logs, passing]);
    const resolver = resolverOf(provider);
    const admitted = logs.slice(0, MAX_CONCURRENT_WEBVH_VERIFICATIONS + MAX_WAITING_WEBVH_VERIFICATIONS);
    const documents = Promise.all(admitted.map((log) => resolver.resolve(log.did)));
    await vi.waitFor(() => expect(provider.requests).toHaveLength(admitted.length));
    await settle();
    // A verifier whose operator does not pin the DID checks it with the others, and refuses it with them.
    const unpinning = resolverOf(provider, 1_000);
    expect(await unpinning.resolve(passing.did)).toBeNull();
    expect(unpinning.lastFailure(passing.did)).toMatchObject({ cause: 'unavailable' });
    expect(unpinning.lastFailure(passing.did)?.detail).toMatch(/checking as many did:webvh logs as it checks at once/);
    // One whose operator pins it checks it in a slot kept back for pinned roots, with no other check ended.
    const pinning = resolverOf(provider, 1_000, [passing.did]);
    expect((await pinning.resolve(passing.did))?.id).toBe(passing.did);
    expect(gate.started).toBe(MAX_CONCURRENT_WEBVH_VERIFICATIONS);
    open();
    expect((await documents).map((document) => document?.id)).toEqual(admitted.map((log) => log.did));
  });

  it('checks at most MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS pinned roots at once, and holds one that waits to its deadline', async () => {
    const open = hold();
    const provider = serving(logs);
    const roots = logs.slice(0, MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS + 2);
    const pinned = roots.map((log) => log.did);
    const [hurried, patient, ...held] = roots;
    const busy = Promise.all(held.map((log) => resolverOf(provider, 60_000, pinned).resolve(log.did)));
    await vi.waitFor(() => expect(gate.started).toBe(MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS));
    const waiting = resolverOf(provider, 60_000, pinned).resolve(patient!.did);
    const late = resolverOf(provider, 200, pinned);
    expect(await late.resolve(hurried!.did)).toBeNull();
    expect(late.lastFailure(hurried!.did)).toMatchObject({ cause: 'unavailable' });
    expect(late.lastFailure(hurried!.did)?.detail).toMatch(/no check of a did:webvh log ended within 200 ms/);
    expect(gate.started).toBe(MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS);
    // The other lane is free all the while.
    gate.passing.add(passingKey.publicJwk.x);
    expect((await resolverOf(serving([passing]), 1_000).resolve(passing.did))?.id).toBe(passing.did);
    open();
    expect((await busy).map((document) => document?.id)).toEqual(held.map((log) => log.did));
    expect((await waiting)?.id).toBe(patient!.did);
  });
});
