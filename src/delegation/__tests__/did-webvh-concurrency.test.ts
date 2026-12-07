/**
 * How many did:webvh logs the process checks at once (SPEC.md §4.4.2): at most
 * MAX_CONCURRENT_WEBVH_VERIFICATIONS, each from the read of its log to the end of its checks;
 * at most MAX_WAITING_WEBVH_VERIFICATIONS more wait for one to end, within their own deadlines, and
 * any beyond them is refused as unavailable before it checks a signature. Every signature check
 * here waits on a gate the test opens, so the checks under way can be held and counted.
 */

import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { FetchProvider } from '../../providers/base.js';
import { DidWebvhResolver } from '../did-webvh-resolver.js';
import { MAX_CONCURRENT_WEBVH_VERIFICATIONS, MAX_WAITING_WEBVH_VERIFICATIONS } from '../did-webvh-slots.js';
import { WebvhVersionsSeen } from '../did-webvh-seen.js';
import { createWebvhLog, webvhKey, webvhLogText, webvhLogUrl, webvhWitnessFile, webvhWitnessUrl, type WebvhLog } from './helpers/webvh-logs.js';

/** The signature checks begun, and what each waits on before it is made. */
const gate: { started: number; held: Promise<void> } = { started: 0, held: Promise.resolve() };

vi.mock('../../card/proof/canonical.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../card/proof/canonical.js')>();
  return {
    ...actual,
    ed25519VerifyRaw: async (...args: Parameters<typeof actual.ed25519VerifyRaw>) => {
      gate.started += 1;
      await gate.held;
      return actual.ed25519VerifyRaw(...args);
    },
  };
});

const updateKey = webvhKey('concurrency-update-1');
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

/** A resolver of `logs` that caches nothing, with a deadline of `dependencyTimeoutMs`. */
function resolverOf(provider: FetchProvider, dependencyTimeoutMs = 60_000): DidWebvhResolver {
  return new DidWebvhResolver(provider, { cacheTtl: 0, dependencyTimeoutMs, versionsSeen: new WebvhVersionsSeen() });
}

/** Let every resolution started run until it waits on the gate or on a slot. */
const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

let logs: WebvhLog[];
beforeAll(async () => {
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
});
