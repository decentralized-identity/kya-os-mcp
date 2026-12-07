/**
 * `RuntimeFetchProvider.resolveDID` resolves a did:webvh DID from its verified log through its
 * built-in resolver, held to the policy its `didWebvh` option sets and to the last version of each
 * log the process has seen, unless the option names a store of its own.
 */

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchTransport, RuntimeFetchProvider } from '../../index.js';
import { PUBLIC_ADDRESS } from '../../__tests__/utils/runtime-network.js';
import { WebvhVersionsSeen } from '../../delegation/did-webvh-seen.js';
import { DidWebvhResolver } from '../../delegation/did-webvh-resolver.js';
import {
  createWebvhLog,
  updateWebvhLog,
  webvhKey,
  webvhLogText,
  webvhLogUrl,
  type WebvhLog,
} from '../../delegation/__tests__/helpers/webvh-logs.js';

const updateKey = webvhKey('provider-update-1');
const documentKey = webvhKey('provider-document-1');
const seams = { lookup: async () => [PUBLIC_ADDRESS], transport: fetchTransport };

/** The body each URL answers, set by each test. */
const files: Record<string, string> = {};

let log: WebvhLog;

beforeAll(async () => {
  const created = await createWebvhLog({ location: { host: 'provider.example.com' }, updateKey, documentKey, created: '2026-01-01T00:00:00Z' });
  log = await updateWebvhLog(created, { signer: updateKey, updated: '2026-02-01T00:00:00Z' });
});

beforeEach(() => {
  for (const url of Object.keys(files)) delete files[url];
  vi.stubGlobal('fetch', async (url: string) => {
    const body = files[url];
    return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('RuntimeFetchProvider and did:webvh', () => {
  it('resolves a did:webvh DID from its log, and refuses it where didWebvh requires witnesses', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);
    expect((await new RuntimeFetchProvider({ ...seams, didWebvh: { versionsSeen: new WebvhVersionsSeen() } }).resolveDID(log.did))?.id).toBe(log.did);
    expect(await new RuntimeFetchProvider({ ...seams, didWebvh: { requireWitnesses: true, versionsSeen: new WebvhVersionsSeen() } }).resolveDID(log.did)).toBeNull();
  });

  it('holds a log to the versions the process has seen, or to the store didWebvh names', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);
    expect(await new RuntimeFetchProvider(seams).resolveDID(log.did)).not.toBeNull();
    files[webvhLogUrl(log.did)] = webvhLogText(log.log.slice(0, 1));
    expect(await new RuntimeFetchProvider(seams).resolveDID(log.did)).toBeNull();
    expect((await new RuntimeFetchProvider({ ...seams, didWebvh: { versionsSeen: new WebvhVersionsSeen() } }).resolveDID(log.did))?.id).toBe(log.did);
  });

  it('takes the refusal of the resolver didResolvers configures for did:webvh as final', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);
    const configured = new DidWebvhResolver(
      { fetch: async (url: string) => new Response(files[url] ?? 'not found', { status: url in files ? 200 : 404 }) } as never,
      { requireWitnesses: true, versionsSeen: new WebvhVersionsSeen() },
    );
    const provider = new RuntimeFetchProvider({ ...seams, didResolvers: { webvh: configured }, didWebvh: { versionsSeen: new WebvhVersionsSeen() } });
    expect(await provider.resolveDID(log.did)).toBeNull();
  });

  it('holds a log to the bounds didWebvh sets', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);
    expect(await new RuntimeFetchProvider({ ...seams, didWebvh: { maxLogEntries: 1, versionsSeen: new WebvhVersionsSeen() } }).resolveDID(log.did)).toBeNull();
    expect(await new RuntimeFetchProvider({ ...seams, didWebvh: { maxSignatureChecks: 1, versionsSeen: new WebvhVersionsSeen() } }).resolveDID(log.did)).toBeNull();
    expect(await new RuntimeFetchProvider({ ...seams, didWebvh: { maxLogEntries: 2, maxSignatureChecks: 2, versionsSeen: new WebvhVersionsSeen() } }).resolveDID(log.did)).not.toBeNull();
  });

  it('refuses a didWebvh option it cannot read', () => {
    expect(() => new RuntimeFetchProvider({ didWebvh: 'strict' as never })).toThrow(/^\[kya-os\] RuntimeFetchProviderOptions\.didWebvh must be an object \(got /);
    expect(() => new RuntimeFetchProvider({ didWebvh: null as never })).toThrow(/RuntimeFetchProviderOptions\.didWebvh must be an object/);
    expect(() => new RuntimeFetchProvider({ didWebvh: { maxLogEntries: 0 } })).toThrow(/RuntimeFetchProviderOptions\.didWebvh\.maxLogEntries/);
    expect(() => new RuntimeFetchProvider({ didWebvh: { maxSignatureChecks: 2.5 } })).toThrow(/RuntimeFetchProviderOptions\.didWebvh\.maxSignatureChecks/);
    expect(() => new RuntimeFetchProvider({ didWebvh: { requireWitnesses: 'yes' as unknown as boolean } })).toThrow(/didWebvh\.requireWitnesses/);
    expect(() => new RuntimeFetchProvider({ didWebvh: { versionsSeen: {} as unknown as WebvhVersionsSeen } })).toThrow(/didWebvh\.versionsSeen/);
  });
});
