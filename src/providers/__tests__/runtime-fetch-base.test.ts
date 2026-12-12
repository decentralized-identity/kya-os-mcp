/**
 * `BaseRuntimeFetchProvider` reads as `RuntimeFetchProvider` does, and resolves a did:webvh DID only
 * through a resolver `didResolvers` passes in for the method: without one, the DID resolves to
 * nothing and nothing is read. `RuntimeFetchProvider` extends it with a did:webvh resolver of its own.
 */

import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { BaseRuntimeFetchProvider, createDidWebvhResolver, RuntimeFetchProvider } from '../../index.js';
import { OVER_STUBBED_FETCH } from '../../__tests__/utils/runtime-network.js';
import { WebvhVersionsSeen } from '../../delegation/did-webvh-seen.js';
import { createWebvhLog, webvhKey, webvhLogText, webvhLogUrl, type WebvhLog } from '../../delegation/__tests__/helpers/webvh-logs.js';
import { ADDRESS_PINNING } from '../../utils/fetch-port.js';

/** A did:key DID, decoded where it is read: the Ed25519 example of the did:key method. */
const DID_KEY = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';

/** The body each URL answers, set by each test, and every URL read. */
const files: Record<string, string> = {};
const reads: string[] = [];

let log: WebvhLog;

beforeAll(async () => {
  log = await createWebvhLog({
    location: { host: 'base.example.com' },
    updateKey: webvhKey('base-update-1'),
    documentKey: webvhKey('base-document-1'),
    created: '2026-01-01T00:00:00Z',
  });
});

beforeEach(() => {
  for (const url of Object.keys(files)) delete files[url];
  reads.length = 0;
  vi.stubGlobal('fetch', async (url: string) => {
    reads.push(url);
    const body = files[url];
    return body === undefined ? new Response('not found', { status: 404 }) : new Response(body, { status: 200 });
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('BaseRuntimeFetchProvider and did:webvh', () => {
  it('resolves a did:webvh DID to nothing, and reads nothing, when no resolver is passed in', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);

    expect(await new BaseRuntimeFetchProvider(OVER_STUBBED_FETCH).resolveDID(log.did)).toBeNull();
    expect(reads).toEqual([]);
  });

  it('resolves a did:webvh DID through the resolver didResolvers passes in, createDidWebvhResolver as it is', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);
    const provider = new BaseRuntimeFetchProvider({ ...OVER_STUBBED_FETCH, didResolvers: { webvh: createDidWebvhResolver } });

    expect((await provider.resolveDID(log.did))?.id).toBe(log.did);
    expect(reads).toContain(webvhLogUrl(log.did));
  });

  it('holds a did:webvh DID to the policy given to the resolver passed in', async () => {
    files[webvhLogUrl(log.did)] = webvhLogText(log.log);
    const provider = new BaseRuntimeFetchProvider({
      ...OVER_STUBBED_FETCH,
      didResolvers: {
        webvh: (fetchProvider, context) =>
          createDidWebvhResolver(fetchProvider, { ...context, requireWitnesses: true, versionsSeen: new WebvhVersionsSeen() }),
      },
    });

    expect(await provider.resolveDID(log.did)).toBeNull();
  });

  it('refuses a didWebvh option, which holds a resolver of its own that it has not', () => {
    expect(() => new BaseRuntimeFetchProvider({ didWebvh: {} } as never)).toThrow(
      new TypeError(
        '[kya-os] BaseRuntimeFetchProviderOptions has no didWebvh: BaseRuntimeFetchProvider has no did:webvh resolver of its ' +
          'own to hold to it. Pass the policy to the resolver didResolvers names for did:webvh, or use RuntimeFetchProvider.',
      ),
    );
  });
});

describe('BaseRuntimeFetchProvider as RuntimeFetchProvider', () => {
  it.each([
    ['BaseRuntimeFetchProvider', BaseRuntimeFetchProvider],
    ['RuntimeFetchProvider', RuntimeFetchProvider],
  ])('%s resolves a did:key DID where it is, reading nothing', async (_name, Provider) => {
    expect((await new Provider().resolveDID(DID_KEY))?.id).toBe(DID_KEY);
    expect(reads).toEqual([]);
  });

  it.each([
    ['BaseRuntimeFetchProvider', BaseRuntimeFetchProvider],
    ['RuntimeFetchProvider', RuntimeFetchProvider],
  ])('%s refuses a did:web DID on a private host, reading nothing', async (_name, Provider) => {
    expect(await new Provider(OVER_STUBBED_FETCH).resolveDID('did:web:169.254.169.254')).toBeNull();
    expect(reads).toEqual([]);
  });

  it.each([
    ['BaseRuntimeFetchProvider', BaseRuntimeFetchProvider],
    ['RuntimeFetchProvider', RuntimeFetchProvider],
  ])('%s connects its reads to the addresses it checks, with the lookup it is given', async (_name, Provider) => {
    const { lookup } = OVER_STUBBED_FETCH;
    expect(await new Provider({ lookup })[ADDRESS_PINNING]('https://agents.example/.well-known/did.json')).toMatchObject({ lookup });
  });

  it('names its own options when it refuses one', () => {
    expect(() => new BaseRuntimeFetchProvider({ development: 'yes' as never })).toThrow(
      new TypeError('BaseRuntimeFetchProviderOptions.development must be true or false'),
    );
    expect(() => new RuntimeFetchProvider({ development: 'yes' as never })).toThrow(
      new TypeError('RuntimeFetchProviderOptions.development must be true or false'),
    );
  });

  it('is what RuntimeFetchProvider extends', () => {
    expect(new RuntimeFetchProvider()).toBeInstanceOf(BaseRuntimeFetchProvider);
  });
});
