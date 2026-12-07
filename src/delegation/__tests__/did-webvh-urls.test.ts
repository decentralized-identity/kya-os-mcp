/**
 * A did:webvh resolution reads two URLs and no other (SPEC-ENTITY-CARD.md §5.5): the DID's own log
 * and its own witness file, both derived from the DID string alone. A URL the method asks for that
 * is neither, on another host, another path, another scheme or with a query, is refused before any
 * read, so nothing a log says can send the verifier, or a pinned root's operator-named read,
 * anywhere else.
 */

import { describe, expect, it, vi } from 'vitest';
import { resolveWebvhLog } from '../did-webvh-log.js';
import { WebvhVersionsSeen } from '../did-webvh-seen.js';

/** The URLs the mocked method asks for, in turn, set by each test. */
const asked: { urls: string[] } = { urls: [] };

vi.mock('didwebvh-ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('didwebvh-ts')>();
  return {
    ...actual,
    resolveDID: async (_did: string, options: { fetch: (url: string) => Promise<Response> }) => {
      for (const url of asked.urls) await options.fetch(url);
      return { did: _did, doc: null, meta: {}, didResolutionMetadata: { error: 'notFound' } };
    },
  };
});

const DID = 'did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:issuer.example.com';
const PATHED = 'did:webvh:QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p:issuer.example.com:people:alice';
const options = () => ({ versionsSeen: new WebvhVersionsSeen(), timeoutMs: 5_000 });

/** What `read` was asked for, and the failure, when the method asks for `urls` resolving `did`. */
async function reading(did: string, urls: string[]) {
  asked.urls = urls;
  const read: string[] = [];
  const result = await resolveWebvhLog(did, async (url) => {
    read.push(url);
    throw new Error('not served');
  }, options());
  return { read, failure: result.ok ? undefined : result.failure };
}

describe('the URLs a did:webvh resolution reads', () => {
  it('reads the DID\'s own log and witness file', async () => {
    expect((await reading(DID, ['https://issuer.example.com/.well-known/did.jsonl'])).read).toEqual([
      'https://issuer.example.com/.well-known/did.jsonl',
    ]);
    expect((await reading(PATHED, ['https://issuer.example.com/people/alice/did-witness.json'])).read).toEqual([
      'https://issuer.example.com/people/alice/did-witness.json',
    ]);
  });

  it.each([
    ['another host', 'https://elsewhere.example.com/.well-known/did.jsonl'],
    ['another path', 'https://issuer.example.com/did.jsonl'],
    ['another file', 'https://issuer.example.com/.well-known/did.json'],
    ['http', 'http://issuer.example.com/.well-known/did.jsonl'],
    ['a query', 'https://issuer.example.com/.well-known/did.jsonl?v=1'],
    ['another DID\'s witness file', 'https://issuer.example.com/people/bob/did-witness.json'],
  ])('refuses %s before reading it', async (_name, url) => {
    const { read, failure } = await reading(DID, [url]);
    expect(read).toEqual([]);
    expect(failure).toMatchObject({ kind: 'refused', url });
    expect(failure?.reason).toMatch(/neither its own log nor its own witness file/);
  });
});
