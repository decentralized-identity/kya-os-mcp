/**
 * The reader `withKyaOs` builds keeps the lists it fetched for `cacheTtlMs` and hands back the same list object each time, so the newest-time
 * rule recognises a list it already admitted and asks its store once for the list, not once for each status check that reads it.
 */
import { describe, expect, it } from 'vitest';
import type { FetchProvider } from '../../providers/base.js';
import { documentsOf, signedStatusList, webParty } from '../../__tests__/utils/adopter-issuers.js';
import type { WebvhVersionStore } from '../did-webvh-seen.js';
import { createStatusListReaders } from '../status-list-reader.js';

const iso = (ms: number): string => new Date(ms).toISOString();

describe('the status list reader, asked many times within the time it keeps a list', () => {
  it('asks its store of versions once for the list, and reads the same list from its cache each time', async () => {
    const issuer = await webParty('did:web:issuer.example');
    const url = 'https://issuer.example/status/reader-1';
    const now = Date.now();
    const list = await signedStatusList(issuer, url, [7], { validFrom: iso(now - 60_000), validUntil: iso(now + 300_000) });
    let fetched = 0;
    const fetchProvider = {
      async fetch() {
        fetched += 1;
        return new Response(JSON.stringify(list), { status: 200 });
      },
    } as unknown as FetchProvider;
    const asked: string[] = [];
    const versionsSeen: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined, admitStatusList: (key) => (asked.push(key), undefined) };
    const readers = createStatusListReaders({ fetchProvider, didResolver: documentsOf(issuer), dependencyTimeoutMs: 5000, cacheTtlMs: 30_000, development: false, versionsSeen });
    const reader = readers();
    const entry = (index: number) => ({ id: `${url}#${index}`, type: 'BitstringStatusListEntry', statusPurpose: 'revocation', statusListIndex: String(index), statusListCredential: url }) as never;
    const context = { credentialIssuer: issuer.did };
    const answers: boolean[] = [];
    for (let i = 0; i < 100; i++) answers.push(await reader.checkStatus(entry(i % 2 === 0 ? 7 : 3), context));
    expect(answers.filter(Boolean)).toHaveLength(50);
    expect(fetched).toBe(1);
    expect(asked).toHaveLength(1);
  });
});
