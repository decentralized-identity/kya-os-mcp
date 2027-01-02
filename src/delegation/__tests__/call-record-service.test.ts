/**
 * Where a wallet takes call records (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"): the
 * service `#call-records` of its DID document, and which servers a wallet can check a record of.
 */
import { describe, expect, it } from 'vitest';
import { callRecordServerOnWeb, readCallRecordService } from '../index.js';
import type { DIDDocument } from '../vc-verifier.types.js';

const WALLET = 'did:web:wallet.example';
const ADDRESS = 'https://wallet.example/api/call-records';
const service = (changed: Record<string, unknown> = {}) => ({ id: '#call-records', type: 'KyaOsCallRecords', serviceEndpoint: { records: ADDRESS }, ...changed });
const documentOf = (...services: unknown[]): DIDDocument => ({ id: WALLET, service: services }) as unknown as DIDDocument;

describe('readCallRecordService', () => {
  it('reads the address of the one service, by a relative id or one under the wallet', () => {
    expect(readCallRecordService(documentOf(service()), WALLET)).toEqual({ records: ADDRESS });
    expect(readCallRecordService(documentOf(service({ id: `${WALLET}#call-records` })), WALLET)).toEqual({ records: ADDRESS });
  });

  it('rejects a document that identifies another wallet', () => {
    expect(readCallRecordService({ ...documentOf(service()), id: 'did:web:elsewhere.example' }, WALLET)).toBeUndefined();
  });

  it('reads it beside the service for grant requests, which it does not take for its own', () => {
    const requests = { id: '#grant-requests', type: 'KyaOsGrantRequests', serviceEndpoint: { requests: 'https://wallet.example/r', sheet: 'https://wallet.example/s' } };
    expect(readCallRecordService(documentOf(requests, service()), WALLET)).toEqual({ records: ADDRESS });
    expect(readCallRecordService(documentOf(requests), WALLET)).toBeUndefined();
  });

  it.each<[string, unknown[]]>([
    ['no service', []],
    ['two services of the id', [service(), service()]],
    ['another type', [service({ type: 'KyaOsGrantRequests' })]],
    ['an endpoint that is no object', [service({ serviceEndpoint: ADDRESS })]],
    ['an endpoint with no records address', [service({ serviceEndpoint: {} })]],
    ['an http address', [service({ serviceEndpoint: { records: 'http://wallet.example/api/call-records' } })]],
    ['an address with a query', [service({ serviceEndpoint: { records: `${ADDRESS}?a=1` } })]],
    ['an address with a fragment', [service({ serviceEndpoint: { records: `${ADDRESS}#x` } })]],
    ['an address with a user', [service({ serviceEndpoint: { records: 'https://u:p@wallet.example/api' } })]],
    ['an address not in its one spelling', [service({ serviceEndpoint: { records: 'HTTPS://Wallet.example/api' } })]],
    ['an address on a private host', [service({ serviceEndpoint: { records: 'https://10.0.0.5/api' } })]],
    ['an address on localhost', [service({ serviceEndpoint: { records: 'https://localhost/api' } })]],
  ])('reads none for %s', (_what, services) => {
    expect(readCallRecordService(documentOf(...services), WALLET)).toBeUndefined();
  });

  it('takes an address on a local host, over http too, only in development', () => {
    const local = documentOf(service({ serviceEndpoint: { records: 'http://localhost:3000/api/call-records' } }));
    expect(readCallRecordService(local, WALLET)).toBeUndefined();
    expect(readCallRecordService(local, WALLET, { development: true })).toEqual({ records: 'http://localhost:3000/api/call-records' });
  });
});

describe('callRecordServerOnWeb', () => {
  it.each(['did:web:shop.example', 'did:web:shop.example%3A8443', 'did:web:shop.example:path:x', 'did:webvh:QmScid:shop.example'])('takes %s', (did) => {
    expect(callRecordServerOnWeb(did)).toBe(true);
  });

  it.each([
    'did:web:localhost', 'did:web:localhost%3A4444', 'did:web:server.localhost', 'did:web:127.0.0.1', 'did:web:127.0.0.1%3A4444',
    'did:web:10.0.0.5', 'did:web:192.168.1.7', 'did:web:%5B%3A%3A1%5D', 'did:web:intranet', 'did:webvh:QmScid:localhost%3A4444',
    'did:key:z6Mk', 'not a did', '',
  ])('refuses %s', (did) => {
    expect(callRecordServerOnWeb(did)).toBe(false);
  });
});
