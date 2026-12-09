/**
 * A WIT and its WPT read from the header fields of the request they arrived with, from a Fetch
 * `Headers` and from Node's distinct header record, and from nothing that may have dropped a field
 * that arrived twice.
 */
import { createServer, type IncomingMessage } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { describe, expect, it } from 'vitest';
import { coded } from '../../../utils/refusal.js';
import { readWorkloadProof, type HeaderFields, type ReadWorkloadProof } from '../headers.js';

const WIT = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln';
const WPT = 'eyJ0eXAiOiJ3cHQrand0In0.eyJqdGkiOiJ4In0.c2ln';
const TXN = 'eyJ0eXAiOiJ0eG4rand0In0.e30.c2ln';
const malformed = { ok: false, reason: 'proof-malformed', ...coded('delegation_malformed') };
/** What a request is refused with when its header fields are single values, which say nothing of a field that arrived twice. */
const singleValued = {
  ...malformed,
  detail:
    'a header field was given as one value, and not as the list of every value that arrived: pass a Fetch Headers or ' +
    'IncomingMessage.headersDistinct, never IncomingMessage.headers, which keeps the first of two Authorization fields',
};

const request = (headers: HeaderFields) => ({ method: 'POST', path: '/mcp', headers });

describe('a WIT and its proof, read from a request', () => {
  it('reads the WIT, the WPT and the transaction token from Fetch headers', () => {
    const read = readWorkloadProof(request(new Headers({ 'Workload-Identity-Token': WIT, Authorization: `WPT ${WPT}`, 'Txn-Token': TXN })));
    expect(read).toEqual({ ok: true, presented: { wit: WIT, proof: WPT, request: { method: 'POST', path: '/mcp', transactionToken: TXN } } });
  });

  it('reads them from a record of distinct values, by names in any case, and the scheme in any case', () => {
    const read = readWorkloadProof(request({ 'workload-identity-token': [WIT], AUTHORIZATION: [`wpt  ${WPT}`], 'x-user-token': [' u-1 '] }), {
      otherTokens: ['X-User-Token'],
    });
    expect(read).toEqual({ ok: true, presented: { wit: WIT, proof: WPT, request: { method: 'POST', path: '/mcp', otherTokens: { 'x-user-token': ' u-1 ' } } } });
  });

  it('reads nothing from a request that carries no WIT', () => {
    expect(readWorkloadProof(request({ authorization: [`WPT ${WPT}`] }))).toBeUndefined();
    expect(readWorkloadProof(request({ authorization: [`WPT ${WPT}`], 'workload-identity-token': undefined }))).toBeUndefined();
    expect(readWorkloadProof(request(new Headers({ Authorization: 'Bearer abc' })))).toBeUndefined();
  });

  it.each<[string, Record<string, string[]>]>([
    ['no proof', { 'workload-identity-token': [WIT] }],
    ['a bearer token beside it', { 'workload-identity-token': [WIT], authorization: ['Bearer abc'] }],
    ['a proof that is no token68', { 'workload-identity-token': [WIT], authorization: ['WPT a b'] }],
    ['the WIT twice', { 'workload-identity-token': [WIT, WIT], authorization: [`WPT ${WPT}`] }],
    ['the proof twice', { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`, `WPT ${WPT}`] }],
    ['a proof beside another scheme', { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`, 'Bearer abc'] }],
    ['two transaction tokens', { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`], 'txn-token': [TXN, TXN] }],
    ['the WIT under two spellings', { 'workload-identity-token': [WIT], 'Workload-Identity-Token': [WIT], authorization: [`WPT ${WPT}`] }],
    ['a field with no value in its list', { 'workload-identity-token': [], authorization: [`WPT ${WPT}`] }],
  ])('refuses a request with a WIT and %s', (_name, headers) => {
    expect(readWorkloadProof(request(headers))).toEqual(malformed);
  });

  it.each<[string, Record<string, string | string[]>, string[]]>([
    ['its WIT', { 'workload-identity-token': WIT, authorization: [`WPT ${WPT}`] }, []],
    ['its proof', { 'workload-identity-token': [WIT], authorization: `WPT ${WPT}` }, []],
    ['its transaction token', { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`], 'txn-token': TXN }, []],
    ['another token it binds', { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`], 'x-user-token': 'u-1' }, ['x-user-token']],
    ['every field, as IncomingMessage.headers gives them', { 'workload-identity-token': WIT, authorization: `WPT ${WPT}`, host: 'gateway.prod.example' }, []],
  ])('refuses a request that gives %s as one value, and says what to pass', (_name, headers, otherTokens) => {
    // A record of single values is what Node's `IncomingMessage.headers` is: no list says a field arrived once.
    expect(readWorkloadProof(request(headers as unknown as HeaderFields), { otherTokens })).toEqual(singleValued);
  });

  it('reads past a field it does not read that is given as one value', () => {
    const headers = { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`], host: 'gateway.prod.example' } as unknown as HeaderFields;
    expect(readWorkloadProof(request(headers))?.ok).toBe(true);
  });

  it('reads no field it was not given, even from a record that holds one named undefined', () => {
    const read = readWorkloadProof(request({ 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`], undefined: [TXN] }));
    expect(read).toEqual({ ok: true, presented: { wit: WIT, proof: WPT, request: { method: 'POST', path: '/mcp' } } });
  });

  it('refuses a request whose proof Fetch joined with another', () => {
    const headers = new Headers();
    headers.append('Workload-Identity-Token', WIT);
    headers.append('Authorization', `WPT ${WPT}`);
    headers.append('Authorization', `WPT ${WPT}`);
    expect(readWorkloadProof({ method: 'POST', path: '/mcp', headers })).toEqual(malformed);
  });

  it('refuses, and does not throw, when the headers throw as they are read', () => {
    const headers = {
      get: () => {
        throw new Error('closed');
      },
    };
    expect(readWorkloadProof({ method: 'POST', path: '/mcp', headers })).toEqual(malformed);
  });
});

describe('a token field that arrived twice', () => {
  /** The same request from both sources: a Fetch `Headers` and a record of distinct values, `field` carrying each of `values`. */
  const fromBoth = (field: string, values: string[]): HeaderFields[] => {
    const base: Record<string, string[]> = { 'workload-identity-token': [WIT], authorization: [`WPT ${WPT}`] };
    const record = { ...base, [field]: [...(base[field] ?? []), ...values] };
    const fetch = new Headers();
    for (const [name, list] of Object.entries(record)) for (const value of list) fetch.append(name, value);
    return [fetch, record];
  };

  it.each<[string, string, string[], string[]]>([
    ['the WIT', 'workload-identity-token', [WIT], []],
    ['the transaction token', 'txn-token', [TXN, TXN], []],
    ['another token it binds', 'x-user-token', ['u-1', 'u-2'], ['X-User-Token']],
  ])('is refused, %s, from a Fetch Headers, which joins its values with a comma, as from a record', (_name, field, values, otherTokens) => {
    for (const headers of fromBoth(field, values)) expect(readWorkloadProof(request(headers), { otherTokens })).toEqual(malformed);
  });

  it.each<[string, string, string[]]>([
    ['the transaction token', 'txn-token', []],
    ['another token it binds', 'x-user-token', ['X-User-Token']],
  ])('is what a comma in %s says from either source, which HTTP reads as two values: it is refused', (_name, field, otherTokens) => {
    for (const headers of fromBoth(field, ['a, b'])) expect(readWorkloadProof(request(headers), { otherTokens })).toEqual(malformed);
    for (const headers of fromBoth(field, ['a,b'])) expect(readWorkloadProof(request(headers), { otherTokens })).toEqual(malformed);
  });

  it('is read when each arrived once, from either source', () => {
    for (const headers of fromBoth('txn-token', [TXN])) {
      expect(readWorkloadProof(request(headers))).toEqual({ ok: true, presented: { wit: WIT, proof: WPT, request: { method: 'POST', path: '/mcp', transactionToken: TXN } } });
    }
  });
});

describe('a request with two Authorization fields, as a Node server receives it', () => {
  /** What a Node server reads of the request `fields` are sent in, from each record of its header fields. */
  const received = (fields: string[]) =>
    new Promise<{ distinct: ReadWorkloadProof | undefined; single: ReadWorkloadProof | undefined; kept: unknown }>((resolve) => {
      const server = createServer((req: IncomingMessage, res) => {
        const about = { method: req.method ?? '', path: req.url ?? '' };
        const distinct = readWorkloadProof({ ...about, headers: req.headersDistinct });
        // @ts-expect-error A record of single values is no HeaderFields: Node keeps the first of two Authorization fields in it.
        const single = readWorkloadProof({ ...about, headers: req.headers });
        res.end();
        server.close();
        resolve({ distinct, single, kept: req.headers.authorization });
      });
      server.listen(0, '127.0.0.1', () => {
        const socket = connect((server.address() as AddressInfo).port, '127.0.0.1', () => {
          socket.write(['POST /mcp HTTP/1.1', 'Host: gateway.prod.example', ...fields, 'Content-Length: 0', 'Connection: close', '', ''].join('\r\n'));
        });
        socket.on('data', () => socket.end());
      });
    });

  it('is refused from headersDistinct, and from headers, where Node has dropped the second, for what it cannot say', async () => {
    const { distinct, single, kept } = await received([`Workload-Identity-Token: ${WIT}`, `Authorization: WPT ${WPT}`, 'Authorization: Bearer another-callers-token']);
    // Node keeps the first `Authorization` field in `headers`: read from it, the request would look like one with a single proof.
    expect(kept).toBe(`WPT ${WPT}`);
    expect(distinct).toEqual(malformed);
    expect(single).toEqual(singleValued);
  });

  it('is read from headersDistinct when each field arrived once', async () => {
    const { distinct, single } = await received([`Workload-Identity-Token: ${WIT}`, `Authorization: WPT ${WPT}`, `Txn-Token: ${TXN}`]);
    expect(distinct).toEqual({ ok: true, presented: { wit: WIT, proof: WPT, request: { method: 'POST', path: '/mcp', transactionToken: TXN } } });
    expect(single).toEqual(singleValued);
  });
});
