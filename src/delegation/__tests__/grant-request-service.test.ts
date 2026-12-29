/**
 * The wallet's `KyaOsGrantRequests` service (REFERENCE-IMPLEMENTATION.md, "A grant request a server
 * signs"): the addresses a wallet's DID document names, and the link a request rides in.
 */
import { describe, expect, it } from 'vitest';
import { grantRequestLink, readGrantRequestService } from '../grant-request-service.js';
import { documentOf } from '../../__tests__/utils/did-documents.js';
import { WALLET } from './helpers/grant-requests.js';

const ADDRESSES = { requests: 'https://wallet.example/agent-requests', sheet: 'https://wallet.example/approve/' };
const service = (changed: Record<string, unknown> = {}) => ({
  id: '#grant-requests', type: 'KyaOsGrantRequests', serviceEndpoint: ADDRESSES, ...changed,
});
const read = (services: unknown, options?: { development?: boolean }) =>
  readGrantRequestService(documentOf({ service: services }, WALLET), WALLET, options);

describe('readGrantRequestService', () => {
  it('reads the two addresses, under a relative id or the absolute one, among other services', () => {
    expect(read([service()])).toEqual(ADDRESSES);
    expect(read([{ id: '#other', type: 'Other', serviceEndpoint: 'https://other.example/' }, service({ id: `${WALLET}#grant-requests` })])).toEqual(ADDRESSES);
  });

  it('reads the kinds of credential a wallet shows, and names none where the wallet names none', () => {
    const naming = (attestations: unknown) => read([service({ serviceEndpoint: { ...ADDRESSES, attestations } })]);
    expect(naming(['KYCCredential'])).toEqual({ ...ADDRESSES, attestations: ['KYCCredential'] });
    expect(naming(['KYCCredential', 'OverEighteenCredential'])).toEqual({ ...ADDRESSES, attestations: ['KYCCredential', 'OverEighteenCredential'] });
    expect(read([service()])).not.toHaveProperty('attestations');
  });

  it.each<[string, unknown]>([['text', 'KYCCredential'], ['a list with a number', ['KYCCredential', 7]], ['nothing', null]])(
    'takes a wallet whose kinds are %s to show none, and still reads its addresses',
    (_what, attestations) => {
      expect(read([service({ serviceEndpoint: { ...ADDRESSES, attestations } })])).toEqual(ADDRESSES);
    },
  );

  describe('where a server reports a grant', () => {
    const REPORTS = 'https://wallet.example/grant-reports';
    const naming = (reports: unknown, addresses = ADDRESSES, options?: { development?: boolean }) =>
      read([service({ serviceEndpoint: { ...addresses, reports } })], options);

    it('is a third address of the same origin, and absent where the wallet names none', () => {
      expect(naming(REPORTS)).toEqual({ ...ADDRESSES, reports: REPORTS });
      expect(read([service()])).not.toHaveProperty('reports');
    });

    it.each<[string, unknown]>([
      ['of another host', 'https://reports.example/grant-reports'],
      ['of another port', 'https://wallet.example:8443/grant-reports'],
      ['over http', 'http://wallet.example/grant-reports'],
      ['on a private host', 'https://10.0.0.7/grant-reports'],
      ['with a user', 'https://a@wallet.example/grant-reports'],
      ['with a password', 'https://:b@wallet.example/grant-reports'],
      ['with a query', 'https://wallet.example/grant-reports?a=1'],
      ['with an empty query', 'https://wallet.example/grant-reports?'],
      ['with a fragment', 'https://wallet.example/grant-reports#a'],
      ['spelled another way', 'https://wallet.example/x/../grant-reports'],
      ['that is relative', '/grant-reports'],
      ['that is a script', 'javascript:alert(1)'],
      ['that is empty', ''],
      ['in a list', [REPORTS]],
      ['that is an object', { href: REPORTS }],
      ['that is null', null],
    ])('is none where the wallet names an address %s, and the other two still count', (_what, reports) => {
      expect(naming(reports)).toEqual(ADDRESSES);
    });

    it('may be on a local host in development, of the same origin as the other two', () => {
      const local = { requests: 'http://wallet.localhost:4430/a', sheet: 'http://wallet.localhost:4430/b' };
      expect(naming('http://wallet.localhost:4430/c', local, { development: true })).toEqual({ ...local, reports: 'http://wallet.localhost:4430/c' });
      expect(naming('https://wallet.localhost:4430/c', local, { development: true })).toEqual(local);
      expect(naming('http://wallet.localhost:4430/c', local)).toBeUndefined();
    });
  });

  it('passes over a member it does not know, so a wallet may add one', () => {
    expect(read([service({ serviceEndpoint: { ...ADDRESSES, help: 'https://wallet.example/help' } })])).toEqual(ADDRESSES);
  });

  it.each<[string, unknown]>([
    ['no services', undefined],
    ['a service that is no list', service()],
    ['no service of the id', [service({ id: '#grants' })]],
    ["one under another DID's id", [service({ id: 'did:web:other.example#grant-requests' })]],
    ['two of the id', [service(), service({ id: `${WALLET}#grant-requests` })]],
    ['another type', [service({ type: 'LinkedDomains' })]],
    ['one address alone', [service({ serviceEndpoint: 'https://wallet.example/agent-requests' })]],
    ['no address', [service({ serviceEndpoint: null })]],
    ['no sheet', [service({ serviceEndpoint: { requests: ADDRESSES.requests } })]],
    ['two origins', [service({ serviceEndpoint: { ...ADDRESSES, sheet: 'https://sheet.example/approve/' } })]],
    ['two ports', [service({ serviceEndpoint: { ...ADDRESSES, sheet: 'https://wallet.example:8443/approve/' } })]],
    ['http', [service({ serviceEndpoint: { requests: 'http://wallet.example/a', sheet: 'http://wallet.example/b' } })]],
    ['a user', [service({ serviceEndpoint: { ...ADDRESSES, requests: 'https://a@wallet.example/agent-requests' } })]],
    ['a password', [service({ serviceEndpoint: { ...ADDRESSES, requests: 'https://:b@wallet.example/agent-requests' } })]],
    ['a query', [service({ serviceEndpoint: { ...ADDRESSES, sheet: 'https://wallet.example/approve/?a=1' } })]],
    ['an empty query', [service({ serviceEndpoint: { ...ADDRESSES, sheet: 'https://wallet.example/approve/?' } })]],
    ['a fragment', [service({ serviceEndpoint: { ...ADDRESSES, sheet: 'https://wallet.example/approve/#a' } })]],
    ['an address in a list', [service({ serviceEndpoint: { ...ADDRESSES, requests: [ADDRESSES.requests] } })]],
    ['an address spelled another way', [service({ serviceEndpoint: { ...ADDRESSES, requests: 'https://Wallet.example/agent-requests' } })]],
    ['a script', [service({ serviceEndpoint: { requests: 'javascript:alert(1)', sheet: 'javascript:alert(1)' } })]],
    ['a private host', [service({ serviceEndpoint: { requests: 'https://10.0.0.7/a', sheet: 'https://10.0.0.7/b' } })]],
  ])('reads none from %s', (_what, services) => {
    expect(read(services)).toBeUndefined();
  });

  it('reads http of a local host in development, and of no other', () => {
    const at = (origin: string) => ({ requests: `${origin}/a`, sheet: `${origin}/b` });
    const local = [service({ serviceEndpoint: at('http://wallet.localhost:4430') })];
    expect(read(local)).toBeUndefined();
    expect(read(local, { development: true })).toEqual(at('http://wallet.localhost:4430'));
    expect(read([service({ serviceEndpoint: at('http://wallet.example') })], { development: true })).toBeUndefined();
    expect(read([service({ serviceEndpoint: at('ftp://wallet.localhost') })], { development: true })).toBeUndefined();
  });
});

describe('grantRequestLink', () => {
  it('puts the request in the fragment, which no server is sent', () => {
    expect(grantRequestLink('https://wallet.example/approve/', 'a.b.c')).toBe('https://wallet.example/approve/#request=a.b.c');
    expect(grantRequestLink('https://shop.example/consent?tool=save', 'a.b.c')).toBe('https://shop.example/consent?tool=save#request=a.b.c');
  });

  it('leaves an address that has a fragment of its own as it is', () => {
    expect(grantRequestLink('https://shop.example/#/consent', 'a.b.c')).toBe('https://shop.example/#/consent');
  });
});
