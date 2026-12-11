/**
 * X.509-SVID verification: a leaf's chain to a trust anchor of its own trust domain, every leaf
 * rule SPIFFE states, and the bundle source and clock failing in each way they can.
 */
import { createHash } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { JWK } from 'jose';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { TEST_OID, createTestX509Authority, testX509Bundles, type TestX509Authority } from '../testing-x509.js';
import { MAX_X509_CHAIN_LENGTH } from '../x509-peer.js';
import type { X509SvidVerifyOptions } from '../x509-svid.js';
import { verifyChain } from './helpers/x509.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-17T09:00:00Z');
const now = (): number => T0;
const DAY = 86_400_000;

const authorityOf = (trustDomain = 'prod.example', options: Parameters<typeof createTestX509Authority>[1] = {}): Promise<TestX509Authority> =>
  createTestX509Authority(trustDomain, { now, ...options });
const optionsFor = (...authorities: TestX509Authority[]): X509SvidVerifyOptions => ({ bundles: testX509Bundles(...authorities), now });

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('an X.509-SVID that verifies', () => {
  it('names its workload, when it expires, its digest and its thumbprint', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const leaf = chain[0] ?? new Uint8Array(0);
    expect(await verifyChain(chain, optionsFor(authority))).toEqual({
      ok: true,
      svid: {
        spiffeId: { id: 'spiffe://prod.example/ns/agents/sa/planner', trustDomain: 'prod.example', path: '/ns/agents/sa/planner' },
        expiresAt: (T0 + 3_600_000) / 1000,
        digest: `sha256:${createHash('sha256').update(leaf).digest('hex')}`,
        thumbprint: createHash('sha256').update(leaf).digest('base64url'),
      },
    });
  });

  it('takes a chain through an intermediate, in any order, the root in it or not', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w', viaIntermediate: true });
    const [leaf = new Uint8Array(0), intermediate = new Uint8Array(0)] = chain;
    expect(chain).toHaveLength(2);
    for (const presented of [chain, [leaf, intermediate, authority.root], [leaf, authority.root, intermediate]]) {
      expect((await verifyChain(presented, optionsFor(authority))).ok).toBe(true);
    }
    expect(await verifyChain([leaf], optionsFor(authority))).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('its chain names no authority of its bundle as an issuer');
  });

  it('expires when the first certificate on its path does', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w', viaIntermediate: true, leaf: { notAfter: T0 + 60 * DAY } });
    const result = await verifyChain(chain, optionsFor(authority));
    expect(result.ok && result.svid.expiresAt).toBe((T0 + 30 * DAY) / 1000);
  });

  it('takes a leaf of either root through a rotation, where both are in the bundle under one name', async () => {
    const [old, current] = [await authorityOf(), await authorityOf()];
    const options = optionsFor(old, current);
    for (const authority of [old, current]) {
      expect((await verifyChain((await authority.issueX509Svid({ path: '/w' })).chain, options)).ok).toBe(true);
      expect((await verifyChain((await authority.issueX509Svid({ path: '/w', viaIntermediate: true })).chain, options)).ok).toBe(true);
    }
    const dropped = await verifyChain((await old.issueX509Svid({ path: '/w' })).chain, optionsFor(current));
    expect(dropped).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no issuer its chain names verifies a signature of it');
  });

  it.each(['P-384', 'P-521', 'RSA', 'Ed25519'] as const)('takes a root whose key is %s', async (keyAlgorithm) => {
    const authority = await authorityOf('prod.example', { keyAlgorithm });
    expect((await verifyChain((await authority.issueX509Svid({ path: '/w', viaIntermediate: true })).chain, optionsFor(authority))).ok).toBe(true);
  });

  it('copies the chain before it awaits anything', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    const pending = verifyChain(chain, optionsFor(authority));
    chain[0]?.fill(0);
    expect((await pending).ok).toBe(true);
  });
});

describe('a chain that is not one', () => {
  const malformed = { ok: false, reason: 'malformed', ...coded('workload_malformed') };

  it.each<[string, (leaf: Uint8Array) => unknown]>([
    ['nothing', () => undefined],
    ['a certificate not in a list', (leaf) => leaf],
    ['an empty list', () => []],
    [`more than ${MAX_X509_CHAIN_LENGTH} certificates`, (leaf) => new Array<Uint8Array>(MAX_X509_CHAIN_LENGTH + 1).fill(leaf)],
    ['a list with a hole', (leaf) => [leaf, , leaf]], // eslint-disable-line no-sparse-arrays
    ['a certificate as text', (leaf) => [Buffer.from(leaf).toString('base64')]],
    ['an empty certificate', () => [new Uint8Array(0)]],
    ['a certificate over 16 KiB', (leaf) => [Uint8Array.from([...leaf, ...new Uint8Array(16_384)])]],
    ['a certificate cut short', (leaf) => [leaf.subarray(0, leaf.length - 1)]],
    ['bytes after the certificate', (leaf) => [Uint8Array.from([...leaf, 0])]],
    ['a length in more octets than it needs', (leaf) => [Uint8Array.from([0x30, 0x83, 0x00, ...leaf.subarray(2)])]],
    ['an indefinite length', (leaf) => [Uint8Array.from([0x30, 0x80, ...leaf.subarray(4), 0x00, 0x00])]],
    ['an intermediate that does not parse', (leaf) => [leaf, Uint8Array.of(0x30, 0x00)]],
    ['a list that throws when it is read', (leaf) => new Proxy([leaf], { get: () => { throw new Error('read'); } })],
  ])('refuses %s as malformed', async (_name, chainOf) => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    expect(await verifyChain(chainOf(chain[0] ?? new Uint8Array(0)), optionsFor(authority))).toEqual(malformed);
  });
});

describe('a leaf SPIFFE does not let a client present', () => {
  it.each<[string, readonly string[]]>([
    ['no URI SAN', []],
    ['two URI SANs', ['spiffe://prod.example/a', 'spiffe://prod.example/b']],
    ['the trust domain alone', ['spiffe://prod.example']],
    ['a URI that is not a SPIFFE ID', ['https://prod.example/w']],
    ['a trust domain in capitals', ['spiffe://PROD.example/w']],
  ])('refuses %s as subject', async (_name, uris) => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w', leaf: { uris, dnsNames: ['w.internal'] } });
    expect(await verifyChain(chain, optionsFor(authority))).toEqual({ ok: false, reason: 'subject', ...coded('workload_malformed') });
  });

  it('takes a leaf with DNS SANs beside its one URI', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w', leaf: { dnsNames: ['w.internal', 'w.prod.example'] } });
    expect((await verifyChain(chain, optionsFor(authority))).ok).toBe(true);
  });

  it.each<[string, Parameters<TestX509Authority['issueX509Svid']>[0]['leaf']]>([
    ['a CA', { ca: true }],
    ['no key usage', { keyUsage: null }],
    ['a key usage without digitalSignature', { keyUsage: ['keyEncipherment', 'keyAgreement'] }],
    ['a key usage with keyCertSign', { keyUsage: ['digitalSignature', 'keyCertSign'] }],
    ['a key usage with cRLSign', { keyUsage: ['digitalSignature', 'cRLSign'] }],
    ['extended key usages without client authentication', { extKeyUsage: [TEST_OID.serverAuth] }],
  ])('refuses %s as leaf', async (_name, leaf) => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w', leaf });
    expect(await verifyChain(chain, optionsFor(authority))).toEqual({ ok: false, reason: 'leaf', ...coded('workload_malformed') });
  });

  it.each<[string, Parameters<TestX509Authority['issueX509Svid']>[0]['leaf']]>([
    ['client authentication alone', { extKeyUsage: [TEST_OID.clientAuth] }],
    ['any extended key usage', { extKeyUsage: [TEST_OID.anyExtendedKeyUsage] }],
    ['no extended key usage', { extKeyUsage: null }],
    ['digitalSignature alone', { keyUsage: ['digitalSignature'] }],
  ])('takes a leaf with %s', async (_name, leaf) => {
    const authority = await authorityOf();
    expect((await verifyChain((await authority.issueX509Svid({ path: '/w', leaf })).chain, optionsFor(authority))).ok).toBe(true);
  });
});

describe('the trust domain of the leaf', () => {
  it('alone selects the bundle, asked for with no key ID, for its X.509 authorities', async () => {
    const authority = await authorityOf();
    const bundles = vi.fn(testX509Bundles(authority));
    await verifyChain((await authority.issueX509Svid({ path: '/w' })).chain, { bundles, now });
    expect(bundles.mock.calls).toEqual([['prod.example', undefined, 'x509-svid']]);
  });

  it("refuses another trust domain's CA, however valid, as no path", async () => {
    const [prod, partner] = [await authorityOf('prod.example'), await authorityOf('partner.example')];
    const fromPartner = (await partner.issueX509Svid({ path: '/w' })).chain;
    // The partner's leaf, checked against a bundle that answers for its trust domain with prod's CA.
    expect(await verifyChain(fromPartner, { bundles: () => [prod.bundleEntry()], now })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('its chain names no authority of its bundle as an issuer');
    // A leaf naming partner.example, signed by prod's CA, is checked against partner's bundle.
    const naming = (await prod.issueX509Svid({ path: '/w', leaf: { uris: ['spiffe://partner.example/w'] } })).chain;
    expect(await verifyChain(naming, optionsFor(prod, partner))).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('its chain names no authority of its bundle as an issuer');
    expect(await verifyChain([...naming, prod.root], optionsFor(prod, partner))).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signing certificate its chain names may not issue for it');
  });

  it('is refused alike when the source does not know it and when its bundle holds no X.509 authority, and the log alone says which', async () => {
    // On the test's timers, so that each bundle is asked of a minute after the one before, when the log tells its cause afresh.
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    const leaf = chain[0] ?? new Uint8Array(0);
    const noAuthority = { ok: false, reason: 'trust-domain', ...coded('key_not_authorized') };
    expect(await verifyChain(chain, { bundles: () => undefined, now })).toEqual(noAuthority);
    expect(await verifyChain(chain, { bundles: () => null, now })).toEqual(noAuthority);
    // The second, of the same cause within the minute, is held back to be counted.
    expect(warn.mock.calls).toEqual([['[x509-svid] refused a credential of prod.example (x509-svid): the bundle source knows no such trust domain']]);
    vi.advanceTimersByTime(2 * 60_000);
    warn.mockClear();
    const entry = authority.bundleEntry();
    const base64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');
    const none = 'its bundle holds no authority of this kind';
    const passedOver = 'each authority of this kind its bundle holds was passed over, for the cause logged when it was first read';
    for (const [bundle, cause] of [
      [[], none],
      [[{ ...entry, use: 'jwt-svid' }], none],
      [[{ ...entry, use: undefined }], none],
      [['an entry that is not a key', 7, null], none],
      [new Array(256).fill({ use: 'jwt-svid' }).concat([entry]), none],
      [[{ ...entry, x5c: undefined }], passedOver],
      [[{ ...entry, x5c: [] }], passedOver],
      [[{ ...entry, x5c: ['not base64!'] }], passedOver],
      [[{ ...entry, x5c: [Buffer.from(authority.root).toString('base64url')] }], passedOver],
      [[{ ...entry, x5c: [base64(leaf)] }], passedOver],
      [[{ ...entry, x5c: [base64(Uint8Array.of(0x30, 0x00))] }], passedOver],
    ] as unknown as [JWK[], string][]) {
      expect(await verifyChain(chain, { bundles: () => bundle, now })).toEqual(noAuthority);
      expect(warn).toHaveBeenLastCalledWith(`[x509-svid] refused a credential of prod.example (x509-svid): ${cause}`);
      vi.advanceTimersByTime(2 * 60_000);
    }
    expect((await verifyChain(chain, { bundles: () => [{ ...entry, x5c: [base64(authority.root), 'anything'] }], now })).ok).toBe(true);
  });

  it('is unavailable when the source fails, answers late, or answers with what is not a bundle', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    const unavailable = { ok: false, reason: 'unavailable', ...coded('bundle_unavailable') };
    expect(await verifyChain(chain, { bundles: () => { throw new Error('down'); }, now })).toEqual(unavailable);
    expect(await verifyChain(chain, { bundles: () => Promise.reject(new Error('down')), now })).toEqual(unavailable);
    expect(await verifyChain(chain, { bundles: () => ({ keys: [] }) as unknown as JWK[], now })).toEqual(unavailable);
    const throwing = Object.defineProperty({}, 'use', { get: () => { throw new Error('read'); }, enumerable: true });
    expect(await verifyChain(chain, { bundles: () => [throwing as JWK], now })).toEqual(unavailable);
    const late = await verifyChain(chain, { bundles: () => new Promise<JWK[]>(() => undefined), now, dependencyTimeoutMs: 10 });
    expect(late).toEqual({ ok: false, reason: 'unavailable', ...coded('deadline_exceeded') });
  });
});

describe('the path to a trust anchor', () => {
  it('is refused with a critical extension no verifier knows', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w', leaf: { unknownCriticalExtension: true } });
    expect(await verifyChain(chain, optionsFor(authority))).toEqual({ ok: false, reason: 'chain', ...coded('workload_chain_invalid') });
  });

  it("holds to the root's path length", async () => {
    const strict = await authorityOf('prod.example', { pathLen: 0 });
    expect((await verifyChain((await strict.issueX509Svid({ path: '/w' })).chain, optionsFor(strict))).ok).toBe(true);
    expect(await verifyChain((await strict.issueX509Svid({ path: '/w', viaIntermediate: true })).chain, optionsFor(strict))).toEqual({
      ok: false,
      reason: 'chain',
      ...coded('workload_chain_invalid'),
    });
    const one = await authorityOf('prod.example', { pathLen: 1 });
    expect((await verifyChain((await one.issueX509Svid({ path: '/w', viaIntermediate: true })).chain, optionsFor(one))).ok).toBe(true);
  });

  it.each<[string, { permittedUris?: string[]; excludedUris?: string[] }, boolean]>([
    ['permits the trust domain', { permittedUris: ['prod.example'] }, true],
    ['permits it in other capitals', { permittedUris: ['PROD.Example'] }, true],
    ['permits only hosts under the trust domain', { permittedUris: ['.prod.example'] }, false],
    ['permits another trust domain', { permittedUris: ['partner.example'] }, false],
    ['excludes the trust domain', { excludedUris: ['prod.example'] }, false],
    ['excludes another trust domain', { excludedUris: ['partner.example'] }, true],
    ['permits a domain the trust domain is under', { permittedUris: ['.example'] }, true],
  ])("holds to URI name constraints: a root that %s", async (_name, constraints, admitted) => {
    const authority = await authorityOf('prod.example', constraints);
    for (const viaIntermediate of [false, true]) {
      const result = await verifyChain((await authority.issueX509Svid({ path: '/w', viaIntermediate })).chain, optionsFor(authority));
      expect(result.ok ? true : result.reason).toBe(admitted ? true : 'chain');
    }
  });

  it('is refused for a forged signature, and for one made by a key it does not take', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    const forged = Uint8Array.from(chain[0] ?? []);
    forged[forged.length - 3] = (forged[forged.length - 3] ?? 0) ^ 0x01;
    expect(await verifyChain([forged], optionsFor(authority))).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no issuer its chain names verifies a signature of it');
  });
});

describe('the validity of every certificate on the path', () => {
  const at = (ms: number): X509SvidVerifyOptions['now'] => () => ms;

  it('is held to the clock tolerance at both edges of the leaf', async () => {
    const authority = await authorityOf();
    const expiring = (await authority.issueX509Svid({ path: '/w', leaf: { notBefore: T0 - DAY, notAfter: T0 } })).chain;
    const options = { bundles: testX509Bundles(authority), clockToleranceSec: 5 };
    expect((await verifyChain(expiring, { ...options, now: at(T0 + 5_000) })).ok).toBe(true);
    expect(await verifyChain(expiring, { ...options, now: at(T0 + 5_001) })).toEqual({ ok: false, reason: 'expired', ...coded('workload_expired') });
    const early = (await authority.issueX509Svid({ path: '/w', leaf: { notBefore: T0 + 60_000 } })).chain;
    expect((await verifyChain(early, { ...options, now: at(T0 + 55_000) })).ok).toBe(true);
    expect(await verifyChain(early, { ...options, now: at(T0 + 54_999) })).toEqual({
      ok: false,
      reason: 'not-yet-valid',
      ...coded('workload_not_yet_valid'),
    });
  });

  it("is held to the root's and the intermediate's validity too", async () => {
    const authority = await authorityOf();
    const bundles = testX509Bundles(authority);
    const lasting = (await authority.issueX509Svid({ path: '/w', leaf: { notBefore: T0 - DAY, notAfter: T0 + 400 * DAY } })).chain;
    expect(await verifyChain(lasting, { bundles, now: at(T0 + 366 * DAY) })).toEqual({ ok: false, reason: 'expired', ...coded('workload_expired') });
    expect(await verifyChain(lasting, { bundles, now: at(T0 - 3_600_000) })).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('workload_not_yet_valid') });
    const through = (await authority.issueX509Svid({ path: '/w', viaIntermediate: true, leaf: { notAfter: T0 + 60 * DAY } })).chain;
    expect(await verifyChain(through, { bundles, now: at(T0 + 31 * DAY) })).toEqual({ ok: false, reason: 'expired', ...coded('workload_expired') });
  });

  it('is refused as clock when the clock throws or gives no instant', async () => {
    const authority = await authorityOf();
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    const clock = { ok: false, reason: 'clock', ...coded('runtime_error') };
    expect(await verifyChain(chain, { bundles: testX509Bundles(authority), now: () => { throw new Error('clock'); } })).toEqual(clock);
    expect(await verifyChain(chain, { bundles: testX509Bundles(authority), now: () => Number.NaN })).toEqual(clock);
  });
});

describe('the options', () => {
  it('are checked before any chain is read', async () => {
    const bundles = testX509Bundles();
    await expect(verifyChain([], { bundles: 'nope' as unknown as X509SvidVerifyOptions['bundles'] })).rejects.toThrow(TypeError);
    await expect(verifyChain([], { bundles, now: 5 as unknown as () => number })).rejects.toThrow(TypeError);
    await expect(verifyChain([], { bundles, clockToleranceSec: 301 })).rejects.toThrow(RangeError);
    await expect(verifyChain([], { bundles, dependencyTimeoutMs: 0 })).rejects.toThrow('dependencyTimeoutMs must be a number of milliseconds');
    await expect(verifyChain([], { bundles, dependencyTimeoutMs: 2 ** 31 })).rejects.toThrow('dependencyTimeoutMs');
  });
});
