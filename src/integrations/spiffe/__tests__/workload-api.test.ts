/**
 * The Workload API as a trust bundle source: each kind of authority from the RPC that serves it,
 * a trust domain the latest message leaves out unknown, and a client that fails a source that
 * failed. Against the in-process stand-in a SPIRE agent's Workload API is.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { verifyJwtSvid } from '../jwt-svid.js';
import { createTestTrustDomain, createTestWorkloadApi } from '../testing.js';
import { MAX_BUNDLE_ENTRIES } from '../../../utils/trust-bundle.js';
import { certificatesIn, workloadApiBundles, type WorkloadApiClient } from '../workload-api.js';
import { verifyChain } from './helpers/x509.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const AUDIENCE = 'spiffe://prod.example/ns/mesh/sa/gateway';
const PLANNER = '/ns/agents/sa/planner';

const setup = async () => {
  const prod = await createTestTrustDomain('prod.example', { now: () => T0 });
  const partner = await createTestTrustDomain('partner.example', { now: () => T0 });
  const api = createTestWorkloadApi({ domain: prod, path: '/ns/mesh/sa/gateway' }, { federatesWith: [partner] });
  return { prod, partner, api, bundles: workloadApiBundles(api) };
};

describe('a trust bundle source over the Workload API', () => {
  it('verifies a JWT-SVID and an X.509-SVID of its own trust domain and of one it federates with', async () => {
    const { prod, partner, bundles } = await setup();
    for (const domain of [prod, partner]) {
      const svid = await domain.issueJwtSvid({ path: PLANNER, audience: AUDIENCE });
      expect((await verifyJwtSvid(svid, { bundles, audience: AUDIENCE, now: () => T0 })).ok).toBe(true);
      const { chain } = await domain.issueX509Svid({ path: PLANNER, viaIntermediate: true });
      expect((await verifyChain(chain, { bundles, now: () => T0 })).ok).toBe(true);
    }
  });

  it('asks each RPC only for the kind of authority a verifier reads, and answers every kind when asked for none', async () => {
    const { api } = await setup();
    const fetchJwtBundles = vi.spyOn(api, 'fetchJwtBundles');
    const fetchX509Bundles = vi.spyOn(api, 'fetchX509Bundles');
    const bundles = workloadApiBundles(api);
    const jwt = (await bundles('prod.example', 'k', 'jwt-svid')) ?? [];
    expect(jwt.map((jwk) => jwk.use)).toEqual(['jwt-svid']);
    expect(fetchX509Bundles).not.toHaveBeenCalled();
    const x509 = (await bundles('prod.example', undefined, 'x509-svid')) ?? [];
    expect(x509).toEqual([{ use: 'x509-svid', x5c: [expect.any(String)] }]);
    expect(fetchJwtBundles).toHaveBeenCalledTimes(1);
    expect(((await bundles('prod.example')) ?? []).map((jwk) => jwk.use)).toEqual(['jwt-svid', 'wit-svid', 'x509-svid']);
  });

  it('knows nothing of a trust domain the latest message leaves out: a federation that ended is refused', async () => {
    const { partner, api, bundles } = await setup();
    const svid = await partner.issueJwtSvid({ path: PLANNER, audience: AUDIENCE });
    expect((await verifyJwtSvid(svid, { bundles, audience: AUDIENCE, now: () => T0 })).ok).toBe(true);
    api.redact('partner.example');
    expect(await verifyJwtSvid(svid, { bundles, audience: AUDIENCE, now: () => T0 })).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
    expect(await bundles('partner.example')).toBeUndefined();
  });

  it.each<[string, Partial<WorkloadApiClient>]>([
    ['rejects', { fetchJwtBundles: () => Promise.reject(new Error('connection refused: /run/spire/agent.sock')) }],
    ['answers no map', { fetchJwtBundles: async () => ({ bundles: 'none' as never }) }],
    ['answers a bundle that is no JSON', { fetchJwtBundles: async () => ({ bundles: { 'spiffe://prod.example': new TextEncoder().encode('{') } }) }],
    ['answers a bundle that is no JWK set', { fetchJwtBundles: async () => ({ bundles: { 'spiffe://prod.example': new TextEncoder().encode('[]') } }) }],
    ['answers a bundle that names a member twice', { fetchJwtBundles: async () => ({ bundles: { 'spiffe://prod.example': new TextEncoder().encode('{"keys":[],"keys":[]}') } }) }],
  ])('is a source that failed when the client %s, and says nothing of what it said', async (_name, broken) => {
    const { prod, api } = await setup();
    const bundles = workloadApiBundles({ ...api, ...broken });
    const svid = await prod.issueJwtSvid({ path: PLANNER, audience: AUDIENCE });
    const result = await verifyJwtSvid(svid, { bundles, audience: AUDIENCE, now: () => T0 });
    expect(result).toEqual({ ok: false, reason: 'unavailable', ...coded('bundle_unavailable') });
  });

  it('is not made over a client without the bundle RPCs', () => {
    expect(() => workloadApiBundles({} as WorkloadApiClient)).toThrow(TypeError);
    expect(() => workloadApiBundles({ fetchJwtBundles: async () => ({ bundles: {} }) } as unknown as WorkloadApiClient)).toThrow(/fetchX509Bundles/);
  });
});

describe('an endpoint without the WIT-SVID profile', () => {
  afterEach(() => vi.restoreAllMocks());

  const without = async (how: 'rejects its RPCs as Unimplemented' | 'has a client that leaves them out') => {
    const prod = await createTestTrustDomain('prod.example', { now: () => T0 });
    const api = createTestWorkloadApi({ domain: prod, path: PLANNER }, { witSvids: false });
    const { fetchWitSvid: _fetchWitSvid, fetchWitBundles: _fetchWitBundles, ...leftOut } = api;
    return { prod, api: how === 'rejects its RPCs as Unimplemented' ? api : (leftOut as WorkloadApiClient) };
  };

  it('answers both RPCs of the profile with gRPC’s Unimplemented, as the stand-in does with witSvids false', async () => {
    const { api } = await without('rejects its RPCs as Unimplemented');
    await expect(api.fetchWitBundles?.()).rejects.toMatchObject({ code: 12, message: expect.stringMatching(/^12 UNIMPLEMENTED: /) });
    await expect(api.fetchWitSvid?.({})).rejects.toMatchObject({ code: 12 });
  });

  it.each(['rejects its RPCs as Unimplemented', 'has a client that leaves them out'] as const)('serves no WIT authority, and every other kind, when it %s', async (how) => {
    const { api } = await without(how);
    const bundles = workloadApiBundles(api);
    expect(await bundles('prod.example', 'prod.example-wit-1', 'wit-svid')).toEqual([]);
    expect(((await bundles('prod.example')) ?? []).map((jwk) => jwk.use)).toEqual(['jwt-svid', 'x509-svid']);
    expect(((await bundles('prod.example', 'k', 'jwt-svid')) ?? []).map((jwk) => jwk.use)).toEqual(['jwt-svid']);
    expect(await bundles('elsewhere.example')).toBeUndefined();
  });

  it('is asked by the WIT-SVID profile once, and never again (Workload API §7), and the operator is told once', async () => {
    const { api } = await without('rejects its RPCs as Unimplemented');
    const fetchWitBundles = vi.spyOn(api, 'fetchWitBundles');
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const bundles = workloadApiBundles(api);
    for (let asked = 0; asked < 3; asked += 1) {
      expect(await bundles('prod.example', undefined, 'wit-svid')).toEqual([]);
      expect(((await bundles('prod.example')) ?? []).map((jwk) => jwk.use)).toEqual(['jwt-svid', 'x509-svid']);
    }
    expect(fetchWitBundles).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls.map(([line]) => line)).toEqual(['[workload-api] the endpoint answered Unimplemented for the WIT-SVID profile: it issues no WITs, and is not asked for them again']);
  });

  it('is not what a WIT RPC that fails otherwise says: asked for WIT authorities the source failed, and asked for every kind it leaves them out', async () => {
    const { prod } = await setup();
    const down = (): Promise<never> => Promise.reject(Object.assign(new Error('14 UNAVAILABLE: connection refused: /run/spire/agent.sock'), { code: 14 }));
    const api = { ...createTestWorkloadApi({ domain: prod, path: PLANNER }), fetchWitBundles: vi.fn(down) };
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const bundles = workloadApiBundles(api);
    await expect(bundles('prod.example', undefined, 'wit-svid')).rejects.toThrow(/UNAVAILABLE/);
    expect(warn).not.toHaveBeenCalled();
    expect(((await bundles('prod.example')) ?? []).map((jwk) => jwk.use)).toEqual(['jwt-svid', 'x509-svid']);
    expect(warn.mock.calls.map(([line]) => line)).toEqual(['[workload-api] the WIT bundles could not be read, and are left out of the bundle of prod.example']);
    expect(api.fetchWitBundles).toHaveBeenCalledTimes(2);
  });

  it('still fails for every kind when the JWT or the X.509 bundles cannot be read', async () => {
    const { api } = await setup();
    const bundles = workloadApiBundles({ ...api, fetchX509Bundles: () => Promise.reject(new Error('connection refused')) });
    await expect(bundles('prod.example')).rejects.toThrow('connection refused');
  });
});

describe('a JWT bundle', () => {
  /** A source whose JWT bundle RPC answers `bundle` for prod.example. */
  const answering = async (bundle: Uint8Array): Promise<ReturnType<typeof workloadApiBundles>> => {
    const { api } = await setup();
    return workloadApiBundles({ ...api, fetchJwtBundles: async () => ({ bundles: { 'spiffe://prod.example': bundle } }) });
  };
  const text = (json: string): Uint8Array => new TextEncoder().encode(json);

  it('is read as a JWK set in UTF-8, each key an authority of the kind asked for', async () => {
    const bundles = await answering(text('{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","kid":"k"}]}'));
    expect(await bundles('prod.example', undefined, 'jwt-svid')).toEqual([{ kty: 'OKP', crv: 'Ed25519', x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo', kid: 'k', use: 'jwt-svid' }]);
  });

  it.each<[string, Uint8Array, string]>([
    ['bytes that are not UTF-8', Uint8Array.from([...text('{"keys":[],"note":"'), 0xff, ...text('"}')]), 'The encoded data was not valid'],
    ['a set whose keys are no list', text('{"keys":"k"}'), 'the Workload API answered a bundle that is no JWK set'],
    ['a list for a set', text('[]'), 'the Workload API answered a bundle that is no JWK set'],
  ])('fails the source when it is %s, and says so', async (_name, bundle, message) => {
    await expect((await answering(bundle))('prod.example', undefined, 'jwt-svid')).rejects.toThrow(message);
  });
});

describe('the certificates of an X.509 bundle', () => {
  it('are each SEQUENCE of the DER, in order, read past a long length', async () => {
    const { prod } = await setup();
    const { chain } = await prod.issueX509Svid({ path: PLANNER, viaIntermediate: true });
    const joined = new Uint8Array([...(chain[0] as Uint8Array), ...(chain[1] as Uint8Array)]);
    expect(certificatesIn(joined)).toEqual(chain);
    expect(certificatesIn(new Uint8Array())).toEqual([]);
  });

  it.each<[string, number[]]>([
    ['no SEQUENCE', [0x31, 0x00]],
    ['a length cut short', [0x30, 0x82, 0x01]],
    ['contents cut short', [0x30, 0x05, 0x00]],
    ['an indefinite length', [0x30, 0x80, 0x00, 0x00]],
    ['a length of more octets than any certificate has', [0x30, 0x84, 0, 0, 0, 1, 0]],
    ['a length that is not in its fewest octets, which DER never writes', [0x30, 0x81, 0x01, 0x00]],
  ])('are not read from %s', (_name, bytes) => {
    expect(() => certificatesIn(Uint8Array.from(bytes))).toThrow(TypeError);
  });

  /** `count` copies of one certificate, concatenated. */
  const repeated = (certificate: Uint8Array, count: number): Uint8Array => {
    const joined = new Uint8Array(certificate.length * count);
    for (let index = 0; index < count; index += 1) joined.set(certificate, index * certificate.length);
    return joined;
  };

  it(`are the first ${MAX_BUNDLE_ENTRIES}, the bound of every bundle, and what follows them is not read`, async () => {
    const { prod } = await setup();
    const [leaf] = (await prod.issueX509Svid({ path: PLANNER })).chain as [Uint8Array];
    expect(certificatesIn(repeated(leaf, MAX_BUNDLE_ENTRIES)).length).toBe(MAX_BUNDLE_ENTRIES);
    expect(certificatesIn(Uint8Array.from([...repeated(leaf, MAX_BUNDLE_ENTRIES), 0xff, 0xff])).length).toBe(MAX_BUNDLE_ENTRIES);
    expect(certificatesIn(repeated(leaf, MAX_BUNDLE_ENTRIES + 1))[MAX_BUNDLE_ENTRIES - 1]).toEqual(leaf);
  });

  it.each([33, MAX_BUNDLE_ENTRIES, MAX_BUNDLE_ENTRIES + 1])('verify an X.509-SVID against a bundle of %i, and tell the operator once of a bundle read in part', async (count) => {
    const { prod, api } = await setup();
    const { chain } = await prod.issueX509Svid({ path: PLANNER });
    const [{ x5c: [root = ''] = [] } = {}] = prod.bundle().filter((jwk) => jwk.use === 'x509-svid');
    const roots = repeated(Uint8Array.from(Buffer.from(root, 'base64')), count);
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const bundles = workloadApiBundles({ ...api, fetchX509Bundles: async () => ({ bundles: { 'spiffe://prod.example': roots } }) });
    expect((await verifyChain(chain, { bundles, now: () => T0 })).ok).toBe(true);
    expect((await verifyChain(chain, { bundles, now: () => T0 })).ok).toBe(true);
    expect(((await bundles('prod.example', undefined, 'x509-svid')) ?? []).length).toBe(Math.min(count, MAX_BUNDLE_ENTRIES));
    expect(warn.mock.calls.map(([line]) => line)).toEqual(
      count > MAX_BUNDLE_ENTRIES ? [`[workload-api] the X.509 bundle of prod.example holds more than ${MAX_BUNDLE_ENTRIES} certificates: only the first ${MAX_BUNDLE_ENTRIES} are read`] : [],
    );
    warn.mockRestore();
  });
});
