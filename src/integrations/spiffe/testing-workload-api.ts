/**
 * An in-process stand-in for the SPIFFE Workload API, as a SPIRE agent serves it to one workload:
 * its own SVIDs of every kind, and the bundles of its trust domain and of those it federates with.
 * It answers through the same {@link WorkloadApiClient} an adapter over a real client implements,
 * so a test, an example or a demo runs against the library's real readers with no SPIRE and no
 * containers. Nothing here is for production.
 */

import { exportJWK, type JWK } from 'jose';
import { base64ToBytes } from '../../utils/base64.js';
import type { TestX509Svid } from './testing-x509.js';
import type { WorkloadApiClient } from './workload-api.js';

/**
 * What the stand-in asks of a trust domain: its name, its bundle and the SVIDs it issues. A test
 * trust domain (`createTestTrustDomain`) is one.
 */
export interface TestSvidIssuer {
  readonly name: string;
  bundle(): JWK[];
  issueJwtSvid(input: { path: string; audience: string[] }): Promise<string>;
  issueX509Svid(input: { path: string }): Promise<TestX509Svid>;
  issueWit(input: { path: string }): Promise<{ token: string; alg: string; privateKey: CryptoKey }>;
}

/** The workload a {@link TestWorkloadApi} serves: the SPIFFE ID path it runs as, in a test trust domain. */
export interface TestWorkload {
  domain: TestSvidIssuer;
  /** The path of its SPIFFE ID, e.g. `/ns/agents/sa/planner`. */
  path: string;
}

/** Options for {@link createTestWorkloadApi}. */
export interface TestWorkloadApiOptions {
  /** Trust domains the workload's own federates with: their bundles are served beside its own. */
  federatesWith?: readonly TestSvidIssuer[];
  /**
   * Serve the WIT-SVID profile, as SPIRE does with `enable_wit_svids` (default `true`). With
   * `false` its two RPCs are still there, as a client generated from `workloadapi.proto` has them,
   * and reject with gRPC's Unimplemented, as an endpoint without the profile answers them
   * (Workload API §7).
   */
  witSvids?: boolean;
}

/** What `@grpc/grpc-js` rejects with for an RPC the server does not implement: status code 12. */
const unimplemented = (rpc: string): Promise<never> =>
  Promise.reject(Object.assign(new Error(`12 UNIMPLEMENTED: unknown method ${rpc} for service SpiffeWorkloadAPI`), { code: 12 }));

/** The Workload API of one workload, with what a test does to it. */
export interface TestWorkloadApi extends WorkloadApiClient {
  /**
   * Stop serving `trustDomain`'s bundles, as SPIRE does when a federation relationship ends: the
   * next answer of every bundle RPC leaves it out.
   */
  redact(trustDomain: string): void;
}

/**
 * The Workload API a SPIRE agent serves `workload`.
 *
 * @throws {TypeError} when a trust domain is named twice.
 */
export function createTestWorkloadApi(workload: TestWorkload, options: TestWorkloadApiOptions = {}): TestWorkloadApi {
  const domains = [workload.domain, ...(options.federatesWith ?? [])];
  if (new Set(domains.map((domain) => domain.name)).size !== domains.length) throw new TypeError('a trust domain is named twice');
  const redacted = new Set<string>();
  const served = (): TestSvidIssuer[] => domains.filter((domain) => !redacted.has(domain.name));
  const spiffeId = `spiffe://${workload.domain.name}${workload.path}`;
  /** Each served trust domain's bundle, by its SPIFFE ID, as `encode` writes its authorities of `use`. */
  const bundles = <B>(use: string, encode: (authorities: JWK[]) => B): Record<string, B> =>
    Object.fromEntries(served().map((domain) => [`spiffe://${domain.name}`, encode(domain.bundle().filter((jwk) => jwk.use === use))]));
  /** A JWK set as the JWT and WIT bundle RPCs write one: the keys, without the `use` a SPIFFE bundle gives them. */
  const jwks = (authorities: JWK[]): string => JSON.stringify({ keys: authorities.map(({ use: _use, ...key }) => key) });
  /** CA certificates as the X.509 bundle RPCs write them: their DER, concatenated. */
  const certificates = (authorities: JWK[]): Uint8Array => concat(authorities.map((jwk) => base64ToBytes(jwk.x5c?.[0] ?? '')));
  const ours = (requested: string | undefined): boolean => requested === undefined || requested === '' || requested === spiffeId;

  const witSvids = options.witSvids !== false;
  return {
    redact: (trustDomain) => {
      redacted.add(trustDomain);
    },
    fetchX509Svid: async () => {
      const issued = await workload.domain.issueX509Svid({ path: workload.path });
      const key = new Uint8Array(await crypto.subtle.exportKey('pkcs8', issued.privateKey));
      const all = bundles('x509-svid', certificates);
      const own = `spiffe://${workload.domain.name}`;
      const { [own]: bundle = new Uint8Array(), ...federatedBundles } = all;
      return { svids: [{ spiffeId, x509Svid: concat(issued.chain), x509SvidKey: key, bundle }], federatedBundles };
    },
    fetchX509Bundles: async () => ({ bundles: bundles('x509-svid', certificates) }),
    fetchJwtSvid: async ({ audience, spiffeId: requested }) => {
      if (!ours(requested)) return { svids: [] };
      return { svids: [{ spiffeId, svid: await workload.domain.issueJwtSvid({ path: workload.path, audience: [...audience] }) }] };
    },
    fetchJwtBundles: async () => ({ bundles: bundles('jwt-svid', (authorities) => new TextEncoder().encode(jwks(authorities))) }),
    fetchWitSvid: async ({ spiffeId: requested }) => {
      if (!witSvids) return unimplemented('FetchWITSVID');
      if (!ours(requested)) return { svids: [] };
      const wit = await workload.domain.issueWit({ path: workload.path });
      const key = { ...(await exportJWK(wit.privateKey)), alg: wit.alg };
      return { svids: [{ spiffeId, witSvid: wit.token, witSvidKey: JSON.stringify(key) }] };
    },
    fetchWitBundles: async () => (witSvids ? { bundles: bundles('wit-svid', jwks) } : unimplemented('FetchWITBundles')),
  };
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
