/**
 * The SPIFFE Workload API (SPIFFE_Workload_API.md, Stable, and its WIT-SVID profile, Incubating,
 * as `workloadapi.proto` defines them at spiffe/spiffe 88f6cddc4a): a seam the library reads trust
 * bundles through, and a trust bundle source over it.
 *
 * The seam, {@link WorkloadApiClient}, has one method for each RPC of the service, each answering
 * the response message as `@grpc/proto-loader` reads it from `workloadapi.proto`, its field names
 * in camel case: an adapter over a gRPC client hands each message through as it is. A streaming
 * RPC is answered by its latest message: the adapter keeps the stream open, as the Workload API
 * asks of every client (§4.2), and answers with what it last received. The library's own client,
 * `connectWorkloadApi` of `@kya-os/mcp/spiffe/workload-api`, fills it over Node's `node:http2`,
 * with no gRPC dependency; where a runtime has no `node:http2`, an adopter plugs in a gRPC client of
 * their platform.
 *
 * Each response is the whole set (§4.3, §4.4): a trust domain or an authority missing from the
 * latest message is gone, and a credential it signed is refused. Federated trust domains arrive
 * the same way, filled in by SPIRE from its own federation relationships.
 */

import type { JWK } from 'jose';
import { logger } from '../../logging/index.js';
import { bytesToBase64 } from '../../utils/base64.js';
import { methodsOption } from '../../utils/function-option.js';
import { isRecord } from '../../utils/guards.js';
import { tellPaced } from '../../utils/log-pace.js';
import { sanitizeForMessage } from '../../utils/message-text.js';
import { parseStrictJson } from '../../utils/strict-json.js';
import { MAX_BUNDLE_ENTRIES, type BundleUse, type TrustBundleSource } from '../../utils/trust-bundle.js';
import { DER_TAG, DerError, leadingElements } from './der.js';

/** An X.509-SVID with its key and its trust domain's bundle (`X509SVID`). */
export interface WorkloadApiX509Svid {
  spiffeId: string;
  /** The DER certificate chain, leaf first, concatenated. */
  x509Svid: Uint8Array;
  /** The DER PKCS #8 private key. */
  x509SvidKey: Uint8Array;
  /** The DER CA certificates of its trust domain, concatenated. */
  bundle: Uint8Array;
  hint?: string;
}

/** `X509SVIDResponse`. */
export interface WorkloadApiX509SvidResponse {
  svids: readonly WorkloadApiX509Svid[];
  crl?: readonly Uint8Array[];
  /** The DER CA certificates of each foreign trust domain, concatenated, by the trust domain's SPIFFE ID. */
  federatedBundles?: Readonly<Record<string, Uint8Array>>;
}

/** `X509BundlesResponse`: the DER CA certificates of each trust domain, concatenated, by its SPIFFE ID. */
export interface WorkloadApiX509BundlesResponse {
  crl?: readonly Uint8Array[];
  bundles: Readonly<Record<string, Uint8Array>>;
}

/** `JWTSVIDRequest`. */
export interface WorkloadApiJwtSvidRequest {
  audience: readonly string[];
  spiffeId?: string;
}

/** `JWTSVIDResponse`. */
export interface WorkloadApiJwtSvidResponse {
  svids: ReadonlyArray<{ spiffeId: string; svid: string; hint?: string }>;
}

/** `JWTBundlesResponse`: the JWK set of each trust domain, as UTF-8 JSON, by its SPIFFE ID. */
export interface WorkloadApiJwtBundlesResponse {
  bundles: Readonly<Record<string, Uint8Array>>;
}

/** `WITSVIDRequest`. */
export interface WorkloadApiWitSvidRequest {
  spiffeId?: string;
}

/** `WITSVIDResponse`. */
export interface WorkloadApiWitSvidResponse {
  /** Each WIT-SVID, with the JWK of its private key as JSON text. */
  svids: ReadonlyArray<{ spiffeId: string; witSvid: string; witSvidKey: string; hint?: string }>;
}

/** `WITBundlesResponse`: the JWK set of each trust domain, as JSON text, by its SPIFFE ID. */
export interface WorkloadApiWitBundlesResponse {
  bundles: Readonly<Record<string, string>>;
}

/**
 * The SPIFFE Workload API, one method for each RPC. The WIT-SVID profile is optional (§7): an
 * endpoint that does not serve it, as SPIRE without `enable_wit_svids`, answers its two RPCs with
 * gRPC's Unimplemented, and an adapter rejects with what its client rejected with, an error whose
 * `code` is 12, as `@grpc/grpc-js` and Connect both number it. An adapter written by hand may
 * leave the two methods out instead.
 */
export interface WorkloadApiClient {
  fetchX509Svid(): Promise<WorkloadApiX509SvidResponse>;
  fetchX509Bundles(): Promise<WorkloadApiX509BundlesResponse>;
  fetchJwtSvid(request: WorkloadApiJwtSvidRequest): Promise<WorkloadApiJwtSvidResponse>;
  fetchJwtBundles(): Promise<WorkloadApiJwtBundlesResponse>;
  fetchWitSvid?(request: WorkloadApiWitSvidRequest): Promise<WorkloadApiWitSvidResponse>;
  fetchWitBundles?(): Promise<WorkloadApiWitBundlesResponse>;
}

/**
 * A {@link TrustBundleSource} over the Workload API: for each kind of authority it is asked for,
 * the latest bundles of that kind, read on every question and kept nowhere else, so rotation and
 * redaction are exactly SPIRE's.
 *
 * - JWT authorities come from `FetchJWTBundles`, each key of a trust domain's JWK set as a JWT
 *   authority (`use` `jwt-svid`), which is what that set holds.
 * - WIT authorities come from `FetchWITBundles` likewise (`wit-svid`).
 * - X.509 authorities come from `FetchX509Bundles`, each CA certificate of a trust domain's bundle
 *   as an entry with `use` `x509-svid` and the certificate as its one `x5c`: the first 256, the
 *   bound of every bundle ({@link MAX_BUNDLE_ENTRIES}). A bundle that holds more is read that far,
 *   and the operator's log says so, once for each trust domain.
 *
 * A trust domain the latest message does not name is one the source does not know. A message that
 * is not what the protocol says, or a client that rejects, is a source that failed.
 *
 * An endpoint without the WIT-SVID profile issues no WITs, and that is no outage: a client with no
 * `fetchWitBundles`, or one that rejects it as Unimplemented, serves no WIT authority, so a WIT of
 * any trust domain is refused as one no authority vouches for, with nothing to retry. Unimplemented
 * is remembered for as long as the source lives, the operator is told once, and the profile is not
 * asked for again (§7): an endpoint that gains the profile is read by a new source. Asked for
 * every kind at once, the source never fails over WITs: WIT authorities that cannot be read are
 * left out, and the operator's log says so.
 *
 * @throws {TypeError} when `client` lacks a method the Workload API has, other than the WIT-SVID profile's.
 */
export function workloadApiBundles(client: WorkloadApiClient): TrustBundleSource {
  methodsOption('client', client, ['fetchX509Bundles', 'fetchJwtBundles']);
  if (client.fetchWitBundles !== undefined) methodsOption('client', client, ['fetchWitBundles']);
  const wits = witAuthorities(client);
  const readInPart = new Set<string>();
  const read: Record<BundleUse, (key: string) => Promise<JWK[] | undefined>> = {
    'jwt-svid': async (key) => jwksAuthorities(bundleOf((await client.fetchJwtBundles()).bundles, key), 'jwt-svid'),
    'wit-svid': async (key) => {
      const found = await wits(key);
      return found === UNSERVED ? [] : found;
    },
    'x509-svid': async (key) => {
      const found = x509Authorities(bundleOf((await client.fetchX509Bundles()).bundles, key));
      if (found?.more === true && !readInPart.has(key)) {
        // The endpoint's own bundles name `key`, so the set holds no more names than the endpoint serves.
        readInPart.add(key);
        logger.warn(
          `${LOG_TAG} the X.509 bundle of ${sanitizeForMessage(key.slice('spiffe://'.length), 255)} holds more than ${MAX_BUNDLE_ENTRIES} certificates: only the first ${MAX_BUNDLE_ENTRIES} are read`,
        );
      }
      return found?.authorities;
    },
  };
  return async (trustDomain, _kid, use) => {
    const key = `spiffe://${trustDomain}`;
    if (use !== undefined) return read[use](key);
    const all = await Promise.all([read['jwt-svid'](key), witsIfAny(wits, key, trustDomain), read['x509-svid'](key)]);
    return all.every((part) => part === undefined) ? undefined : all.flatMap((part) => part ?? []);
  };
}

/** The tag the operator's log names this source by. */
const LOG_TAG = '[workload-api]';
/** gRPC's status code of an RPC its server does not implement. */
const GRPC_UNIMPLEMENTED = 12;
/** What an endpoint without the WIT-SVID profile answers for every trust domain: it says nothing of any. */
const UNSERVED = Symbol('no WIT-SVID profile');

/**
 * The WIT authorities of a trust domain as the endpoint's WIT-SVID profile answers them, or
 * {@link UNSERVED} from an endpoint without the profile: a client with no `fetchWitBundles`, or
 * one that rejected it as Unimplemented once, after which it is not asked again (§7).
 */
function witAuthorities(client: WorkloadApiClient): (key: string) => Promise<JWK[] | undefined | typeof UNSERVED> {
  let served = client.fetchWitBundles !== undefined;
  return async (key) => {
    if (!served || client.fetchWitBundles === undefined) return UNSERVED;
    let bundles: WorkloadApiWitBundlesResponse['bundles'];
    try {
      ({ bundles } = await client.fetchWitBundles());
    } catch (error) {
      if (!isRecord(error) || error.code !== GRPC_UNIMPLEMENTED) throw error;
      if (served) logger.warn(`${LOG_TAG} the endpoint answered Unimplemented for the WIT-SVID profile: it issues no WITs, and is not asked for them again`);
      served = false;
      return UNSERVED;
    }
    return jwksAuthorities(bundleOf(bundles, key), 'wit-svid');
  };
}

/**
 * A trust domain's WIT authorities for a question that asks for every kind: none from an endpoint
 * without the profile, and none when they cannot be read, which the operator's log says, so that a
 * WIT RPC that fails never fails the JWT-SVIDs and X.509-SVIDs read beside it.
 */
async function witsIfAny(wits: ReturnType<typeof witAuthorities>, key: string, trustDomain: string): Promise<JWK[] | undefined> {
  try {
    const found = await wits(key);
    return found === UNSERVED ? undefined : found;
  } catch (error) {
    // Asked on a presenter's request, of whatever trust domain it names: at the pace of the path (`../../utils/log-pace.ts`), under one key.
    tellPaced({
      key: `${LOG_TAG} WIT bundles unread`,
      tag: LOG_TAG,
      line: `${LOG_TAG} the WIT bundles could not be read, and are left out of the bundle of ${sanitizeForMessage(trustDomain, 255)}`,
      counted: 'bundles the WIT bundles could not be read for',
      detail: { error },
    });
    return undefined;
  }
}

/** The bundle of `key` in a response's map: `undefined` when it names none. Throws when the map is not one. */
function bundleOf<B>(bundles: Readonly<Record<string, B>>, key: string): B | undefined {
  if (!isRecord(bundles)) throw new TypeError('the Workload API answered no map of bundles');
  return Object.hasOwn(bundles, key) ? bundles[key] : undefined;
}

/** The keys of a JWK set, as JSON text or UTF-8 bytes, each an authority of `use`. Throws when it is no JWK set. */
function jwksAuthorities(bundle: Uint8Array | string | undefined, use: 'jwt-svid' | 'wit-svid'): JWK[] | undefined {
  if (bundle === undefined) return undefined;
  const text = typeof bundle === 'string' ? bundle : new TextDecoder('utf-8', { fatal: true }).decode(bundle);
  const set = parseStrictJson(text);
  if (!isRecord(set) || !Array.isArray(set.keys)) throw new TypeError('the Workload API answered a bundle that is no JWK set');
  return set.keys.filter(isRecord).map((jwk) => ({ ...(jwk as JWK), use }));
}

/**
 * The first CA certificates of a concatenated DER bundle, each an X.509 authority, and whether the
 * bundle holds more than were read. Throws when it is not one.
 */
function x509Authorities(bundle: Uint8Array | undefined): { authorities: JWK[]; more: boolean } | undefined {
  if (bundle === undefined) return undefined;
  if (!(bundle instanceof Uint8Array)) throw new TypeError('the Workload API answered an X.509 bundle that is no bytes');
  const { certificates, more } = leadingCertificates(bundle);
  return { authorities: certificates.map((certificate) => ({ use: 'x509-svid', x5c: [bytesToBase64(certificate)] }) as JWK), more };
}

/**
 * The certificates of concatenated DER, as the Workload API writes an X.509-SVID's chain
 * (`x509_svid`, leaf first) and a trust domain's X.509 bundle: each the bytes of one SEQUENCE,
 * split by its outer length as DER writes one, in its fewest octets, in order. A chain split so is
 * what `verifyX509Svid` takes. Each certificate is read as DER, strictly, only when it is checked.
 *
 * Only the first 256 are read, the bound of every bundle ({@link MAX_BUNDLE_ENTRIES}): what follows
 * them is not read, whatever it is.
 *
 * @throws {TypeError} when the bytes read are not whole DER SEQUENCEs one after another.
 */
export function certificatesIn(bytes: Uint8Array): Uint8Array[] {
  return leadingCertificates(bytes).certificates;
}

/** The first {@link MAX_BUNDLE_ENTRIES} certificates of concatenated DER, each a copy, and whether more follow. */
function leadingCertificates(bytes: Uint8Array): { certificates: Uint8Array[]; more: boolean } {
  try {
    const { elements, more } = leadingElements(bytes, DER_TAG.sequence, MAX_BUNDLE_ENTRIES);
    return { certificates: elements.map((element) => element.encoded.slice()), more };
  } catch (error) {
    if (!(error instanceof DerError)) throw error;
    throw new TypeError(`concatenated DER that is not certificates one after another: ${error.message}`);
  }
}
