/**
 * Where a wallet takes grant requests (./grant-request.ts): the service its DID document names, read
 * from a document already resolved, and the link a request rides in.
 *
 * A wallet names two addresses, in one service of the id `#grant-requests` and the type
 * `KyaOsGrantRequests`: `requests`, where an agent hands in a request and collects the grant, and
 * `sheet`, the page where the person answers it. Both are https addresses of one origin. An agent
 * finds them by the DID a server's request names, so neither the server nor this library names a
 * wallet's address.
 *
 * A wallet that takes reports of a grant (./grant-report.ts) names where beside the two, as `reports`.
 *
 * A wallet that shows credentials about a person names their kinds beside the two, as `attestations`,
 * and so says that it reads version two of a request. A server asks no wallet for a kind it does not name.
 */

import { isListOf, isName, isRecord } from '../utils/guards.js';
import { isPrivateHost } from '../utils/private-network-rule.js';
import { urlOf } from '../utils/url.js';
import type { DIDDocument } from './vc-verifier.types.js';

/** The id of the service, under the wallet's DID. */
export const GRANT_REQUESTS_SERVICE = '#grant-requests';
/** The type of the service. */
export const GRANT_REQUESTS_SERVICE_TYPE = 'KyaOsGrantRequests';

/** The addresses at which a wallet takes grant requests. */
export interface GrantRequestService {
  /** Where an agent hands in a request, and under which it collects the grant. */
  readonly requests: string;
  /** The page where the person answers a request. */
  readonly sheet: string;
  /** The kinds of credential the wallet shows, such as `KYCCredential`. Absent for a wallet that shows none. */
  readonly attestations?: readonly string[];
  /** Where a server reports a grant. Absent for a wallet that takes no reports. */
  readonly reports?: string;
}

/** How {@link readGrantRequestService} reads a wallet's addresses. */
export interface GrantRequestServiceOptions {
  /** Take addresses on private and local hosts, over http too, as a local demo has them. Default `false`. */
  readonly development?: boolean;
}

/**
 * The origin of `value` as an address of a wallet's service, or `undefined` when it is none: an https URL
 * in its one spelling, which is its origin and its path, with no user, password, query or fragment.
 */
export function originOf(value: unknown, development: boolean): string | undefined {
  const url = urlOf(value as string);
  // Refuses a value that is no text too, since it is equal to none.
  if (url === undefined || url.origin + url.pathname !== value) return undefined;
  const taken = isPrivateHost(url.hostname) ? development && /^https?:$/.test(url.protocol) : url.protocol === 'https:';
  return taken ? url.origin : undefined;
}

/**
 * The endpoint of the one service of `document`, the DID document of `wallet`, whose id is `id`,
 * relative or under the wallet's DID, or `undefined` when there is not exactly one, when it is not of
 * `type`, or when its endpoint is no object.
 */
export function onlyServiceEndpoint(document: DIDDocument, wallet: string, id: string, type: string): Record<string, unknown> | undefined {
  // `service` is no member of the type: a document is plain data, and this reads it as it came.
  const { service } = document as { readonly service?: unknown };
  const ids = [id, `${wallet}${id}`];
  const services: readonly unknown[] = Array.isArray(service) ? service : [];
  const [only, second] = services.filter((one) => isRecord(one) && ids.includes(one.id as string)) as Record<string, unknown>[];
  return second === undefined && only?.type === type && isRecord(only.serviceEndpoint) ? only.serviceEndpoint : undefined;
}

/**
 * The addresses at which `wallet` takes grant requests, from `document`, its DID document, or
 * `undefined` when the document names none: it has exactly one service with the id
 * {@link GRANT_REQUESTS_SERVICE}, relative or under the wallet's DID, that one is of type
 * {@link GRANT_REQUESTS_SERVICE_TYPE}, and its endpoint names both addresses, of one origin. An
 * `attestations` that is no list of names is taken for none, and so is a `reports` that is no address of
 * that origin. Another member of the endpoint is not read.
 */
export function readGrantRequestService(
  document: DIDDocument,
  wallet: string,
  { development = false }: GrantRequestServiceOptions = {},
): GrantRequestService | undefined {
  const endpoint = onlyServiceEndpoint(document, wallet, GRANT_REQUESTS_SERVICE, GRANT_REQUESTS_SERVICE_TYPE);
  if (endpoint === undefined) return undefined;
  const { requests, sheet, attestations, reports } = endpoint;
  const origin = originOf(requests, development);
  if (origin === undefined || originOf(sheet, development) !== origin) return undefined;
  return {
    requests: requests as string,
    sheet: sheet as string,
    ...(isListOf(attestations, isName) ? { attestations } : {}),
    ...(originOf(reports, development) === origin ? { reports: reports as string } : {}),
  };
}

/**
 * The link at which a person reads `request`: `address`, then `#request=` and the request. It rides in
 * the fragment, which a browser sends to no server, so no server's log holds it. An address that has
 * a fragment of its own is left as it is.
 */
export function grantRequestLink(address: string, request: string): string {
  return address.includes('#') ? address : `${address}#request=${request}`;
}
