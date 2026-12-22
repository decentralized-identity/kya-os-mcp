/**
 * Where a wallet takes grant requests (./grant-request.ts): the service its DID document names, read
 * from a document already resolved, and the link a request rides in.
 *
 * A wallet names two addresses, in one service of the id `#grant-requests` and the type
 * `KyaOsGrantRequests`: `requests`, where an agent hands in a request and collects the grant, and
 * `sheet`, the page where the person answers it. Both are https addresses of one origin. An agent
 * finds them by the DID a server's request names, so neither the server nor this library names a
 * wallet's address.
 */

import { isRecord } from '../utils/guards.js';
import { isPrivateHost } from '../utils/private-network-rule.js';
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
}

/** How {@link readGrantRequestService} reads a wallet's addresses. */
export interface GrantRequestServiceOptions {
  /** Take addresses on private and local hosts, over http too, as a local demo has them. Default `false`. */
  readonly development?: boolean;
}

/** `value` as an address of a wallet's service: an https URL in its one spelling, with no user, password, query or fragment. */
export function serviceAddress(value: unknown, development: boolean): URL | undefined {
  if (typeof value !== 'string' || /[?#]/.test(value)) return undefined;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  const local = isPrivateHost(url.hostname);
  const taken = local ? development && (url.protocol === 'https:' || url.protocol === 'http:') : url.protocol === 'https:';
  return taken && url.href === value && url.username === '' && url.password === '' ? url : undefined;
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
  const named = (Array.isArray(service) ? (service as unknown[]) : []).filter(isRecord).filter((one) => ids.includes(one.id as string));
  const [only] = named;
  return named.length === 1 && only!.type === type && isRecord(only!.serviceEndpoint) ? only!.serviceEndpoint : undefined;
}

/**
 * The addresses at which `wallet` takes grant requests, from `document`, its DID document, or
 * `undefined` when the document names none: it has exactly one service with the id
 * {@link GRANT_REQUESTS_SERVICE}, relative or under the wallet's DID, that one is of type
 * {@link GRANT_REQUESTS_SERVICE_TYPE}, and its endpoint names both addresses, of one origin. A member
 * of the endpoint beside the two is not read.
 */
export function readGrantRequestService(
  document: DIDDocument,
  wallet: string,
  { development = false }: GrantRequestServiceOptions = {},
): GrantRequestService | undefined {
  const endpoint = onlyServiceEndpoint(document, wallet, GRANT_REQUESTS_SERVICE, GRANT_REQUESTS_SERVICE_TYPE);
  if (endpoint === undefined) return undefined;
  const requests = serviceAddress(endpoint.requests, development);
  const sheet = serviceAddress(endpoint.sheet, development);
  if (requests === undefined || sheet === undefined || requests.origin !== sheet.origin) return undefined;
  return { requests: requests.href, sheet: sheet.href };
}

/**
 * The link at which a person reads `request`: `address`, then `#request=` and the request. It rides in
 * the fragment, which a browser sends to no server, so no server's log holds it. An address that has
 * a fragment of its own is left as it is.
 */
export function grantRequestLink(address: string, request: string): string {
  return address.includes('#') ? address : `${address}#request=${request}`;
}
