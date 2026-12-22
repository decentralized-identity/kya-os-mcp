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
 * A wallet that shows credentials about a person names their kinds beside the two, as `attestations`,
 * and so says that it reads version two of a request. A server asks no wallet for a kind it does not name.
 */

import { isListOf, isName, isRecord } from '../utils/guards.js';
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
  /** The kinds of credential the wallet shows, such as `KYCCredential`. Absent for a wallet that shows none. */
  readonly attestations?: readonly string[];
}

/** How {@link readGrantRequestService} reads a wallet's addresses. */
export interface GrantRequestServiceOptions {
  /** Take addresses on private and local hosts, over http too, as a local demo has them. Default `false`. */
  readonly development?: boolean;
}

/** `value` as an address of the service: an https URL in its one spelling, with no user, password, query or fragment. */
function addressOf(value: unknown, development: boolean): URL | undefined {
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
 * The addresses at which `wallet` takes grant requests, from `document`, its DID document, or
 * `undefined` when the document names none: it has exactly one service with the id
 * {@link GRANT_REQUESTS_SERVICE}, relative or under the wallet's DID, that one is of type
 * {@link GRANT_REQUESTS_SERVICE_TYPE}, and its endpoint names both addresses, of one origin. A member
 * of the endpoint beside the two and `attestations` is not read, and an `attestations` that is no list
 * of names is taken for none.
 */
export function readGrantRequestService(
  document: DIDDocument,
  wallet: string,
  { development = false }: GrantRequestServiceOptions = {},
): GrantRequestService | undefined {
  // `service` is no member of the type: a document is plain data, and this reads it as it came.
  const { service } = document as { readonly service?: unknown };
  const ids = [GRANT_REQUESTS_SERVICE, `${wallet}${GRANT_REQUESTS_SERVICE}`];
  const named = (Array.isArray(service) ? (service as unknown[]) : []).filter(isRecord).filter(({ id }) => ids.includes(id as string));
  const [only] = named;
  if (named.length !== 1 || only!.type !== GRANT_REQUESTS_SERVICE_TYPE || !isRecord(only!.serviceEndpoint)) return undefined;
  const requests = addressOf(only!.serviceEndpoint.requests, development);
  const sheet = addressOf(only!.serviceEndpoint.sheet, development);
  if (requests === undefined || sheet === undefined || requests.origin !== sheet.origin) return undefined;
  const { attestations } = only!.serviceEndpoint;
  return { requests: requests.href, sheet: sheet.href, ...(isListOf(attestations, isName) ? { attestations } : {}) };
}

/**
 * The link at which a person reads `request`: `address`, then `#request=` and the request. It rides in
 * the fragment, which a browser sends to no server, so no server's log holds it. An address that has
 * a fragment of its own is left as it is.
 */
export function grantRequestLink(address: string, request: string): string {
  return address.includes('#') ? address : `${address}#request=${request}`;
}
