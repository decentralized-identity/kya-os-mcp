/**
 * Where a wallet takes call records (./call-record.ts): the service its DID document names, read from
 * a document already resolved, and which servers a wallet can check a record of.
 *
 * A wallet names its address in one service of the id `#call-records` and the type `KyaOsCallRecords`,
 * beside the one for grant requests: `{ "records": "<an https address>" }`. A sender finds it by the DID
 * the record is for, so no server names a wallet's address.
 */

import { isPrivateHost } from '../utils/private-network-rule.js';
import { didHost } from './grant-request.js';
import { onlyServiceEndpoint, serviceAddress } from './grant-request-service.js';
import type { DIDDocument } from './vc-verifier.types.js';

/** The id of the service, under the wallet's DID. */
export const CALL_RECORDS_SERVICE = '#call-records';
/** The type of the service. */
export const CALL_RECORDS_SERVICE_TYPE = 'KyaOsCallRecords';

/** The address at which a wallet takes call records. */
export interface CallRecordService {
  readonly records: string;
}

/** How {@link readCallRecordService} reads a wallet's address. */
export interface CallRecordServiceOptions {
  /** Take an address on a private or local host, over http too, as a local demo has it. Default `false`. */
  readonly development?: boolean;
}

/**
 * The address at which `wallet` takes call records, from `document`, its DID document, or `undefined`
 * when the document names none: it has exactly one service with the id {@link CALL_RECORDS_SERVICE},
 * relative or under the wallet's DID, that one is of type {@link CALL_RECORDS_SERVICE_TYPE}, and its
 * endpoint names `records`, an https URL in its one spelling with no user, password, query or
 * fragment. A member of the endpoint beside it is not read.
 */
export function readCallRecordService(document: DIDDocument, wallet: string, { development = false }: CallRecordServiceOptions = {}): CallRecordService | undefined {
  if (document.id !== wallet) return undefined;
  const endpoint = onlyServiceEndpoint(document, wallet, CALL_RECORDS_SERVICE, CALL_RECORDS_SERVICE_TYPE);
  const records = endpoint === undefined ? undefined : serviceAddress(endpoint.records, development);
  return records === undefined ? undefined : { records: records.href };
}

/**
 * Whether a wallet can check a record of the server `iss`: its DID is a did:web or a did:webvh whose
 * host is on the web, not a local name or a private or loopback address, since the wallet has to read
 * the server's DID document to check a signature, and cannot read one on somebody's own computer. A
 * sender queues no record of a server for which this is `false`.
 */
export function callRecordServerOnWeb(iss: string): boolean {
  const host = didHost(iss);
  if (host === undefined) return false;
  // `didHost` read the host as the host of an https URL, so this one reads.
  return !isPrivateHost(new URL(`https://${host}`).hostname);
}
