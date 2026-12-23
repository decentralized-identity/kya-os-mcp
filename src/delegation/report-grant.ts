/**
 * The report of a grant (./grant-report.ts), sent to the wallet the grant came through, as RFC 8935
 * pushes a Security Event Token: one POST whose body is the token, which the wallet answers with 202
 * once it has it. The wallet's DID document names the address.
 */

import { logger } from '../logging/index.js';
import type { FetchProvider } from '../providers/base.js';
import { RuntimeFetchProvider } from '../providers/runtime-fetch.js';
import { cancelQuietly } from '../utils/bounded-read.js';
import { dependencyTimeout } from '../utils/deadline.js';
import { developmentMode } from '../utils/development-mode.js';
import { given } from '../utils/guards.js';
import type { GrantJwsSigner } from './grant-jws.js';
import { GRANT_REPORT_TYPE, signGrantReport, type GrantReportReason } from './grant-report.js';
import { jsonIn, postToWallet, toldCode, walletService } from './wallet-calls.js';

/** The grant a report is of: what `createPresentedGrantCheck` tells of one it verified, as `verdict.grant`. */
export interface ReportedGrant {
  /** The grant's id. */
  readonly grantId: string;
  /** The DID of the person who gave it. */
  readonly rootIssuer: string;
  /** The DID of the wallet whose entry note admitted it. Absent for a grant no wallet admitted. */
  readonly wallet?: string;
}

/** How {@link reportGrant} signs a report and reaches the wallet. */
export interface ReportGrantOptions {
  /**
   * The server's identity, which it signs its grant requests with: the grant names its DID as the
   * audience, and its key is one its DID document lists under `assertionMethod` as `kid`.
   */
  readonly identity: GrantJwsSigner;
  /** How the wallet's DID document is read and the wallet is called. Default the runtime's network. */
  readonly fetchProvider?: FetchProvider;
  /** Take a wallet on a private or local host, as a local demo has one. Refused while `NODE_ENV` is `production`. */
  readonly development?: boolean;
  /** How long the reading of the document may take, and how long the call of the wallet, in milliseconds. Default 5,000. */
  readonly dependencyTimeoutMs?: number;
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/** What became of a report. */
export type GrantReportOutcome =
  /** The wallet has it. That says nothing of the grant: a wallet answers so for one it does not know too. */
  | { readonly state: 'taken' }
  /**
   * The wallet could not be reached, or cannot take a report now. Send the report again later, and after
   * `retryAfterSeconds` where the wallet named a wait. The operator's log says why.
   */
  | { readonly state: 'unavailable'; readonly retryAfterSeconds?: number }
  /** No wallet takes a report of this grant: its wallet's DID document names no address for one, or no wallet admitted it. */
  | { readonly state: 'no-address' }
  /** The wallet refused the report, and would again: `code` is its reason, such as RFC 8935's `invalid_key`, where it gave one. */
  | { readonly state: 'refused'; readonly code?: string };

/** A wait in seconds, as `Retry-After` writes one. */
const SECONDS = /^\d{1,9}$/;
/** The statuses below 500 that say nothing of the report itself: the wallet waited too long for it, or takes no more now. */
const PASSING: readonly number[] = [408, 429];

/**
 * Report `grant` to the wallet it came through, for `reason`, so that the wallet ends it. Each call
 * signs a report of its own, and a wallet ends a grant once, so to send one again is to call this again.
 *
 * It throws only for a mistake of the caller's. What the network answers, an outcome says.
 *
 * @throws {TypeError} for an option that cannot be used, and for a report the format does not take, as
 *   {@link signGrantReport} does. Nothing has been read then.
 */
export async function reportGrant(grant: ReportedGrant, reason: GrantReportReason, options: ReportGrantOptions): Promise<GrantReportOutcome> {
  const { grantId, rootIssuer: person, wallet } = grant;
  const { identity, now } = options;
  const development = developmentMode(options.development, 'ReportGrantOptions.development');
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs, 'ReportGrantOptions.');
  if (wallet === undefined) return { state: 'no-address' };
  const report = await signGrantReport({ identity, wallet, person, grantId, reason, now });

  const fetchProvider = options.fetchProvider ?? new RuntimeFetchProvider({ development, dependencyTimeoutMs: timeoutMs });
  const reach = { fetchProvider, development, timeoutMs };
  const service = await walletService(wallet, reach);
  if (service === null) return { state: 'unavailable' };
  const address = service?.reports;
  if (address === undefined) return { state: 'no-address' };
  const headers = { 'content-type': `application/${GRANT_REPORT_TYPE}`, accept: 'application/json' };
  const outcome = await postToWallet(address, { headers, body: report }, reach, async (response, signal): Promise<GrantReportOutcome> => {
    const { status } = response;
    if (status >= 400 && status < 500 && !PASSING.includes(status)) {
      const code = toldCode(given(await jsonIn(response, signal), 'err'));
      logger.warn(`[kya-os] A wallet refused a grant report at ${address}: HTTP ${status}${code === undefined ? '' : `, ${code}`}`);
      return { state: 'refused', ...(code === undefined ? {} : { code }) };
    }
    // Nothing else a wallet says is read.
    cancelQuietly(() => response.body?.cancel());
    if (status === 202) return { state: 'taken' };
    logger.warn(`[kya-os] A wallet did not take a grant report at ${address}: HTTP ${status}`);
    const wait = response.headers.get('retry-after') ?? '';
    return { state: 'unavailable', ...(SECONDS.test(wait) ? { retryAfterSeconds: Number(wait) } : {}) };
  });
  return outcome ?? { state: 'unavailable' };
}
