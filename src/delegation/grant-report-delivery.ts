/**
 * The report of a grant (./grant-report.ts), sent to the wallet the grant came through, as RFC 8935
 * pushes a Security Event Token: one POST whose body is the token, which the wallet answers with 202
 * once it has it. The wallet's DID document names the address.
 */

import { logger } from '../logging/index.js';
import { cancelQuietly } from '../utils/bounded-read.js';
import { describeValue } from '../utils/describe-value.js';
import { given } from '../utils/guards.js';
import type { GrantJwsSigner } from './grant-jws.js';
import { GRANT_REPORT_TYPE, signGrantReport, type GrantReportReason } from './grant-report.js';
import { jsonIn, postToWallet, toldCode, walletReach, walletService, type WalletReachOptions } from './wallet-calls.js';

/**
 * The grant a report is of, as `createPresentedGrantCheck` tells it of one it verified (`verdict.grant`).
 * A tool behind the gate has the three in its context: `authorization.delegationRef`,
 * `principal.responsibleParty` and `principal.wallet`.
 */
export interface ReportedGrant {
  /** The grant's id. */
  readonly grantId: string;
  /** The DID of the person who gave it. */
  readonly rootIssuer: string;
  /** The DID of the wallet whose entry note admitted it. Absent for a grant no wallet admitted. */
  readonly wallet?: string;
}

/** How {@link reportGrant} signs a report and reaches the wallet. */
export interface ReportGrantOptions extends WalletReachOptions {
  /**
   * The server's identity, which it signs its grant requests with: the grant names its DID as the
   * audience, and its key is one its DID document lists under `assertionMethod` as `kid`.
   */
  readonly identity: GrantJwsSigner;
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
  const reach = walletReach(options, 'ReportGrantOptions');
  if (wallet === undefined) return { state: 'no-address' };
  const report = await signGrantReport({ identity, wallet, person, grantId, reason, now });

  const service = await walletService(wallet, reach);
  if (service === null) {
    logger.warn(`[kya-os] A grant report is not sent: the DID document of the wallet ${describeValue(wallet)} could not be read`);
    return { state: 'unavailable' };
  }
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
