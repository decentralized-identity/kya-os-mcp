/**
 * How a wallet is reached, by the agent that hands it a request (../agent/wallet-client.ts) and by the
 * server that reports a grant to it (./grant-report-delivery.ts): its DID document names its addresses,
 * and one of them is sent a POST. So nothing here names a wallet.
 *
 * What the network said of a wallet that could not be reached is told to the operator's log alone.
 */

import { logger } from '../logging/index.js';
import type { FetchProvider } from '../providers/base.js';
import { RuntimeFetchProvider } from '../providers/runtime-fetch.js';
import { decodeUtf8, readCappedBody } from '../utils/bounded-read.js';
import { answerWithinDeadline, dependencyTimeout } from '../utils/deadline.js';
import { developmentMode } from '../utils/development-mode.js';
import { admittingPrivateHosts, underPrivateNetworkRule } from '../utils/private-network-rule.js';
import { loggedWords } from '../utils/thrown-words.js';
import { resolveExplained } from './did-resolution-failure.js';
import { readGrantRequestService, type GrantRequestService } from './grant-request-service.js';

/** What whoever calls a wallet may set of how it is reached. */
export interface WalletReachOptions {
  /** How DID documents are read and the wallet is called. Default the runtime's network. */
  readonly fetchProvider?: FetchProvider;
  /** Take a wallet on a private or local host, as a local demo has one. Refused while `NODE_ENV` is `production`. */
  readonly development?: boolean;
  /** How long one read, or one call of the wallet, may take, in milliseconds. Default 5,000. */
  readonly dependencyTimeoutMs?: number;
}

/** What {@link walletReach} makes of them. */
export interface WalletReach {
  readonly fetchProvider: FetchProvider;
  readonly development: boolean;
  readonly timeoutMs: number;
}

/** The most of an answer that is read, in bytes: a grant and its note are a few thousand. */
const MOST_BYTES = 262_144;
/** The code of a refusal, as it may be told: letters, digits and underscores, as RFC 8935 registers one (section 7.1.1). */
const CODE = /^\w{1,64}$/;

/**
 * How wallets are reached by `options`, those of `name`, as an error calls them.
 *
 * @throws {TypeError} for an option that cannot be used, and an `Error` for `development` in production.
 */
export function walletReach(options: WalletReachOptions, name: string): WalletReach {
  const development = developmentMode(options.development, `${name}.development`);
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs, `${name}.`);
  return { fetchProvider: options.fetchProvider ?? new RuntimeFetchProvider({ development, dependencyTimeoutMs: timeoutMs }), development, timeoutMs };
}

/** Where `wallet`, a DID, is called; `undefined` where its DID document does not say, and `null` where that could not be read. */
export async function walletService(wallet: string, reach: WalletReach): Promise<GrantRequestService | undefined | null> {
  try {
    const { document } = await resolveExplained({ resolve: (did) => reach.fetchProvider.resolveDID(did) }, wallet, undefined, reach.timeoutMs);
    return document && readGrantRequestService(document, wallet, reach);
  } catch (error) {
    logger.warn(`[kya-os] The DID document of a wallet could not be read: ${loggedWords(error)}`);
    return null;
  }
}

/**
 * POST `sent` to `url`, an address of a wallet, and answer what `take` makes of the response, or
 * `undefined` where that did not come to an end in time. The address was read from a document a stranger
 * may have named, so it is held to the private-network rule. It is https, so a name that resolves to a
 * private address reaches no server there that has no certificate for that name, and nothing is sent
 * before that is known.
 */
export async function postToWallet<Taken>(
  url: string,
  sent: { readonly headers: Record<string, string>; readonly body: string },
  { fetchProvider, development, timeoutMs }: WalletReach,
  take: (response: Response, signal: AbortSignal) => Promise<Taken>,
): Promise<Taken | undefined> {
  const transport = underPrivateNetworkRule(development ? admittingPrivateHosts(fetchProvider) : fetchProvider);
  const signal = AbortSignal.timeout(timeoutMs);
  const ask = async (): Promise<Taken> => take(await transport.fetch(url, { method: 'POST', ...sent, signal }), signal);
  try {
    // A host's own provider may not heed the signal.
    return await answerWithinDeadline('the wallet', ask, timeoutMs);
  } catch (error) {
    logger.warn(`[kya-os] A wallet could not be asked at ${url}: ${loggedWords(error)}`);
    return undefined;
  }
}

/**
 * The JSON in the body of a wallet's answer, or `undefined` where it holds none.
 *
 * @throws where the body breaks off, is longer than an answer is, or outlasts `signal`.
 */
export async function jsonIn({ body }: Response, signal: AbortSignal): Promise<unknown> {
  if (body === null) return undefined;
  const bytes = await readCappedBody(body, { maxBytes: MOST_BYTES, signal, tooLarge: () => new Error(`the answer is longer than ${MOST_BYTES} bytes`) });
  try {
    return JSON.parse(decodeUtf8(bytes, 'The wallet')) as unknown;
  } catch {
    return undefined;
  }
}

/** `value`, the code a wallet refused with, or `undefined` where it is not in the form of one, so that no text of a wallet's own is told. */
export const toldCode = (value: unknown): string | undefined => (typeof value === 'string' && CODE.test(value) ? value : undefined);
