/**
 * How a wallet is reached, by the agent that hands it a request (../agent/wallet-client.ts) and by the
 * server that reports a grant to it (./report-grant.ts): its DID document names its addresses, and one
 * of them is sent a POST. So nothing here names a wallet.
 *
 * What the network said of a wallet that could not be reached is told to the operator's log alone.
 */

import { logger } from '../logging/index.js';
import type { FetchProvider } from '../providers/base.js';
import { decodeUtf8, readCappedBody } from '../utils/bounded-read.js';
import { answerWithinDeadline } from '../utils/deadline.js';
import { admittingPrivateHosts, underPrivateNetworkRule } from '../utils/private-network-rule.js';
import { loggedWords } from '../utils/thrown-words.js';
import { resolveExplained } from './did-resolution-failure.js';
import { readGrantRequestService, type GrantRequestService } from './grant-request-service.js';

/** What a wallet is reached through. */
export interface WalletReach {
  readonly fetchProvider: FetchProvider;
  /** Take a wallet on a private or local host. */
  readonly development: boolean;
  /** How long the reading of its document may take, and how long a POST with its answer, in milliseconds. */
  readonly timeoutMs: number;
}

/** The most of an answer that is read, in bytes: a grant and its note are a few thousand. */
const MOST_BYTES = 262_144;
/** The code of a refusal, as it may be told. */
const CODE = /^[a-z0-9_]{1,64}$/;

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
