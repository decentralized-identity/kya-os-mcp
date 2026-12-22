/**
 * What a server that takes grants from people's wallets adds to its `needs_authorization` answer: who
 * it is, which wallets it lists, and, for an agent that has proved itself, the grant request it signed
 * (./grant-request.ts). Every path that gives that answer adds it here: the delegation gate,
 * `verifyOrHints`, and a server that has a gate of its own.
 */

import { logger } from '../logging/index.js';
import type { NeedsAuthorizationError } from '../types/protocol.js';
import { loggedWords } from '../utils/thrown-words.js';
import { grantRequestLink } from './grant-request-service.js';
import { didHost, GRANT_REQUEST_MAX_WALLETS, signGrantRequest, type GrantRequestInput, type GrantRequestTerms } from './grant-request.js';

/** The server that asks, the wallets it lists, and what it asks beside the scopes. */
export interface GrantRequestOffer extends GrantRequestTerms {
  /** The server's identity: its key is one its DID document lists under `assertionMethod` as `kid`. */
  readonly identity: GrantRequestInput['identity'];
  /** The wallets whose entry note the server takes: its `trustedRootWallets`. A request names the first eight. */
  readonly wallets: readonly string[];
  /**
   * Scopes a person is asked for together, each with what its tools ask of a grant for it. An answer that needs one of
   * them asks for them all, for an agent that `accepts` a grant of less, under the strictest terms among them and the
   * offer's own: the shortest `maxGrantSeconds`, and every word of `assurance`. More than a request holds
   * ({@link GRANT_REQUEST_MAX_SCOPES}) are not asked together.
   */
  readonly askTogether?: Readonly<Record<string, GrantTerms>>;
}

/** What a tool asks of a grant for its scope. */
export type GrantTerms = Pick<GrantRequestTerms, 'maxGrantSeconds' | 'assurance'>;

/**
 * `error`, a `needs_authorization` answer, with what its agent needs to ask a person for the grant:
 * - `audience`, the server's DID, which the agent addresses its proofs to, and `wallets`, the wallets
 *   the server lists;
 * - for `agentDid`, `signedRequest`, the request for the answer's scopes, and the answer's link with
 *   the request in its fragment. A `display.qrUrl` that is the answer's link stays its link.
 *
 * Give `agentDid` only for an agent whose own proof over the call verified: the request tells the
 * wallet which agent the server met. With none, or with a request the format does not take, such as
 * one for a scope a person cannot be asked for (`isGrantScope`), the answer names the server and its
 * wallets alone, and the operator's log says why. Where no wallet is listed, or the server's DID is not a
 * did:web or a did:webvh, so that a person could be shown no host, `error` is returned as it is.
 */
export async function offerGrantRequest(
  error: NeedsAuthorizationError,
  offer: GrantRequestOffer,
  agentDid?: string,
  _accepts?: unknown,
): Promise<NeedsAuthorizationError> {
  const { identity, ...terms } = offer;
  const wallets = [...new Set(offer.wallets)].slice(0, GRANT_REQUEST_MAX_WALLETS);
  if (wallets.length === 0 || didHost(identity.did) === undefined) return error;
  const answer = { ...error, audience: identity.did, wallets };
  if (agentDid === undefined) return answer;
  let signedRequest: string;
  try {
    signedRequest = await signGrantRequest({ ...terms, identity, wallets, agentDid, scopes: error.scopes });
  } catch (refused) {
    logger.warn(`[kya-os] A needs_authorization answer carries no signed request: ${loggedWords(refused)}`);
    return answer;
  }
  const authorizationUrl = grantRequestLink(error.authorizationUrl, signedRequest);
  const { display } = error;
  return {
    ...answer,
    signedRequest,
    authorizationUrl,
    ...(display?.qrUrl === error.authorizationUrl ? { display: { ...display, qrUrl: authorizationUrl } } : {}),
  };
}
