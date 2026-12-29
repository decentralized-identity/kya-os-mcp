/**
 * What a server that takes grants from people's wallets adds to its `needs_authorization` answer: who
 * it is, which wallets it lists, and, for an agent that has proved itself, the grant request it signed
 * (./grant-request.ts). Every path that gives that answer adds it here: the delegation gate,
 * `verifyOrHints`, and a server that has a gate of its own.
 */

import { logger } from '../logging/index.js';
import type { NeedsAuthorizationError } from '../types/protocol.js';
import { loggedWords } from '../utils/thrown-words.js';
import { agentAccepts, ATTESTATIONS, NARROWER_GRANT } from './agent-accepts.js';
import type { AttestationCheck } from './attestations-asked.js';
import { grantRequestLink } from './grant-request-service.js';
import { DEFAULT_MAX_GRANT_SECONDS, didHost, GRANT_REQUEST_MAX_SCOPES, GRANT_REQUEST_MAX_WALLETS, signGrantRequest, type GrantRequestInput, type GrantRequestTerms } from './grant-request.js';

/**
 * The server that asks, the wallets it lists, and what it asks beside the scopes. With `attestations`, the
 * `checkedPerson` of `@kya-os/mcp/checked-person`, the person is also asked to show a credential: give as
 * `wallets` those its `walletsTaking` answers for the wallets listed. An agent whose word does not say that
 * it carries what is shown gets no request, and the answer's `reason` says so.
 */
export interface GrantRequestOffer extends GrantRequestTerms, Pick<GrantRequestInput, 'attestations'> {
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
  /**
   * Gives the address of the server's own page for a request it just signed, as it travels, once the page can read it by
   * that address: `https` on the host the server's DID names, with the request's id (`jti`) as its fragment, which is all an
   * agent of this library shows. The answer then has it as `approvalUrl`. `undefined`, or a throw, leaves it out.
   */
  readonly approvalPage?: (signedRequest: string) => Promise<string | undefined>;
}

/** What a tool asks of a grant for its scope, and what the person must show for it: for a scope of several tools, only what each of them asks to be shown. */
export type GrantTerms = Pick<GrantRequestTerms, 'maxGrantSeconds' | 'assurance'> & { readonly attestations?: Pick<AttestationCheck, 'asks'> };

/** The kinds of credential `attestations` asks for, in words. */
export const kindsOf = ({ asks }: Pick<AttestationCheck, 'asks'>): string => asks.map(({ type }) => type).join(' and a ');

/** The terms that hold for all of `terms`: the shortest length, where one that sets none asks for the default, and every word of assurance. */
export function strictestTerms(terms: readonly GrantTerms[]): Required<Omit<GrantTerms, 'attestations'>> {
  return {
    maxGrantSeconds: Math.min(...terms.map(({ maxGrantSeconds = DEFAULT_MAX_GRANT_SECONDS }) => maxGrantSeconds)),
    assurance: [...new Set(terms.flatMap(({ assurance = [] }) => assurance))],
  };
}

/** What `terms` ask a person to show, to compare by. */
const askedToShow = ({ attestations }: GrantTerms): string => JSON.stringify(attestations?.asks ?? []);

/**
 * The scopes `offer` asks together with `needed`, which one call needs: none where they are no scope of the list, or too
 * many for one request. One whose every tool has the person show what this call does not is left for a call that needs it.
 */
function askedWith(needed: readonly string[], offer: GrantRequestOffer): string[] {
  const { askTogether = {} } = offer;
  const shown = ['[]', askedToShow(offer)];
  const together = Object.keys(askTogether).filter((scope) => shown.includes(askedToShow(askTogether[scope]!)));
  const all = new Set([...needed, ...together]);
  return needed.some((scope) => Object.hasOwn(askTogether, scope)) && all.size <= GRANT_REQUEST_MAX_SCOPES ? together : [];
}

/**
 * `error`, a `needs_authorization` answer, with what its agent needs to ask a person for the grant:
 * - `audience`, the server's DID, which the agent addresses its proofs to, and `wallets`, the wallets
 *   the server lists;
 * - for `agentDid`, `signedRequest`, the request for the answer's scopes, and the answer's link with
 *   the request in its fragment. A `display.qrUrl` that is the answer's link stays its link;
 * - `approvalUrl`, where the offer's `approvalPage` gives one for the request.
 *
 * Give what the call says the agent `accepts` (its `_meta["org.kya-os/agent-accepts"]`) as it came: an agent
 * that takes a grant of less is asked for the offer's `askTogether` where the answer needs one of them. The
 * answer's own `scopes` stay what the call needs.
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
  accepts?: unknown,
): Promise<NeedsAuthorizationError> {
  const { identity, askTogether = {}, approvalPage, ...own } = offer;
  const wallets = [...new Set(offer.wallets)].slice(0, GRANT_REQUEST_MAX_WALLETS);
  if (wallets.length === 0 || didHost(identity.did) === undefined) return error;
  const answer = { ...error, audience: identity.did, wallets };
  if (agentDid === undefined) return answer;
  if (own.attestations !== undefined && !agentAccepts(accepts, ATTESTATIONS)) {
    return { reason: `This tool asks the person to show a ${kindsOf(own.attestations)}, which this agent does not say it can carry: it needs a newer release of its library`, ...answer };
  }
  const together = agentAccepts(accepts, NARROWER_GRANT) ? askedWith(error.scopes, offer) : [];
  const terms = together.length === 0 ? own : { ...own, ...strictestTerms([own, ...together.map((scope) => askTogether[scope]!)]) };
  let signedRequest: string;
  try {
    signedRequest = await signGrantRequest({ ...terms, identity, wallets, agentDid, scopes: [...error.scopes, ...together] });
  } catch (refused) {
    logger.warn(`[kya-os] A needs_authorization answer carries no signed request: ${loggedWords(refused)}`);
    return answer;
  }
  const approvalUrl = await pageFor(signedRequest, approvalPage);
  const authorizationUrl = grantRequestLink(error.authorizationUrl, signedRequest);
  const { display } = error;
  return {
    ...answer,
    signedRequest,
    ...(approvalUrl === undefined ? {} : { approvalUrl }),
    authorizationUrl,
    ...(display?.qrUrl === error.authorizationUrl ? { display: { ...display, qrUrl: authorizationUrl } } : {}),
  };
}

/** The server's own page for `signedRequest`, where it has one that gave an address. */
async function pageFor(signedRequest: string, approvalPage: GrantRequestOffer['approvalPage']): Promise<string | undefined> {
  try {
    return await approvalPage?.(signedRequest);
  } catch (refused) {
    logger.warn(`[kya-os] A needs_authorization answer carries no approvalUrl: ${loggedWords(refused)}`);
    return undefined;
  }
}
