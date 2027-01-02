/**
 * Why an agent could not have a person asked for a grant, or did not take what it was given.
 * - `server_unnamed`: the server says it needs a grant and not which DID it has.
 * - `server_elsewhere`: the server names another DID than the one the agent was told, or one of
 *   another host than the agent called, so a proof made for it could be passed on to that host.
 * - `server_unavailable`: the server's DID document could not be read, so its request was not checked.
 * - `request_missing`: the server answered the agent's proof with no signed request. The message has the server's
 *   reason where it gave one, as where none of its wallets can show what a tool asks for, and its log says why.
 * - `request_invalid`: the request is not the server's, not for this agent, not in the format, or over.
 * - `wallet_not_allowed`: the server lists no wallet this agent may go to.
 * - `wallet_unavailable`: the wallet names no address, could not be reached, or answered out of form.
 * - `wallet_refused`: the wallet refused, with the code in {@link GrantAgentError.walletCode}.
 * - `grant_invalid`: what the wallet gave is not the grant that was asked for.
 * - `issuer_changed`: the grant is of another issuer than the agent's first, and it was not taken: no `onIssuerChange` was given, or it answered no, threw, or
 *   did not answer in time. The one-time code is spent; a new request is approved.
 * The two that end in `_unavailable` may pass: the same call may succeed later.
 */
export type GrantAgentFault =
  | 'server_unnamed'
  | 'server_elsewhere'
  | 'server_unavailable'
  | 'request_missing'
  | 'request_invalid'
  | 'wallet_not_allowed'
  | 'wallet_unavailable'
  | 'wallet_refused'
  | 'grant_invalid'
  | 'issuer_changed';

/** An error a {@link createGrantAgent} agent throws, with the fault it stands for. Its message holds no secret, and may be shown to a person or a model. */
export class GrantAgentError extends Error {
  override readonly name = 'GrantAgentError';

  constructor(
    readonly fault: GrantAgentFault,
    message: string,
    /** The wallet's own code for a `wallet_refused`, where it gave one. */
    readonly walletCode?: string,
  ) {
    super(message);
  }
}
