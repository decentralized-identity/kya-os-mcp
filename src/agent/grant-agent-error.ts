/** Stub. */
export type GrantAgentFault =
  | 'server_unnamed' | 'server_elsewhere' | 'request_missing' | 'request_invalid'
  | 'wallet_not_allowed' | 'wallet_unavailable' | 'wallet_refused' | 'grant_invalid';
export class GrantAgentError extends Error {
  constructor(readonly fault: GrantAgentFault, message: string, readonly walletCode?: string) { super(message); }
}
