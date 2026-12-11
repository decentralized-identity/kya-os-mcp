/** Stub. */
import type { CryptoProvider, FetchProvider } from '../providers/base.js';
import type { ProofAgentIdentity } from '../proof/generator.js';

export interface AgentRequest { readonly method: string; readonly params: Readonly<Record<string, unknown>> }
export interface HeldGrant {
  readonly grant: string;
  readonly entryNote: string;
  readonly server: string;
  readonly scopes: readonly string[];
  readonly expires?: number;
}
export type CollectOutcome =
  | { readonly state: 'waiting' | 'code-needed' | 'code-wrong' | 'code-unreadable' | 'held' }
  | { readonly state: 'ended'; readonly why: 'declined' | 'expired' | 'ended' | 'unknown' };
export interface GrantApproval {
  readonly id: string;
  readonly url: string;
  readonly wallet: string;
  readonly server: string;
  readonly scopes: readonly string[];
  readonly expires: number;
  collect(code?: string): Promise<CollectOutcome>;
}
export type GrantAgentOutcome<Result> =
  | { readonly state: 'answered'; readonly result: Result }
  | { readonly state: 'approval-needed'; readonly approval: GrantApproval }
  | { readonly state: 'tool-needed'; readonly server: string; readonly wallets: readonly string[] }
  | { readonly state: 'refused'; readonly error: string; readonly reason?: string };
export interface GrantAgentOptions<Result> {
  readonly identity: ProofAgentIdentity;
  readonly crypto: CryptoProvider;
  readonly serverUrl: string;
  readonly send: (request: AgentRequest) => Promise<Result>;
  readonly serverDid?: string;
  readonly name?: string;
  readonly loopback?: string;
  readonly wallets?: readonly string[];
  readonly grants?: readonly HeldGrant[];
  readonly fetchProvider?: FetchProvider;
  readonly development?: boolean;
  readonly timeoutMs?: number;
}
export interface GrantAgent<Result> {
  readonly grants: readonly HeldGrant[];
  request(request: AgentRequest): Promise<GrantAgentOutcome<Result>>;
}
export function createGrantAgent<Result>(options: GrantAgentOptions<Result>): GrantAgent<Result> {
  return { grants: [], request: async (request) => ({ state: 'answered', result: await options.send(request) }) };
}
