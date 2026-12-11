/** Stub: the names the cases ask for, with no behaviour. */
import type { DIDResolver } from './vc-verifier.types.js';
import { refusal, type Checked } from '../utils/refusal.js';

export interface GrantRequestInput {
  readonly identity: { readonly did: string; readonly kid: string; readonly privateKey: string | CryptoKey };
  readonly wallets: readonly string[];
  readonly agentDid: string;
  readonly scopes: readonly string[];
  readonly maxGrantSeconds?: number;
  readonly assurance?: readonly string[];
  readonly returnTo?: string;
  readonly now?: number;
}
export interface GrantRequest { readonly kid: string }
export type GrantRequestFault = string;
export async function signGrantRequest(_input: GrantRequestInput): Promise<string> { return 'e30.e30.'; }
export function readGrantRequest(_request: unknown): GrantRequest | undefined { return undefined; }
export function grantRequestFault(_request: GrantRequest, _by: { wallet: string; assurance: readonly string[]; now?: number }): GrantRequestFault | undefined { return 'stub'; }
export async function verifyGrantRequestSignature(_request: unknown, _options: { didResolver: DIDResolver; timeoutMs?: number }): Promise<Checked> {
  return refusal('delegation_invalid', 'stub');
}
