/** Stub: the names the cases ask for, with no behaviour. */
import type { DIDDocument } from './vc-verifier.types.js';

export interface GrantRequestService { readonly requests: string; readonly sheet: string }
export function readGrantRequestService(_document: DIDDocument, _wallet: string, _options: { readonly development?: boolean } = {}): GrantRequestService | undefined { return undefined; }
export function grantRequestLink(_address: string, _request: string): string { return ''; }
