/** Stub: the names the cases ask for, with no behaviour. */
import type { NeedsAuthorizationError } from '../types/protocol.js';
import type { GrantRequestInput, GrantRequestTerms } from './grant-request.js';

export interface GrantRequestOffer extends GrantRequestTerms {
  readonly identity: GrantRequestInput['identity'];
  readonly wallets: readonly string[];
}
export async function offerGrantRequest(error: NeedsAuthorizationError, _offer: GrantRequestOffer, _agentDid?: string): Promise<NeedsAuthorizationError> { return error; }
