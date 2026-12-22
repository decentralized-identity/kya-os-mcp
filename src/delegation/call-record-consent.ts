import type { DelegationCredential } from '../types/protocol.js';

/**
 * Read the person's choice from an already verified grant. The signed choice is for
 * this credential and the wallet that admitted it. Never take a destination from
 * the metadata, infer consent from service discovery or inherit it down a chain.
 */
export function isCallRecordGrant(vc: DelegationCredential, wallet: string | undefined): boolean {
  const delegation = vc.credentialSubject.delegation;
  const metadata = delegation.metadata;
  return typeof wallet === 'string' && wallet.length > 0 &&
    delegation.parentId === undefined && delegation.parentCredentialDigest === undefined &&
    Object.hasOwn(delegation, 'metadata') && metadata !== null && typeof metadata === 'object' &&
    !Array.isArray(metadata) && Object.hasOwn(metadata, 'callRecords') && metadata.callRecords === wallet;
}
