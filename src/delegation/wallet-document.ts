/** A listed wallet's DID document, for what a server reads of it: its page, and the kinds of credential it shows. */

import { loggedWords } from '../utils/thrown-words.js';
import { resolveExplained } from './did-resolution-failure.js';
import type { DIDDocument, DIDResolver } from './vc-verifier.types.js';

/** How a wallet's DID document is read. */
export interface WalletReads {
  /** The gate's resolver, which reads the documents of the wallets the operator lists wherever they are. */
  readonly didResolver: DIDResolver;
  readonly dependencyTimeoutMs: number;
}

/** The DID document of `wallet`, or why it could not be read just now, in words for the operator. Never throws. */
export async function readWalletDocument(
  wallet: string,
  { didResolver, dependencyTimeoutMs }: WalletReads,
): Promise<{ readonly document: DIDDocument } | { readonly why: string }> {
  try {
    const resolved = await resolveExplained(didResolver, wallet, undefined, dependencyTimeoutMs);
    return resolved.document === null ? { why: `its DID document could not be read${resolved.why}` } : { document: resolved.document };
  } catch (error) {
    return { why: `its DID document could not be read: ${loggedWords(error)}` };
  }
}
