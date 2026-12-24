/**
 * KYA-OS Middleware: where the wallet a server sends a person to has its page, by the wallet's DID
 * document. Both the challenge's link and the server's own approval page need it.
 */

import { resolveExplained } from "../delegation/did-resolution-failure.js";
import { readGrantRequestService } from "../delegation/grant-request-service.js";
import type { DIDResolver } from "../delegation/vc-verifier.types.js";
import { loggedWords } from "../utils/thrown-words.js";

/** How a wallet's DID document is read. */
export interface WalletReads {
  /** The gate's resolver, which reads the documents of the wallets the operator lists wherever they are. */
  readonly didResolver: DIDResolver;
  readonly dependencyTimeoutMs: number;
}

/** A wallet's page, or why its DID document names none just now, in words for the operator. */
export type SheetRead = { readonly sheet: string } | { readonly why: string };

/** Where `wallet` has its page, by its DID document. Under `development` the page may be on a local host. Never throws. */
export async function readSheet(wallet: string, { didResolver, dependencyTimeoutMs }: WalletReads, development: boolean): Promise<SheetRead> {
  try {
    const resolved = await resolveExplained(didResolver, wallet, undefined, dependencyTimeoutMs);
    if (resolved.document === null) return { why: `its DID document could not be read${resolved.why}` };
    const service = readGrantRequestService(resolved.document, wallet, { development });
    return service === undefined ? { why: "its DID document names no KyaOsGrantRequests service" } : { sheet: service.sheet };
  } catch (error) {
    return { why: `its DID document could not be read: ${loggedWords(error)}` };
  }
}
