/**
 * KYA-OS Middleware: where the wallet a server sends a person to has its page, by the wallet's DID
 * document. Both the challenge's link and the server's own approval page need it.
 */

import { readGrantRequestService } from "../delegation/grant-request-service.js";
import { readWalletDocument, type WalletReads } from "../delegation/wallet-document.js";

export type { WalletReads } from "../delegation/wallet-document.js";

/** A wallet's page, or why its DID document names none just now, in words for the operator. */
export type SheetRead = { readonly sheet: string } | { readonly why: string };

/** Where `wallet` has its page, by its DID document. Under `development` the page may be on a local host. Never throws. */
export async function readSheet(wallet: string, reads: WalletReads, development: boolean): Promise<SheetRead> {
  const read = await readWalletDocument(wallet, reads);
  if ("why" in read) return read;
  const service = readGrantRequestService(read.document, wallet, { development });
  return service === undefined ? { why: "its DID document names no KyaOsGrantRequests service" } : { sheet: service.sheet };
}
