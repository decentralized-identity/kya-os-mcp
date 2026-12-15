/**
 * KYA-OS Middleware: the `needs_authorization` challenge a delegated tool answers a call with that
 * carries no delegation and resolves no stored grant.
 *
 * A server that lists wallets (`delegation.trustedRootWallets`) takes a person's grant, so its answer
 * also names the server and those wallets, and, for an agent whose holder proof the call carried, it
 * holds the grant request the server signed for that agent (../delegation/grant-request-offer.ts).
 * What would keep a request from being signed is settled as the middleware is created and as a tool
 * is wrapped: a setting no wallet would take throws there, and one that only leaves the answer
 * without a request is told to the operator once.
 */

import { callRecordServerOnWeb } from "../delegation/call-record-service.js";
import { resolveExplained } from "../delegation/did-resolution-failure.js";
import { readGrantRequestService } from "../delegation/grant-request-service.js";
import { offerGrantRequest } from "../delegation/grant-request-offer.js";
import { assertGrantRequestTerms, didHost, isGrantScope, type GrantRequestTerms } from "../delegation/grant-request.js";
import type { DIDResolver } from "../delegation/vc-verifier.types.js";
import { logger } from "../logging/index.js";
import { createNeedsAuthorizationError } from "../types/protocol.js";
import { describeValue } from "../utils/describe-value.js";
import { isRecord } from "../utils/guards.js";
import { loggedWords } from "../utils/thrown-words.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { withoutOutcomeMeta } from "./with-kya-os.session.js";
import type { KyaOsChallengeFormatter, KyaOsToolResult } from "./with-kya-os.types.js";

/** What a tool wrapped with `wrapWithDelegation` needs, and how its challenge is written. */
export interface DelegationGateConfig extends GrantRequestTerms {
  scopeId: string;
  consentUrl?: string;
  formatChallenge?: KyaOsChallengeFormatter;
}

/** A challenge before it is signed, and the message its proof records. */
export interface Challenge {
  challenge: KyaOsToolResult;
  message: string;
}

/** Builds the challenge of each wrapped tool. */
export interface ChallengeBuilder {
  /**
   * Check `config` as `toolName` is wrapped, and give what builds its challenge: a fresh resume token,
   * a 5-minute expiry, and the result to emit (respecting `config.formatChallenge`, which falls back
   * to the default JSON challenge if it throws or returns neither content nor a challenge result).
   * Give it the DID of the agent whose holder proof over the call verified, if one did.
   *
   * @throws {TypeError} for a term of a grant request that no wallet would take, for one on a server
   *   that lists no wallet, and for a tool with no `consentUrl` where no wallet's address can stand in.
   */
  forTool(toolName: string, config: DelegationGateConfig): (provenAgent?: string) => Promise<Challenge>;
}

/** How the challenge finds a wallet's sheet. */
export interface WalletReads {
  /** The gate's resolver, which reads the documents of the wallets the operator lists wherever they are. */
  readonly didResolver: DIDResolver;
  readonly dependencyTimeoutMs: number;
}

/** The terms a tool sets, of those a grant request has. */
const TERMS = ["maxGrantSeconds", "assurance", "returnTo"] as const;

/** What an operator is told of a `trustedRootWallets` that is set and empty. */
const LISTS_NO_WALLET = "delegation.trustedRootWallets lists no wallet";
const TAKES_NO_PERSON = `${LISTS_NO_WALLET}, so no person's grant can be taken through one`;

/**
 * The challenge result a `formatChallenge` hook returned, in either form: its
 * content alone (an array), or content with `structuredContent`, `isError` and
 * `_meta`. All of it is set before the challenge is signed. The `_meta`
 * members only the middleware may set are dropped, never trusted. Undefined
 * for a value of neither form.
 */
function toChallengeResult(formatted: unknown): KyaOsToolResult | undefined {
  if (Array.isArray(formatted)) return { content: formatted };
  if (!isRecord(formatted) || !Array.isArray(formatted.content)) return undefined;
  const { content, structuredContent, isError, _meta } = formatted;
  return withoutOutcomeMeta({
    content,
    ...(isRecord(structuredContent) ? { structuredContent } : {}),
    ...(typeof isError === "boolean" ? { isError } : {}),
    ...(isRecord(_meta) ? { _meta } : {}),
  });
}

export function createChallengeBuilder(deps: MiddlewareDeps, { didResolver, dependencyTimeoutMs }: WalletReads): ChallengeBuilder {
  const { identity, cryptoProvider, delegationConfig, development } = deps;
  const wallets = delegationConfig?.trustedRootWallets ?? [];
  const [firstWallet] = wallets;
  const emptyList = delegationConfig?.trustedRootWallets !== undefined && wallets.length === 0;
  if (emptyList) logger.warn(`[kya-os] ${TAKES_NO_PERSON}`);
  // What a request says of the server in its `rules` is true of every server that lists wallets: a grant
  // a wallet admitted needs its agent's proof, taken once (./with-kya-os.holder.ts), whatever else is set.
  const signs = wallets.length > 0 && didHost(identity.did) !== undefined;
  // A request states that the server sends call records only where it has a sink for them and a wallet can check them.
  const records = delegationConfig?.callRecords !== undefined && callRecordServerOnWeb(identity.did);
  if (wallets.length > 0 && !signs) {
    logger.warn(
      "[kya-os] delegation.trustedRootWallets is set, but this server signs no grant request: its DID is not a did:web or a did:webvh, so a person could be shown no host to approve",
    );
  }

  /** A fresh resume token, in the form of a UUID. */
  async function resumeToken(): Promise<string> {
    const hex = Array.from(await cryptoProvider.randomBytes(16)).map((b) => b.toString(16).padStart(2, "0")).join("");
    return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
  }

  /** The address of `wallet`'s sheet, or of its host, with a warning, where its DID document names none just now. */
  async function sheetOf(wallet: string): Promise<string> {
    let why = "its DID document names no KyaOsGrantRequests service";
    try {
      const resolved = await resolveExplained(didResolver, wallet, undefined, dependencyTimeoutMs);
      const service = resolved.document === null ? undefined : readGrantRequestService(resolved.document, wallet, { development });
      if (service !== undefined) return service.sheet;
      if (resolved.document === null) why = `its DID document could not be read${resolved.why}`;
    } catch (error) {
      why = `its DID document could not be read: ${loggedWords(error)}`;
    }
    logger.warn(`[kya-os] A grant request links to the host of wallet ${describeValue(wallet)}, not to its sheet: ${why}`);
    return `https://${didHost(wallet)}/`;
  }

  return {
    forTool(toolName, config) {
      const { scopeId, consentUrl, formatChallenge, maxGrantSeconds, assurance, returnTo } = config;
      const tool = `wrapWithDelegation("${toolName}")`;
      const set = TERMS.filter((term) => config[term] !== undefined);
      if (wallets.length === 0 && set.length > 0) {
        throw new TypeError(`[kya-os] ${tool}: ${set.join(", ")} says what a person's wallet is asked, and ${emptyList ? LISTS_NO_WALLET : "needs delegation.trustedRootWallets"}`);
      }
      const terms: GrantRequestTerms = { maxGrantSeconds, assurance, returnTo };
      if (set.length > 0) assertGrantRequestTerms(identity.did, terms);
      if (consentUrl === undefined && emptyList) {
        throw new TypeError(
          `[kya-os] ${tool}: ${TAKES_NO_PERSON} and no address stands in for consentUrl. List a wallet, or set consentUrl`,
        );
      }
      if (consentUrl === undefined && (firstWallet === undefined || didHost(firstWallet) === undefined)) {
        throw new TypeError(
          `[kya-os] ${tool}: consentUrl may be left out only where the first of delegation.trustedRootWallets is a did:web or a did:webvh, whose address stands in for it`,
        );
      }
      const asksWallet = signs && isGrantScope(scopeId);
      if (signs && !asksWallet) {
        logger.warn(
          `[kya-os] ${tool} signs no grant request: its scope ${describeValue(scopeId)} is not one a person can be asked for, which is resource:action, each half 1 to 128 of A-Z, a-z, 0-9, _, . and -`,
        );
      }

      return async (provenAgent) => {
        const message = `Tool "${toolName}" requires delegation with scope: ${scopeId}`;
        const unoffered = createNeedsAuthorizationError({
          message,
          authorizationUrl: consentUrl ?? (await sheetOf(firstWallet!)),
          resumeToken: await resumeToken(),
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          scopes: [scopeId],
        });
        const authError = await offerGrantRequest(unoffered, { ...terms, records, identity, wallets }, asksWallet ? provenAgent : undefined);

        // formatChallenge lets a server render the challenge (e.g. a markdown
        // link for LLM clients, or an error result with structuredContent) BEFORE
        // it is signed, so the proof binds exactly what the client receives. A
        // throwing hook, or one returning neither form, gets the default challenge.
        let challenge: KyaOsToolResult = { content: [{ type: "text", text: JSON.stringify(authError) }] };
        if (formatChallenge) {
          try {
            const formatted = toChallengeResult(formatChallenge(authError));
            if (formatted) {
              challenge = formatted;
            } else {
              logger.error(
                "[kya-os] formatChallenge returned neither content nor a challenge result; using the default challenge",
                { tool: toolName },
              );
            }
          } catch (error) {
            logger.error("[kya-os] formatChallenge threw; using the default challenge", {
              tool: toolName,
              error: error instanceof Error ? error.message : String(error),
            });
          }
        }
        return { challenge, message };
      };
    },
  };
}
