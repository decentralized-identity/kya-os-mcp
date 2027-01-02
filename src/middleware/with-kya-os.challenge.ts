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

import type { AttestationCheck } from "../delegation/attestations-asked.js";
import { grantRequestLink } from "../delegation/grant-request-service.js";
import { kindsOf, offerGrantRequest, strictestTerms, type GrantTerms } from "../delegation/grant-request-offer.js";
import { assertGrantRequestTerms, didHost, GRANT_REQUEST_MAX_SCOPES, isGrantScope, type GrantRequestTerms } from "../delegation/grant-request.js";
import { logger } from "../logging/index.js";
import { createNeedsAuthorizationError } from "../types/protocol.js";
import { describeValue } from "../utils/describe-value.js";
import { given, isRecord } from "../utils/guards.js";
import type { ApprovalPage } from "./with-kya-os.approval-page.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import type { GrantLookup } from "./with-kya-os.grants.js";
import { withoutOutcomeMeta } from "./with-kya-os.session.js";
import type { KyaOsChallengeFormatter, KyaOsToolResult } from "./with-kya-os.types.js";
import { readSheet, type WalletReads } from "./with-kya-os.wallet-sheet.js";

/** What a tool wrapped with `wrapWithDelegation` needs, and how its challenge is written. */
export interface DelegationGateConfig extends GrantRequestTerms {
  scopeId: string;
  /** What the person must show beside the grant. See `wrapWithDelegation`'s `attestations`. */
  attestations?: AttestationCheck;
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
   * Give it the DID of the agent whose holder proof over the call verified, if one did, and what the
   * call says that agent accepts, which decides whether it is asked for `delegation.askTogether`.
   * With `keptUnchecked`, what is said where a grant kept for the call could not be checked just now,
   * the challenge says it too, so that a client can try again before it has the person asked.
   *
   * @throws {TypeError} for a term of a grant request that no wallet would take, for one on a server
   *   that lists no wallet, for a tool with no `consentUrl` where no wallet's address can stand in, and
   *   for one that asks for a checked person where no person could ever be asked.
   */
  /** Have the log say which of the wallets listed cannot show what the tools wrapped so far ask for. Each is looked at once, and nothing waits for it. */
  lookAhead(): void;
  forTool(toolName: string, config: DelegationGateConfig): (provenAgent?: string, accepts?: unknown, keptUnchecked?: GrantLookup["keptUnchecked"]) => Promise<Challenge>;
}

/** The terms a tool sets, of those a grant request has. */
const TERMS = ["maxGrantSeconds", "assurance", "returnTo", "attestations"] as const;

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

/** `delegation.askTogether`, checked as the middleware is created: none where it is not set. */
function checkedAskTogether(list: readonly string[] | undefined, wallets: readonly string[]): readonly string[] {
  if (list === undefined) return [];
  const refuse = (why: string): TypeError => new TypeError(`[kya-os] delegation.askTogether ${why}`);
  if (wallets.length === 0) throw refuse("is what a person's wallet is asked, and needs a wallet in delegation.trustedRootWallets");
  if (!Array.isArray(list) || list.length < 2 || list.length > GRANT_REQUEST_MAX_SCOPES) {
    throw refuse(`must list 2 to ${GRANT_REQUEST_MAX_SCOPES} scopes (got ${Array.isArray(list) ? list.length : describeValue(list)})`);
  }
  for (const [at, scope] of list.entries()) {
    if (!isGrantScope(scope)) throw refuse(`names ${describeValue(scope)}, which a person cannot be asked for: a scope is resource:action`);
    if (list.indexOf(scope) !== at) throw refuse(`names ${describeValue(scope)} twice`);
  }
  return [...list];
}

export function createChallengeBuilder(deps: MiddlewareDeps, reads: WalletReads, approvalPage?: ApprovalPage): ChallengeBuilder {
  const { identity, cryptoProvider, delegationConfig, development } = deps;
  const wallets = delegationConfig?.trustedRootWallets ?? [];
  const [firstWallet] = wallets;
  const emptyList = delegationConfig?.trustedRootWallets !== undefined && wallets.length === 0;
  if (emptyList) logger.warn(`[kya-os] ${TAKES_NO_PERSON}`);
  // What a request says of the server in its `rules` is true of every server that lists wallets: a grant
  // a wallet admitted needs its agent's proof, taken once (./with-kya-os.holder.ts), whatever else is set.
  const signs = wallets.length > 0 && didHost(identity.did) !== undefined;
  const askTogether = checkedAskTogether(delegationConfig?.askTogether, wallets);
  /** What the wrapped tools ask for each scope that is asked together: a scope no tool needs has nothing here, and is not asked. */
  const together = new Map<string, GrantTerms>();
  let toldUnused = false;
  /** What the tools wrapped ask a person to show, until the wallets have been looked at for it. */
  const unlooked = new Set<AttestationCheck>();
  const lookAhead = (): void => {
    for (const attestations of unlooked) attestations.lookAhead(wallets, { ...reads, development });
    unlooked.clear();
  };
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

  /** Those of the wallets listed that a request with `attestations` may name, read anew for each: a wallet may learn to show a kind. */
  const walletsFor = async (attestations: AttestationCheck | undefined): Promise<readonly string[]> => {
    if (attestations === undefined) return wallets;
    lookAhead();
    return attestations.walletsTaking(wallets, { ...reads, development });
  };

  /** The address of `wallet`'s sheet, or of its host, with a warning, where its DID document names none just now. */
  async function sheetOf(wallet: string): Promise<string> {
    const read = await readSheet(wallet, reads, development);
    if ("sheet" in read) return read.sheet;
    logger.warn(`[kya-os] A grant request links to the host of wallet ${describeValue(wallet)}, not to its sheet: ${read.why}`);
    return `https://${didHost(wallet)}/`;
  }

  return {
    lookAhead,
    forTool(toolName, config) {
      const { scopeId, consentUrl, formatChallenge, maxGrantSeconds, assurance, returnTo, attestations } = config;
      const tool = `wrapWithDelegation("${toolName}")`;
      const set = TERMS.filter((term) => config[term] !== undefined);
      if (wallets.length === 0 && set.length > 0) {
        throw new TypeError(`[kya-os] ${tool}: ${set.join(", ")} says what a person's wallet is asked, and ${emptyList ? LISTS_NO_WALLET : "needs delegation.trustedRootWallets"}`);
      }
      if (attestations !== undefined && typeof given(attestations, "check") !== "function") {
        throw new TypeError(`[kya-os] ${tool}: attestations (${describeValue(attestations)}) is not what checkedPerson of @kya-os/mcp/checked-person returns`);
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
      if (attestations !== undefined && !asksWallet) {
        throw new TypeError(
          `[kya-os] ${tool}: attestations asks a person to show a ${kindsOf(attestations)}, and nobody could be asked: ` +
            (signs ? `the scope ${describeValue(scopeId)} is not one a person can be asked for, which is resource:action` : "the server's DID is not a did:web or a did:webvh, so it signs no grant request"),
        );
      }
      if (attestations !== undefined) unlooked.add(attestations);
      if (signs && !asksWallet) {
        logger.warn(
          `[kya-os] ${tool} signs no grant request: its scope ${describeValue(scopeId)} is not one a person can be asked for, which is resource:action, each half 1 to 128 of A-Z, a-z, 0-9, _, . and -`,
        );
      }

      if (askTogether.includes(scopeId)) {
        const before = together.get(scopeId);
        // Worth having without a check as soon as one of its tools needs none.
        const shown = before === undefined ? attestations : attestations && before.attestations;
        together.set(scopeId, { ...strictestTerms(before === undefined ? [terms] : [terms, before]), attestations: shown });
      }

      return async (provenAgent, accepts, keptUnchecked) => {
        const unused = askTogether.filter((scope) => !together.has(scope));
        if (unused.length > 0 && !toldUnused) {
          toldUnused = true;
          logger.warn(`[kya-os] delegation.askTogether names ${unused.map((scope) => describeValue(scope)).join(", ")}, which no wrapped tool needs, so nobody is asked for it`);
        }
        const message = `Tool "${toolName}" requires delegation with scope: ${scopeId}`;
        const asking = asksWallet && provenAgent !== undefined;
        const taking = asking ? await walletsFor(attestations) : wallets;
        const [first = firstWallet] = taking;
        const unoffered = createNeedsAuthorizationError({
          message,
          authorizationUrl: consentUrl ?? approvalPage?.url ?? (await sheetOf(first!)),
          resumeToken: await resumeToken(),
          expiresAt: Math.floor(Date.now() / 1000) + 300,
          scopes: [scopeId],
          ...(taking.length === 0 && asking && { reason: `This tool asks the person to show a ${kindsOf(attestations!)}, and none of the wallets this server lists shows one` }),
          ...keptUnchecked,
        });
        let authError = await offerGrantRequest(
          unoffered,
          { ...terms, attestations, identity, wallets: taking.length === 0 ? wallets : taking, askTogether: Object.fromEntries(together), ...(approvalPage === undefined ? {} : { approvalPage: approvalPage.offer }) },
          asking && taking.length > 0 ? provenAgent : undefined,
          accepts,
        );
        // The server's page reads a request by its id, so one it could not keep goes to the wallet's page, which reads it from the link.
        if (consentUrl === undefined && approvalPage !== undefined && authError.signedRequest !== undefined) {
          authError = { ...authError, authorizationUrl: authError.approvalUrl ?? grantRequestLink(await sheetOf(first!), authError.signedRequest) };
        }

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
