/**
 * KYA-OS Middleware: the server's own page where a person approves (`delegation.approvalPage`).
 *
 * A wallet's link holds the whole grant request, about 900 characters, and takes a person from their
 * agent straight to a wallet. With a page of its own the server answers with a short link on its own
 * host, `<page>#<the request's id>`. The page asks the server what that request says, offers the wallet
 * beside the server's other ways to approve, and says when the agent has been let in.
 *
 * The server keeps two things for it, each for a quarter of an hour: the wallet's page, the signed request
 * and when the newest grant it knew then was made, under the request's id; and when the newest grant each
 * agent was let in under was made, for each scope, whoever made it. A store that fails costs the page
 * alone: the answer has the link it has without one, and a call that is let in waits for the store at
 * most once in {@link PAUSE_MS}.
 */

import type { AttestationAsked } from "../delegation/attestations-asked.js";
import { didHost, GRANT_REQUEST_CLOCK_SKEW_SECONDS, GRANT_REQUEST_MAX_SECONDS, readGrantRequest } from "../delegation/grant-request.js";
import { grantRequestLink } from "../delegation/grant-request-service.js";
import { logger } from "../logging/index.js";
import { defaultApprovalRequestStore, type ApprovalRequestStore } from "../providers/approval-request-store.js";
import type { DelegationCredential } from "../types/protocol.js";
import { answerWithinDeadline } from "../utils/deadline.js";
import { describeValue } from "../utils/describe-value.js";
import { given, MAX_NAME_LENGTH } from "../utils/guards.js";
import { isPrivateHost } from "../utils/private-network-rule.js";
import { loggedWords } from "../utils/thrown-words.js";
import { BoundedCache } from "../utils/ttl-cache.js";
import { includesCredentials, urlOf } from "../utils/url.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { readSheet, type WalletReads } from "./with-kya-os.wallet-sheet.js";

/** The server's own approval page, and where the server keeps what the page reads. */
export interface ApprovalPageSettings {
  /** The page's address, on the host the server's DID names. */
  readonly url: string;
  /** A store every instance of the server reads. Default one in memory, for a server of one instance. */
  readonly store?: ApprovalRequestStore;
}

/** What a server asks a person for an agent, as its approval page shows it. */
export interface ApprovalRequest {
  readonly id: string;
  /** The DID of the agent that asks. */
  readonly agent: string;
  readonly scopes: readonly string[];
  /** The longest the grant may last, in seconds. */
  readonly maxGrantSeconds: number;
  /** What the approval must meet, such as `passkey:webauthn`. */
  readonly assurance: readonly string[];
  /** What the person must show beside the grant: each kind, from which issuers, of what level, and why this server asks. Absent where it asks for nothing. */
  readonly attestations?: readonly AttestationAsked[];
  /** When the request ends, in seconds since the epoch. */
  readonly expires: number;
  /** The DID of the wallet that `sheetUrl` is a page of. */
  readonly wallet: string;
  /** The wallet's page, with the request in it: open it when the person chooses that wallet. */
  readonly sheetUrl: string;
  /**
   * `granted` once the server has let in a call of the agent under a grant made since the request, for
   * a scope it asks, whichever of the page's ways the person took. A grant the agent used before it
   * asked does not count. Else `ended` once `expires` has passed, and `open` before. It does not say who
   * approved, so match no account by it. A call may still be let in just after `ended`.
   */
  readonly state: "open" | "granted" | "ended";
}

/** The page, as the challenge, the gate and the host's page use it. */
export interface ApprovalPage {
  /** Its address with no request, for an agent that has proved nothing. */
  readonly url: string;
  /** Its address for `signedRequest`, a request this server signed, once that is kept; `undefined`, and a line in the log, where it is not. */
  offer(signedRequest: string): Promise<string | undefined>;
  /** Note `grant`, which verified, and under which a call for `scopeId` is let in. Never throws. */
  noteGrant(grant: DelegationCredential, scopeId: string): Promise<void>;
  /** The request `id`, or `undefined` for one the server does not know. Rejects where the store fails. */
  read(id: string): Promise<ApprovalRequest | undefined>;
}

/** The characters of a request's id. */
const REQUEST_ID_LENGTH = 24;
/** How long each thing is kept, in seconds: the longest a request is open, and the 300 seconds an agent has to collect a grant given at its end. */
const KEPT_SECONDS = GRANT_REQUEST_MAX_SECONDS + 300;
/** How long no grant is noted once the store has failed, in milliseconds. */
const PAUSE_MS = 30_000;
/** The most grants one instance remembers to have noted. */
const NOTED_MAX = 1_000;

/** The setting `setting` of the server `serverDid`, checked as the middleware is created. */
function checkedSettings(setting: unknown, serverDid: string, wallets: readonly string[]): { readonly url: string; readonly store?: ApprovalRequestStore } {
  const refuse = (why: string): TypeError => new TypeError(`[kya-os] delegation.approvalPage ${why}`);
  if (wallets.length === 0) throw refuse("is where a person's wallet is offered, and needs a wallet in delegation.trustedRootWallets");
  const host = didHost(serverDid);
  if (host === undefined) throw refuse(`needs a server whose DID names its host, a did:web or a did:webvh, and this one is ${describeValue(serverDid)}`);
  const address = typeof setting === "string" ? setting : given(setting, "url");
  const url = urlOf(address as string);
  if (url === undefined) throw refuse(`must be the page's full address, or { url, store } (got url ${describeValue(address)})`);
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isPrivateHost(url.hostname))) {
    throw refuse(`must be an https address, or http on a local host (got ${describeValue(address)})`);
  }
  if (url.host !== host) {
    throw refuse(`is on ${describeValue(url.host)}, and must be on ${describeValue(host)}, the host the server's DID names, or no agent shows it. For a page on another host, redirect there from one on this`);
  }
  if (includesCredentials(url)) throw refuse("must have no user or password in it");
  if (url.href.includes("#")) throw refuse("must have no fragment: the request's id goes there");
  if (url.href.length + 1 + REQUEST_ID_LENGTH > MAX_NAME_LENGTH) throw refuse(`is too long: with a request's id an agent shows at most ${MAX_NAME_LENGTH} characters`);
  const store = typeof setting === "string" ? undefined : given(setting, "store");
  if (store === undefined) return { url: url.href };
  if (typeof given(store, "get") !== "function" || typeof given(store, "set") !== "function") {
    throw refuse(`needs a store with get(key) and set(key, value, ttlSeconds) (got ${describeValue(store)})`);
  }
  return { url: url.href, store: store as ApprovalRequestStore };
}

/** The server's approval page, or `undefined` where it sets none. */
export function createApprovalPage({ identity, cryptoProvider, delegationConfig, development }: MiddlewareDeps, reads: WalletReads): ApprovalPage | undefined {
  if (delegationConfig?.approvalPage === undefined) return undefined;
  const { url, store = defaultApprovalRequestStore() } = checkedSettings(delegationConfig.approvalPage, identity.did, delegationConfig.trustedRootWallets ?? []);

  const ask = <T>(call: () => Promise<T>): Promise<T> => answerWithinDeadline("the store of delegation.approvalPage", call, reads.dependencyTimeoutMs);
  /** The key a thing of this server is kept under. A digest, so that keys are of one length however long a DID is. */
  const keyOf = async (...of: string[]): Promise<string> =>
    `kya-os:approval:${await cryptoProvider.hash(new TextEncoder().encode(JSON.stringify([identity.did, ...of])))}`;
  /** What the store keeps under the key {@link keyOf} makes, and `""` for nothing. */
  const kept = async (...of: string[]): Promise<string> => (await ask(async () => store.get(await keyOf(...of)))) ?? "";
  /** When the newest grant noted for `agent` and any of `scopes` was made, in milliseconds, or 0 for none. */
  const newestGrantAt = async (agent: string, scopes: readonly string[]): Promise<number> =>
    Math.max(0, ...(await Promise.all(scopes.map(async (scope) => Date.parse(await kept("grant", agent, scope)) || 0))));

  /** When the newest grant this instance noted was made, by its key. */
  const noted = new BoundedCache<number>({ maxEntries: NOTED_MAX });
  let pausedUntil = 0;

  return {
    url,
    async offer(signedRequest) {
      const { jti, aud, sub: agent, scopes } = readGrantRequest(signedRequest)!;
      let why: string;
      try {
        const read = await readSheet(aud[0]!, reads, development);
        if ("sheet" in read) {
          const before = await newestGrantAt(agent, scopes);
          const key = await keyOf("request", jti);
          await ask(() => store.set(key, `${read.sheet} ${signedRequest} ${before}`, KEPT_SECONDS));
          return `${url}#${jti}`;
        }
        why = `of the wallet ${describeValue(aud[0])}, ${read.why}`;
      } catch (error) {
        why = loggedWords(error);
      }
      logger.warn(`[kya-os] An agent shows the wallet's page and not delegation.approvalPage: ${why}`);
      return undefined;
    },
    async noteGrant({ issuanceDate, credentialSubject }, scopeId) {
      const madeAt = Date.parse(issuanceDate);
      const now = Date.now();
      // No request is kept that is older than this, so no page waits for an older grant.
      if (!(madeAt > now - KEPT_SECONDS * 1000) || now < pausedUntil) return;
      try {
        const key = await keyOf("grant", credentialSubject.id, scopeId);
        if ((noted.get(key) ?? 0) >= madeAt) return;
        if ((await newestGrantAt(credentialSubject.id, [scopeId])) < madeAt) await ask(() => store.set(key, new Date(madeAt).toISOString(), KEPT_SECONDS));
        noted.set(key, madeAt, now + KEPT_SECONDS * 1000);
      } catch (error) {
        pausedUntil = now + PAUSE_MS;
        logger.warn(`[kya-os] delegation.approvalPage was not told of a grant, so it goes on waiting for it: ${loggedWords(error)}`);
      }
    },
    async read(id) {
      if (typeof id !== "string" || id.length !== REQUEST_ID_LENGTH) return undefined;
      // 1.31.0 kept no third part.
      const [sheet, signedRequest, before = "0"] = (await kept("request", id)).split(" ");
      const request = readGrantRequest(signedRequest);
      if (request?.jti !== id || request.iss !== identity.did) return undefined;
      const { sub: agent, scopes, maxGrantSeconds, assurance, attestations, exp: expires, iat } = request;
      const madeAt = await newestGrantAt(agent, scopes);
      // A wallet's clock may be behind, so a grant dated a little before the request counts, but none the server knew when it asked.
      const isAnswered = madeAt >= (iat - GRANT_REQUEST_CLOCK_SKEW_SECONDS) * 1000 && madeAt > Number(before);
      return {
        id, agent, scopes, maxGrantSeconds, assurance, expires,
        ...(attestations === undefined ? {} : { attestations }),
        wallet: request.aud[0]!,
        sheetUrl: grantRequestLink(sheet!, signedRequest!),
        state: isAnswered ? "granted" : expires * 1000 <= Date.now() ? "ended" : "open",
      };
    },
  };
}
