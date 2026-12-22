/**
 * An agent that calls one MCP server and, where the server needs a grant a person gives, has that
 * person asked: it takes the request the server signed (../delegation/grant-request.ts) to the wallet
 * the request names, gives its host the page to show the person, the server's own where it has one and
 * else the wallet's, collects the grant with the one-time code the wallet gave them, and makes each
 * later call with the grant.
 *
 * It sends nothing itself: the host gives it a `send`, over whatever MCP client it has. What it adds to
 * a request rides the request's `params._meta`, outside the tool's arguments, so a model that writes
 * the arguments sees none of it. It proves itself with a proof of that one request, and sends one only
 * to a server whose DID names the address it calls.
 *
 * It never waits for the person, who may take minutes: a call that needs them comes back at once with
 * an approval, and the same call made again once the grant is held runs.
 */

import type { ReadGrantRequest } from '../delegation/grant-request.js';
import { generateRequestProof } from '../delegation/holder-binding.js';
import { ATTESTATIONS, NARROWER_GRANT } from '../delegation/agent-accepts.js';
import {
  KYA_OS_AGENT_ACCEPTS_META_KEY, KYA_OS_DELEGATION_META_KEY, KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY, KYA_OS_SHOWING_META_KEY,
} from '../middleware/request-meta.js';
import type { ProofAgentIdentity } from '../proof/generator.js';
import type { CryptoProvider, FetchProvider } from '../providers/base.js';
import { RuntimeFetchProvider } from '../providers/runtime-fetch.js';
import { dependencyTimeout } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { developmentMode } from '../utils/development-mode.js';
import { wholeNumberOption } from '../utils/whole-number-option.js';
import { isRecord } from '../utils/guards.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { asAgentName } from './agent-name.js';
import { readGrantCode } from './grant-code.js';
import { GrantAgentError } from './grant-agent-error.js';
import { heldGrantOf, restoreGrant, type HeldGrant, type IssuedGrant } from './held-grant.js';
import { createIssuerKeeper, type IssuerChange } from './issuer-keeper.js';
import { ATTESTATION_REQUIRED, grantRefusalIn, INSUFFICIENT_SCOPE, needsGrantIn, type Answer, type GrantRefusal, type NeedsGrant } from './server-answer.js';
import { checkedRequest, dialledServer, serverNamed, serverPage } from './server-word.js';
import { collect, handIn, walletAddress, type WalletCaller } from './wallet-client.js';

export type { HeldGrant } from './held-grant.js';
export type { IssuerChange } from './issuer-keeper.js';

/** A request of the MCP server, as the host would send it: `tools/call`, or another method such as `tools/list`. */
export interface AgentRequest {
  readonly method: string;
  readonly params: Readonly<Record<string, unknown>>;
}

/** How {@link createGrantAgent} makes an agent. */
export interface GrantAgentOptions<Result> {
  /** The agent's identity, an Ed25519 did:key: a grant is made out to it, so a new key is a new agent. */
  readonly identity: ProofAgentIdentity;
  readonly crypto: CryptoProvider;
  /** The address of the MCP server, as whoever runs the agent gave it: https, or http on a local host. */
  readonly serverUrl: string;
  /**
   * Sends one request to the server and gives its result, or throws what the host's MCP client threw.
   * An HTTP client library drops the body of a 401, in which a gateway says what it needs: give it
   * {@link refusalReadingFetch}.
   */
  readonly send: (request: AgentRequest) => Promise<Result>;
  /**
   * The server's DID, where whoever runs the agent knows it. The agent else takes it from the server's
   * answer, when it names the host of `serverUrl`; a did:webvh kept at another host has to be given here.
   */
  readonly serverDid?: string;
  /** Any word the agent has of itself, such as its client's name, which the wallet shows as the agent's own ({@link asAgentName}). */
  readonly name?: string;
  /** Where the agent takes the code on the person's own machine: the `address` of {@link openLoopback}. */
  readonly loopback?: string;
  /** The wallets the agent may go to, as DIDs. Default any the server's request names. */
  readonly wallets?: readonly string[];
  /** Grants returned by {@link GrantAgent.grants} for this key. A saved issuer that disagrees with the grant causes a TypeError. */
  readonly grants?: readonly HeldGrant[];
  /**
   * The DID of the person whose grants this agent takes, as {@link GrantAgent.issuer} gave it, for one that keeps its key. Give it where you have
   * checked, by a means of your own, whose DID it is. Default the issuer of the oldest grant in `grants`, in the order they are given.
   */
  readonly issuer?: string;
  /**
   * Asked, once the person has typed the code, when the grant the wallet gives is of another issuer than the agent's first (and, where it has none yet,
   * about the very first grant, `was` then `undefined`). Answer true only on the word of the person at the terminal, with both DIDs and the server in
   * the question and no as the default: an answer of true takes the grant and makes its issuer the first. False, a throw, or no answer within
   * `issuerAnswerMs` refuses it. The signal fires when that time is up, so that a question put to the person can be taken back. Without this, a grant of another issuer is refused, and the first grant is taken.
   */
  readonly onIssuerChange?: (change: IssuerChange, signal: AbortSignal) => boolean | Promise<boolean>;
  /** How long `onIssuerChange` has to answer, in milliseconds, before it counts as a no: a whole number greater than 0. Default 300,000. */
  readonly issuerAnswerMs?: number;
  /** How DID documents are read and the wallet is called. Default the runtime's network. */
  readonly fetchProvider?: FetchProvider;
  /** Take a wallet on a private or local host, as a local demo has one. Refused while `NODE_ENV` is `production`. */
  readonly development?: boolean;
  /** How long one read, or one call of the wallet, may take, in milliseconds. Default 5,000. */
  readonly dependencyTimeoutMs?: number;
}

/** What an approval has come to. */
export type CollectOutcome =
  /**
   * `waiting` for the person; `code-needed`, as they approved; `code-wrong`, of which the wallet takes
   * few; `code-unreadable` for what is no code, which was not sent; or `held`, the grant.
   */
  | { readonly state: 'waiting' | 'code-needed' | 'code-wrong' | 'code-unreadable' | 'held' }
  /** The request is over, and the next call that needs the grant has the person asked anew. */
  | { readonly state: 'ended'; readonly why: 'declined' | 'expired' | 'ended' | 'unknown' };

/** A request a person is asked to approve. */
export interface GrantApproval {
  /** The wallet's id for it, which a return to a {@link Loopback} names. */
  readonly id: string;
  /**
   * The page where the person answers: the server's own, which leads on to the wallet, or the wallet's where the
   * server has none. Show it whole, and never open it in a browser the agent drives.
   */
  readonly url: string;
  /** The wallet's page for the request, whatever `url` is. */
  readonly walletUrl: string;
  /** The wallet's DID. */
  readonly wallet: string;
  /** The DID of the server that asks. */
  readonly server: string;
  /** What it asks for. */
  readonly scopes: readonly string[];
  /** When it ends if the person does not answer, in seconds since the epoch. */
  readonly expires: number;
  /**
   * Ask the wallet what it has come to, and collect the grant with the code its page gave the person,
   * as they typed it. Without a code it says the state alone, and costs no try.
   *
   * @throws {GrantAgentError}
   */
  collect(code?: string): Promise<CollectOutcome>;
}

/** What came of a request. */
export type GrantAgentOutcome<Result> =
  /** The server's answer, a tool's own error among them. */
  | { readonly state: 'answered'; readonly result: Result }
  /** A person has to approve first. Make the same request again once the grant is held. */
  | { readonly state: 'approval-needed'; readonly approval: GrantApproval }
  /**
   * The server answers this request, which names no tool, only to an agent that holds a grant. It is no
   * failure: call the tool you want, and the person will be asked for what that tool needs.
   */
  | { readonly state: 'tool-needed'; readonly server: string; readonly wallets: readonly string[] }
  /**
   * The person was asked for these scopes, which the request needs, and did not allow them. Nobody is asked again until the host makes the request with
   * `askAgain`, or the grant they were left out of ends. Say so to the agent's user, and ask again only on their word.
   */
  | { readonly state: 'not-allowed'; readonly server: string; readonly scopes: readonly string[] }
  /**
   * The server refused the grant the agent holds, in the server's own words. The agent keeps it, and tries it again at the next request.
   *
   * With `unchecked` the server could not check the grant just then, as when a list could not be read, which says nothing against the grant. The person
   * is asked anew only once the server has said so for five minutes and taken no call under the grant since, or where the request is made with `askAgain`.
   * It also comes for a request that carried no grant. Where the server keeps a grant for it and could not check that one, the same five minutes hold. Where
   * the server could not check the request itself, nobody is asked, whatever the agent holds.
   *
   * Without it the grant was stopped or has ended, or does not hold. The person is asked anew if it is refused again: at the next request for a grant the
   * server has taken a call under, and half a minute after the first refusal for a new one, since the server may not yet have read the key that signed it.
   */
  | { readonly state: 'refused'; readonly error: string; readonly reason?: string; readonly unchecked?: true };

/** How one request is made. */
export interface GrantAgentRequestOptions {
  /**
   * Have the person asked again for what they did not allow, or for a grant in place of one the server could not check. Default false. Set it on the word
   * of the agent's user, never on a model's own.
   */
  readonly askAgain?: boolean;
}

/** An agent of one server. */
export interface GrantAgent<Result> {
  /** The grants the agent holds, the oldest first. Each is a credential: keep it where the key is kept, and log neither. */
  readonly grants: readonly HeldGrant[];
  /**
   * The DID of the person whose grants the agent takes, or `undefined` before it holds any: the issuer of the oldest grant held, until the server has
   * taken a call under a grant, and that issuer for good then. It is what a grant SAYS of who issued it, not a checked fact: the server checks the
   * signature on every call, and a grant that names an issuer falsely is one the server refuses. Keep it with `grants` and give it back as `issuer`.
   */
  readonly issuer: string | undefined;
  /**
   * Make `request`, with a grant that covers it where the agent holds one.
   *
   * @throws {GrantAgentError} where a person could not be asked; and whatever `send` threw, where the
   *   server did not say that it needs a grant.
   */
  request(request: AgentRequest, options?: GrantAgentRequestOptions): Promise<GrantAgentOutcome<Result>>;
}

/** How long the host has to answer a question of an issuer, in milliseconds, unless `issuerAnswerMs` says another. */
const ISSUER_ANSWER_MS = 300_000;

/** How long the agent keeps to a grant the server says it could not check, the agent's or one the server keeps, in milliseconds, before the person is asked for another. */
const UNCHECKED_FOR_MS = 300_000;

/**
 * How long after its first refusal a grant the server never took a call under is tried again before the person is asked for another, in milliseconds. A
 * server that read the DID document just before the key that signed the grant was added to it reads it anew within this time.
 */
const NEW_GRANT_FOR_MS = 30_000;

/** How many milliseconds have passed since `since` first took `key`: none the first time, and none where the clock was set back, which starts anew. */
function waited<Key>(since: { get(key: Key): number | undefined; set(key: Key, at: number): unknown }, key: Key): number {
  const now = Date.now();
  const first = since.get(key);
  if (first !== undefined && first <= now) return now - first;
  since.set(key, now);
  return 0;
}

/** The grants a request is made without from here on, each with the server's refusal of it, or of what was shown with it. */
type Aside = ReadonlyMap<IssuedGrant, GrantRefusal>;

/** When the server first refused each grant it has checked and not taken since, and when it first said that it could not check one it has taken no call under since. */
type Refusals = Record<'refusedAt' | 'uncheckedAt', WeakMap<IssuedGrant, number>>;
const refusals = (): Refusals => ({ refusedAt: new WeakMap(), uncheckedAt: new WeakMap() });

/** The key of the scopes a call needs. */
const keyOf = (scopes: readonly string[]): string => scopes.join(' ');

/** The longest time a timer takes: a longer one fires at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;

/** A loopback address, as a wallet takes one: an IP literal, a port, a path, and nothing more. */
const LOOPBACK = /^http:\/\/(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}\/[A-Za-z0-9._~/-]*$/;
const LOOPBACK_MAX_LENGTH = 512;

/** A request a server signed, as it is taken to a wallet. */
interface Asking {
  /** The request, which has been checked. */
  readonly request: ReadGrantRequest;
  /** The request as it travels. */
  readonly signed: string;
  readonly wallet: string;
  /** The server's own page for it, where it has one. */
  readonly page: string | undefined;
}

/** The name and arguments a proof of `request` covers: a tool's own, or the method's, with its params less `_meta`. */
function provenAs({ method, params }: AgentRequest): { toolName: string; args: Record<string, unknown> } {
  if (method === 'tools/call') return { toolName: String(params.name), args: isRecord(params.arguments) ? params.arguments : {} };
  const args = { ...params };
  delete args._meta;
  return { toolName: method, args };
}

/** What `request` calls, by which the agent remembers what that was found to need. */
const nameOf = (request: AgentRequest): string => `${request.method} ${provenAs(request).toolName}`;

/**
 * An agent that calls the MCP server at `options.serverUrl` through `options.send`.
 *
 * @throws {TypeError} for an option that cannot be used, named.
 */
export function createGrantAgent<Result>(options: GrantAgentOptions<Result>): GrantAgent<Result> {
  const { identity, crypto, send, loopback, wallets } = options;
  const dialled = dialledServer(options.serverUrl);
  if (loopback !== undefined && (loopback.length > LOOPBACK_MAX_LENGTH || !LOOPBACK.test(loopback))) {
    throw new TypeError(`[kya-os] loopback is ${describeValue(loopback)}: it must be http://127.0.0.1:<port>/<path> or http://[::1]:<port>/<path>`);
  }
  const development = developmentMode(options.development, 'GrantAgentOptions.development');
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs);
  const fetchProvider = options.fetchProvider ?? new RuntimeFetchProvider({ development, dependencyTimeoutMs: timeoutMs });
  const caller: WalletCaller = { identity, crypto, fetchProvider, development, timeoutMs };
  const name = asAgentName(options.name);
  const said = { ...(name === undefined ? {} : { name }), ...(loopback === undefined ? {} : { loopback }) };

  const { onIssuerChange } = options;
  if (options.issuer !== undefined && (typeof options.issuer !== 'string' || options.issuer === '' || options.issuer.length > 2048)) {
    throw new TypeError(`[kya-os] GrantAgentOptions.issuer requires a 1-2048 character DID (got ${describeValue(options.issuer)})`);
  }
  if (onIssuerChange !== undefined && typeof onIssuerChange !== 'function') {
    throw new TypeError(`[kya-os] GrantAgentOptions.onIssuerChange must be a function (got ${describeValue(onIssuerChange)})`);
  }
  const issuerAnswerMs = wholeNumberOption(options.issuerAnswerMs, 'GrantAgentOptions.issuerAnswerMs') ?? ISSUER_ANSWER_MS;
  if (issuerAnswerMs > MAX_TIMER_MS) {
    throw new TypeError(`[kya-os] GrantAgentOptions.issuerAnswerMs must be at most ${MAX_TIMER_MS} (got ${issuerAnswerMs})`);
  }

  let server = options.serverDid;
  let held = options.grants?.map(restoreGrant) ?? [];
  const keeper = createIssuerKeeper({ issuer: options.issuer, onIssuerChange, answerMs: issuerAnswerMs, held: () => held, server: () => server });
  const ofGrants = refusals();
  /** The tools, or other methods, that were found to ask what a person shows, each with the same of what was shown with each grant: what one tool takes, another may not. */
  const showers = new Map<string, Refusals>();
  /** The refusals of what was shown to the tool `named`, which asks for it. */
  function ofShowings(named: string): Refusals {
    const known = showers.get(named) ?? refusals();
    showers.set(named, known);
    return known;
  }
  /**
   * By the scopes a call needs, when the server first said that it could not check a grant it keeps for them, with no other answer to a call that needs
   * them since.
   */
  const keptUncheckedAt = new Map<string, number>();
  /** The grants the server has taken a call under, and those the agent was given, which it may have. */
  const usedBefore = new WeakSet<IssuedGrant>(held);
  /** What each tool, or other method, was found to need: scopes, or none for one that needs any grant. */
  const needs = new Map<string, readonly string[]>();
  /** How a call, which must never wait for the host, looks at an approval: what a collect would say, or that the host is deciding. */
  const lookAt = new WeakMap<GrantApproval, (standing: () => void) => Promise<CollectOutcome | 'deciding'>>();
  /** One open approval per wallet and set of signed terms, including a hand-in still in flight. */
  const approvals = new Map<string, Promise<GrantApproval>>();

  /** The grants held for this server that the agent may send, the newest first, less those a request has set `aside`. */
  function usable(aside: Aside): IssuedGrant[] {
    // Read before the expired ones are dropped, so that the first grant's issuer is known once it has ended.
    keeper.settle();
    const now = Math.floor(Date.now() / 1000);
    held = held.filter(({ expires }) => expires === undefined || expires > now);
    // A grant of an issuer other than the first is kept and never sent: the next call that needs what it grants asks the person again.
    return held.filter((grant) => grant.server === server && keeper.sends(grant) && !aside.has(grant)).reverse();
  }

  /** The newest grant that covers `scopes`. Where the tool `named` asks for a showing, it is one that came with one, and first of those one whose showing the tool has not refused. */
  function grantFor(scopes: readonly string[], aside: Aside, named: string): IssuedGrant | undefined {
    const refused = showers.get(named)?.refusedAt;
    const covering = usable(aside).filter((grant) => scopes.every((scope) => grant.scopes.includes(scope)) && (refused === undefined || grant.showing !== undefined));
    return covering.find((grant) => !refused?.has(grant)) ?? covering[0];
  }

  /** Those of `scopes` the person did not allow, by the newest grant that was asked each. */
  function leftOut(scopes: readonly string[], aside: Aside): string[] {
    const grants = usable(aside);
    return scopes.filter((scope) => grants.find((grant) => [...grant.scopes, ...(grant.notAllowed ?? [])].includes(scope))?.notAllowed?.includes(scope));
  }

  /**
   * Lets go of the grants a request set `aside`. Called once the wallet has taken the request for the next one: before that nobody may be there to give one,
   * and after it a first grant that named a false issuer would have the right person's grant refused as another issuer's. A grant the server took, and whose
   * showing it did not, stays for the tools that ask for none.
   */
  function letGo(aside: Aside): void {
    for (const [grant, { error }] of aside) {
      if (!held.includes(grant) || error === ATTESTATION_REQUIRED) continue;
      held = held.filter((one) => one !== grant);
      keeper.dropped(grant);
    }
  }

  /** What is being decided now, so that decisions are made one after the other. */
  let deciding: Promise<unknown> = Promise.resolve();
  function inTurn<T>(work: () => Promise<T>): Promise<T> {
    const turn = deciding.then(work, work);
    deciding = turn.catch(() => undefined);
    return turn;
  }

  async function answerTo(request: AgentRequest): Promise<Answer<Result>> {
    try {
      return { result: await send(request) };
    } catch (thrown) {
      return { thrown };
    }
  }

  /** `request` with the agent's proof of it for `audience`, and with what goes beside it: `grant`, its note and what was shown with it, or what the agent says it accepts. */
  async function proven(request: AgentRequest, audience: string, grant?: HeldGrant, said: Record<string, unknown> = {}): Promise<AgentRequest> {
    const proof = await generateRequestProof({ identity, crypto, ...provenAs(request), audience, delegation: grant?.grant ?? 'none' });
    const carried = grant === undefined ? said : {
      [KYA_OS_DELEGATION_META_KEY]: grant.grant,
      [KYA_OS_ENTRY_NOTE_META_KEY]: grant.entryNote,
      ...(grant.showing === undefined ? {} : { [KYA_OS_SHOWING_META_KEY]: grant.showing }),
    };
    const { _meta } = request.params;
    return { ...request, params: { ...request.params, _meta: { ...(isRecord(_meta) ? _meta : {}), ...carried, [KYA_OS_HOLDER_PROOF_META_KEY]: proof } } };
  }

  /**
   * What came of `request` made with `grant`, or `undefined` where the person has to be asked for another. A grant the server refused for good, as far as the
   * agent can tell, is then set `aside`; `again` says that the person may be asked now.
   */
  async function underGrant(request: AgentRequest, grant: IssuedGrant, again: boolean, aside: Map<IssuedGrant, GrantRefusal>): Promise<GrantAgentOutcome<Result> | undefined> {
    const answer = await answerTo(await proven(request, grant.server, grant));
    const refusal = grantRefusalIn(answer);
    const named = nameOf(request);
    if (refusal === undefined) {
      const taken = showers.has(named) ? [ofGrants, ofShowings(named)] : [ofGrants];
      for (const { refusedAt } of taken) refusedAt.delete(grant);
      // The server took a call under it, so the grant's issuer is the first for good. A call that never reached the server proves nothing.
      if ('result' in answer) {
        for (const { uncheckedAt } of taken) uncheckedAt.delete(grant);
        usedBefore.add(grant);
        keeper.proves(grant);
      }
      return handBack(answer);
    }
    // It holds for what it grants, and this request needs something else now.
    if (refusal.error === INSUFFICIENT_SCOPE) return undefined;
    const ofShowing = refusal.error === ATTESTATION_REQUIRED ? ofShowings(named) : undefined;
    // Nothing was shown with it, so the person has not been asked yet.
    if (ofShowing !== undefined && grant.showing === undefined) return undefined;
    const { refusedAt, uncheckedAt } = ofShowing ?? ofGrants;
    const refused: GrantAgentOutcome<Result> = { state: 'refused', ...refusal };
    if (refusal.unchecked) {
      if (waited(uncheckedAt, grant) < UNCHECKED_FOR_MS && !again) return refused;
    } else {
      const first = !refusedAt.has(grant);
      const isNew = waited(refusedAt, grant) < NEW_GRANT_FOR_MS && !usedBefore.has(grant);
      // Another grant may have come with what this tool takes.
      const other = ofShowing && grantFor(needs.get(named) ?? [], new Map([...aside, [grant, refusal]]), named);
      if (other !== undefined && !refusedAt.has(other)) {
        aside.set(grant, refusal);
        return underGrant(request, other, again, aside);
      }
      if (first || (isNew && !again)) return refused;
    }
    aside.set(grant, refusal);
    return undefined;
  }

  /**
   * `request` made with no grant: the server's answer, and what it needs where it needs one. Learns the server's DID.
   * A call says that the agent carries what a person shows. At the first meeting it also says the agent takes less, so that a
   * server may ask for all its tools at once: not where it holds a grant there, or asks a person `again`, since they have answered
   * that already and one thing is wanted now.
   */
  async function withoutGrant(request: AgentRequest, again: boolean, aside: Aside): Promise<{ answer: Answer<Result>; needed?: NeedsGrant }> {
    const known = server;
    const first = !again && usable(aside).length === 0;
    const says = request.method === 'tools/call' ? { [KYA_OS_AGENT_ACCEPTS_META_KEY]: first ? `${NARROWER_GRANT}, ${ATTESTATIONS}` : ATTESTATIONS } : {};
    const answer = await answerTo(known === undefined ? request : await proven(request, known, undefined, says));
    const needed = needsGrantIn(answer);
    if (needed === undefined) return { answer };
    server = serverNamed(needed.audience, dialled, known);
    // A server signs its request for a proven agent alone, and for a call alone.
    if (known === undefined && request.method === 'tools/call') return withoutGrant(request, again, aside);
    return { answer, needed };
  }

  /** Have a person asked for what `asking` asks. */
  async function askPerson({ request, signed, wallet, page }: Asking, retire: () => void): Promise<GrantApproval> {
    const address = await walletAddress(wallet, caller);
    const taken = await handIn(address, signed, said, caller);
    let over: CollectOutcome | undefined;
    /** What the host is deciding for the grant the wallet gave, which every collect then waits for. */
    let taking: Promise<CollectOutcome> | undefined;
    /** Why the host did not take the grant, which a collect after that says again rather than that the request ended. */
    let refused: unknown;
    const end = (outcome: CollectOutcome): CollectOutcome => {
      retire();
      return (over = outcome);
    };
    /** The outcome of a request that is over: what came of it, or why the host did not take the grant. */
    function ended(): CollectOutcome {
      if (refused !== undefined) throw refused;
      return over!;
    }

    /**
     * Asks the wallet, and takes what it gives. Where the host is deciding on a grant, a collect that `waits` has the host's outcome and one that does not
     * says `deciding`, so that a call never waits for the host's answer. `standing` is called once the wallet has said that the request stands, before
     * what it gives is taken.
     */
    async function step(typed: string | undefined, waits: boolean, standing: () => void = () => undefined): Promise<CollectOutcome | 'deciding'> {
      if (over !== undefined) return ended();
      // The wallet has given the grant, and the host is deciding.
      if (taking !== undefined) return waits ? taking : 'deciding';
      const code = typed === undefined ? undefined : readGrantCode(typed);
      if (typed !== undefined && code === undefined) return { state: 'code-unreadable' };
      const collected = await collect(address, taken.id, code, caller);
      if (over !== undefined) return ended();
      if (taking !== undefined) return waits ? taking : 'deciding';
      if (collected.state === 'ended') return end(collected);
      standing();
      if (collected.state !== 'granted') return collected;
      const grant = await heldGrantOf(collected.body, request, wallet).catch((error: unknown) => {
        // The wallet has given what it had, so nothing more comes of this request.
        end({ state: 'ended', why: 'ended' });
        throw error;
      });
      if (over !== undefined) return ended();
      if (taking !== undefined) return waits ? taking : 'deciding';
      // Each grant is taken in turn, so that two collected at once are not both the first.
      const deciding = inTurn(() => keeper.admit(grant, wallet, () => { held = [...held, grant]; })).then(
        () => end({ state: 'held' }),
        (error: unknown) => {
          refused = error;
          end({ state: 'ended', why: 'ended' });
          throw error;
        },
      );
      // Whoever asked may be a call that does not wait, so a refusal is not left unhandled.
      deciding.catch(() => undefined);
      taking = deciding;
      return waits ? deciding : 'deciding';
    }

    const approval: GrantApproval = {
      ...taken,
      url: page ?? taken.url,
      walletUrl: taken.url,
      wallet,
      server: request.iss,
      scopes: request.scopes,
      collect: async (typed) => (await step(typed, true)) as CollectOutcome,
    };
    lookAt.set(approval, (standing) => step(undefined, false, standing));
    return approval;
  }

  /**
   * The approval for a request the server signed: the one that is open for the same terms, by the
   * wallet's word, or a new one where the agent `may` ask for one; or `held` where the open one's grant
   * came meanwhile, and `undefined` where none is open and it may not. `taken` is called once the wallet
   * has said that it has the request, before a grant it gives for it is taken.
   */
  async function approvalFor(asking: Asking, may: () => boolean, taken: () => void): Promise<GrantApproval | 'held' | undefined> {
    // Scopes arrive sorted. Assurance order is immaterial, but audience order expresses preference.
    // A fresh request id, clock or signing key does not change what the person is asked to approve.
    const { iss, sub, aud, scopes, maxGrantSeconds, assurance, rules, returnTo, attestations } = asking.request;
    const key = JSON.stringify([asking.wallet, iss, sub, aud, scopes, maxGrantSeconds, [...assurance].sort(), rules, returnTo, attestations]);
    const pending = approvals.get(key);
    if (pending) {
      const open = await pending;
      // A call does not wait for the host's answer: where the host is deciding on the grant, it is given the approval, and made again once it is held.
      const looked = await lookAt.get(open)!(taken);
      if (looked === 'deciding') return open;
      const { state } = looked;
      if (state === 'held') return 'held';
      if (state !== 'ended') return open;
    }
    if (!may()) return undefined;
    // Another call may have replaced the ended approval during the wallet check.
    const replacement = approvals.get(key);
    function retire(): void {
      if (approvals.get(key) === asked) approvals.delete(key);
    }
    const asked: Promise<GrantApproval> = replacement ?? askPerson(asking, retire);
    if (!replacement) {
      approvals.set(key, asked);
      asked.catch(retire);
    }
    const approval = await asked;
    taken();
    return approval;
  }

  async function request(made: AgentRequest, { askAgain = false }: GrantAgentRequestOptions = {}): Promise<GrantAgentOutcome<Result>> {
    const named = nameOf(made);
    /** The grants the server refused, for good or for as long as the agent waits, as this request was made with them. */
    const aside = new Map<IssuedGrant, GrantRefusal>();
    const known = needs.get(named);
    /** `outcome`, which ends the wait for a grant the server keeps for `need` where the server took the call. */
    function ends(outcome: GrantAgentOutcome<Result>, need: readonly string[] | undefined = known): GrantAgentOutcome<Result> {
      if (outcome.state === 'answered' && need !== undefined) keptUncheckedAt.delete(keyOf(need));
      return outcome;
    }
    const covering = known === undefined ? undefined : grantFor(known, aside, named);
    if (covering !== undefined) {
      const outcome = await underGrant(made, covering, askAgain, aside);
      if (outcome !== undefined) return ends(outcome);
    }

    const { answer, needed } = await withoutGrant(made, askAgain, aside);
    const refusal = grantRefusalIn(answer);
    if (needed === undefined) {
      // A server that could not check the call itself asks for no grant, since it could not take a new one either.
      return refusal?.unchecked ? { state: 'refused', ...refusal } : ends(handBack(answer));
    }
    const asking = server!;
    /**
     * The server's refusal, where it could not check a grant it keeps for `need` and nobody is to be asked anew yet: the person gave that grant, and the
     * server may read it again in a moment. Where a held grant had that time as this request was made with it, the person is asked now, as with `askAgain`.
     */
    function unasked(need: readonly string[]): GrantAgentOutcome<Result> | undefined {
      if (!refusal?.unchecked) keptUncheckedAt.delete(keyOf(need));
      else if (!askAgain && ![...aside.values()].some(({ unchecked }) => unchecked) && waited(keptUncheckedAt, keyOf(need)) < UNCHECKED_FOR_MS) return { state: 'refused', ...refusal };
      return undefined;
    }
    if (made.method !== 'tools/call') {
      needs.set(named, []);
      const any = grantFor([], aside, named);
      const outcome = any === undefined ? undefined : await underGrant(made, any, askAgain, aside);
      return outcome ?? unasked([]) ?? { state: 'tool-needed', server: asking, wallets: needed.wallets };
    }
    if (needed.signedRequest === undefined) {
      const why = refusal?.reason === undefined ? 'Its own log says why' : `It says: ${sanitizeForMessage(refusal.reason)}`;
      throw new GrantAgentError('request_missing', `The server at ${dialled.host} needs a grant, and signed no request for this agent. ${why}`);
    }
    const asked = await checkedRequest(needed.signedRequest, { server: asking, agentDid: identity.did, dialled, fetchProvider, timeoutMs });
    // What the call needs is the server's unsigned word, taken only as a part of what it signed that it asks.
    const need = needed.scopes.length > 0 && needed.scopes.every((scope) => asked.scopes.includes(scope)) ? needed.scopes : asked.scopes;
    needs.set(named, need);
    if (asked.attestations === undefined) showers.delete(named);
    else ofShowings(named);
    const enough = grantFor(need, aside, named);
    const outcome = enough === undefined ? undefined : await underGrant(made, enough, askAgain, aside);
    if (outcome !== undefined) return ends(outcome, need);
    // A server may ask for more than this one tool needs, so where the person allowed a part, the call is first made with that part.
    const part = askAgain || leftOut(need, aside).length === 0 ? undefined : usable(aside).find(({ scopes }) => need.some((scope) => scopes.includes(scope)));
    const partly = part === undefined ? undefined : await underGrant(made, part, askAgain, aside);
    if (partly !== undefined) {
      if (partly.state === 'answered') needs.set(named, part!.scopes);
      return ends(partly, need);
    }
    const wallet = asked.aud.find((did) => wallets === undefined || wallets.includes(did));
    if (wallet === undefined) throw new GrantAgentError('wallet_not_allowed', `The server at ${dialled.host} takes grants of no wallet this agent may go to`);
    // The server's own page offers the first wallet its request names.
    const page = wallet === asked.aud[0] ? serverPage(needed.approvalUrl, asked, dialled) : undefined;
    const refused = unasked(need);
    const may = (): boolean => refused === undefined && (askAgain || leftOut(need, aside).length === 0);
    const approval = await approvalFor({ request: asked, signed: needed.signedRequest as string, wallet, page }, may, () => letGo(aside));
    if (approval === undefined) return refused ?? { state: 'not-allowed', server: asking, scopes: leftOut(need, aside) };
    // The grant that came is the answer to what was asked, so the call is made again as any other.
    return approval === 'held' ? request(made) : { state: 'approval-needed', approval };
  }

  return {
    get grants() {
      return [...held];
    },
    get issuer() {
      return keeper.first();
    },
    request,
  };
}

/** The server's answer for the host: its result, or what it threw. */
function handBack<Result>(answer: Answer<Result>): GrantAgentOutcome<Result> {
  if ('thrown' in answer) throw answer.thrown;
  return { state: 'answered', result: answer.result };
}
