/**
 * An agent that calls one MCP server and, where the server needs a grant a person gives, has that
 * person asked: it takes the request the server signed (../delegation/grant-request.ts) to the wallet
 * the request names, gives its host the wallet's page to show the person, collects the grant with the
 * one-time code the page gave them, and makes each later call with the grant.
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
import { KYA_OS_ERROR_CODES } from '../errors.js';
import { KYA_OS_DELEGATION_META_KEY, KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../middleware/request-meta.js';
import type { ProofAgentIdentity } from '../proof/generator.js';
import type { CryptoProvider, FetchProvider } from '../providers/base.js';
import { RuntimeFetchProvider } from '../providers/runtime-fetch.js';
import { dependencyTimeout } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { developmentMode } from '../utils/development-mode.js';
import { logger } from '../logging/index.js';
import { wholeNumberOption } from '../utils/whole-number-option.js';
import { isRecord } from '../utils/guards.js';
import { asAgentName } from './agent-name.js';
import { readGrantCode } from './grant-code.js';
import { GrantAgentError } from './grant-agent-error.js';
import { heldGrantOf, issuerOfHeld, type HeldGrant } from './held-grant.js';
import { grantRefusalIn, needsGrantIn, type Answer, type NeedsGrant } from './server-answer.js';
import { checkedRequest, dialledServer, serverNamed } from './server-word.js';
import { collect, handIn, walletAddress, type WalletCaller } from './wallet-client.js';

export type { HeldGrant } from './held-grant.js';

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
  /** Grants the agent held before, as {@link GrantAgent.grants} gave them, for one that keeps its key. */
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

/** What `onIssuerChange` is asked: a grant is of an issuer the agent has not had. The DIDs are what the grant says; the server checks it on every call. */
export interface IssuerChange {
  /** The DID of the server the grant is for. */
  readonly server: string;
  /** The wallet that gave it. */
  readonly wallet: string;
  /** The issuer of the agent's first grant, or `undefined` where it has none and this is its first. */
  readonly was: string | undefined;
  /** The issuer of this grant. */
  readonly now: string;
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
  /** The wallet's page where the person answers. Show it whole, and never open it in a browser the agent drives. */
  readonly url: string;
  /** The wallet's DID. */
  readonly wallet: string;
  /** The DID of the server that asks. */
  readonly server: string;
  /** What it asks for. */
  readonly scopes: readonly string[];
  /** When it ends if the person does not answer, in seconds since the epoch. */
  readonly expires: number;
  /**
   * Ask the wallet what it has come to, and collect the grant with the code the page gave the person,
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
   * The server refused the grant the agent holds, in the server's own words: it was stopped or has
   * ended, or a list could not be read just then. The agent tries it once more at the next request, and
   * has the person asked anew if it is refused again.
   */
  | { readonly state: 'refused'; readonly error: string; readonly reason?: string };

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
  request(request: AgentRequest): Promise<GrantAgentOutcome<Result>>;
}

/** How long the host has to answer a question of an issuer, in milliseconds, unless `issuerAnswerMs` says another. */
const ISSUER_ANSWER_MS = 300_000;

/** The longest time a timer takes: a longer one fires at once. */
const MAX_TIMER_MS = 2 ** 31 - 1;

/** A loopback address, as a wallet takes one: an IP literal, a port, a path, and nothing more. */
const LOOPBACK = /^http:\/\/(?:127\.0\.0\.1|\[::1\]):[0-9]{1,5}\/[A-Za-z0-9._~/-]*$/;
const LOOPBACK_MAX_LENGTH = 512;

/** The name and arguments a proof of `request` covers: a tool's own, or the method's, with its params less `_meta`. */
function provenAs({ method, params }: AgentRequest): { toolName: string; args: Record<string, unknown> } {
  if (method === 'tools/call') return { toolName: String(params.name), args: isRecord(params.arguments) ? params.arguments : {} };
  const args = { ...params };
  delete args._meta;
  return { toolName: method, args };
}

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
    throw new TypeError(`[kya-os] GrantAgentOptions.issuer must be a DID, a string of 1 to 2048 characters (got ${describeValue(options.issuer)})`);
  }
  if (onIssuerChange !== undefined && typeof onIssuerChange !== 'function') {
    throw new TypeError(`[kya-os] GrantAgentOptions.onIssuerChange must be a function (got ${describeValue(onIssuerChange)})`);
  }
  const issuerAnswerMs = wholeNumberOption(options.issuerAnswerMs, 'GrantAgentOptions.issuerAnswerMs') ?? ISSUER_ANSWER_MS;
  if (issuerAnswerMs > MAX_TIMER_MS) {
    throw new TypeError(`[kya-os] GrantAgentOptions.issuerAnswerMs must be at most ${MAX_TIMER_MS}, the longest a timer runs (got ${issuerAnswerMs})`);
  }

  let server = options.serverDid;
  let held: readonly HeldGrant[] = [...(options.grants ?? [])];
  /** The issuer of this agent's first grant at this server, or `undefined` before it has one. */
  let first: string | undefined = options.issuer;
  /** Whether `first` is certain: the host gave it, a call was taken under a grant of it, or the person said yes to it instead of another. Until then a refused first grant gives it up. */
  let proved = options.issuer !== undefined;
  /** The server whose grants `first` was read from, or `undefined` before it has been. */
  let settledFor: string | undefined;
  /** The issuers whose grants were given with another first issuer. Their grants are kept and never sent, until that issuer is the first again by the host's yes. */
  const aside = new Set<string>();

  /** The issuers of the grants held for `at`, oldest first by the order of the list. */
  const issuersAt = (at: string): string[] => held.filter((grant) => grant.server === at).map(issuerOfHeld).filter((one): one is string => one !== undefined);

  /** The server the grants given are for: the one called, or, before that is known, the one all of them are for. */
  const serverOfGrants = (): string | undefined => server ?? (new Set(held.map(({ server: at }) => at)).size === 1 ? held[0]!.server : undefined);

  /** Reads the first issuer from the grants this agent was given, once the server they are for is known: only this server's grants count. */
  function settle(): void {
    const at = serverOfGrants();
    if (at === undefined || settledFor === at) return;
    settledFor = at;
    aside.clear();
    const issuers = issuersAt(at);
    first = options.issuer ?? issuers[0];
    for (const issuer of issuers) if (issuer !== first) aside.add(issuer);
    if (aside.size > 0) {
      logger.warn('[kya-os] The grants this agent was given are of more than one issuer. It takes those of the first issuer and keeps the others without sending them.');
    }
  }
  settle();

  /** The issuer of the first grant. */
  function firstIssuer(): string | undefined {
    settle();
    return first;
  }
  /** The grants the server refused at their last use. */
  const doubted = new Set<HeldGrant>();
  /** What each tool, or other method, was found to need: scopes, or none for one that needs any grant. */
  const needs = new Map<string, readonly string[]>();
  /** How a call, which must never wait for the host, looks at an approval: what a collect would say, or that the host is deciding. */
  const lookAt = new WeakMap<GrantApproval, () => Promise<CollectOutcome | 'deciding'>>();
  /** The approvals not known to have ended, by the scopes they ask, so that a person is asked once for one thing. */
  const approvals = new Map<string, Promise<GrantApproval>>();

  /** The newest grant held for this server that covers `scopes`. */
  function grantFor(scopes: readonly string[]): HeldGrant | undefined {
    // Read before the expired ones are dropped, so that the first grant's issuer is known once it has ended.
    settle();
    const now = Math.floor(Date.now() / 1000);
    held = held.filter(({ expires }) => expires === undefined || expires > now);
    // A grant of an issuer other than the first is kept and never sent: the next call that needs what it grants asks the person again.
    return first === undefined ? undefined : [...held].reverse().find((grant) => grant.server === server && issuerOfHeld(grant) === first && scopes.every((scope) => grant.scopes.includes(scope)));
  }

  /** What is being decided now, so that decisions are made one after the other. */
  let deciding: Promise<unknown> = Promise.resolve();
  function inTurn<T>(work: () => Promise<T>): Promise<T> {
    const turn = deciding.then(work, work);
    deciding = turn.catch(() => undefined);
    return turn;
  }

  /** Whether the host says yes to `change` in time: a throw, a late answer and anything but true are no. The host is told when its time is up. */
  async function accepted(change: IssuerChange): Promise<boolean> {
    const stop = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<boolean>((resolve) => {
      timer = setTimeout(() => {
        stop.abort();
        resolve(false);
      }, issuerAnswerMs);
    });
    try {
      return (await Promise.race([Promise.resolve().then(() => onIssuerChange!(change, stop.signal)), late])) === true;
    } catch {
      return false;
    } finally {
      clearTimeout(timer);
    }
  }

  /** Take `grant`, of `wallet`, if its issuer is the first or the host says yes. The grant is held and its issuer made the first together, or neither. */
  async function takeIssuer(grant: HeldGrant, wallet: string): Promise<void> {
    settle();
    const now = issuerOfHeld(grant)!;
    const was = first;
    let certain = proved;
    if (was !== now && (was !== undefined || onIssuerChange !== undefined)) {
      if (onIssuerChange === undefined) {
        throw new GrantAgentError(
          'issuer_changed',
          `The grant is of the issuer ${now}, and this agent's first grant was of ${was}, so it is not taken, and its one-time code is spent: approve a new request. ` +
            `If ${now} is you (you changed wallet, or recovered one), check that by a means of your own, and then give the agent the issuer ${now} or an onIssuerChange that asks you; or use a new key`,
        );
      }
      if (!(await accepted({ server: grant.server, wallet, was, now }))) {
        throw new GrantAgentError(
          'issuer_changed',
          `The grant is of the issuer ${now}${was === undefined ? '' : `, and this agent's first grant was of ${was}`}, and it was not accepted, or not in time, so it is not taken. Approve a new request`,
        );
      }
      // The person's word for another issuer than the first makes it certain. Their word for the very first grant does not: a call has to take it.
      if (was !== undefined) certain = true;
    }
    held = [...held, grant];
    first = now;
    proved = certain;
    aside.delete(now);
  }

  async function answerTo(request: AgentRequest): Promise<Answer<Result>> {
    try {
      return { result: await send(request) };
    } catch (thrown) {
      return { thrown };
    }
  }

  /** `request` with the agent's proof of it for `audience`, and with `grant` and its note where one goes with it. */
  async function proven(request: AgentRequest, audience: string, grant?: HeldGrant): Promise<AgentRequest> {
    const proof = await generateRequestProof({ identity, crypto, ...provenAs(request), audience, delegation: grant?.grant ?? 'none' });
    const carried = grant === undefined ? {} : { [KYA_OS_DELEGATION_META_KEY]: grant.grant, [KYA_OS_ENTRY_NOTE_META_KEY]: grant.entryNote };
    const { _meta } = request.params;
    return { ...request, params: { ...request.params, _meta: { ...(isRecord(_meta) ? _meta : {}), ...carried, [KYA_OS_HOLDER_PROOF_META_KEY]: proof } } };
  }

  /** What came of `request` made with `grant`, or `undefined` where the person has to be asked for another. */
  async function underGrant(request: AgentRequest, grant: HeldGrant): Promise<GrantAgentOutcome<Result> | undefined> {
    const answer = await answerTo(await proven(request, grant.server, grant));
    const refusal = grantRefusalIn(answer);
    if (refusal === undefined) {
      doubted.delete(grant);
      // The server took a call under it, so the grant's issuer is the first for good. A call that never reached the server proves nothing.
      if ('result' in answer && issuerOfHeld(grant) === first) proved = true;
      return handBack(answer);
    }
    // It holds for what it grants, and this request needs something else now.
    if (refusal.error === KYA_OS_ERROR_CODES.insufficient_scope) return undefined;
    // The server does not say whether a refusal may pass, as one for a list it could not read does.
    if (!doubted.delete(grant)) {
      doubted.add(grant);
      return { state: 'refused', ...refusal };
    }
    held = held.filter((one) => one !== grant);
    // A first issuer no call has taken is given up with its last grant, so that a false first grant does not shut out the right person.
    if (!proved && issuerOfHeld(grant) === first && !issuersAt(grant.server).includes(first!)) first = undefined;
    return undefined;
  }

  /** `request` made with no grant: the server's answer, and what it needs where it needs one. Learns the server's DID. */
  async function withoutGrant(request: AgentRequest): Promise<{ answer: Answer<Result>; needed?: NeedsGrant }> {
    const known = server;
    const answer = await answerTo(known === undefined ? request : await proven(request, known));
    const needed = needsGrantIn(answer);
    if (needed === undefined) return { answer };
    server = serverNamed(needed.audience, dialled, known);
    // A server signs its request for a proven agent alone, and for a call alone.
    if (known === undefined && request.method === 'tools/call') return withoutGrant(request);
    return { answer, needed };
  }

  /** Have a person asked for what `request`, which is checked and travels as `signed`, asks. */
  async function askPerson(request: ReadGrantRequest, signed: string, wallet: string): Promise<GrantApproval> {
    const address = await walletAddress(wallet, caller);
    const taken = await handIn(address, signed, said, caller);
    let over: CollectOutcome | undefined;
    /** What the host is deciding for the grant the wallet gave, which every collect then waits for. */
    let taking: Promise<CollectOutcome> | undefined;
    /** Why the host did not take the grant, which a collect after that says again rather than that the request ended. */
    let refused: unknown;
    const end = (outcome: CollectOutcome): CollectOutcome => {
      approvals.delete(request.scopes.join(' '));
      return (over = outcome);
    };
    /**
     * Asks the wallet, and takes what it gives. Where the host is deciding on a grant, a collect that `waits` has the host's outcome and one that does not
     * says `deciding`, so that a call never waits for the host's answer.
     */
    function ended(): CollectOutcome {
      if (refused !== undefined) throw refused;
      return over!;
    }

    async function step(typed: string | undefined, waits: boolean): Promise<CollectOutcome | 'deciding'> {
      if (over !== undefined) return ended();
      // The wallet has given the grant, and the host is deciding.
      if (taking !== undefined) return waits ? taking : 'deciding';
      const code = typed === undefined ? undefined : readGrantCode(typed);
      if (typed !== undefined && code === undefined) return { state: 'code-unreadable' };
      const collected = await collect(address, taken.id, code, caller);
      if (over !== undefined) return ended();
      if (taking !== undefined) return waits ? taking : 'deciding';
      if (collected.state === 'ended') return end(collected);
      if (collected.state !== 'granted') return collected;
      const grant = await heldGrantOf(collected.body, request, wallet).catch((error: unknown) => {
        // The wallet has given what it had, so nothing more comes of this request.
        end({ state: 'ended', why: 'ended' });
        throw error;
      });
      if (over !== undefined) return ended();
      if (taking !== undefined) return waits ? taking : 'deciding';
      // Each grant is taken in turn, so that two collected at once are not both the first.
      const deciding = inTurn(() => takeIssuer(grant, wallet)).then(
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
      wallet,
      server: request.iss,
      scopes: request.scopes,
      collect: async (typed) => (await step(typed, true)) as CollectOutcome,
    };
    lookAt.set(approval, () => step(undefined, false));
    return approval;
  }

  /**
   * The approval for a request the server signed: the one that is open for the same scopes, by the
   * wallet's word, or a new one; or `undefined` where the open one's grant came meanwhile.
   */
  async function approvalFor(request: ReadGrantRequest, signed: string, wallet: string): Promise<GrantApproval | undefined> {
    const key = request.scopes.join(' ');
    if (approvals.has(key)) {
      const open = await approvals.get(key)!;
      // A call does not wait for the host's answer: where the host is deciding on the grant, it is given the approval, and made again once it is held.
      const looked = await lookAt.get(open)!();
      if (looked === 'deciding') return open;
      const { state } = looked;
      if (state === 'held') return undefined;
      if (state !== 'ended') return open;
    }
    const asked = approvals.get(key) ?? askPerson(request, signed, wallet);
    approvals.set(key, asked);
    asked.catch(() => approvals.delete(key));
    return asked;
  }

  async function request(made: AgentRequest): Promise<GrantAgentOutcome<Result>> {
    const named = `${made.method} ${provenAs(made).toolName}`;
    const known = needs.get(named);
    const covering = known === undefined ? undefined : grantFor(known);
    if (covering !== undefined) {
      const outcome = await underGrant(made, covering);
      if (outcome !== undefined) return outcome;
    }

    const { answer, needed } = await withoutGrant(made);
    if (needed === undefined) return handBack(answer);
    const asking = server!;
    if (made.method !== 'tools/call') {
      needs.set(named, []);
      const any = grantFor([]);
      return (any === undefined ? undefined : await underGrant(made, any)) ?? { state: 'tool-needed', server: asking, wallets: needed.wallets };
    }
    if (needed.signedRequest === undefined) {
      throw new GrantAgentError('request_missing', `The server at ${dialled.host} needs a grant, and signed no request for this agent. Its own log says why`);
    }
    const asked = await checkedRequest(needed.signedRequest, { server: asking, agentDid: identity.did, dialled, fetchProvider, timeoutMs });
    needs.set(named, asked.scopes);
    const enough = grantFor(asked.scopes);
    const outcome = enough === undefined ? undefined : await underGrant(made, enough);
    if (outcome !== undefined) return outcome;
    const wallet = asked.aud.find((did) => wallets === undefined || wallets.includes(did));
    if (wallet === undefined) throw new GrantAgentError('wallet_not_allowed', `The server at ${dialled.host} takes grants of no wallet this agent may go to`);
    const approval = await approvalFor(asked, needed.signedRequest as string, wallet);
    return approval === undefined ? request(made) : { state: 'approval-needed', approval };
  }

  return {
    get grants() {
      return held;
    },
    get issuer() {
      return firstIssuer();
    },
    request,
  };
}

/** The server's answer for the host: its result, or what it threw. */
function handBack<Result>(answer: Answer<Result>): GrantAgentOutcome<Result> {
  if ('thrown' in answer) throw answer.thrown;
  return { state: 'answered', result: answer.result };
}
