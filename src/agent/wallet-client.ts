/**
 * An agent's two calls of a wallet (REFERENCE-IMPLEMENTATION.md, "A grant request a server signs"):
 * it hands in the request the server signed, and it collects the grant once the person approved. The
 * wallet's addresses come from its DID document, so this names no wallet. Each call carries the
 * agent's proof, addressed to the did:web of the origin it is sent to, so that what one wallet is sent
 * is refused at any other.
 */

import { AGENT_ACCEPTS_HEADER, NARROWER_GRANT } from '../delegation/agent-accepts.js';
import { resolveExplained } from '../delegation/did-resolution-failure.js';
import { readGrantRequestService, type GrantRequestService } from '../delegation/grant-request-service.js';
import { generateRequestProof } from '../delegation/holder-binding.js';
import { logger } from '../logging/index.js';
import type { ProofAgentIdentity } from '../proof/generator.js';
import type { CryptoProvider, FetchProvider } from '../providers/base.js';
import { readCappedBody } from '../utils/bounded-read.js';
import { answerWithinDeadline } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { given } from '../utils/guards.js';
import { admittingPrivateHosts, underPrivateNetworkRule } from '../utils/private-network-rule.js';
import { loggedWords } from '../utils/thrown-words.js';
import { GrantAgentError } from './grant-agent-error.js';

/** Who calls, and how. */
export interface WalletCaller {
  readonly identity: ProofAgentIdentity;
  readonly crypto: CryptoProvider;
  readonly fetchProvider: FetchProvider;
  readonly development: boolean;
  readonly timeoutMs: number;
}

/** A wallet, and where it takes requests. */
export interface WalletAddress extends GrantRequestService {
  readonly did: string;
}

/** A request the wallet took. */
export interface TakenRequest {
  readonly id: string;
  /** The wallet's page where the person answers it. */
  readonly url: string;
  /** When it ends, in seconds since the epoch. */
  readonly expires: number;
}

/** What the wallet says of a request the agent asks after. */
export type Collected =
  | { readonly state: 'waiting' | 'code-needed' | 'code-wrong' }
  | { readonly state: 'ended'; readonly why: 'declined' | 'expired' | 'ended' | 'unknown' }
  | { readonly state: 'granted'; readonly body: unknown };

/** The most of an answer that is read, in bytes: a grant and its note are a few thousand. */
const MOST_BYTES = 262_144;
/** The id of a request, which becomes a part of an address. */
const REQUEST_ID = /^[A-Za-z0-9_-]{1,128}$/;
/** A refusal's code, as it may be told. */
const REFUSAL_CODE = /^[a-z0-9_]{1,64}$/;

/** What each of the wallet's refusals says of the request. */
const COLLECT_REFUSALS: ReadonlyMap<string | undefined, Collected> = new Map<string, Collected>([
  ['agent_code_required', { state: 'code-needed' }],
  ['agent_code_wrong', { state: 'code-wrong' }],
  ['agent_request_declined', { state: 'ended', why: 'declined' }],
  ['agent_request_expired', { state: 'ended', why: 'expired' }],
  ['agent_request_ended', { state: 'ended', why: 'ended' }],
  ['agent_request_not_found', { state: 'ended', why: 'unknown' }],
]);

const unavailable = (wallet: string, why: string): GrantAgentError => new GrantAgentError('wallet_unavailable', `The wallet ${describeValue(wallet)} cannot be asked: ${why}`);

/** Where `wallet`, a DID the server's request names, takes requests, by its DID document. */
export async function walletAddress(wallet: string, { fetchProvider, development, timeoutMs }: WalletCaller): Promise<WalletAddress> {
  const resolved = await resolveExplained({ resolve: (did) => fetchProvider.resolveDID(did) }, wallet, undefined, timeoutMs).catch((error: unknown) => {
    logger.warn(`[kya-os] The DID document of a wallet could not be read: ${loggedWords(error)}`);
    return null;
  });
  if (resolved === null || resolved.document === null) throw unavailable(wallet, 'its DID document could not be read');
  const service = readGrantRequestService(resolved.document, wallet, { development });
  if (service === undefined) throw unavailable(wallet, 'its DID document names no address for grant requests');
  return { did: wallet, ...service };
}

/** Hand `request`, a grant request as it travels, to `wallet`, with what the agent says beside it. */
export async function handIn(
  wallet: WalletAddress,
  request: string,
  said: { readonly name?: string; readonly loopback?: string },
  caller: WalletCaller,
): Promise<TakenRequest> {
  const args = { request, ...said };
  const { status, body } = await post(wallet, wallet.requests, 'agent-request', args, args, caller, { [AGENT_ACCEPTS_HEADER]: NARROWER_GRANT });
  if (status !== 201) throw refusedBy(wallet, status, body);
  const [id, url, expires] = [given(body, 'id'), given(body, 'url'), given(body, 'expires')];
  // The page is the one the wallet's own document names, whatever its answer says.
  if (typeof id !== 'string' || !REQUEST_ID.test(id) || typeof url !== 'string' || !url.startsWith(`${wallet.sheet}#`) || !Number.isSafeInteger(expires)) {
    throw unavailable(wallet.did, 'its answer to a request is not in the form one has');
  }
  return { id, url, expires: expires as number };
}

/** Ask `wallet` for the grant of the request `id`, with the one-time code where the person gave it. */
export async function collect(wallet: WalletAddress, id: string, code: string | undefined, caller: WalletCaller): Promise<Collected> {
  const coded = code === undefined ? {} : { code };
  const { status, body } = await post(
    wallet, `${wallet.requests}/${id}/grant`, 'agent-request-collect', { requestId: id, ...coded }, { agentDid: caller.identity.did, ...coded }, caller,
  );
  if (status === 200) return { state: 'granted', body };
  if (status === 202) return { state: 'waiting' };
  const refused = COLLECT_REFUSALS.get(refusalCode(body));
  if (refused !== undefined) return refused;
  // Gone, for a reason of the wallet's own: asked again, it would answer the same for good.
  if (status === 410) return { state: 'ended', why: 'ended' };
  throw refusedBy(wallet, status, body);
}

const refusalCode = (body: unknown): string | undefined => {
  const code = given(given(body, 'error'), 'code');
  return typeof code === 'string' && REFUSAL_CODE.test(code) ? code : undefined;
};

/** The error for an answer that is neither what was asked for nor a state of the request. */
function refusedBy(wallet: WalletAddress, status: number, body: unknown): GrantAgentError {
  if (status < 400 || status >= 500) return unavailable(wallet.did, `it answered HTTP ${status}`);
  const code = refusalCode(body);
  return new GrantAgentError('wallet_refused', `The wallet ${describeValue(wallet.did)} refused: ${code ?? `HTTP ${status}`}`, code);
}

/**
 * POST `sent` and the agent's proof of `args` to `url`, and read the answer as JSON, or as nothing. The
 * address was read from a document a stranger may have named, so it is held to the private-network
 * rule. It is https, so a name that resolves to a private address reaches no server there that has no
 * certificate for that name, and nothing is sent before that is known.
 */
async function post(
  wallet: WalletAddress,
  url: string,
  toolName: string,
  args: Record<string, unknown>,
  sent: Record<string, unknown>,
  { identity, crypto, fetchProvider, development, timeoutMs }: WalletCaller,
  headers: Record<string, string> = {},
): Promise<{ status: number; body: unknown }> {
  const audience = `did:web:${encodeURIComponent(new URL(url).host)}`;
  const proof = await generateRequestProof({ identity, crypto, toolName, args, audience, delegation: 'none' });
  const transport = underPrivateNetworkRule(development ? admittingPrivateHosts(fetchProvider) : fetchProvider);
  const signal = AbortSignal.timeout(timeoutMs);
  const ask = async (): Promise<{ status: number; body: unknown }> => {
    const response = await transport.fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json', ...headers },
      body: JSON.stringify({ ...sent, proof }),
      signal,
    });
    const bytes = response.body === null
      ? new Uint8Array()
      : await readCappedBody(response.body, { maxBytes: MOST_BYTES, signal, tooLarge: () => new Error(`the answer is longer than ${MOST_BYTES} bytes`) });
    return { status: response.status, body: jsonOf(bytes) };
  };
  try {
    // A host's own provider may not heed the signal.
    return await answerWithinDeadline('the wallet', ask, timeoutMs);
  } catch (error) {
    logger.warn(`[kya-os] A wallet could not be asked at ${url}: ${loggedWords(error)}`);
    throw unavailable(wallet.did, 'it could not be reached');
  }
}

function jsonOf(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown;
  } catch {
    return undefined;
  }
}
