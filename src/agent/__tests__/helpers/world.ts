/**
 * The parties of a grant a person gives, as an agent meets them: `did:web:shop.example`, a server of
 * this library that lists one wallet and gates two tools; `did:web:wallet.example`, a wallet that
 * checks each request and each proof it is sent, and whose person's grants and entry notes are real;
 * and the network between them, which answers for those two hosts and no other, and keeps what it was
 * asked. A case changes what one of them answers, and leaves the others as they are.
 */
import { randomBytes } from 'node:crypto';
import { listSignerService, entryNoteOf, entryOn, personAt, walletAt, type Grant, type Person, type Wallet } from '../../../middleware/__tests__/helpers/entry-notes.js';
import { crypto, served } from '../../../middleware/__tests__/helpers/received-proof.js';
import { createKyaOsMiddleware, type KyaOsDelegationConfig, type KyaOsToolHandler } from '../../../middleware/with-kya-os.js';
import type { DelegationGateConfig } from '../../../middleware/with-kya-os.challenge.js';
import { serverAt } from '../../../delegation/__tests__/helpers/grant-requests.js';
import { readGrantRequest, verifyGrantRequestSignature, type GrantRequest } from '../../../delegation/grant-request.js';
import { assertHolderBinding, toHolderBindingRequest } from '../../../delegation/holder-binding.js';
import type { DIDDocument } from '../../../delegation/vc-verifier.types.js';
import { ProofVerifier } from '../../../proof/verifier.js';
import { FetchProvider, type AgentIdentity } from '../../../providers/base.js';
import { MemoryGrantStore } from '../../../providers/grant-store.js';
import { MemoryNonceCacheProvider } from '../../../providers/memory.js';
import { NoopFetchProvider } from '../../../providers/runtime-fetch.js';
import { SystemClockProvider } from '../../../providers/system-clock.js';
import type { DetachedProof } from '../../../types/protocol.js';
import { delegationRecord, signedJwt } from '../../../__tests__/utils/delegation-credentials.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../../utils/did-helpers.js';
import { signedStatusList } from '../../../__tests__/utils/adopter-issuers.js';
import { ed25519SignerFromJwk } from '../../../card/index.js';
import { createGrantAgent, type AgentRequest, type GrantAgentOptions } from '../../grant-agent.js';

export const SHOP = 'did:web:shop.example';
export const SHOP_URL = 'https://shop.example/mcp';
export const WALLET = 'did:web:wallet.example';
export const REQUESTS = 'https://wallet.example/agent-requests';
export const SHEET = 'https://wallet.example/approve/';
export const PERSON = 'did:web:person.example';
export const OTHER_PERSON = 'did:web:other-person.example';
export const IMPOSTOR = 'did:web:impostor.example';
/** The status list the wallet keeps of its people's grants. */
export const LIST = 'https://lists.wallet.example/1';
/** Another list of the wallet's, which can always be read. */
export const NEXT_LIST = 'https://lists.wallet.example/2';

/** Where the wallet takes grant requests, as its DID document says it. */
export const WALLET_SERVICE = { id: '#grant-requests', type: 'KyaOsGrantRequests', serviceEndpoint: { requests: REQUESTS, sheet: SHEET } };

/** What the shop's tools answer: their name and the text each was given. */
export interface ToolResult {
  readonly content: readonly { readonly type: string; readonly text: string }[];
  readonly isError?: boolean;
}

/** A fresh agent: its did:key and the key pair that DID is of. */
export async function agentKey(): Promise<AgentIdentity> {
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  return { did, kid: `${did}#${didKeyFragment(did)}`, type: 'development', createdAt: '', ...keys };
}

/** A request the wallet keeps. */
interface Kept {
  readonly request: GrantRequest;
  readonly name?: string;
  readonly loopback?: string;
  state: 'asking' | 'approved' | 'declined' | 'expired' | 'ended';
  code?: string;
  wrong: number;
}

/** One exchange the network carried. */
export interface Exchange {
  readonly method: string;
  readonly url: string;
  readonly body?: Record<string, unknown>;
  readonly headers?: Headers;
}

const answerOf = (status: number, body: unknown): Response => Response.json(body, { status });
const refusalOf = (status: number, code: string): Response => answerOf(status, { error: { code, message: code } });

const proofVerifier = (): ProofVerifier =>
  new ProofVerifier({
    cryptoProvider: crypto,
    clockProvider: new SystemClockProvider(),
    nonceCacheProvider: new MemoryNonceCacheProvider(),
    fetchProvider: new NoopFetchProvider(),
  });

/** The wallet's two routes, as REFERENCE-IMPLEMENTATION.md states them. */
export class WalletServer {
  readonly kept = new Map<string, Kept>();
  /** What a case has the wallet do to the grant it gives, before the note is made. */
  grantFor: (request: GrantRequest) => Partial<{ audience: string; scopes: string[]; subject: string; seconds: number; endless: boolean }> = () => ({});
  /** What a case has the wallet do to its answer to a collected grant. */
  answer: (body: { grant: string; entryNote: string }) => unknown = (body) => body;
  /** What a case has the person show beside the grant `jwt`, which goes with the wallet's answer. */
  showing: (request: GrantRequest, jwt: string) => Promise<string | undefined> = async () => undefined;
  /** What a case has the wallet answer in place of what it would, by the end of the URL's path. */
  readonly instead = new Map<'ask' | 'collect', () => Response | Promise<Response>>();
  /** Who a case has the wallet give each grant as, by the request: the person of the world unless it says another. */
  issuer: (request: GrantRequest) => Person = () => this.person;
  /** The status list the grants it gives next are on. */
  list = LIST;
  /** The DID the wallet's notes name, and the key that signs them. */
  noteBy: Wallet;
  private readonly verifier: ProofVerifier;

  constructor(readonly wallet: Wallet, readonly person: Person, private readonly shopDocument: () => DIDDocument) {
    this.noteBy = wallet;
    this.verifier = proofVerifier();
  }

  private async proved(body: Record<string, unknown>, did: string, tool: string, args: Record<string, unknown>): Promise<boolean> {
    const held = await assertHolderBinding({
      proof: body.proof as DetachedProof,
      subjectDid: did,
      request: toHolderBindingRequest(tool, args),
      expectedAudience: WALLET,
      proofVerifier: this.verifier,
    });
    return held.status === 'bound';
  }

  async take(url: string, body: Record<string, unknown>): Promise<Response> {
    if (url === REQUESTS) return (await this.instead.get('ask')?.()) ?? this.ask(body);
    const id = /^https:\/\/wallet\.example\/agent-requests\/([A-Za-z0-9_-]{24})\/grant$/.exec(url)?.[1];
    if (id === undefined) return refusalOf(404, 'not_found');
    return (await this.instead.get('collect')?.()) ?? this.collect(id, body);
  }

  private async ask({ request, name, loopback, ...body }: Record<string, unknown>): Promise<Response> {
    const read = readGrantRequest(request);
    if (read === undefined || !read.aud.some((did) => did === WALLET)) return refusalOf(400, 'agent_request_invalid');
    const args = { request, ...(name === undefined ? {} : { name }), ...(loopback === undefined ? {} : { loopback }) };
    if (!(await this.proved(body, read.sub, 'agent-request', args))) return refusalOf(403, 'agent_proof_invalid');
    const signed = await verifyGrantRequestSignature(request, { didResolver: { resolve: async () => this.shopDocument() } });
    if (!signed.valid) return refusalOf(403, 'agent_request_unsigned');
    const id = randomBytes(18).toString('base64url');
    this.kept.set(id, { request: read, name: name as string, loopback: loopback as string, state: 'asking', wrong: 0 });
    return answerOf(201, { id, created: read.iat, expires: read.exp, url: `${SHEET}#${id}` });
  }

  private async collect(id: string, { agentDid, code, ...body }: Record<string, unknown>): Promise<Response> {
    const kept = this.kept.get(id);
    if (kept === undefined || kept.request.sub !== agentDid) return refusalOf(404, 'agent_request_not_found');
    if (!(await this.proved(body, kept.request.sub, 'agent-request-collect', { requestId: id, ...(code === undefined ? {} : { code }) }))) {
      return refusalOf(403, 'agent_proof_invalid');
    }
    if (kept.state === 'asking') return new Response(null, { status: 202 });
    if (kept.state !== 'approved') return refusalOf(410, `agent_request_${kept.state}`);
    if (code === undefined) return refusalOf(403, 'agent_code_required');
    if (code !== kept.code) {
      kept.wrong += 1;
      if (kept.wrong < 5) return refusalOf(403, 'agent_code_wrong');
      kept.state = 'ended';
      return refusalOf(410, 'agent_request_ended');
    }
    const grant = await this.grant(kept.request);
    const showing = await this.showing(kept.request, grant.jwt);
    return answerOf(200, this.answer({ grant: grant.jwt, entryNote: await entryNoteOf(this.noteBy, grant), ...(showing === undefined ? {} : { showing }) }));
  }

  /** The person approves the request `id`: the one-time code the wallet's page shows them. */
  approve(id: string): string {
    const kept = this.kept.get(id)!;
    kept.state = 'approved';
    kept.code = 'K7M2X9QD';
    return kept.code;
  }

  /** The request `id` comes to an end the person did not approve. */
  end(id: string, state: 'declined' | 'expired' | 'ended'): void {
    this.kept.get(id)!.state = state;
  }

  /** The one request that is kept, which a case asked once. */
  get only(): Kept {
    return [...this.kept.values()][0]!;
  }

  private async grant(request: GrantRequest): Promise<Grant> {
    const { audience = request.iss, scopes = [...request.scopes], subject = request.sub, seconds = 3600, endless = false } = this.grantFor(request);
    const id = `urn:uuid:${globalThis.crypto.randomUUID()}`;
    const constraints = { scopes, audience, ...(endless ? {} : { notAfter: Math.floor(Date.now() / 1000) + seconds }) };
    const by = this.issuer(request);
    const record = delegationRecord(by.did, { vcId: id, subjectDid: subject, constraints });
    const jwt = await signedJwt(by.key, { record, credentialStatus: entryOn(this.list), kid: by.key.kid });
    return { jwt, payload: JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString('utf8')) as Grant['payload'] };
  }
}

/** The status list of `wallet` as it signs one, with each index of `stopped` set. */
export async function statusListOf(wallet: Wallet, stopped: readonly number[]) {
  const base64url = (base64: string): string => Buffer.from(base64, 'base64').toString('base64url');
  const privateJwk = { kty: 'OKP' as const, crv: 'Ed25519' as const, x: base64url(wallet.key.publicKey), d: base64url(wallet.key.privateKey) };
  const signer = await ed25519SignerFromJwk({ did: wallet.did, kid: wallet.key.kid, privateJwk });
  return signedStatusList({ did: wallet.did, key: wallet.key, document: { id: wallet.did }, signer }, LIST, stopped);
}

/** The world a case runs in. Its shop lists the wallet and sets nothing beside that, but for what `shopSets`, and has the tools of `more` beside its own. */
export async function aWorld(
  shopSets: Pick<KyaOsDelegationConfig, 'holderBinding' | 'askTogether' | 'approvalPage' | 'trustedRootWallets'> = {},
  more: Readonly<Record<string, Partial<DelegationGateConfig> & { readonly scopeId: string }>> = {},
) {
  const [{ key: shopKey, document: shopDocument }, wallet, person, other, impostor, agent] = await Promise.all([
    serverAt(SHOP), walletAt(WALLET), personAt(PERSON), personAt(OTHER_PERSON), personAt(IMPOSTOR), agentKey(),
  ]);
  /** The DID documents of the world, by DID. A case may take one out. */
  const documents = new Map<string, DIDDocument>([
    [SHOP, shopDocument],
    [WALLET, { ...wallet.document, service: [WALLET_SERVICE] } as DIDDocument],
    [PERSON, person.document([listSignerService(WALLET)])],
    // Another person of the wallet. The impostor has no document, so a grant that names it as its issuer is one no server can check.
    [OTHER_PERSON, other.document([listSignerService(WALLET)])],
  ]);
  const walletServer = new WalletServer(wallet, person, () => documents.get(SHOP)!);

  /** Every exchange over the network, in order. */
  const exchanges: Exchange[] = [];
  class Network extends FetchProvider {
    async resolveDID(did: string): Promise<DIDDocument | null> {
      exchanges.push({ method: 'RESOLVE', url: did });
      return documents.get(did) ?? null;
    }
    async fetchStatusList(): Promise<null> { return null; }
    async fetchDelegationChain(): Promise<never[]> { return []; }
    async fetch(url: string, options: RequestInit = {}): Promise<Response> {
      const method = options.method ?? 'GET';
      const body = typeof options.body === 'string' ? (JSON.parse(options.body) as Record<string, unknown>) : undefined;
      exchanges.push({ method, url, ...(body === undefined ? {} : { body }), headers: new Headers(options.headers) });
      if (method === 'GET' && /^https?:\/\/(shop\.example|shop\.localhost:4433)\/\.well-known\/did\.json$/.test(url) && documents.has(SHOP)) {
        return answerOf(200, documents.get(SHOP));
      }
      return method === 'POST' ? walletServer.take(url, body!) : answerOf(404, {});
    }
  }

  /** The status of the person's grants on the wallet's first list, `LIST`: a case stops them, or has the list not read. */
  const list: { state: 'clear' | 'stopped' | 'down' } = { state: 'clear' };
  /** The same of any other list, by its address: clear unless a case sets it. */
  const lists: Record<string, 'clear' | 'stopped' | 'down'> = {};
  /** The shop's store of used proofs: a case has it fail. */
  const usedProofs = Object.assign(new MemoryNonceCacheProvider(), { down: false });
  const consume = usedProofs.consume.bind(usedProofs);
  usedProofs.consume = async (...asked) => {
    if (usedProofs.down) throw new Error('the store is down');
    return consume(...asked);
  };
  /** The shop's store of the grants it keeps: a case has a read of it fail. */
  const keptGrants = Object.assign(new MemoryGrantStore(), { down: false });
  const getByAgent = keptGrants.getByAgent.bind(keptGrants);
  keptGrants.getByAgent = async (...asked) => {
    if (keptGrants.down) throw new Error('the store is down');
    return getByAgent(...asked);
  };
  const network = new Network();
  const kyaos = await served(createKyaOsMiddleware(
    {
      identity: shopKey,
      session: { sessionTtlMinutes: 60 },
      nonceCache: usedProofs,
      grantStore: keptGrants,
      delegation: {
        trustedRootWallets: [WALLET],
        ...shopSets,
        didResolver: { resolve: async (did) => documents.get(did) ?? null },
        statusListResolver: {
          checkStatus: async ({ statusListCredential }) => {
            const state = statusListCredential === LIST ? list.state : lists[String(statusListCredential)];
            if (state === 'down') throw new Error('the list is down');
            return state === 'stopped';
          },
        },
        fetchProvider: new NoopFetchProvider(),
      },
    },
    crypto,
  ));
  const ran: string[] = [];
  const tool = (name: string): KyaOsToolHandler => async (args) => {
    ran.push(`${name} ${JSON.stringify(args)}`);
    return { content: [{ type: 'text', text: `${name} ran` }] };
  };
  const gated = (name: string, scopeId: string, needs: Partial<DelegationGateConfig> = {}) =>
    kyaos.wrapWithDelegation(name, { scopeId, consentUrl: 'https://shop.example/consent', ...needs }, tool(name));
  const tools: Record<string, KyaOsToolHandler> = {
    save_note: gated('save_note', 'notes:write'),
    edit_note: gated('edit_note', 'notes:write'),
    read_note: gated('read_note', 'notes:read'),
    ping: tool('ping'),
    ...Object.fromEntries(Object.entries(more).map(([name, needs]) => [name, gated(name, needs.scopeId, needs)])),
  };
  /** Every request the shop was sent, in order. */
  const sent: AgentRequest[] = [];
  const shop = async (request: AgentRequest): Promise<ToolResult> => {
    sent.push(structuredClone(request));
    const { name, arguments: args = {}, _meta } = request.params as { name: string; arguments?: Record<string, unknown>; _meta?: Record<string, unknown> };
    return (await tools[name]!(args, undefined, _meta === undefined ? undefined : { requestMeta: _meta })) as ToolResult;
  };

  /** An agent of this world, with what a case changes. */
  const agentWith = (changed: Partial<GrantAgentOptions<ToolResult>> = {}) =>
    createGrantAgent<ToolResult>({ identity: agent, crypto, serverUrl: SHOP_URL, send: shop, fetchProvider: network, ...changed });

  /** Whether the proof `request` carries binds the agent to the request named `name` with `args`, at the shop. */
  const binds = async (request: AgentRequest, name: string, args: Record<string, unknown>): Promise<string> =>
    (await assertHolderBinding({
      proof: (request.params._meta as Record<string, DetachedProof>)['org.kya-os/holder-proof']!,
      subjectDid: agent.did,
      request: toHolderBindingRequest(name, args),
      expectedAudience: SHOP,
      proofVerifier: proofVerifier(),
    })).status;

  return { crypto, network, binds, agent, shop, shopKey, kyaos, wallet: walletServer, person, other, impostor, documents, exchanges, sent, ran, list, lists, usedProofs, keptGrants, agentWith };
}

export type World = Awaited<ReturnType<typeof aWorld>>;

/** A call of the tool `name`, with `args`. */
export const callOf = (name: string, args: Record<string, unknown> = { text: 'hello' }): AgentRequest => ({
  method: 'tools/call', params: { name, arguments: args },
});

/** The keys of what a request carries in its `_meta`, less their common prefix. */
export const carries = ({ params }: AgentRequest): string[] =>
  Object.keys((params._meta as object | undefined) ?? {}).map((key) => key.replace('org.kya-os/', '')).sort();
