/**
 * Test helper: a shop that sells medicine to checked people only, and everyone it meets. An agent calls
 * its tool, the shop signs a request that asks for a check of the person's identity, the person's wallet
 * makes the grant, its entry note and the showing, and the agent brings all three with its next call.
 */
import { randomUUID } from 'node:crypto';
import { checkedPerson, makeShowing, type CheckedPersonOptions, type ShowingInput } from '../../../checked-person/index.js';
import { checkedIdentity, checkedPersonAt, ISSUER, issuerAt, PERSON, type CheckedPerson, type CredentialChanges } from '../../../checked-person/__tests__/helpers/showings.js';
import type { TestIdentity } from '../../../card/__tests__/signed-chain-helpers.js';
import { serverAt, SHOP } from '../../../delegation/__tests__/helpers/grant-requests.js';
import { readGrantRequest, type GrantRequest } from '../../../delegation/grant-request.js';
import type { DIDDocument } from '../../../delegation/vc-verifier.types.js';
import type { AgentIdentity, FetchProvider } from '../../../providers/base.js';
import type { CredentialStatus, NeedsAuthorizationError } from '../../../types/protocol.js';
import type { DelegationGateConfig } from '../../with-kya-os.challenge.js';
import type { KyaOsDelegationConfig } from '../../with-kya-os.config-types.js';
import { createKyaOsMiddleware, type KyaOsCallContext, type KyaOsConfig } from '../../with-kya-os.js';
import { anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt, type Agent, type Grant, type Person, type Wallet } from './entry-notes.js';
import { crypto, served } from './received-proof.js';

export { ISSUER, PERSON, SHOP };
export const WALLET = 'did:web:wallet.example';
export const TOOL = 'order_medicine';
export const SCOPE = 'medicine:order';
export const ASKS: CheckedPersonOptions = { issuers: [ISSUER], minLevel: 'IAL2', purpose: 'We sell this medicine to checked people only.' };
/** The lists the entry of a grant and the entry of a credential are on. */
export const GRANT_LIST = 'https://lists.wallet.example/grants';
export const CHECK_LIST = 'https://checks.example/status/1';

/** What a wallet's DID document says of its requests: the kinds of credential it shows, or none said. */
export const requestService = (attestations?: unknown) => ({
  id: '#grant-requests',
  type: 'KyaOsGrantRequests',
  serviceEndpoint: {
    requests: 'https://wallet.example/agent-requests',
    sheet: 'https://wallet.example/approve/',
    ...(attestations === undefined ? {} : { attestations }),
  },
});

/** Everyone the shop meets. Every key is made at run time. */
export interface World {
  readonly server: { readonly key: AgentIdentity; readonly document: DIDDocument };
  readonly wallet: Wallet;
  readonly person: Person & Pick<CheckedPerson, 'presentation'> & { readonly published: DIDDocument };
  readonly issuer: { readonly issuer: TestIdentity; readonly document: DIDDocument };
  readonly agent: Agent;
}

export async function aWorld(): Promise<World> {
  const [server, wallet, signer, agent] = await Promise.all([serverAt(), walletAt(WALLET), personAt(PERSON), anAgent()]);
  const checked = await checkedPersonAt(PERSON, signer.key);
  const published = { ...checked.document, service: [listSignerService(WALLET)] } as DIDDocument;
  return { server, wallet, person: { ...signer, presentation: checked.presentation, published }, issuer: issuerAt(), agent };
}

/** The entry of a credential on {@link CHECK_LIST}. */
export const checkEntry = (): CredentialStatus => entryOn(CHECK_LIST);

/** What a person's wallet gives an agent for a request. */
export interface Given {
  readonly grant: Grant;
  readonly entryNote: string;
  readonly showing?: string;
}

export interface ShopOptions {
  /** The tools, each with what it needs beside {@link SCOPE}. Default {@link TOOL}, which asks {@link ASKS}. */
  readonly tools?: Readonly<Record<string, Partial<DelegationGateConfig>>>;
  readonly delegation?: KyaOsDelegationConfig;
  readonly config?: Partial<KyaOsConfig>;
  /** The kinds the wallet says it shows. Default `KYCCredential`. */
  readonly shows?: unknown;
}

/** What a DID with no document in a case is looked for at: no case reads a network. */
export const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;

/** One instance of the shop: a second one of the same world is the same server after a restart. */
export async function shopOf(world: World, { tools = { [TOOL]: { attestations: checkedPerson(ASKS) } }, delegation, config, shows = ['KYCCredential'] }: ShopOptions = {}) {
  const { server, wallet, person, issuer, agent } = world;
  const documents = new Map<string, DIDDocument>();
  const publish = (document: DIDDocument): void => void documents.set(document.id, document);
  const sayTheWalletShows = (kinds?: unknown): void => publish({ ...wallet.document, service: [requestService(kinds)] } as DIDDocument);
  for (const document of [server.document, person.published, issuer.document]) publish(document);
  sayTheWalletShows(shows);
  /** What each list answers: `good` where a case sets nothing. */
  const lists: Record<string, 'good' | 'revoked' | 'fails'> = {};
  const read: string[] = [];
  const kyaos = await served(createKyaOsMiddleware(
    {
      identity: server.key,
      session: { sessionTtlMinutes: 60 },
      ...config,
      delegation: {
        trustedRootWallets: [WALLET],
        verificationCache: { ttlMs: 0 },
        didResolver: {
          resolve: async (did) => {
            read.push(did);
            return documents.get(did) ?? null;
          },
        },
        fetchProvider: nothingServed,
        statusListResolver: {
          checkStatus: async ({ statusListCredential }: CredentialStatus) => {
            read.push(String(statusListCredential));
            const now = lists[String(statusListCredential)] ?? 'good';
            if (now === 'fails') throw new Error('connect ECONNREFUSED 10.1.2.3:443');
            return now === 'revoked';
          },
        },
        ...delegation,
      },
    },
    crypto,
  ));
  const ran: { readonly tool: string; readonly context: KyaOsCallContext | undefined }[] = [];
  const handlers = Object.fromEntries(Object.entries(tools).map(([name, needs]) => [
    name,
    kyaos.wrapWithDelegation(name, { scopeId: SCOPE, consentUrl: 'https://shop.example/consent', ...needs }, async (_args, _session, context) => {
      ran.push({ tool: name, context });
      return { content: [{ type: 'text', text: '"ran"' }] };
    }),
  ]));

  /** The JSON answer to a call of `tool`, `ran` where it ran, with a fresh proof that names `grant`, and `meta` beside it. */
  async function call(tool: string, grant: string, meta: Record<string, unknown>, sessionId?: string): Promise<'ran' | Record<string, unknown>> {
    const proof = await proofBy(agent, { toolName: tool, audience: SHOP, grant });
    const result = await handlers[tool]!({}, sessionId, { requestMeta: { 'org.kya-os/holder-proof': proof, ...meta } });
    return JSON.parse(result.content[0]!.text) as 'ran' | Record<string, unknown>;
  }

  return {
    kyaos,
    /** The DIDs and lists read, in order. */
    read,
    /** The calls that reached a tool. */
    ran,
    publish,
    unpublish: (did: string): void => void documents.delete(did),
    sayTheWalletShows,
    set: (list: string, now: 'good' | 'revoked' | 'fails'): void => void (lists[list] = now),
    /** The answer to a call that brings no grant, by an agent that says it accepts `accepts`, or says nothing for `null`. */
    async ask(tool = TOOL, accepts: unknown = 'narrower-grant, attestations', sessionId?: string) {
      const said = accepts === null ? {} : { 'org.kya-os/agent-accepts': accepts };
      return (await call(tool, 'none', said, sessionId)) as 'ran' | NeedsAuthorizationError;
    },
    /** The answer to a call that brings what a wallet gave. */
    bring: (given: Pick<Given, 'grant'> & Partial<Given>, tool = TOOL, sessionId?: string) =>
      call(tool, given.grant.jwt, {
        'org.kya-os/delegation-credential': given.grant.jwt,
        ...(given.entryNote === undefined ? {} : { 'org.kya-os/entry-note': given.entryNote }),
        ...(given.showing === undefined ? {} : { 'org.kya-os/showing': given.showing }),
      }, sessionId),
  };
}
export type Shop = Awaited<ReturnType<typeof shopOf>>;

/** The request in a challenge, or a failure that says what the answer was. */
export function requestIn(answer: 'ran' | NeedsAuthorizationError): GrantRequest {
  const request = answer === 'ran' ? undefined : readGrantRequest(answer.signedRequest);
  if (request === undefined) throw new Error(`no signed request in ${JSON.stringify(answer)}`);
  return request;
}

/** What a case changes of what the wallet gives: the credential shown, who signs the showing, and who the grant's root is. */
export interface GivenChanges extends CredentialChanges {
  readonly shownBy?: ShowingInput['person'];
  readonly credential?: string;
  readonly scopes?: readonly string[];
}

/** The wallet's half: the person approves `request`, and their wallet makes the grant, its note and, where it asks for one, the showing. */
export async function approve({ wallet, person, issuer }: World, request: GrantRequest, { credential, shownBy, scopes = request.scopes, ...changes }: GivenChanges = {}): Promise<Given> {
  const grant = await grantBy(person, request.sub, entryOn(GRANT_LIST), request.iss, ({ vc: { credentialSubject: { delegation } } }) => {
    Object.assign(delegation, { scopes: [...scopes] });
    delegation.constraints.scopes = [...scopes];
  });
  const entryNote = await entryNoteOf(wallet, grant);
  if (request.attestations === undefined) return { grant, entryNote };
  const KYCCredential = credential ?? checkedIdentity(issuer.issuer, person.did, { ...changes, members: { id: `urn:uuid:${randomUUID()}`, credentialStatus: checkEntry(), ...changes.members } });
  const showing = await makeShowing({ request, grant: grant.jwt, person: shownBy ?? { did: person.did, privateKey: person.presentation.privateKey }, credentials: { KYCCredential } });
  return { grant, entryNote, showing };
}
