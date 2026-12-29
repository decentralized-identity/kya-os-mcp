/**
 * `delegation.approvalPage`: a server's own page where a person approves. The answer to an agent links
 * to the page by the request's id, and the page asks the server what that request says and whether the
 * agent has used a grant made for it. Every answer is the one the client receives, and every grant,
 * entry note and proof is real.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { documentOf } from '../../__tests__/utils/did-documents.js';
import { delegationRecord, signedJwt } from '../../__tests__/utils/delegation-credentials.js';
import { serverAt, SHOP } from '../../delegation/__tests__/helpers/grant-requests.js';
import { readGrantRequest, signGrantRequest } from '../../delegation/grant-request.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { defaultApprovalRequestStore, MemoryApprovalRequestStore, type ApprovalRequestStore } from '../../providers/approval-request-store.js';
import type { AgentIdentity } from '../../providers/base.js';
import type { DelegationRecord, NeedsAuthorizationError } from '../../types/protocol.js';
import type { DelegationGateConfig } from '../with-kya-os.challenge.js';
import { createKyaOsMiddleware, type KyaOsDelegationConfig } from '../with-kya-os.js';
import { anAgent, entryNoteOf, entryOn, listSignerService, personAt, proofBy, walletAt, type Agent, type Grant, type Person, type Wallet } from './helpers/entry-notes.js';
import { crypto, served } from './helpers/received-proof.js';

const PAGE = 'https://shop.example/approve';
const WALLET = 'did:web:wallet.example';
const SHEET = 'https://wallet.example/approve/';
const PERSON = 'did:web:person.example';
const CONSENT = 'https://shop.example/consent';
const LIST = 'https://lists.wallet.example/1';
const NOW = Date.parse('2026-12-22T12:00:00Z');

let server: AgentIdentity;
let wallet: Wallet;
let person: Person;
let agent: Agent;
beforeAll(async () => {
  [{ key: server }, wallet, person] = await Promise.all([serverAt(), walletAt(WALLET), personAt(PERSON)]);
  // Made here, so that the one warning of it is in no case but the one about it.
  defaultApprovalRequestStore();
});

let warn: ReturnType<typeof vi.spyOn>;
beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: NOW });
  // An agent of the case's own, since the store in memory is one for the process and remembers what each was given.
  agent = await anAgent();
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});
/** Move the clock on by `seconds`. */
const later = (seconds: number): void => void vi.setSystemTime(Date.now() + seconds * 1000);
/** The operator's log lines about the page. */
const told = (): string[] => warn.mock.calls.map(([line]: unknown[]) => String(line)).filter((line: string) => line.includes('approvalPage'));

/** A store as a host gives one: every key and value it is handed, and a fault a case sets. */
class HostStore implements ApprovalRequestStore {
  readonly kept = new Map<string, string>();
  readonly asked: Array<['get' | 'set', string]> = [];
  readonly times: number[] = [];
  fault: (() => Promise<never>) | undefined;
  async get(key: string): Promise<string | null> {
    this.asked.push(['get', key]);
    if (this.fault) return this.fault();
    return this.kept.get(key) ?? null;
  }
  async set(key: string, value: string, ttlSeconds: number): Promise<unknown> {
    this.asked.push(['set', key]);
    if (this.fault) return this.fault();
    this.kept.set(key, value);
    this.times.push(ttlSeconds);
    return 'OK';
  }
}
const down = (): Promise<never> => Promise.reject(new Error('the store is down'));

interface Setup {
  readonly identity?: AgentIdentity;
  readonly delegation?: Partial<KyaOsDelegationConfig>;
  readonly tool?: Partial<DelegationGateConfig>;
  /** The wallet's DID document, or none, as a wallet that cannot be read has. */
  readonly walletDocument?: DIDDocument | null;
}

const walletDocument = (): DIDDocument =>
  ({ ...wallet.document, service: [{ id: '#grant-requests', type: 'KyaOsGrantRequests', serviceEndpoint: { requests: 'https://wallet.example/agent-requests', sheet: SHEET } }] }) as DIDDocument;

/** The shop: it lists the wallet, has its page, and two tools, one that needs `notes:write` and one that needs `notes:read`. */
async function shop({ identity = server, delegation, tool, walletDocument: found = walletDocument() }: Setup = {}) {
  const documents = new Map<string, DIDDocument | null>([[WALLET, found], [PERSON, person.document([listSignerService(WALLET)])]]);
  const kyaos = await served(createKyaOsMiddleware(
    {
      identity,
      session: { sessionTtlMinutes: 60 },
      delegation: {
        trustedRootWallets: [WALLET],
        approvalPage: PAGE,
        didResolver: { resolve: async (did) => documents.get(did) ?? null },
        statusListResolver: { checkStatus: async () => false },
        ...delegation,
      },
    },
    crypto,
  ));
  const gated = (name: string, scopeId: string) =>
    kyaos.wrapWithDelegation(name, { scopeId, consentUrl: CONSENT, ...tool }, async () => ({ content: [{ type: 'text', text: 'ran' }] }));
  const tools = { save_note: gated('save_note', 'notes:write'), read_note: gated('read_note', 'notes:read') };

  /** The answer to a call of `name`, by the agent `by` with its proof, or bare where that is `null`. */
  const ask = async (by: Agent | null = agent, name: keyof typeof tools = 'save_note', accepts?: string): Promise<NeedsAuthorizationError> => {
    const proof = by === null ? undefined : await proofBy(by, { toolName: name, audience: identity.did, grant: 'none' });
    const requestMeta = { ...(proof === undefined ? {} : { 'org.kya-os/holder-proof': proof }), ...(accepts === undefined ? {} : { 'org.kya-os/agent-accepts': accepts }) };
    const { content } = await tools[name]({}, undefined, { requestMeta });
    return JSON.parse(content[0]!.text) as NeedsAuthorizationError;
  };

  /** A call of `name` by `by` under `grant`, with the wallet's note of it unless it is `noted: false`: the text the tool, or the gate, answered. */
  const use = async (grant: Grant, name: keyof typeof tools = 'save_note', by: Agent = agent, { noted = true } = {}): Promise<string> => {
    const requestMeta = {
      'org.kya-os/delegation-credential': grant.jwt,
      ...(noted ? { 'org.kya-os/entry-note': await entryNoteOf(wallet, grant) } : {}),
      'org.kya-os/holder-proof': await proofBy(by, { toolName: name, audience: identity.did, grant: grant.jwt }),
    };
    return (await tools[name]({}, undefined, { requestMeta })).content[0]!.text;
  };
  return { kyaos, ask, use };
}

/** A grant the person gives now, at the test's clock, to `to` for `scopes`. */
async function grant(to: Agent = agent, scopes: string[] = ['notes:write'], audience = SHOP): Promise<Grant> {
  const constraints = { scopes, audience, notAfter: Math.floor(Date.now() / 1000) + 3600 };
  const record = delegationRecord(PERSON, { vcId: `urn:uuid:${globalThis.crypto.randomUUID()}`, subjectDid: to.did, constraints });
  const jwt = await signedJwt(person.key, { record, credentialStatus: entryOn(LIST), kid: person.key.kid });
  return { jwt, payload: JSON.parse(Buffer.from(jwt.split('.')[1]!, 'base64url').toString('utf8')) as Grant['payload'] };
}

const idOf = (answer: NeedsAuthorizationError): string => readGrantRequest(answer.signedRequest)!.jti;

describe('delegation.approvalPage, as the middleware is created', () => {
  const store = { get: async () => null, set: async () => undefined };
  it.each<[string, unknown, RegExp]>([
    ['text that is no address', 'approve', /approve/],
    ['nothing in its url', {}, /url/],
    ['a number', 7, /url/],
    ['a page on another host', 'https://pages.example/approve', /pages\.example.*shop\.example.*redirect/s],
    ['a page on another port of the host', 'https://shop.example:8443/approve', /shop\.example:8443/],
    ['a page over http', 'http://shop.example/approve', /https/],
    ['a page of another scheme', 'ftp://shop.example/approve', /https/],
    ['an address with a user', 'https://me@shop.example/approve', /user/],
    ['an address with a password', 'https://:secret@shop.example/approve', /user/],
    ['an address with a fragment', `${PAGE}#here`, /fragment/],
    ['an address with an empty fragment', `${PAGE}#`, /fragment/],
    ['an address too long for a link by one character', PAGE.padEnd(2_024, 'a'), /2048/],
    ['a store with no set', { url: PAGE, store: { get: store.get } }, /store/],
    ['a store with no get', { url: PAGE, store: { set: store.set } }, /store/],
  ])('refuses %s', async (_what, approvalPage, says) => {
    const refused = shop({ delegation: { approvalPage: approvalPage as string } });
    await expect(refused).rejects.toThrow(TypeError);
    await expect(refused).rejects.toThrow(/^\[kya-os\] delegation\.approvalPage /);
    await expect(refused).rejects.toThrow(says);
  });

  it('is refused on a server that lists no wallet, or whose DID names no host', async () => {
    await expect(shop({ delegation: { trustedRootWallets: undefined, trustedRootIssuers: [PERSON] } })).rejects.toThrow(/^\[kya-os\] delegation\.approvalPage .*trustedRootWallets/);
    await expect(shop({ delegation: { trustedRootWallets: [] } })).rejects.toThrow(/^\[kya-os\] delegation\.approvalPage .*trustedRootWallets/);
    await expect(shop({ identity: (await anAgent()).key })).rejects.toThrow(/^\[kya-os\] delegation\.approvalPage .*did:web/);
  });

  it('takes the address as its author spells it, a query of its own, and http on a local host', async () => {
    const spelled = await (await shop({ delegation: { approvalPage: 'https://Shop.example' } })).ask();
    expect(spelled.approvalUrl).toBe(`https://shop.example/#${idOf(spelled)}`);
    const asking = await (await shop({ delegation: { approvalPage: { url: `${PAGE}?lang=en` } } })).ask();
    expect(asking.approvalUrl).toBe(`${PAGE}?lang=en#${idOf(asking)}`);

    const longest = await (await shop({ delegation: { approvalPage: PAGE.padEnd(2_023, 'a') } })).ask();
    expect(longest.approvalUrl).toHaveLength(2_048);

    const { key } = await serverAt('did:web:localhost%3A4444');
    const local = await (await shop({ identity: key, delegation: { approvalPage: 'http://localhost:4444/approve' } })).ask();
    expect(local.approvalUrl).toBe(`http://localhost:4444/approve#${idOf(local)}`);
  });

  it('is told once, in a process, that it keeps requests in memory, and not where the host gives a store', async () => {
    delete (globalThis as { [key: symbol]: unknown })[Symbol.for('@kya-os/mcp/default-approval-request-store')];
    await shop({ delegation: { approvalPage: { url: PAGE, store: new HostStore() } } });
    expect(told()).toEqual([]);
    await shop();
    await shop();
    expect(told()).toEqual([expect.stringMatching(/in memory.*store/s)]);
  });
});

describe('the answer to a call that needs a grant', () => {
  it("links to the server's page by the request's id, for the agent whose proof the call carries, beside the link it had", async () => {
    const { ask } = await shop();
    const answer = await ask();
    expect(answer.approvalUrl).toBe(`${PAGE}#${idOf(answer)}`);
    expect(answer.authorizationUrl).toBe(`${CONSENT}#request=${answer.signedRequest}`);
  });

  it('has no such link for a call that proves no agent, whose link is then the page alone where the tool has none of its own', async () => {
    const bare = await (await shop()).ask(null);
    expect(bare).not.toHaveProperty('approvalUrl');
    expect(bare.authorizationUrl).toBe(CONSENT);

    const { ask } = await shop({ tool: { consentUrl: undefined } });
    expect(await ask(null)).toMatchObject({ authorizationUrl: PAGE });
    const proven = await ask();
    expect(proven.authorizationUrl).toBe(proven.approvalUrl);
    expect(proven.approvalUrl).toBe(`${PAGE}#${idOf(proven)}`);
  });

  it('is as it was on a server that sets no page', async () => {
    const { ask } = await shop({ delegation: { approvalPage: undefined } });
    const answer = await ask();
    expect(answer).toHaveProperty('signedRequest');
    expect(answer).not.toHaveProperty('approvalUrl');
  });

  it.each<[string, Setup & { store?: ApprovalRequestStore }]>([
    ['the store fails', { store: { get: async () => null, set: down } }],
    ['the store does not answer', { store: { get: async () => null, set: () => new Promise(() => undefined) }, delegation: { dependencyTimeoutMs: 20 } }],
    ["the wallet's DID document cannot be read", { walletDocument: null }],
    ["the wallet's DID document names no page", { walletDocument: documentOf({}, WALLET) }],
  ])("has the wallet's link, and the operator is told, where %s", async (_what, { store, delegation, ...setup }) => {
    const approvalPage = store === undefined ? PAGE : { url: PAGE, store };
    const { ask } = await shop({ ...setup, delegation: { ...delegation, approvalPage }, tool: { consentUrl: undefined } });
    const answer = await ask();
    expect(answer).not.toHaveProperty('approvalUrl');
    const link = setup.walletDocument === undefined ? SHEET : 'https://wallet.example/';
    expect(answer.authorizationUrl).toBe(`${link}#request=${answer.signedRequest}`);
    expect(told()).toEqual([expect.stringMatching(/shows the wallet's page/)]);
  });

  it('breaks no link already given once the store in memory is full', async () => {
    const store = new MemoryApprovalRequestStore();
    const { kyaos, ask } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
    const first = await ask();
    for (let kept = 1; kept < 10_000; kept += 1) await store.set(`another ${kept}`, 'request', 600);
    await expect(store.set('one more', 'request', 600)).rejects.toThrow(/full/);
    expect(await ask()).not.toHaveProperty('approvalUrl');
    expect(await kyaos.approvalRequest!(idOf(first))).toMatchObject({ state: 'open' });
    later(601);
    expect(await ask()).toHaveProperty('approvalUrl');
  });
});

describe('approvalRequest, which the page asks for the id in its address', () => {
  it('says what the server asks, of whom, until when, and where the wallet answers it', async () => {
    const { kyaos, ask } = await shop({ tool: { maxGrantSeconds: 3600, assurance: ['passkey:webauthn'] } });
    const answer = await ask();
    expect(await kyaos.approvalRequest!(idOf(answer))).toEqual({
      id: idOf(answer),
      agent: agent.did,
      scopes: ['notes:write'],
      maxGrantSeconds: 3600,
      assurance: ['passkey:webauthn'],
      expires: NOW / 1000 + 600,
      wallet: WALLET,
      sheetUrl: `${SHEET}#request=${answer.signedRequest}`,
      state: 'open',
    });
  });

  it('knows a request another middleware of the server signed, as a host may build one for each session, and no other server knows it', async () => {
    const answer = await (await shop()).ask();
    expect(await (await shop()).kyaos.approvalRequest!(idOf(answer))).toMatchObject({ id: idOf(answer) });
    const { key } = await serverAt('did:web:other-shop.example');
    const other = await shop({ identity: key, delegation: { approvalPage: 'https://other-shop.example/approve' } });
    expect(await other.kyaos.approvalRequest!(idOf(answer))).toBeUndefined();
  });

  it.each<[string, unknown]>([['an id the server gave to nothing', 'A'.repeat(24)], ['an empty id', ''], ['text that is no id', '../secret'], ['nothing', undefined], ['a list', ['A'.repeat(24)]]])(
    'knows nothing under %s',
    async (_what, id) => {
      const store = new HostStore();
      const { kyaos } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
      expect(await kyaos.approvalRequest!(id as string)).toBeUndefined();
      expect(store.asked.length).toBe(id === 'A'.repeat(24) ? 1 : 0);
    },
  );

  it('says that a request has ended once its ten minutes are over, and knows nothing of it five minutes later', async () => {
    const { kyaos, ask } = await shop();
    const id = idOf(await ask());
    later(599);
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
    later(1);
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'ended' });
    later(299);
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'ended' });
    later(1);
    expect(await kyaos.approvalRequest!(id)).toBeUndefined();
  });

  it('rejects where the store fails, or does not answer, so the page can say so and ask again', async () => {
    const store = new HostStore();
    const { kyaos, ask } = await shop({ delegation: { approvalPage: { url: PAGE, store }, dependencyTimeoutMs: 20 } });
    const id = idOf(await ask());
    store.fault = down;
    await expect(kyaos.approvalRequest!(id)).rejects.toThrow('the store is down');
    store.fault = () => new Promise(() => undefined);
    await expect(kyaos.approvalRequest!(id)).rejects.toThrow(/did not answer/);
  });

  it('knows nothing where the store gives what this server did not keep', async () => {
    const store = new HostStore();
    const { kyaos, ask } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
    const [first, second] = [idOf(await ask()), idOf(await ask())];
    const [one, other] = [...store.kept.keys()] as [string, string];
    store.kept.set(one, store.kept.get(other)!);
    store.kept.set(other, `${SHEET} rubbish`);
    expect(await kyaos.approvalRequest!(first)).toBeUndefined();
    expect(await kyaos.approvalRequest!(second)).toBeUndefined();

    // A request of another server, with the same id, in the place of this one's.
    const third = idOf(await ask());
    const { key: otherKey } = await serverAt('did:web:other.example');
    const theirs = await signGrantRequest({ identity: otherKey, wallets: [WALLET], agentDid: agent.did, scopes: ['notes:write'] });
    const [header, payload, signature] = theirs.split('.') as [string, string, string];
    const renamed = Buffer.from(Buffer.from(payload, 'base64url').toString('utf8').replace(readGrantRequest(theirs)!.jti, third)).toString('base64url');
    expect(readGrantRequest(`${header}.${renamed}.${signature}`)).toMatchObject({ iss: 'did:web:other.example', jti: third });
    store.kept.set([...store.kept.keys()].at(-1)!, `${SHEET} ${header}.${renamed}.${signature}`);
    expect(await kyaos.approvalRequest!(third)).toBeUndefined();
  });

  it('rejects on a server that sets no page, and says what to set', async () => {
    const { kyaos } = await shop({ delegation: { approvalPage: undefined } });
    await expect(kyaos.approvalRequest!('A'.repeat(24))).rejects.toThrow('[kya-os] approvalRequest needs delegation.approvalPage');
  });
});

describe('a request the person has granted', () => {
  it("is granted once the server lets in the agent's call under a grant made since, and stays so after the request's own time", async () => {
    const { kyaos, ask, use } = await shop();
    const id = idOf(await ask());
    later(200);
    const given = await grant();
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
    expect(await use(given)).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
    later(350);
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('is granted where the call came after the time of the request, as a person may take a while', async () => {
    const { kyaos, ask, use } = await shop();
    const id = idOf(await ask());
    later(590);
    const given = await grant();
    later(20);
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'ended' });
    expect(await use(given)).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('is granted by a grant of any one of the scopes it asked together', async () => {
    const { kyaos, ask, use } = await shop({ delegation: { askTogether: ['notes:read', 'notes:write'] } });
    const answer = await ask(agent, 'save_note', 'narrower-grant');
    expect(readGrantRequest(answer.signedRequest)!.scopes).toEqual(['notes:read', 'notes:write']);
    expect(await use(await grant(agent, ['notes:read']), 'read_note')).toBe('ran');
    expect(await kyaos.approvalRequest!(idOf(answer))).toMatchObject({ state: 'granted' });
  });

  it('takes a grant that a wallet dated up to 30 seconds before the request, as its clock may be behind, and none before that', async () => {
    const { kyaos, ask, use } = await shop();
    const [early, just] = [await grant(), (later(20), await grant())];
    later(30);
    const id = idOf(await ask());
    expect(await use(early)).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
    expect(await use(just)).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('is not granted by a grant the agent used before it asked, as where it asks for more soon after its first approval, but by the next', async () => {
    const settings = { delegation: { askTogether: ['notes:read', 'notes:write'], approvalPage: { url: PAGE, store: new HostStore() } } };
    const { use } = await shop(settings);
    expect(await use(await grant(agent, ['notes:read']), 'read_note')).toBe('ran');
    later(5);
    // Another instance of the server signs the request, and a third one answers the page.
    const answer = await (await shop(settings)).ask(agent, 'save_note', 'narrower-grant');
    expect(readGrantRequest(answer.signedRequest)!.scopes).toEqual(['notes:read', 'notes:write']);
    const id = idOf(answer);
    const { kyaos } = await shop(settings);
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
    later(5);
    expect(await use(await grant(agent, ['notes:read', 'notes:write']))).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('is granted as before where 1.31.0 kept the request, which wrote no grant beside it', async () => {
    const store = new HostStore();
    const { kyaos, ask, use } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
    const id = idOf(await ask());
    for (const [key, value] of store.kept) store.kept.set(key, value.split(' ').slice(0, 2).join(' '));
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
    expect(await use(await grant())).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('is not granted by the grant of another agent, or for a scope it did not ask', async () => {
    const { kyaos, ask, use } = await shop();
    const id = idOf(await ask());
    const another = await anAgent();
    expect(await use(await grant(another), 'save_note', another)).toBe('ran');
    expect(await use(await grant(agent, ['notes:read']), 'read_note')).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
  });

  it("is granted by a grant of an issuer the server names, as where the person chose another of the page's ways", async () => {
    const { kyaos, ask, use } = await shop({ delegation: { trustedRootIssuers: [PERSON] } });
    const id = idOf(await ask());
    expect(await use(await grant(), 'save_note', agent, { noted: false })).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('is not granted by what another server that shares the store let the agent do', async () => {
    const settings = { delegation: { approvalPage: { url: PAGE, store: new HostStore() } } };
    const { kyaos, ask } = await shop(settings);
    const id = idOf(await ask());
    const { key } = await serverAt('did:web:shop.example:notes');
    const another = await shop({ identity: key, ...settings });
    expect(await another.use(await grant(agent, ['notes:write'], key.did))).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
  });

  it('is not granted by a call the server refused', async () => {
    const { kyaos, ask, use } = await shop();
    const id = idOf(await ask());
    expect(await use(await grant(agent, ['notes:read']))).toContain('insufficient_scope');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
  });

  it('keeps the newest grant, whichever of two the agent uses last', async () => {
    const store = new HostStore();
    const settings = { delegation: { approvalPage: { url: PAGE, store } } };
    const { kyaos, ask, use } = await shop(settings);
    const old = await grant();
    later(60);
    const id = idOf(await ask());
    expect(await use(await grant())).toBe('ran');
    // Another instance of the server, which has noted nothing yet, is sent the older of the two.
    expect(await (await shop(settings)).use(old)).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('asks the store once for a grant, whatever the number of calls, and nothing for one older than any request kept', async () => {
    const store = new HostStore();
    const { ask, use } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
    await ask();
    const given = await grant();
    store.asked.length = 0;
    for (let call = 0; call < 3; call += 1) expect(await use(given)).toBe('ran');
    expect(store.asked.map(([call]) => call)).toEqual(['get', 'set']);
    store.asked.length = 0;
    later(901);
    const again = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
    expect(await again.use(given)).toBe('ran');
    expect(store.asked).toEqual([]);
  });

  it('never stops a call where the store fails: it is told once, and the store is left alone for 30 seconds', async () => {
    const store = new HostStore();
    const { kyaos, ask, use } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
    const id = idOf(await ask());
    const given = await grant();
    store.fault = down;
    store.asked.length = 0;
    expect(await use(given)).toBe('ran');
    expect(await use(given)).toBe('ran');
    expect(store.asked).toHaveLength(1);
    expect(told()).toEqual([expect.stringMatching(/the store is down/)]);
    store.fault = undefined;
    later(31);
    expect(await use(given)).toBe('ran');
    expect(await kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });
});

it('keeps each value as text that is no JSON, since some clients of a store read JSON for themselves, under a key of one length, for 15 minutes', async () => {
  const store = new HostStore();
  const { ask, use } = await shop({ delegation: { approvalPage: { url: PAGE, store } } });
  await ask();
  expect(await use(await grant())).toBe('ran');
  expect(store.kept.size).toBe(2);
  for (const [key, value] of store.kept) {
    expect(key).toMatch(/^kya-os:approval:sha256:[0-9a-f]{64}$/);
    expect(() => JSON.parse(value) as unknown).toThrow(SyntaxError);
  }
  expect(store.times).toEqual([900, 900]);
});
