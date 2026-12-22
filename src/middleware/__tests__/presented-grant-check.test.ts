/**
 * A grant whose root a listed wallet's entry note admitted, and the proof its agent makes for each
 * call, checked two ways: by `createPresentedGrantCheck`, which a runtime or a gateway calls, and by
 * the gate `wrapWithDelegation` puts in front of a tool. The two run one check, so each case asks
 * both. A copy of such a grant, with its note, is no use to whoever holds it: the call must also
 * carry a proof by the agent's own did:key, for this call, this server and this grant, whatever
 * `delegation.holderBinding` says, and each proof is good once. A grant for another server is refused
 * with nothing read, and no address a caller names is read before a listed wallet's note has held.
 */

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type GrantPayload, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { proofStating } from '../../delegation/__tests__/helpers/request-proofs.js';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { delegationRecord, keyOf, signedJwt } from '../../__tests__/utils/delegation-credentials.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider, NonceCacheProvider } from '../../providers/base.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import {
  createPresentedGrantCheck,
  type PresentedGrantCall,
  type PresentedGrantCheckOptions,
  type PresentedGrantServer,
  type PresentedGrantVerdict,
} from '../presented-grant-check.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';
const MODES = ['off', 'warn', 'enforce'] as const;
const CALL = { toolName: 'orders.place', args: { item: 'tea' } };
const WALLETS: KyaOsDelegationConfig = { trustedRootWallets: [WALLET] };

let wallet: Wallet;
let person: Person;
let agent: Agent;
let server: GateServer;
let grant: Grant;
let note: string;
const documents = new Map<string, DIDDocument>();
/** Every DID the host's resolver was asked for, in order. */
const resolved: string[] = [];
const resolver: DIDResolver = {
  resolve: async (did) => {
    resolved.push(did);
    return documents.get(did) ?? null;
  },
};
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
const clear: StatusListResolver = { checkStatus: async () => false };

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
  note = await entryNoteOf(wallet, grant);
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

beforeEach(() => {
  resolved.length = 0;
});

/** The proof the agent makes for {@link CALL} under the grant, with what a case makes it for instead. */
const proof = (instead: Partial<Parameters<typeof proofBy>[1]> = {}, by: Agent = agent) =>
  proofBy(by, { ...CALL, audience: server.did, grant: grant.jwt, ...instead });

const options = (delegation: KyaOsDelegationConfig): KyaOsDelegationConfig =>
  ({ statusListResolver: clear, fetchProvider: nothingServed, didResolver: resolver, ...delegation });

/**
 * The exported check for this server under `delegation`, with a store of used proofs of its own. What
 * `delegation` says of whose roots are taken goes with each call, and the rest to the instance.
 */
const checkOf = (delegation: KyaOsDelegationConfig = WALLETS, nonceCache: NonceCacheProvider = new MemoryNonceCacheProvider(), serverDid = server.did) => {
  const { trustedRootIssuers, trustedRootWallets, operatorList, ...reading } = options(delegation);
  const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), delegation: reading, nonceCache });
  const mine: PresentedGrantServer = {
    serverDid,
    ...(trustedRootIssuers === undefined ? {} : { trustedRootIssuers }),
    ...(trustedRootWallets === undefined ? {} : { trustedRootWallets }),
    ...(operatorList === undefined ? {} : { operatorList }),
  };
  return { check: (call: PresentedGrantCall) => check.check(call, mine) };
};

/** What an answer comes to: `valid` and how the holder stands, or the stage that refused and its code. */
const inShort = (verdict: PresentedGrantVerdict): string =>
  verdict.valid ? `valid, ${verdict.holder}` : `${verdict.stage}, ${verdict.code}`;

/** A call as a case makes it: {@link CALL} under the grant and its note, with the changes given. */
interface Presented {
  readonly grant?: string;
  readonly note?: unknown;
  readonly proof?: unknown;
  readonly delegation?: KyaOsDelegationConfig;
}

/** What the exported check and the gate each make of one call, and the DIDs each read, in order. */
async function both(call: Presented) {
  const { grant: presented = grant.jwt, note: entryNote = note, proof: holderProof, delegation = WALLETS } = call;
  resolved.length = 0;
  const check = inShort(await checkOf(delegation).check({ ...CALL, grant: presented, entryNote, holderProof }));
  const checkRead = resolved.splice(0);
  const gate = await delegationGate({ server, config: options(delegation) });
  const requestMeta = {
    [KYA_OS_ENTRY_NOTE_META_KEY]: entryNote,
    ...(holderProof === undefined ? {} : { [KYA_OS_HOLDER_PROOF_META_KEY]: holderProof }),
  };
  const outcome = await gate.logged(presented, { args: CALL.args, requestMeta });
  return { check, gate: outcome, read: { check: checkRead, gate: resolved.splice(0) } };
}

/** {@link both}, without what each read. */
const outcomes = async (call: Presented) => {
  const { check, gate } = await both(call);
  return { check, gate };
};

const REFUSED = { check: 'holder-proof, holder_binding_failed', gate: 'holder_binding_failed' };
const TAKEN = { check: 'valid, bound', gate: 'ran' };

describe('a grant a wallet admitted, and the proof its agent makes', () => {
  it('refuses a copy of the grant and its note with no proof, and takes the agent\'s own call, whatever holderBinding says', async () => {
    const copied = [];
    const own = [];
    for (const holderBinding of MODES) {
      const delegation = { ...WALLETS, holderBinding };
      copied.push(await outcomes({ delegation }));
      own.push(await outcomes({ delegation, proof: await proof() }));
    }
    expect({ copied, own }).toEqual({ copied: [REFUSED, REFUSED, REFUSED], own: [TAKEN, TAKEN, TAKEN] });
  });

  it('refuses a proof made by another key, as that key or in the agent\'s name', async () => {
    const thief = await anAgent();
    const inTheAgentsName: Agent = { did: agent.did, key: { ...thief.key, did: agent.did, kid: agent.key.kid } };
    expect([await outcomes({ proof: await proof({}, thief) }), await outcomes({ proof: await proof({}, inTheAgentsName) })]).toEqual([REFUSED, REFUSED]);
  });

  it('refuses a proof made for another server, another tool or other arguments', async () => {
    const elsewhere = await gateServer();
    expect([
      await outcomes({ proof: await proof({ audience: elsewhere.did }) }),
      await outcomes({ proof: await proof({ toolName: 'orders.cancel' }) }),
      await outcomes({ proof: await proof({ args: { item: 'coffee' } }) }),
    ]).toEqual([REFUSED, REFUSED, REFUSED]);
  });

  it('refuses a proof that names another of the agent\'s grants, one that names none, and one that says nothing, whatever requestBinding says', async () => {
    const another = await grantBy(person, agent.did, entryOn(LIST), server.did);
    const answers = [];
    for (const requestBinding of ['prefer', 'require'] as const) {
      const delegation = { ...WALLETS, requestBinding };
      answers.push(
        await outcomes({ delegation, proof: await proof({ grant: another.jwt }) }),
        await outcomes({ delegation, proof: await proof({ grant: 'none' }) }),
        await outcomes({ delegation, proof: await proofStating(agent.key, undefined, {}, server.did, CALL) }),
      );
    }
    expect(answers).toEqual([REFUSED, REFUSED, REFUSED, REFUSED, REFUSED, REFUSED]);
  });

  it('refuses a grant to an agent that is not a did:key, whose key no proof is checked with, whatever holderBinding says', async () => {
    const did = 'did:web:agent.example';
    const webAgent: Agent = { did, key: await keyOf(did, 'key-1') };
    const theirs = await grantBy(person, did, entryOn(LIST), server.did);
    const theirNote = await entryNoteOf(wallet, theirs);
    const answers = [];
    for (const holderBinding of MODES) {
      answers.push(await outcomes({ grant: theirs.jwt, note: theirNote, proof: await proof({ grant: theirs.jwt }, webAgent), delegation: { ...WALLETS, holderBinding } }));
    }
    expect(answers).toEqual([REFUSED, REFUSED, REFUSED]);
  });

  it('refuses what is no proof at all, and throws for none of it', async () => {
    const answers = [];
    for (const junk of [null, 'not JSON', '{}', 7, [], { jws: 'a.b.c' }, { jws: 'a.b.c', meta: null }]) answers.push(await outcomes({ proof: junk }));
    expect(answers).toEqual(Array.from({ length: 7 }, () => REFUSED));
  });

  it('takes a proof as its JSON text too, as a 1.x client sends one', async () => {
    expect(await outcomes({ proof: JSON.stringify(await proof()) })).toEqual(TAKEN);
  });
});

describe('each proof is good once', () => {
  it('takes one proof once, when it comes twice in turn', async () => {
    const holderProof = await proof();
    const check = checkOf();
    const call = { ...CALL, grant: grant.jwt, entryNote: note, holderProof };
    const answers = [inShort(await check.check(call)), inShort(await check.check(call))];
    const gate = await delegationGate({ server, config: options(WALLETS) });
    const carried = { args: CALL.args, requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: note, [KYA_OS_HOLDER_PROOF_META_KEY]: holderProof } };
    const ran = [await gate.callWith(grant.jwt, carried), await gate.callWith(grant.jwt, carried)];
    expect({ answers, ran }).toEqual({ answers: [TAKEN.check, REFUSED.check], ran: [TAKEN.gate, REFUSED.gate] });
  });

  it('takes exactly one of two copies of a proof that arrive together', async () => {
    /** A store whose `has` answers only once both copies have asked it, so whoever looks first and adds later takes both. */
    class BothLook extends MemoryNonceCacheProvider {
      private readonly looking: (() => void)[] = [];
      override async has(nonce: string, agentDid?: string): Promise<boolean> {
        const seen = await super.has(nonce, agentDid);
        await new Promise<void>((resolve) => {
          this.looking.push(resolve);
          if (this.looking.length === 2) for (const go of this.looking.splice(0)) go();
        });
        return seen;
      }
    }
    const holderProof = await proof();
    const check = checkOf(WALLETS, new BothLook());
    const call = { ...CALL, grant: grant.jwt, entryNote: note, holderProof };
    const answers = (await Promise.all([check.check(call), check.check(call)])).map(inShort).sort();
    const gate = await delegationGate({ server, config: options(WALLETS), nonceCache: new BothLook() });
    const carried = { args: CALL.args, requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: note, [KYA_OS_HOLDER_PROOF_META_KEY]: holderProof } };
    const ran = (await Promise.all([gate.callWith(grant.jwt, carried), gate.callWith(grant.jwt, carried)])).sort();
    expect({ answers, ran, runs: gate.runs() }).toEqual({ answers: [REFUSED.check, TAKEN.check], ran: [REFUSED.gate, TAKEN.gate], runs: 1 });
  });

  it('is not built over a store that has no atomic consume(), the gate only with trustedRootWallets, and says which setting and what to do', async () => {
    const seen = new Set<string>();
    const store = { has: async (nonce: string) => seen.has(nonce), add: async (nonce: string) => void seen.add(nonce) } as unknown as NonceCacheProvider;
    const thrown = async (build: () => unknown) => {
      try {
        await build();
        return 'built';
      } catch (error) {
        return `${(error as Error).name}: ${(error as Error).message}`;
      }
    };
    const why = (opening: string) =>
      `TypeError: [kya-os] ${opening} nonceCache has no atomic consume(), so two copies of one holder proof ` +
      'sent together could both pass. Give your nonceCache a consume() that takes each nonce once, or use a MemoryNonceCacheProvider on a single instance.';
    expect({
      check: await thrown(() => checkOf(WALLETS, store)),
      gate: await thrown(() => delegationGate({ server, config: options(WALLETS), nonceCache: store })),
      checkWithout: await thrown(() => checkOf({ trustedRootIssuers: [PERSON] }, store)),
      gateWithout: await thrown(() => delegationGate({ server, config: options({ trustedRootIssuers: [PERSON] }), nonceCache: store })),
    }).toEqual({
      check: why('createPresentedGrantCheck:'),
      gate: why('delegation.trustedRootWallets is set and'),
      checkWithout: why('createPresentedGrantCheck:'),
      gateWithout: 'built',
    });
  });
});

describe('what is read, and when', () => {
  /** A grant of the person's with `change` made before the person signs, and the wallet's note for it. */
  const changed = async (change: (payload: GrantPayload) => void) => {
    const theirs = await grantBy(person, agent.did, entryOn(LIST), server.did, change);
    return { grant: theirs.jwt, note: await entryNoteOf(wallet, theirs), proof: await proof({ grant: theirs.jwt }) };
  };
  const elsewhere = (payload: GrantPayload): void => {
    payload.vc.credentialSubject.delegation.constraints.audience = 'did:web:other-server.example';
  };
  const unread = { check: 'grant, chain_invalid', gate: 'chain_invalid', read: { check: [], gate: [] } };

  it('refuses a grant for another server before it reads anything, whether a wallet or trustedRootIssuers would admit it', async () => {
    const theirs = await changed(elsewhere);
    expect([await both(theirs), await both({ ...theirs, delegation: { trustedRootIssuers: [PERSON] } })]).toEqual([unread, unread]);
  });

  it('refuses, before it reads anything, a grant a wallet would admit whose JWT names another server as its aud, and takes one that names this one', async () => {
    const other = await changed((payload) => { payload.aud = 'did:web:other-server.example'; });
    const several = await changed((payload) => { payload.aud = ['did:web:other-server.example', server.did]; });
    const notText = await changed((payload) => { payload.aud = { name: server.did }; });
    const mine = await changed((payload) => { payload.aud = server.did; });
    expect([await both(other), await both(notText), await outcomes(several), await outcomes(mine)]).toEqual([unread, unread, TAKEN, TAKEN]);
  });

  it('never reads the host of a grant somebody made and signed for themselves, whose note no wallet signed', async () => {
    const forger = await personAt('did:web:forger.example');
    const forged = await grantBy(forger, agent.did, entryOn('https://forger.example/list'), server.did);
    const served = new Map([
      ['https://wallet.example/.well-known/did.json', wallet.document],
      ['https://forger.example/.well-known/did.json', forger.document([listSignerService(WALLET)])],
    ]);
    const asked: string[] = [];
    const fetchProvider = new AnsweringFetchProvider((url) => {
      asked.push(url);
      const document = served.get(url);
      return document === undefined ? new Response('not found', { status: 404 }) : Response.json(document);
    });
    const statusListResolver: StatusListResolver = { checkStatus: async (status) => { asked.push(String(status.statusListCredential)); return false; } };
    const delegation: KyaOsDelegationConfig = { ...WALLETS, statusListResolver, fetchProvider };
    const call = { ...CALL, grant: forged.jwt, holderProof: await proof({ grant: forged.jwt }), entryNote: await entryNoteOf(wallet, forged, { signer: forger.key }) };
    const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), delegation: { statusListResolver, fetchProvider }, nonceCache: new MemoryNonceCacheProvider() });
    const answer = inShort(await check.check(call, { serverDid: server.did, trustedRootWallets: [WALLET] }));
    const askedByCheck = asked.splice(0);
    const gate = await delegationGate({ server, config: delegation });
    const outcome = await gate.logged(forged.jwt, { args: CALL.args, requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: call.entryNote, [KYA_OS_HOLDER_PROOF_META_KEY]: call.holderProof } });
    expect({ answer, askedByCheck, outcome, askedByGate: asked }).toEqual({
      answer: 'grant, untrusted_root',
      askedByCheck: ['https://wallet.example/.well-known/did.json'],
      outcome: 'untrusted_root',
      askedByGate: ['https://wallet.example/.well-known/did.json'],
    });
  });
});

describe('the answer of the exported check', () => {
  const expiresAt = () => (JSON.parse(Buffer.from(grant.jwt.split('.')[1]!, 'base64url').toString('utf8')) as { exp: number }).exp * 1000;
  const verified = () => ({
    grantId: grant.payload.jti, agentDid: agent.did, rootIssuer: PERSON, wallet: WALLET, scopes: ['orders:place'], expiresAt: expiresAt(),
    credential: expect.objectContaining({ id: grant.payload.jti, issuer: PERSON }) as unknown,
  });

  it('names the grant, the agent, the root, the wallet, the scopes and the end of a grant that held', async () => {
    const answer = await checkOf().check({ ...CALL, grant: grant.jwt, entryNote: note, holderProof: await proof() });
    expect(answer).toEqual({ valid: true, holder: 'bound', grant: verified() });
  });

  it('names the same of a grant that held whose holder proof did not, and why', async () => {
    const answer = await checkOf().check({ ...CALL, grant: grant.jwt, entryNote: note });
    expect(answer).toEqual({
      valid: false, stage: 'holder-proof', code: 'holder_binding_failed', transient: false,
      reason: 'Holder-of-key proof (_kyaos_proof) is required for this delegation subject', grant: verified(),
    });
  });

  it('gives what a refused grant says of itself as claimed, and nothing of one it cannot read', async () => {
    const unlisted = await checkOf({ trustedRootWallets: ['did:web:other-wallet.example'] }).check({ ...CALL, grant: grant.jwt, entryNote: note, holderProof: await proof() });
    const unreadable = [];
    for (const junk of [undefined, null, 'not a grant', 7, {}]) unreadable.push(await checkOf().check({ ...CALL, grant: junk }));
    expect({ unlisted, unreadable: unreadable.map((answer) => (answer.valid || answer.stage !== 'grant' ? answer : { code: answer.code, claimed: answer.claimed })) }).toEqual({
      unlisted: {
        valid: false, stage: 'grant', code: 'untrusted_root', transient: false,
        reason: expect.stringContaining('a wallet this server does not list') as unknown,
        claimed: { grantId: grant.payload.jti, agentDid: agent.did, rootIssuer: PERSON },
      },
      unreadable: Array.from({ length: 5 }, () => ({ code: 'delegation_malformed', claimed: {} })),
    });
  });

  it('claims no root for a re-delegation it refuses, which names its own issuer and not its root', async () => {
    const constraints = { scopes: ['orders:place'], notAfter: Math.floor(Date.now() / 1000) + 3600, audience: server.did };
    const record = delegationRecord(agent.did, { id: 'del-child', vcId: 'urn:uuid:child', parentId: 'del-parent', subjectDid: 'did:web:tool.example', constraints });
    const child = await signedJwt(agent.key, { record, kid: agent.key.kid });
    const answer = await checkOf().check({ ...CALL, grant: child });
    expect(answer.valid || answer.stage !== 'grant' ? answer : answer.claimed).toEqual({ grantId: 'urn:uuid:child', agentDid: 'did:web:tool.example' });
  });

  it('leaves a root trustedRootIssuers names to holderBinding, and names no wallet for it', async () => {
    const answerUnder = async (holderBinding: (typeof MODES)[number]) => {
      const answer = await checkOf({ trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET], holderBinding }).check({ ...CALL, grant: grant.jwt });
      return { short: inShort(answer), wallet: 'grant' in answer && 'wallet' in answer.grant };
    };
    expect([await answerUnder('off'), await answerUnder('warn'), await answerUnder('enforce')]).toEqual([
      { short: 'valid, unproved', wallet: false },
      { short: 'valid, unproved', wallet: false },
      { short: 'holder-proof, holder_binding_failed', wallet: false },
    ]);
  });

  it('checks a request that calls no tool by the name and the params its host gives, and its proof is good for nothing else', async () => {
    const listing = { toolName: 'tools/list', args: { cursor: 'page-2' } };
    const check = async (call: typeof listing | typeof CALL, made: typeof listing | typeof CALL) =>
      inShort(await checkOf().check({ ...call, grant: grant.jwt, entryNote: note, holderProof: await proof(made) }));
    expect([await check(listing, listing), await check(CALL, listing), await check(listing, CALL)]).toEqual([TAKEN.check, REFUSED.check, REFUSED.check]);
  });

  it('is not built with a delegation option that is said with each call, or that it does not take, and names the option', () => {
    const named = [];
    for (const [name, value] of Object.entries({
      trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET], operatorList: { isDenied: async () => false }, allowAnyRootIssuer: true, verificationCache: { ttlMs: 1 },
      callRecords: { take: () => undefined, stop: () => undefined },
    })) {
      const build = () => createPresentedGrantCheck({
        cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider(), delegation: { [name]: value } as PresentedGrantCheckOptions['delegation'],
      });
      expect(build, name).toThrow(TypeError);
      expect(build, name).toThrow(`delegation.${name}`);
      named.push(name);
    }
    expect(named).toHaveLength(6);
  });

  it('refuses a call for a server with no DID, with no word of whose roots it takes, or with a list that is none, and throws for none of them', async () => {
    const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), delegation: options({}), nonceCache: new MemoryNonceCacheProvider() });
    const answers = [];
    for (const given of [
      undefined, null, {}, { serverDid: server.did }, { trustedRootWallets: [WALLET] }, { serverDid: ' ', trustedRootWallets: [WALLET] },
      { serverDid: server.did, trustedRootWallets: WALLET }, { serverDid: server.did, trustedRootWallets: [WALLET], operatorList: {} },
    ]) {
      const call = { ...CALL, grant: grant.jwt, entryNote: note, holderProof: await proof() };
      answers.push(inShort(await check.check(call, given as unknown as PresentedGrantServer)));
    }
    expect({ answers, resolved }).toEqual({ answers: Array.from({ length: 8 }, () => 'grant, configuration_error'), resolved: [] });
  });
});
