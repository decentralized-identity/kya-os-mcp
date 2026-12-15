/**
 * One `createPresentedGrantCheck` that answers for many organisations, as a gateway's does. Each call
 * says which server it is for and whose roots and denials that server has, so what one organisation
 * trusts, denies or has seen decides nothing for another. The instance keeps between calls only what
 * it read, DID documents and status lists, for as long as its host says, and never an answer. With no
 * status list resolver of the host's it reads the lists too, through the host's fetch provider.
 */

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { signedStatusList } from '../../__tests__/utils/adopter-issuers.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { ed25519SignerFromJwk } from '../../card/index.js';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { RefusalError } from '../../utils/refusal.js';
import {
  createPresentedGrantCheck,
  type PresentedGrantCheck,
  type PresentedGrantCheckOptions,
  type PresentedGrantServer,
  type PresentedGrantVerdict,
} from '../presented-grant-check.js';

const WALLET = 'did:web:wallet.example';
const OTHER_WALLET = 'did:web:other-wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';
/** A list the person keeps and signs, as the issuer of a root `trustedRootIssuers` names does. */
const OWN_LIST = 'https://person.example/status/1';
const WALLET_URL = 'https://wallet.example/.well-known/did.json';
const PERSON_URL = 'https://person.example/.well-known/did.json';
const CALL = { toolName: 'orders.place', args: { item: 'tea' } };
const MINUTE = 60_000;

let wallet: Wallet;
let person: Person;
let agent: Agent;
/** Two organisations' servers. */
let tea: GateServer;
let coffee: GateServer;
/** What the network serves at each URL, and every URL asked for, in order. */
const served = new Map<string, unknown>();
const asked: string[] = [];

/** The status list at `url` as `signer` signs it, with each index of `revoked` set. */
const listBy = async (signer: Pick<Wallet, 'did' | 'key'>, revoked: readonly number[] = [], url = LIST) => {
  const base64url = (base64: string): string => Buffer.from(base64, 'base64').toString('base64url');
  const privateJwk = { kty: 'OKP' as const, crv: 'Ed25519' as const, x: base64url(signer.key.publicKey), d: base64url(signer.key.privateKey) };
  return signedStatusList({ did: signer.did, key: signer.key, document: { id: signer.did }, signer: await ed25519SignerFromJwk({ did: signer.did, kid: signer.key.kid, privateJwk }) }, url, revoked);
};

beforeAll(async () => {
  [wallet, person, agent, tea, coffee] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer(), gateServer()]);
});

beforeEach(async () => {
  served.clear();
  served.set(WALLET_URL, wallet.document).set(PERSON_URL, person.document([listSignerService(WALLET)])).set(LIST, await listBy(wallet)).set(OWN_LIST, await listBy(person, [], OWN_LIST));
  asked.length = 0;
});

/** One instance, which reads everything through the network above. */
const instance = (options: Partial<PresentedGrantCheckOptions> = {}): PresentedGrantCheck =>
  createPresentedGrantCheck({
    cryptoProvider: new NodeCryptoProvider(),
    nonceCache: new MemoryNonceCacheProvider(),
    ...options,
    delegation: {
      fetchProvider: new AnsweringFetchProvider((url) => {
        asked.push(url);
        return served.has(url) ? Response.json(served.get(url)) : new Response('not found', { status: 404 });
      }),
      ...options.delegation,
    },
  });

const inShort = (verdict: PresentedGrantVerdict): string =>
  verdict.valid ? `valid, ${verdict.holder}` : `${verdict.stage}, ${verdict.code}${verdict.transient ? ' (transient)' : ''}`;

/** What `check` makes of a call to `server` with `grant` (default: a new one for that server), its note and a new proof, under `trust`. */
async function answer(
  check: PresentedGrantCheck,
  server: GateServer,
  trust: Omit<PresentedGrantServer, 'serverDid'> = { trustedRootWallets: [WALLET] },
  grant?: Grant,
): Promise<string> {
  const presented = grant ?? (await grantBy(person, agent.did, entryOn(LIST), server.did));
  const holderProof = await proofBy(agent, { ...CALL, audience: server.did, grant: presented.jwt });
  return inShort(await check.check({ ...CALL, grant: presented.jwt, entryNote: await entryNoteOf(wallet, presented), holderProof }, { serverDid: server.did, ...trust }));
}

describe('one check, many organisations', () => {
  it('holds each call to its own server\'s wallets, pinned roots and denials, in whatever order they come', async () => {
    const check = instance({ didCacheTtlMs: MINUTE, statusListCacheTtlMs: MINUTE });
    const denied = { isDenied: async ({ agentDid }: { agentDid: string }) => agentDid === agent.did };
    expect([
      await answer(check, tea),
      await answer(check, coffee, { trustedRootWallets: [OTHER_WALLET] }),
      await answer(check, coffee, { trustedRootIssuers: [PERSON] }, await grantBy(person, agent.did, entryOn(OWN_LIST), coffee.did)),
      await answer(check, tea, { trustedRootIssuers: ['did:web:somebody.example'] }),
      await answer(check, coffee, { trustedRootWallets: [WALLET], operatorList: denied }),
      await answer(check, tea, { trustedRootWallets: [WALLET], operatorList: { isDenied: async () => false } }),
    ]).toEqual([
      'valid, bound', 'grant, untrusted_root', 'valid, unproved', 'grant, untrusted_root', 'grant, delegation_revoked', 'valid, bound',
    ]);
  });

  it('refuses one organisation\'s grant at another, though both list the wallet and the first has taken it', async () => {
    const check = instance();
    const grant = await grantBy(person, agent.did, entryOn(LIST), tea.did);
    const first = await answer(check, tea, undefined, grant);
    asked.length = 0;
    expect({ first, second: await answer(check, coffee, undefined, grant), asked }).toEqual({ first: 'valid, bound', second: 'grant, chain_invalid', asked: [] });
  });

  it('keeps the proofs it has seen apart for each server, so one organisation\'s never uses up another\'s', async () => {
    const check = instance();
    /** Gives every proof made with it the one nonce. */
    const repeating = new (class extends NodeCryptoProvider {
      override async randomBytes(length: number): Promise<Uint8Array> {
        return new Uint8Array(length).fill(7);
      }
    })();
    const nonces = new Set<string>();
    const call = async (server: GateServer) => {
      const grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
      const holderProof = await generateRequestProof({ identity: agent.key, crypto: repeating, ...CALL, audience: server.did, delegation: grant.jwt });
      nonces.add(holderProof.meta.nonce);
      const presented = { ...CALL, grant: grant.jwt, entryNote: await entryNoteOf(wallet, grant), holderProof };
      return async () => inShort(await check.check(presented, { serverDid: server.did, trustedRootWallets: [WALLET] }));
    };
    const [atTea, atCoffee] = [await call(tea), await call(coffee)];
    expect({ nonces: nonces.size, answers: [await atTea(), await atCoffee(), await atTea(), await atCoffee()] }).toEqual({
      nonces: 1, answers: ['valid, bound', 'valid, bound', 'holder-proof, holder_binding_failed', 'holder-proof, holder_binding_failed'],
    });
  });
});

describe('the wallets of one call', () => {
  it('are those the list holds now: a wallet taken off it admits nothing from the next call on, and an empty list admits no wallet', async () => {
    const check = instance({ didCacheTtlMs: MINUTE, statusListCacheTtlMs: MINUTE });
    let listed = [WALLET];
    const trustedRootWallets = async () => listed;
    const before = await answer(check, tea, { trustedRootWallets });
    listed = [];
    expect([before, await answer(check, tea, { trustedRootWallets }), await answer(check, tea, { trustedRootWallets: [] })]).toEqual([
      'valid, bound', 'grant, untrusted_root', 'grant, untrusted_root',
    ]);
  });

  it('refuse the call when the function that gives them throws, is late or gives no list, with none of what it threw in the reason', async () => {
    const check = instance({ delegation: { dependencyTimeoutMs: 50 } });
    const under = (trustedRootWallets: () => Promise<readonly string[]>) => answer(check, tea, { trustedRootWallets });
    const given = [
      await under(() => Promise.reject(new Error('connect 10.0.0.7'))),
      await under(() => { throw new Error('connect 10.0.0.7'); }),
      await under(() => Promise.reject(new RefusalError('status_unavailable', 'the list is too old'))),
      await under(() => new Promise(() => undefined)),
      await under(async () => WALLET as unknown as readonly string[]),
      await under(async () => undefined as unknown as readonly string[]),
    ];
    const grant = await grantBy(person, agent.did, entryOn(LIST), tea.did);
    const refused = await check.check(
      { ...CALL, grant: grant.jwt, entryNote: await entryNoteOf(wallet, grant) },
      { serverDid: tea.did, trustedRootWallets: () => Promise.reject(new Error('connect 10.0.0.7')) },
    );
    expect({ given, shown: refused.valid ? 'valid' : refused.reason.includes('10.0.0.7'), asked }).toEqual({
      given: [
        'grant, runtime_error (transient)', 'grant, runtime_error (transient)', 'grant, status_unavailable (transient)',
        'grant, deadline_exceeded (transient)', 'grant, configuration_error', 'grant, configuration_error',
      ],
      shown: false,
      asked: [],
    });
  });

  it('are asked for only where they decide: not for a grant to another server, nor for a root trustedRootIssuers names', async () => {
    const check = instance();
    let calls = 0;
    const trustedRootWallets = async () => {
      calls += 1;
      return [WALLET];
    };
    const elsewhere = await answer(check, tea, { trustedRootWallets }, await grantBy(person, agent.did, entryOn(LIST), coffee.did));
    const pinned = await answer(check, tea, { trustedRootWallets, trustedRootIssuers: [PERSON] }, await grantBy(person, agent.did, entryOn(OWN_LIST), tea.did));
    const unasked = calls;
    expect({ elsewhere, pinned, unasked, admitted: await answer(check, tea, { trustedRootWallets }), calls }).toEqual({
      elsewhere: 'grant, chain_invalid', pinned: 'valid, unproved', unasked: 0, admitted: 'valid, bound', calls: 1,
    });
  });
});

describe('what the instance keeps', () => {
  /** How often each of the three was asked for since it was last counted. */
  const counted = () => {
    const urls = asked.splice(0);
    return [WALLET_URL, PERSON_URL, LIST].map((url) => urls.filter((one) => one === url).length);
  };

  it('is each DID document, for all its organisations, and each status list for as long as its host says', async () => {
    const keeping = instance({ statusListCacheTtlMs: MINUTE });
    const answers = [await answer(keeping, tea), await answer(keeping, coffee), await answer(keeping, tea)];
    const kept = counted();
    const readingLists = instance();
    answers.push(await answer(readingLists, tea), await answer(readingLists, coffee), await answer(readingLists, tea));
    const lists = counted();
    const readingAll = instance({ didCacheTtlMs: 0 });
    answers.push(await answer(readingAll, tea));
    const once = counted();
    answers.push(await answer(readingAll, tea));
    expect({ answers, kept, lists, again: counted().map((count, index) => count === once[index] && count > 0) }).toEqual({
      answers: Array.from({ length: 8 }, () => 'valid, bound'), kept: [1, 1, 1], lists: [1, 1, 3], again: [true, true, true],
    });
  });

  it('is no answer: a revocation is seen as soon as the list is read again, and so is a person\'s new key', async () => {
    const check = instance({ didCacheTtlMs: 0 });
    const grant = await grantBy(person, agent.did, entryOn(LIST), tea.did);
    const before = await answer(check, tea, undefined, grant);
    served.set(LIST, await listBy(wallet, [7]));
    const revoked = await answer(check, tea, undefined, grant);
    served.set(LIST, await listBy(wallet)).set(PERSON_URL, (await personAt(PERSON)).document([listSignerService(WALLET)]));
    expect([before, revoked, await answer(check, tea, undefined, grant)]).toEqual(['valid, bound', 'grant, delegation_revoked', 'grant, invalid_proof']);
  });

  it('reads a status list only as its keeper signed it, and refuses the call when it cannot be read', async () => {
    const check = instance();
    const stranger = await walletAt(OTHER_WALLET);
    served.set('https://other-wallet.example/.well-known/did.json', stranger.document).set(LIST, await listBy(stranger));
    const theirs = await answer(check, tea);
    const { proof: _proof, ...unsigned } = await listBy(wallet);
    served.set(LIST, unsigned);
    const bare = await answer(check, tea);
    served.delete(LIST);
    expect([theirs, bare, await answer(check, tea)]).toEqual([
      'grant, status_signer_untrusted', 'grant, status_signer_untrusted', 'grant, status_unavailable (transient)',
    ]);
  });

  it('leaves the list to a statusListResolver its host gives', async () => {
    const check = instance({ delegation: { statusListResolver: { checkStatus: async () => true } } });
    expect([await answer(check, tea), asked.filter((url) => url === LIST)]).toEqual(['grant, delegation_revoked', []]);
  });
});
