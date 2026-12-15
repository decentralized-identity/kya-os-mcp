/**
 * The delegation gate with `delegation.trustedRootWallets`: a root is admitted, beside the roots
 * `trustedRootIssuers` pins, when the call carries an entry note that holds for a listed wallet, in
 * the format a wallet makes one in (./helpers/entry-notes.ts). The gate checks the note's own
 * members first, then reads the wallet's DID, as a pinned root's, and checks the note's signature by
 * its `#entry-note` key, then reads the person's DID, under the private-network rule, which must name
 * the wallet as its one `#list-signer`. A root a note admits must itself state an audience and an
 * end, which is asked with the note's own members. Anything else is `untrusted_root`; a note that cannot be
 * checked because a DID does not resolve is refused as the resolution is, transient. The note rides
 * the call's `params._meta` under `org.kya-os/entry-note`, or the `_kyaos_entry_note` argument, as
 * the delegation does, and a grant the gate binds keeps it and has it checked again on each reuse.
 * Every call here carries the proof its agent makes for it, which such a root needs: the cases of the
 * proof itself are `presented-grant-check.test.ts`'s.
 * Each case reads the code the gate logged for the operator, and the DIDs it read, in order.
 */

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type Carried, type GateOptions, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type GrantPayload, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import type { DelegationCredential } from '../../types/protocol.js';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { delegationRecord, signedJwt } from '../../__tests__/utils/delegation-credentials.js';

const WALLET = 'did:web:wallet.example';
const OTHER_WALLET = 'did:web:other-wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';

let wallet: Wallet;
let otherWallet: Wallet;
let person: Person;
/** The agent every grant here is made to. */
let agent: Agent;
/** The server every gate here is, which the grants name as their audience. */
let server: GateServer;
let grant: Grant;
/** The DID documents the host's resolver serves, by DID. */
const documents = new Map<string, DIDDocument>();
/** The DIDs the host's resolver throws for, or never answers for. */
const trouble = new Map<string, 'throws' | 'hangs'>();
/** Every DID the host's resolver was asked for, in order. */
const resolved: string[] = [];
const resolver: DIDResolver = {
  resolve: (did) => {
    resolved.push(did);
    if (trouble.get(did) === 'throws') return Promise.reject(new Error('the resolver is down'));
    if (trouble.get(did) === 'hangs') return new Promise(() => undefined);
    return Promise.resolve(documents.get(did) ?? null);
  },
};
/** A fetch provider that serves nothing, so no case reads the network: every URL it is asked for is answered 404. */
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
/** A status list resolver that finds every entry clear: the lists' keepers are the list cases'. */
const clear: StatusListResolver = { checkStatus: async () => false };
const WALLETS: KyaOsDelegationConfig = { trustedRootWallets: [WALLET] };

beforeAll(async () => {
  [wallet, otherWallet, person, agent, server] = await Promise.all([walletAt(WALLET), walletAt(OTHER_WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
});

beforeEach(() => {
  documents.clear();
  trouble.clear();
  for (const document of [wallet.document, otherWallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

const asArgument = (note: unknown): Carried => ({ args: { _kyaos_entry_note: note } });
const inMeta = (note: unknown): Carried => ({ requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: note } });
/** `carried`, with the proof the agent makes for the one call that carries it, naming `presented`, or no grant for a call that presents none. */
const proved = async (carried: Carried, presented: unknown): Promise<Carried> => ({
  ...carried,
  requestMeta: { ...carried.requestMeta, [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { audience: server.did, grant: typeof presented === 'string' ? presented : 'none' }) },
});

/**
 * What a gate built with `delegation` did with a call presenting `presented` (default: the grant)
 * that carries `carried`: `ran`, the code it logged, or the error building it threw, as a value; and
 * the DIDs it read.
 */
async function answer(carried: Carried, delegation: KyaOsDelegationConfig = WALLETS, presented: unknown = grant.jwt, options: Omit<GateOptions, 'config' | 'resolution'> = {}) {
  resolved.length = 0;
  const outcome = await delegationGate({
    server,
    ...options,
    config: { statusListResolver: clear, fetchProvider: nothingServed, ...delegation },
    resolution: { didResolver: resolver },
  }).then(
    async (gate) => gate.logged(presented, await proved(carried, presented)),
    (error: Error) => `threw ${error.name}: ${error.message}`,
  );
  return { outcome, resolved: [...resolved] };
}

/** The outcome of a call whose note is `wallet`'s for the grant with `changes` made, carried as an argument. */
const noted = async (changes: Parameters<typeof entryNoteOf>[2]) => answer(asArgument(await entryNoteOf(wallet, grant, changes)));

const untrustedUnread = { outcome: 'untrusted_root', resolved: [] };

describe('delegation.trustedRootWallets, a note that holds', () => {
  it('runs the tool for a root whose entry note a listed wallet signed, as _kyaos_entry_note or in params._meta, with no trustedRootIssuers', async () => {
    const note = await entryNoteOf(wallet, grant);
    expect([(await answer(asArgument(note))).outcome, (await answer(inMeta(note))).outcome]).toEqual(['ran', 'ran']);
  });

  it("checks the note's own members first, then reads the wallet's DID, then the person's", async () => {
    const wrongId = await entryNoteOf(wallet, grant, { payload: (payload) => ({ ...payload, sub: 'urn:uuid:00000000-0000-4000-8000-000000000000' }) });
    const otherKey = await entryNoteOf(wallet, grant, { signer: otherWallet.key });
    const note = await entryNoteOf(wallet, grant);
    const before = [await answer(asArgument(wrongId)), await answer(asArgument(otherKey))];
    documents.set(PERSON, person.document([listSignerService(OTHER_WALLET)]));
    expect([...before, await answer(asArgument(note))]).toEqual([
      untrustedUnread,
      { outcome: 'untrusted_root', resolved: [WALLET] },
      { outcome: 'untrusted_root', resolved: [WALLET, PERSON] },
    ]);
  });

  it('takes the note in params._meta over the _kyaos_entry_note argument, as it takes the delegation', async () => {
    const note = await entryNoteOf(wallet, grant);
    const outcomes = [
      (await answer({ ...asArgument('not a note'), ...inMeta(note) })).outcome,
      (await answer({ ...asArgument(note), ...inMeta('not a note') })).outcome,
    ];
    expect(outcomes).toEqual(['ran', 'untrusted_root']);
  });

  it('stands beside trustedRootIssuers: a root either admits runs the tool, and one neither admits is refused', async () => {
    const note = asArgument(await entryNoteOf(wallet, grant));
    const outcomes = [
      (await answer({}, { trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET] })).outcome,
      (await answer(note, { trustedRootIssuers: ['did:web:org.example'], trustedRootWallets: [WALLET] })).outcome,
      (await answer(note, { trustedRootIssuers: ['did:web:org.example'], trustedRootWallets: [OTHER_WALLET] })).outcome,
    ];
    expect(outcomes).toEqual(['ran', 'ran', 'untrusted_root']);
  });
});

describe('delegation.trustedRootWallets, a note that does not hold', () => {
  it('refuses as untrusted_root, before it reads any DID, a note naming another grant id, issuer, digest or status entry', async () => {
    const outcomes = [
      await noted({ payload: (payload) => ({ ...payload, sub: 'urn:uuid:00000000-0000-4000-8000-000000000000' }) }),
      await noted({ payload: (payload) => ({ ...payload, grantIssuer: OTHER_WALLET }) }),
      await noted({ payload: (payload) => ({ ...payload, grantSha256: Buffer.alloc(32, 7).toString('base64url') }) }),
      await noted({ payload: (payload) => ({ ...payload, credentialStatus: entryOn(`${LIST}0`) }) }),
      await noted({ payload: (payload) => ({ ...payload, credentialStatus: { ...entryOn(LIST), statusListIndex: '8', id: `${LIST}#8` } }) }),
    ];
    expect(outcomes).toEqual([untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread]);
  });

  it('refuses as untrusted_root, before it reads any DID, a payload out of the format: an iat not a whole number of at least 0, a member more or fewer', async () => {
    const outcomes = [
      await noted({ payload: (payload) => ({ ...payload, iat: 1.5 }) }),
      await noted({ payload: (payload) => ({ ...payload, iat: String(payload.iat) }) }),
      await noted({ payload: (payload) => ({ ...payload, iat: -1 }) }),
      await noted({ payload: (payload) => ({ ...payload, exp: payload.iat }) }),
      await noted({ payload: ({ iat: _iat, ...payload }) => payload }),
    ];
    expect(outcomes).toEqual([untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread]);
  });

  it('refuses as untrusted_root, before it reads any DID, a header naming another kid, typ or alg, or holding a member more', async () => {
    const outcomes = [
      await noted({ header: (header) => ({ ...header, kid: `${WALLET}#key-1` }) }),
      await noted({ header: (header) => ({ ...header, kid: `${OTHER_WALLET}#entry-note` }) }),
      await noted({ header: (header) => ({ ...header, typ: 'JWT' }) }),
      await noted({ header: (header) => ({ ...header, alg: 'ES256' }) }),
      await noted({ header: (header) => ({ ...header, cty: 'json' }) }),
    ];
    expect(outcomes).toEqual([untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread]);
  });

  it("refuses a wallet not listed before any read, and, once the wallet's DID is read, a note its #entry-note assertion key did not sign", async () => {
    const authenticationOnly = { ...wallet.document, assertionMethod: [], authentication: [`${WALLET}#entry-note`] } as DIDDocument;
    const unlisted = await answer(asArgument(await entryNoteOf(otherWallet, grant)));
    const otherKey = await noted({ signer: otherWallet.key });
    documents.set(WALLET, authenticationOnly);
    expect([unlisted, otherKey, await noted({})]).toEqual([
      untrustedUnread,
      { outcome: 'untrusted_root', resolved: [WALLET] },
      { outcome: 'untrusted_root', resolved: [WALLET] },
    ]);
  });

  it("refuses a root whose person's DID document names another list signer, none, two, or one of another type", async () => {
    const services = [
      [listSignerService(OTHER_WALLET)],
      [],
      [listSignerService(WALLET), listSignerService(WALLET, `${PERSON}#list-signer`)],
      [{ ...listSignerService(WALLET), type: 'LinkedDomains' }],
    ];
    const outcomes = [];
    for (const service of services) {
      documents.set(PERSON, person.document(service));
      outcomes.push(await noted({}));
    }
    documents.set(PERSON, person.document([listSignerService(WALLET, `${PERSON}#list-signer`)]));
    const absolute = (await noted({})).outcome;
    const read = { outcome: 'untrusted_root', resolved: [WALLET, PERSON] };
    expect({ outcomes, absolute }).toEqual({ outcomes: [read, read, read, read], absolute: 'ran' });
  });

  it('refuses as untrusted_root, before it reads any DID, a root with no note, or one that is not a compact JWS of at most 8,192 characters with a 64-byte signature', async () => {
    const note = await entryNoteOf(wallet, grant);
    const [header, payload] = note.split('.');
    // A grant whose status list URL is long enough that its note, whole and signed, runs past 8,192 characters.
    const longList = await grantBy(person, agent.did, entryOn(`${LIST}?page=${'a'.repeat(4_096)}`), server.did);
    const longNote = await entryNoteOf(wallet, longList);
    const outcomes = [
      await answer({}),
      await answer(asArgument('not a note')),
      await answer(asArgument({ note })),
      await answer(asArgument(`${note}.${'A'.repeat(8)}`)),
      await answer(asArgument(`${header}.${payload}.${Buffer.alloc(63, 1).toString('base64url')}`)),
      await answer(asArgument(longNote), WALLETS, longList.jwt),
    ];
    expect({ outcomes, longNote: longNote.length > 8_192 }).toEqual({
      outcomes: [untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread],
      longNote: true,
    });
  });

  it("refuses, transient, a root whose note cannot be checked because the wallet's DID or the person's does not resolve", async () => {
    const note = asArgument(await entryNoteOf(wallet, grant));
    const outcomes = [];
    for (const [did, kind] of [[WALLET, 'throws'], [WALLET, 'hangs'], [PERSON, 'throws']] as const) {
      trouble.clear();
      trouble.set(did, kind);
      outcomes.push((await answer(note, { ...WALLETS, dependencyTimeoutMs: 200 })).outcome);
    }
    expect(outcomes).toEqual(['did_unavailable (transient)', 'deadline_exceeded (transient)', 'did_unavailable (transient)']);
  });
});

describe('delegation.trustedRootWallets, what a root a note admits must state', () => {
  /** What a case takes out of a grant before the person signs it: its audience, or any of the three members that state its end. */
  type Bound = 'audience' | 'exp' | 'expirationDate' | 'notAfter';
  const without = (...bounds: Bound[]) => (payload: GrantPayload): void => {
    const { constraints } = payload.vc.credentialSubject.delegation;
    if (bounds.includes('audience')) delete constraints.audience;
    if (bounds.includes('exp')) delete payload.exp;
    if (bounds.includes('expirationDate')) delete payload.vc.expirationDate;
    if (bounds.includes('notAfter')) delete constraints.notAfter;
  };
  /** A grant of the person's with `change` made before the person signs, and the wallet's note for it, which holds. */
  const changed = async (change: (payload: GrantPayload) => void) => {
    const theirs = await grantBy(person, agent.did, entryOn(LIST), server.did, change);
    return { jwt: theirs.jwt, note: asArgument(await entryNoteOf(wallet, theirs)) };
  };
  /** What the gate did with such a grant, under `delegation`, and the DIDs it read. */
  const answered = async (change: (payload: GrantPayload) => void, delegation: KyaOsDelegationConfig = WALLETS) => {
    const { jwt, note } = await changed(change);
    return answer(note, delegation, jwt);
  };
  /** The reason the gate logged for refusing such a grant, after the words every refusal of an unpinned root opens with. */
  const reasoned = async (change: (payload: GrantPayload) => void) => {
    const { jwt, note } = await changed(change);
    const gate = await delegationGate({ server, config: { statusListResolver: clear, fetchProvider: nothingServed, ...WALLETS }, resolution: { didResolver: resolver } });
    return (await gate.loggedReason(jwt, note))?.split(', which is not a trusted root issuer, and ')[1];
  };
  const NO_END = 'end (exp, expirationDate or constraints.notAfter)';
  const MUST = 'which a root an entry note admits must';

  it('refuses as untrusted_root, before it reads any DID, a root that states no audience, no end, or neither', async () => {
    const outcomes = [
      await answered(without('audience')),
      await answered((payload) => { payload.vc.credentialSubject.delegation.constraints.audience = ''; }),
      await answered(without('exp', 'expirationDate', 'notAfter')),
      await answered(without('audience', 'exp', 'expirationDate', 'notAfter')),
    ];
    expect(outcomes).toEqual([untrustedUnread, untrustedUnread, untrustedUnread, untrustedUnread]);
  });

  it('refuses as untrusted_root, before it reads any DID, a root with no status entry, though the note names one: nothing could revoke it', async () => {
    const dropped = (change: (payload: GrantPayload) => void = () => undefined) => async () => {
      const theirs = await grantBy(person, agent.did, entryOn(LIST), server.did, (payload) => {
        delete (payload.vc as { credentialStatus?: unknown }).credentialStatus;
        change(payload);
      });
      // The note is the wallet's for this very grant, as it would sign for one whose entry it was told, so only the entry is missing from the grant.
      const told = { jwt: theirs.jwt, payload: { ...theirs.payload, vc: { ...theirs.payload.vc, credentialStatus: entryOn(LIST) } } };
      const note = asArgument(await entryNoteOf(wallet, told));
      const gate = await delegationGate({ server, config: { statusListResolver: clear, fetchProvider: nothingServed, ...WALLETS }, resolution: { didResolver: resolver } });
      expect(await gate.loggedReason(theirs.jwt, note)).toMatch(/its entry note names another status entry/);
      return answer(note, WALLETS, theirs.jwt);
    };
    expect(await dropped()()).toEqual(untrustedUnread);
    expect(await dropped((payload) => { delete payload.vc.credentialSubject.delegation.constraints.audience; })()).toEqual(untrustedUnread);
  });

  it('says which the root does not state', async () => {
    const reasons = [
      await reasoned(without('audience')),
      await reasoned(without('exp', 'expirationDate', 'notAfter')),
      await reasoned(without('audience', 'exp', 'expirationDate', 'notAfter')),
    ];
    expect(reasons).toEqual([
      `it states no constraints.audience, ${MUST}`,
      `it states no ${NO_END}, ${MUST}`,
      `it states no constraints.audience and no ${NO_END}, ${MUST}`,
    ]);
  });

  it("takes as an end any one of the JWT's exp, the credential's expirationDate and its constraints.notAfter", async () => {
    const outcomes = [
      (await answered(without('expirationDate', 'notAfter'))).outcome,
      (await answered(without('exp', 'notAfter'))).outcome,
      (await answered(without('exp', 'expirationDate'))).outcome,
    ];
    expect(outcomes).toEqual(['ran', 'ran', 'ran']);
  });

  it('refuses with its own code a bound the root states: an audience without this server, before it reads any DID, and an end that has passed', async () => {
    const elsewhere = await answered((payload) => { payload.vc.credentialSubject.delegation.constraints.audience = 'did:web:other-server.example'; });
    const passed = await answered((payload) => {
      without('exp', 'expirationDate')(payload);
      payload.vc.credentialSubject.delegation.constraints.notAfter = 1;
    });
    expect([elsewhere.outcome, passed.outcome]).toEqual(['chain_invalid', 'delegation_expired']);
    expect([elsewhere.resolved, passed.resolved.slice(0, 2)]).toEqual([[], [WALLET, PERSON]]);
  });

  it('asks neither of a root trustedRootIssuers names', async () => {
    const pinned = { trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET] };
    expect((await answered(without('audience', 'exp', 'expirationDate', 'notAfter'), pinned)).outcome).toBe('ran');
  });
});

describe('delegation.trustedRootWallets, where the note is checked', () => {
  it('refuses, before it reads any DID, a root the chain resolver returned, even one carrying the noted JWT: only the presented VC-JWT can be noted', async () => {
    const vc = (grant.payload as unknown as { vc: DelegationCredential }).vc;
    const ancestor = { ...vc, proof: { type: 'JwtProof2020', jwt: grant.jwt } } as unknown as DelegationCredential;
    const record = delegationRecord(agent.did, { id: 'del-leaf', parentId: vc.credentialSubject.delegation.id, subjectDid: 'did:web:tool.example' });
    const leaf = await signedJwt(agent.key, { record, kid: agent.key.kid });
    const resolving = { ...WALLETS, resolveDelegationChain: async () => [ancestor] };
    expect(await answer(asArgument(await entryNoteOf(wallet, grant)), resolving, leaf)).toEqual(untrustedUnread);
  });

  it("reads the wallet's DID as a pinned root's, on a local host too, and the person's under the private-network rule", async () => {
    const [localWallet, localPerson] = await Promise.all([walletAt('did:web:wallet.localhost'), personAt('did:web:person.localhost')]);
    const urlOf = (did: string) => `https://${did.slice('did:web:'.length)}/.well-known/did.json`;
    const served = new Map<string, DIDDocument>();
    const fetched: string[] = [];
    const fetchProvider = new AnsweringFetchProvider((url) => {
      fetched.push(url);
      const document = served.get(url);
      return document === undefined ? new Response('not found', { status: 404 }) : Response.json(document);
    });
    /** What the gate did with a grant `somebody` gave, its note the local wallet's, read by the gate's own did:web resolver. */
    const outcomeFor = async (somebody: Person) => {
      served.clear();
      fetched.length = 0;
      served.set(urlOf(localWallet.did), localWallet.document);
      served.set(urlOf(somebody.did), somebody.document([listSignerService(localWallet.did)]));
      const theirs = await grantBy(somebody, agent.did, entryOn(LIST), server.did);
      const gate = await delegationGate({ server, config: { statusListResolver: clear, trustedRootWallets: [localWallet.did] }, resolution: { fetchProvider } })
        .catch((error: Error) => `threw ${error.name}: ${error.message}`);
      const outcome = typeof gate === 'string' ? gate : await gate.logged(theirs.jwt, await proved(asArgument(await entryNoteOf(localWallet, theirs)), theirs.jwt));
      return { outcome, fetched: [...fetched] };
    };
    expect([await outcomeFor(person), await outcomeFor(localPerson)]).toEqual([
      { outcome: 'ran', fetched: ['https://wallet.localhost/.well-known/did.json', 'https://person.example/.well-known/did.json'] },
      { outcome: 'host_refused', fetched: ['https://wallet.localhost/.well-known/did.json'] },
    ]);
  });

  it('keeps the note with the grant it binds, and checks it again, its DIDs read anew, on each call that reuses the grant', async () => {
    const gate = await delegationGate({
      server,
      config: { statusListResolver: clear, fetchProvider: nothingServed, ...WALLETS },
      resolution: { didResolver: resolver },
    }).catch((error: Error) => error);
    expect(gate).not.toBeInstanceOf(Error);
    if (gate instanceof Error) return;
    const session = await gate.session();
    const first = await gate.logged(grant.jwt, await proved(asArgument(await entryNoteOf(wallet, grant)), grant.jwt), session);
    resolved.length = 0;
    const reused = await gate.logged(undefined, await proved({}, undefined), session);
    const readAgain = resolved.slice(0, 2);
    documents.set(PERSON, person.document([listSignerService(OTHER_WALLET)]));
    const signerChanged = await gate.logged(undefined, await proved({}, undefined), session);
    expect({ first, reused, readAgain, signerChanged }).toEqual({ first: 'ran', reused: 'ran', readAgain: [WALLET, PERSON], signerChanged: 'needs_authorization' });
  });
});

describe('delegation.trustedRootWallets, as an option', () => {
  it('meets the root rule alone, so the gate wraps a tool with no trustedRootIssuers, and a list that is not one is refused as the middleware is built', async () => {
    const note = asArgument(await entryNoteOf(wallet, grant));
    const refusals = [
      (await answer(note, { trustedRootWallets: WALLET as unknown as string[] })).outcome,
      (await answer(note, { trustedRootWallets: [` ${WALLET}`] })).outcome,
      (await answer(note, { trustedRootWallets: [WALLET], allowAnyRootIssuer: true })).outcome,
      (await answer(note, { trustedRootWallets: [] })).outcome,
    ];
    const rule = 'delegation.trustedRootWallets must be an array of DIDs, each a string that starts with "did:" and has no white space around it';
    expect(refusals).toEqual([
      `threw TypeError: [kya-os] ${rule} (got a string)`,
      `threw TypeError: [kya-os] ${rule} (got an array with an entry " ${WALLET}")`,
      'threw TypeError: [kya-os] delegation.allowAnyRootIssuer is true and delegation.trustedRootWallets is set, and they ' +
        'contradict each other: the list names the only wallets whose entry notes admit a root, and allowAnyRootIssuer ' +
        'trusts every issuer. Set one or the other.',
      'untrusted_root',
    ]);
  });
});
