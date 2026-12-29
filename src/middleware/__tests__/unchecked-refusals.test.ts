/**
 * A refused grant is `unchecked` where the server could not check it, as against checked it and found
 * it no good, so that an agent keeps it and tries again. The caller is told so by the gate, beside the
 * reason, and a host by `createPresentedGrantCheck`, and the two always agree.
 *
 * It tells a caller nothing the reason does not. A caller chooses the DIDs and the URLs a server reads,
 * so it may not learn what a host answered: the reason then ends by saying that the log has the detail,
 * whether the host was down or answered nonsense, and each of those is `unchecked`. A deadline that
 * passed is too, which the caller sees by its own clock.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { AnsweringFetchProvider } from '../../__tests__/utils/adopter-providers.js';
import { listSignerOf, signedStatusList } from '../../__tests__/utils/adopter-issuers.js';
import { hangFor, realWorkDone, stopTheClock } from '../../__tests__/utils/deadlines.js';
import { delegationRecord, keyFromJwk, signedCredential, signedJwt } from '../../__tests__/utils/delegation-credentials.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { WebvhVersionsSeen, type WebvhVersionStore } from '../../delegation/did-webvh-seen.js';
import { createWebvhLog, updateWebvhLog, webvhKey, webvhLogText } from '../../delegation/__tests__/helpers/webvh-logs.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import type { FetchProvider, NonceCacheProvider } from '../../providers/base.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import type { DelegationCredential, DetachedProof } from '../../types/protocol.js';
import { RefusalError } from '../../utils/refusal.js';
import { WITHHELD_SUFFIX } from '../../utils/thrown-words.js';
import { createPresentedGrantCheck, type PresentedGrantServer } from '../presented-grant-check.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import { delegate, party } from './helpers/delegating-party.js';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const PERSON_URL = 'https://person.example/.well-known/did.json';
const LIST = 'https://lists.wallet.example/1';
/** The deadline of every case, which passes only where a dependency never answers. */
const DEADLINE_MS = 100;
stopTheClock();

let wallet: Wallet;
let person: Person;
let agent: Agent;
let server: GateServer;
/** The grant of the person's wallet, with its note, that every case presents unless it says another. */
let grant: Grant;
let note: string;
/** A re-delegation, whose parent only the server's chain resolver has. */
let child: DelegationCredential;
let parent: DelegationCredential;
const documents = new Map<string, DIDDocument>();

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
  note = await entryNoteOf(wallet, grant);
  const [user, orchestrator] = await Promise.all([party(), party()]);
  parent = await delegate(user, orchestrator.did, { scopes: ['orders:place'], audience: server.did });
  child = await delegate(orchestrator, agent.did, { parent, scopes: ['orders:place'], audience: server.did });
});
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  documents.clear();
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});
afterEach(() => vi.restoreAllMocks());

const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
const never = hangFor(DEADLINE_MS);
const down = async (): Promise<never> => {
  throw new Error('connect ECONNREFUSED 10.1.2.3:443');
};

/** The settings every case starts from, under which the grant runs the tool. */
const SETTINGS: KyaOsDelegationConfig = {
  trustedRootWallets: [WALLET],
  statusListResolver: { checkStatus: async () => false },
  didResolver: { resolve: async (did) => documents.get(did) ?? null },
  fetchProvider: nothingServed,
  dependencyTimeoutMs: DEADLINE_MS,
};

interface Case {
  readonly delegation?: KyaOsDelegationConfig;
  /** What is presented (default: the grant), by a function, since it is made before each case runs. */
  readonly presents?: () => unknown;
  /** Whether the grant's note goes beside it (default: yes). */
  readonly noted?: boolean;
}

/** What the gate tells the caller, and what the exported check tells a host, of one call: each whether it is `unchecked`, and why. */
async function told({ delegation = {}, presents = () => grant.jwt, noted = true }: Case) {
  const settings = { ...SETTINGS, ...delegation };
  const presented = presents();
  const proof = () => proofBy(agent, { audience: server.did, grant: typeof presented === 'string' ? presented : 'none' });
  const gate = await delegationGate({ server, config: settings });
  const body = await gate.refusal(presented, {
    requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: await proof(), ...(noted ? { [KYA_OS_ENTRY_NOTE_META_KEY]: note } : {}) },
  });
  const { trustedRootIssuers, trustedRootWallets, operatorList, ...reading } = settings;
  const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider(), delegation: reading });
  const to = {
    serverDid: server.did, ...(trustedRootIssuers && { trustedRootIssuers }), ...(trustedRootWallets && { trustedRootWallets }), ...(operatorList && { operatorList }),
  } as PresentedGrantServer;
  const verdict = await check.check({ toolName: 'orders.place', args: {}, grant: presented, holderProof: await proof(), ...(noted ? { entryNote: note } : {}) }, to);
  return { body, verdict };
}

/** That both refuse `presented` for one reason, `unchecked` in both or in neither, and what the reason says. */
async function refusedAs(unchecked: true | undefined, presented: Case): Promise<string> {
  const { body, verdict } = await told(presented);
  if (typeof body === 'string' || verdict.valid) throw new Error('the call was let through');
  const member = unchecked === undefined ? {} : { unchecked };
  expect(body).toEqual({ error: 'delegation_invalid', reason: expect.any(String), ...member });
  expect(verdict.unchecked).toBe(unchecked);
  expect('unchecked' in verdict).toBe(unchecked === true);
  // The caller's reason is cut at 256 code units, and the operator's is longer.
  expect(verdict.reason.slice(0, 200)).toBe(String(body.reason).slice(0, 200));
  return verdict.reason;
}

const byIssuer: KyaOsDelegationConfig = { trustedRootIssuers: [PERSON], trustedRootWallets: undefined };
const redelegated = (more: KyaOsDelegationConfig = {}): Case => ({
  delegation: { trustedRootWallets: undefined, trustedRootIssuers: [parent.credentialSubject.delegation.issuerDid], didResolver: undefined, resolveDelegationChain: async () => [parent], ...more },
  presents: () => child,
  noted: false,
});

it('runs the tool, and is valid, where nothing is wrong', async () => {
  for (const presented of [{}, { delegation: byIssuer, noted: false }, redelegated()]) {
    const { body, verdict } = await told(presented);
    expect([body, verdict.valid]).toEqual(['ran', true]);
  }
});

describe('a grant the server could not check', () => {
  it.each<[string, () => Case]>([
    ['its status list, by a resolver of the host that throws', () => ({ delegation: { statusListResolver: { checkStatus: down } } })],
    ['its status list, by the resolver of the library', () => ({ delegation: { statusListResolver: undefined } })],
    ["the wallet's DID, which has no document", () => (documents.delete(WALLET), {})],
    ["the person's DID, which has no document", () => (documents.delete(PERSON), {})],
    ["the wallet's DID, by a resolver that throws", () => ({ delegation: { didResolver: { resolve: down } } })],
    ["the DID of an issuer the server lists, which has no document", () => (documents.delete(PERSON), { delegation: byIssuer, noted: false })],
    ['the DID of an issuer the server lists, by a resolver that throws', () => ({ delegation: { ...byIssuer, didResolver: { resolve: down } }, noted: false })],
    ["the operator's list", () => ({ delegation: { operatorList: { isDenied: down } } })],
    ['the revocation checker', () => ({ delegation: { revocationChecker: { isRevoked: down } } })],
    ['the chain resolver', () => redelegated({ resolveDelegationChain: down })],
  ])('says so where it could not read %s, and that the log has why', async (_what, presented) => {
    expect(await refusedAs(true, presented())).toMatch(new RegExp(`${WITHHELD_SUFFIX}$`));
  });

  it.each<[string, () => Case]>([
    ['its status list', () => ({ delegation: { statusListResolver: { checkStatus: never } } })],
    ["the wallet's DID", () => ({ delegation: { didResolver: { resolve: never } } })],
    ['the DID of an issuer the server lists', () => ({ delegation: { ...byIssuer, didResolver: { resolve: never } }, noted: false })],
    ["the operator's list", () => ({ delegation: { operatorList: { isDenied: never } } })],
    ['the revocation checker', () => ({ delegation: { revocationChecker: { isRevoked: never } } })],
    ['the chain resolver', () => redelegated({ resolveDelegationChain: never })],
  ])('says so where %s did not come in time, in words of its own', async (_what, presented) => {
    const reason = await refusedAs(true, presented());
    expect(reason).toMatch(/did not answer within /);
    expect(reason).not.toContain(WITHHELD_SUFFIX);
  });

  /** The same of a did:webvh log: what the library's own resolver finds of the newest version it has seen, or that the store of those failed. */
  describe('by a DID log that says nothing of now', () => {
    const [updateKey, documentKey] = [webvhKey('unchecked-update'), webvhKey('unchecked-document')];
    /** The grant of an issuer whose log has two entries, with the first `served` of them served and the versions kept in `versionsSeen`. */
    async function reading(served: number, versionsSeen: WebvhVersionStore): Promise<Case> {
      const created = await createWebvhLog({ location: { host: 'issuer.example.com' }, updateKey, documentKey, created: '2026-01-01T00:00:00Z' });
      const { did, log } = await updateWebvhLog(created, { signer: updateKey, updated: '2026-02-01T00:00:00Z' });
      const fetchProvider = new AnsweringFetchProvider(() => new Response(webvhLogText(log.slice(0, served))));
      const { x } = documentKey.publicJwk;
      const key = keyFromJwk(did, `${did}#key-1`, { x, d: Buffer.from(documentKey.seedHex, 'hex').toString('base64url') });
      const constraints = { scopes: ['orders:place'], audience: server.did, notAfter: Math.floor(Date.now() / 1000) + 3600 };
      const object = await signedCredential(key, { record: delegationRecord(did, { subjectDid: agent.did, constraints }) });
      if (served < log.length) await versionsSeen.admit(did, { versionIds: log.map((entry) => entry.versionId), deactivated: false });
      return {
        delegation: {
          trustedRootIssuers: [did], trustedRootWallets: undefined, didResolver: undefined, didWebvh: { versionsSeen }, fetchProvider,
          // The default: a log is held to its deadline by the time of day too, which goes on, and nothing hangs here.
          dependencyTimeoutMs: undefined,
        },
        presents: () => object, noted: false,
      };
    }

    it('takes the grant under a whole log, so that each case below refuses for what it changes', async () => {
      const { body, verdict } = await told(await reading(2, new WebvhVersionsSeen()));
      expect([body, verdict.valid]).toEqual(['ran', true]);
    });

    it('says so of a log that ends before a version it has seen, as a copy that is behind serves', async () => {
      expect(await refusedAs(true, await reading(1, new WebvhVersionsSeen()))).toMatch(new RegExp(`${WITHHELD_SUFFIX}$`));
    });

    it('says so where the store of the versions seen fails, and names no store', async () => {
      const failed = await refusedAs(true, await reading(2, Object.assign(new WebvhVersionsSeen(), { admit: down })));
      expect(failed).toMatch(new RegExp(`${WITHHELD_SUFFIX}$`));
      expect(failed).not.toMatch(/store|seen/);
    });
  });

  /**
   * What the library's own reader finds wrong with a list the wallet signed: the list itself, or the store of the newest time of each
   * list seen. Its words name the time or the store, and the grant may be as good as ever.
   */
  describe('by a list that says nothing of now', () => {
    const iso = (fromNow: number): string => new Date(Date.now() + fromNow).toISOString();
    /** A list the wallet signed, from and until so many milliseconds from now; the grant's own entry, 7, is set in it where the grant is `stopped`. */
    const listFrom = async (from: number, until: number, stopped = false, by = wallet.key) =>
      signedStatusList({ did: wallet.did, signer: await listSignerOf(by) }, LIST, stopped ? [7] : [], { validFrom: iso(from), validUntil: iso(until) });
    /** The grant, with `list` served for its status and the times of lists kept in `versionsSeen`. */
    const reading = (list: object, versionsSeen: WebvhVersionStore = new WebvhVersionsSeen()): Case => ({
      delegation: {
        statusListResolver: undefined, didWebvh: { versionsSeen },
        fetchProvider: new AnsweringFetchProvider(() => (list instanceof Response ? list.clone() : Response.json(list))),
      },
    });
    const COULD_NOT_READ = `the status list at "${LIST}" could not be read or checked${WITHHELD_SUFFIX}`;
    const admitting = (admitStatusList: () => Promise<never>): WebvhVersionStore => Object.assign(new WebvhVersionsSeen(), { admitStatusList });

    it('takes the grant under a list of now, so that each case below refuses for what it changes', async () => {
      const { body, verdict } = await told(reading(await listFrom(-1_000, 300_000)));
      expect([body, verdict.valid]).toEqual(['ran', true]);
    });

    it('says so of a list that has ended, as every list has where its wallet stops signing them', async () => {
      expect(await refusedAs(true, reading(await listFrom(-900_000, -600_000)))).toMatch(/status list expired at /);
    });

    it('says so of a list that has not begun', async () => {
      expect(await refusedAs(true, reading(await listFrom(600_000, 900_000)))).toMatch(/status list is not valid until /);
    });

    it('says so of a list older than one it has seen, as a copy that is behind serves', async () => {
      const seen = new WebvhVersionsSeen();
      await told(reading(await listFrom(-1_000, 300_000), seen));
      expect(await refusedAs(true, reading(await listFrom(-60_000, 240_000), seen))).toMatch(/is older than one this verifier has seen/);
    });

    it('says so where the store of the times seen fails, in the words for a list that was not served, and names no store', async () => {
      const failed = await refusedAs(true, reading(await listFrom(-1_000, 300_000), admitting(down)));
      expect(failed).toContain(COULD_NOT_READ);
      expect(failed).not.toMatch(/store|seen/);
      expect(failed).toBe(await refusedAs(true, reading(new Response('', { status: 503 }))));
    });

    it('says so where that store does not answer in time', async () => {
      const late = await refusedAs(true, reading(await listFrom(-1_000, 300_000), admitting(never)));
      expect(late).toMatch(/did not answer within /);
      expect(late).not.toMatch(/store|seen/);
    });

    it('does not say so of a grant the list says is stopped, nor where the store fails', async () => {
      const stopped = await listFrom(-1_000, 300_000, true);
      expect(await refusedAs(undefined, reading(stopped))).toMatch(/revoked/);
      expect(await refusedAs(undefined, reading(stopped, admitting(down)))).toMatch(/revoked/);
    });

    it('does not say so of a list by another key than the wallet\'s, nor where the store fails', async () => {
      const forged = await listFrom(-1_000, 300_000, false, (await walletAt(WALLET)).key);
      for (const seen of [new WebvhVersionsSeen(), admitting(down)]) expect(await refusedAs(undefined, reading(forged, seen))).toMatch(/proof rejected/);
    });

    it.each([
      ['a page', () => new Response('<html></html>')],
      ['another document', () => Response.json({ id: LIST })],
    ])('says of %s in the place of a list what it says of a host that is down, so a caller learns nothing of the host', async (_what, answer) => {
      expect(await refusedAs(true, reading(answer()))).toBe(await refusedAs(true, reading(new Response('', { status: 503 }))));
    });
  });

  it('says so of a credential object as of a VC-JWT', async () => {
    documents.delete(PERSON);
    const constraints = { scopes: ['orders:place'], audience: server.did, notAfter: Math.floor(Date.now() / 1000) + 3600 };
    const object = await signedCredential(person.key, { record: delegationRecord(PERSON, { subjectDid: agent.did, constraints }) });
    expect(await refusedAs(true, { delegation: byIssuer, presents: () => object, noted: false })).toMatch(/Could not resolve issuer DID/);
  });

  it('says so to a host whose list of wallets could not be had', async () => {
    const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider() });
    const call = { toolName: 'orders.place', args: {}, grant: grant.jwt, entryNote: note };
    for (const trustedRootWallets of [down, async () => 'did:web:wallet.example' as unknown as readonly string[]]) {
      expect(await check.check(call, { serverDid: server.did, trustedRootWallets })).toMatchObject({
        valid: false, reason: `The list of trusted wallets could not be read${WITHHELD_SUFFIX}`, unchecked: true,
      });
    }
  });
});

describe('what a caller learns of a host it chose', () => {
  /** The refusal of the grant where the person's DID host gives `answer`, and what the operator is told of it. */
  async function hostAnswers(answer: () => Response | Promise<Response>) {
    const fetchProvider = new AnsweringFetchProvider((url) => (url === PERSON_URL ? answer() : new Response('not found', { status: 404 })));
    const { body, verdict } = await told({ delegation: { ...byIssuer, didResolver: undefined, fetchProvider }, noted: false });
    if (verdict.valid) throw new Error('the grant was taken');
    return { body, transient: verdict.transient };
  }

  it('is the same where the host was down and where it answered with something else, which the operator alone is told apart', async () => {
    const wasDown = await hostAnswers(() => new Response('busy', { status: 503 }));
    const answered = await hostAnswers(() => Response.json({ id: 'did:web:someone-else.example' }));
    const refused = await hostAnswers(() => Promise.reject(new TypeError('connect ECONNREFUSED 10.1.2.3:443')));
    expect([wasDown.transient, answered.transient]).toEqual([true, false]);
    expect(wasDown.body).toMatchObject({ unchecked: true });
    expect(answered.body).toEqual(wasDown.body);
    expect(refused.body).toEqual(wasDown.body);
  });
});

describe('a grant the server checked and refused', () => {
  it.each<[string, () => Case | Promise<Case>, RegExp]>([
    ['it was stopped', () => ({ delegation: { statusListResolver: { checkStatus: async () => true } } }), /revoked/],
    ["the operator's list denies", () => ({ delegation: { operatorList: { isDenied: async () => true } } }), /denied/],
    ['the revocation checker says is revoked', () => ({ delegation: { revocationChecker: { isRevoked: async () => ({ revoked: true }) } } }), /revoked/],
    ['it comes with no note', () => ({ noted: false }), /not a trusted root issuer/],
    ["it is of a person who names another wallet", () => (documents.set(PERSON, person.document([listSignerService('did:web:other.example')])), {}), /one list signer/],
    ['it is signed by another key', async () => {
      const other = await personAt(PERSON);
      documents.set(PERSON, other.document([listSignerService(WALLET)]));
      return {};
    }, /signature/i],
    ['it has ended', async () => {
      const constraints = { scopes: ['orders:place'], audience: server.did, notAfter: Math.floor(Date.now() / 1000) - 60 };
      const jwt = await signedJwt(person.key, { record: delegationRecord(PERSON, { subjectDid: agent.did, constraints }), kid: person.key.kid });
      return { delegation: byIssuer, presents: () => jwt, noted: false };
    }, /expired/],
    ['a dependency refuses in words for the caller', () => ({
      delegation: { statusListResolver: { checkStatus: async () => Promise.reject(new RefusalError('status_unavailable', 'the list has ended')) } },
    }), /the list has ended$/],
    ['a dependency answered nonsense about', () => ({ delegation: { statusListResolver: { checkStatus: async () => 'no' as unknown as boolean } } }), /neither true nor false/],
  ])('is not unchecked where %s', async (_what, presented, why) => {
    expect(await refusedAs(undefined, await presented())).toMatch(why);
  });

  /**
   * The one kind of refusal that sends the caller to the log and is not `unchecked`: the chain was read, and does not hold. The
   * reason says that itself, and withholds only which ancestor breaks it, which the server's own chain resolver answered.
   */
  it('is not unchecked where its chain was read and does not hold, though the log has which credential breaks it', async () => {
    const elsewhere = await refusedAs(undefined, redelegated({ trustedRootIssuers: ['did:web:org.example'] }));
    expect(elsewhere).toMatch(new RegExp(`descends from a root whose issuer is not a trusted root issuer${WITHHELD_SUFFIX}$`));
    const [stranger, orchestrator] = await Promise.all([party(), party()]);
    const unrelated = await delegate(stranger, orchestrator.did, { scopes: ['orders:place'], audience: server.did });
    expect(await refusedAs(undefined, redelegated({ resolveDelegationChain: async () => [unrelated] }))).toMatch(new RegExp(`${WITHHELD_SUFFIX}$`));
  });
});

/**
 * The last thing asked of a call is whether its proof was used before, of a store the server keeps. Where the store cannot say,
 * the call must not run, since the same proof may have run one already; and the grant and the proof are as good as ever.
 */
describe('a proof the server could not look up among the used ones', () => {
  const COULD_NOT_CHECK = `The request proof could not be checked${WITHHELD_SUFFIX}`;
  const proof = (made: Partial<Parameters<typeof proofBy>[1]> = {}) => proofBy(agent, { audience: server.did, grant: grant.jwt, ...made });
  /** A store of used proofs whose `consume` is `consume`, and how often it was asked. */
  const storeOf = (consume: () => Promise<boolean>) => Object.assign(new MemoryNonceCacheProvider(), { consume: vi.fn(consume) });
  /** The gate and the exported check of one server, each over `store`. */
  async function over(nonceCache: NonceCacheProvider, more: KyaOsDelegationConfig = {}) {
    const settings = { ...SETTINGS, ...more };
    const gate = await delegationGate({ server, config: settings, nonceCache });
    const { trustedRootIssuers: _, trustedRootWallets, ...reading } = settings;
    const check = createPresentedGrantCheck({ cryptoProvider: new NodeCryptoProvider(), nonceCache, delegation: reading });
    const bare = (holderProof?: DetachedProof) => ({ requestMeta: holderProof === undefined ? {} : { [KYA_OS_HOLDER_PROOF_META_KEY]: holderProof } });
    return {
      runs: gate.runs,
      shake: gate.shake,
      /** The gate's answer to a call that carries no grant, in `sessionId` when one is given. */
      bare: (holderProof?: DetachedProof) => gate.refusal(undefined, bare(holderProof)),
      bareIn: (sessionId: string, holderProof?: DetachedProof) => gate.callWith(undefined, bare(holderProof), sessionId),
      grantIn: async (sessionId: string) =>
        gate.callWith(grant.jwt, { requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: await proof(), [KYA_OS_ENTRY_NOTE_META_KEY]: note } }, sessionId),
      bareProved: (holderProof: DetachedProof) => gate.inSession(undefined, bare(holderProof)),
      gate: (holderProof: DetachedProof) =>
        gate.refusal(grant.jwt, { requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: holderProof, [KYA_OS_ENTRY_NOTE_META_KEY]: note } }),
      host: (holderProof: DetachedProof) =>
        check.check({ toolName: 'orders.place', args: {}, grant: grant.jwt, entryNote: note, holderProof }, { serverDid: server.did, trustedRootWallets: trustedRootWallets! }),
    };
  }
  /** What the operator is told, a line for each warning, with its code. */
  const logged = (): string[] => vi.mocked(logger.warn).mock.calls.map(([line, more]) => `${String(line)} ${(more as { code?: string } | undefined)?.code ?? ''}`);

  it.each([
    ['fails', down, 'runtime_error', /connect ECONNREFUSED 10\.1\.2\.3:443 runtime_error$/],
    ['does not answer in time', never<boolean>, 'deadline_exceeded', /did not answer within 100 ms deadline_exceeded$/],
  ])('says so where the store %s, in the same words, and tells the operator alone which', async (_what, consume, code, line) => {
    const { gate, host, runs } = await over(storeOf(consume));
    expect(await gate(await proof())).toEqual({ error: 'holder_binding_failed', reason: COULD_NOT_CHECK, unchecked: true });
    expect(runs()).toBe(0);
    expect(logged().filter((said) => line.test(said))).toHaveLength(1);
    expect(await host(await proof())).toMatchObject({ valid: false, stage: 'holder-proof', reason: COULD_NOT_CHECK, unchecked: true, code, transient: true });
    expect(logged().filter((said) => line.test(said))).toHaveLength(2);
  });

  it('does not run the call where the store says too late that the proof is new', async () => {
    let answer: (fresh: boolean) => void = () => undefined;
    const { gate, runs } = await over(storeOf(() => Promise.race([never<boolean>(), new Promise<boolean>((resolve) => (answer = resolve))])));
    expect(await gate(await proof())).toMatchObject({ unchecked: true });
    answer(true);
    await realWorkDone();
    expect(runs()).toBe(0);
  });

  it('takes the same grant with a new proof once the store answers again', async () => {
    const store = storeOf(down);
    const { gate, host } = await over(store);
    expect(await gate(await proof())).toMatchObject({ unchecked: true });
    store.consume.mockImplementation(async () => true);
    expect(await gate(await proof())).toBe('ran');
    expect(await host(await proof())).toMatchObject({ valid: true, holder: 'bound' });
  });

  it('does not say so of a proof that was used before', async () => {
    const { gate, host, runs } = await over(new MemoryNonceCacheProvider());
    const used = await proof();
    expect(await gate(used)).toBe('ran');
    const refused = await gate(used);
    expect(refused).toEqual({ error: 'holder_binding_failed', reason: expect.any(String) });
    expect(runs()).toBe(1);
    const once = await proof();
    await host(once);
    const verdict = await host(once);
    expect(verdict).toMatchObject({ valid: false, stage: 'holder-proof', code: 'holder_binding_failed' });
    expect('unchecked' in verdict).toBe(false);
  });

  it('does not say so of a proof that is no good, and does not ask the store of it', async () => {
    const store = storeOf(down);
    const { gate, host } = await over(store);
    const forAnother = await proof({ audience: 'did:web:other.example' });
    const madeByAnother = await proofBy(await anAgent(), { audience: server.did, grant: grant.jwt });
    for (const bad of [forAnother, madeByAnother]) {
      expect(await gate(bad)).toEqual({ error: 'holder_binding_failed', reason: expect.any(String) });
      expect('unchecked' in (await host(bad))).toBe(false);
    }
    expect(store.consume).not.toHaveBeenCalled();
  });

  /**
   * A server may keep the grant it took, so a later call carries the agent's proof and no grant. While the store is down the server
   * cannot tell whose call it is, and to ask the person for a grant would be to ask for one it would refuse as well.
   */
  describe('of a call that carries no grant', () => {
    const bareProof = () => proof({ grant: 'none' });

    it.each([
      ['fails', down, /connect ECONNREFUSED 10\.1\.2\.3:443 runtime_error$/],
      ['does not answer in time', never<boolean>, /did not answer within 100 ms deadline_exceeded$/],
    ])('refuses it where the store %s, in the same words, and asks nobody for a grant', async (_what, consume, line) => {
      const { bare, runs } = await over(storeOf(consume));
      expect(await bare(await bareProof())).toEqual({ error: 'holder_binding_failed', reason: COULD_NOT_CHECK, unchecked: true });
      expect(runs()).toBe(0);
      expect(logged().filter((said) => line.test(said))).toHaveLength(1);
    });

    it('answers the same whether or not it keeps a grant, which it takes again once the store answers', async () => {
      const kept = new MemoryNonceCacheProvider();
      const store = storeOf(() => Promise.resolve(true));
      store.consume.mockImplementation(((...asked: Parameters<typeof kept.consume>) => kept.consume(...asked)) as never);
      const { bare, gate } = await over(store, { holderBinding: 'enforce' });
      expect(await gate(await proof())).toBe('ran');
      expect(await bare(await bareProof())).toBe('ran');
      store.consume.mockImplementation(down);
      const withOne = await bare(await bareProof());
      expect(withOne).toEqual(await (await over(storeOf(down))).bare(await bareProof()));
      expect(withOne).toMatchObject({ unchecked: true });
      store.consume.mockImplementation(async () => true);
      expect(await bare(await bareProof())).toBe('ran');
    });

    it('asks the person as before where the proof is no good, was used, or is not there', async () => {
      const broken = storeOf(down);
      const { bare } = await over(broken);
      const asks = { error: 'needs_authorization' };
      expect(await bare()).toMatchObject(asks);
      expect(await bare(await proof({ grant: 'none', audience: 'did:web:other.example' }))).toMatchObject(asks);
      expect(broken.consume).not.toHaveBeenCalled();
      expect(await (await over(storeOf(async () => false))).bare(await bareProof())).toMatchObject(asks);
    });

    it('runs a call its session answers for, where the policy lets a session do so', async () => {
      const store = storeOf(async () => true);
      const { grantIn, bareIn } = await over(store, { ...byIssuer, holderBinding: 'warn' });
      expect(await grantIn('a-session')).toBe('ran');
      store.consume.mockImplementation(down);
      expect(await bareIn('a-session', await bareProof())).toBe('ran');
      expect(await bareIn('another-session', await bareProof())).toBe('holder_binding_failed');
    });

    it("signs the refusal as one, with its reason, in the client's session", async () => {
      const store = storeOf(down);
      store.consume.mockImplementationOnce(async () => true); // the handshake's own nonce
      const { bareProved } = await over(store);
      expect(await bareProved(await bareProof())).toEqual({ outcome: 'holder_binding_failed', reason: COULD_NOT_CHECK, proved: true, verified: true });
    });
  });

  it.each([['fails', down], ['does not answer in time', never<boolean>]])("refuses a handshake under the gate's own deadline where the store %s", async (_what, consume) => {
    const { shake } = await over(storeOf(consume));
    expect(await shake()).toMatchObject({ success: false, error: { code: 'handshake_failed', message: `The handshake could not be checked${WITHHELD_SUFFIX}` } });
  });
});
