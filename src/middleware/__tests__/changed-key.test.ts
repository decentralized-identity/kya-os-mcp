/**
 * A key changed while the gate keeps the DID document that named the one before it. The gate checks
 * a call with the grant a person signed, the entry note their wallet signed for it, and the status
 * list the wallet signed, all over did:webvh DIDs it reads itself, and keeps each document for five
 * minutes. A signature by the new key does not verify under the kept document, so the gate reads
 * the DID's log once more and checks again, at most once in 30 seconds for one DID. Real Ed25519
 * keys sign every log, grant, note and list; only the clock's date is the test's own.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { delegationGate, gateServer, type GateServer, type Resolution } from './helpers/delegation-gate.js';
import { anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, type Agent, type Grant, type Person } from './helpers/entry-notes.js';
import { signedStatusList, type WebParty } from '../../__tests__/utils/adopter-issuers.js';
import { ed25519SignerFromJwk } from '../../card/index.js';
import { delegationRecord, keyFromJwk, signedCredential } from '../../__tests__/utils/delegation-credentials.js';
import {
  createWebvhLog, deactivateWebvhLog, updateWebvhLog, webvhDocument, webvhKey, webvhLogText, webvhLogUrl, webvhTemplate, type WebvhKey, type WebvhLog,
} from '../../delegation/__tests__/helpers/webvh-logs.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';

const START = Date.parse('2026-12-01T12:00:00Z');
const updateKey = webvhKey('changed-update');
const [personKey, newPersonKey, listKey, newListKey, noteKey, newNoteKey, strangersKey] = [
  'person', 'person-new', 'list', 'list-new', 'note', 'note-new', 'stranger',
].map((label) => webvhKey(`changed-${label}`)) as [WebvhKey, WebvhKey, WebvhKey, WebvhKey, WebvhKey, WebvhKey, WebvhKey];

/** `key` as an identity that signs as `did` under `#fragment`. */
const identity = (did: string, fragment: string, key: WebvhKey) =>
  keyFromJwk(did, `${did}#${fragment}`, { x: key.publicJwk.x, d: Buffer.from(key.seedHex, 'hex').toString('base64url') });

interface WalletPart { readonly verificationMethod: readonly object[]; readonly assertionMethod: readonly string[] }
/** What a wallet's document states beyond its id: its list key as `#key-1` and its note key as `#entry-note`. */
function walletKeys(did: string, list: WebvhKey, note: WebvhKey) {
  const [listed, noted] = [list, note].map((key) => webvhDocument(did, key)) as unknown as [WalletPart, WalletPart];
  return {
    verificationMethod: [...listed.verificationMethod, { ...noted.verificationMethod[0], id: `${did}#entry-note` }],
    assertionMethod: [...listed.assertionMethod, `${did}#entry-note`],
  };
}

let cases = 0;
let server: GateServer;
let agent: Agent;
let wallet: WebvhLog;
let person: WebvhLog;
let list = '';
/** What is served now, URL to body, and each URL asked for. */
let files: Record<string, string> = {};
let asked: string[] = [];
const fetchProvider = {
  fetch: async (url: string) => {
    asked.push(url);
    const body = files[url];
    return body === undefined ? new Response('not found', { status: 503 }) : new Response(body, { status: 200 });
  },
} as unknown as FetchProvider;

const serve = (fixture: WebvhLog) => { files[webvhLogUrl(fixture.did)] = webvhLogText(fixture.log); };
const readsOf = (fixture: WebvhLog) => asked.filter((url) => url === webvhLogUrl(fixture.did)).length;
const after = (seconds: number) => vi.setSystemTime(START + seconds * 1000);
/** The wallet's list at `list`, with no bit set, signed by `key`. */
const serveList = async (key: WebvhKey) => {
  const signer = await ed25519SignerFromJwk({
    did: wallet.did, kid: `${wallet.did}#key-1`, privateJwk: { ...key.publicJwk, d: Buffer.from(key.seedHex, 'hex').toString('base64url') },
  });
  files[list] = JSON.stringify(await signedStatusList({ did: wallet.did, signer } as WebParty, list));
};
/** A grant to the agent by the person's `key`. */
const grantedBy = (key: WebvhKey): Promise<Grant> =>
  grantBy({ did: person.did, key: identity(person.did, 'key-1', key) } as Person, agent.did, entryOn(list), server.did);
const newGate = () => delegationGate({ server, resolution: { fetchProvider }, config: { trustedRootWallets: [wallet.did] } });
type Gate = Awaited<ReturnType<typeof newGate>>;
/** The gate's answer to a call under `grant`, its note signed by the wallet's `note` key. */
const call = async (gate: Gate, grant: Grant, note = noteKey): Promise<string> =>
  gate.logged(grant.jwt, {
    args: {
      _kyaos_entry_note: await entryNoteOf({ did: wallet.did, key: identity(wallet.did, 'entry-note', note) }, grant),
      _kyaos_proof: await proofBy(agent, { audience: server.did, grant: grant.jwt }),
    },
  });

/** The person's log with an entry more, which names `key` in the place of the one before. */
const replacePersonKey = async (key: WebvhKey) => {
  person = await updateWebvhLog(person, { signer: updateKey, updated: new Date(Date.now() - 1000).toISOString().replace(/\.\d+Z$/, 'Z'), documentKey: key });
  serve(person);
};
/** The wallet's log with an entry more, which names these keys. */
const replaceWalletKeys = async (listed: WebvhKey, note: WebvhKey) => {
  wallet = await updateWebvhLog(wallet, {
    signer: updateKey, updated: new Date(Date.now() - 1000).toISOString().replace(/\.\d+Z$/, 'Z'), documentKey: listed, extra: walletKeys(wallet.did, listed, note),
  });
  serve(wallet);
};

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['Date'], now: START });
  cases += 1;
  files = {};
  asked = [];
  const [walletHost, personHost] = [{ host: `wallet-${cases}.example.com` }, { host: `person-${cases}.example.com` }];
  [server, agent] = await Promise.all([gateServer(), anAgent()]);
  wallet = await createWebvhLog({ location: walletHost, updateKey, documentKey: listKey, created: '2026-01-01T00:00:00Z', extra: walletKeys(webvhTemplate(walletHost), listKey, noteKey) });
  person = await createWebvhLog({ location: personHost, updateKey, documentKey: personKey, created: '2026-01-01T00:00:00Z', extra: { service: [listSignerService(wallet.did)] } });
  list = `https://lists-${cases}.example.com/1`;
  serve(wallet);
  serve(person);
  await serveList(listKey);
});
afterEach(() => { vi.useRealTimers(); });

describe('a key changed while the gate keeps the document that named the one before it', () => {
  it('takes a grant by the person\'s new key, after one more read of their log', async () => {
    const gate = await newGate();
    expect(await call(gate, await grantedBy(personKey))).toBe('ran');
    after(60);
    await replacePersonKey(newPersonKey);
    expect(await call(gate, await grantedBy(newPersonKey))).toBe('ran');
    expect([readsOf(person), readsOf(wallet)]).toEqual([2, 1]);
  });

  it('takes an entry note by the wallet\'s new key, after one more read of its log', async () => {
    const gate = await newGate();
    expect(await call(gate, await grantedBy(personKey))).toBe('ran');
    after(60);
    await replaceWalletKeys(listKey, newNoteKey);
    expect(await call(gate, await grantedBy(personKey), newNoteKey)).toBe('ran');
    expect([readsOf(person), readsOf(wallet)]).toEqual([1, 2]);
  });

  it('takes a status list by the wallet\'s new key, for a grant given before the change', async () => {
    const gate = await newGate();
    const grant = await grantedBy(personKey);
    expect(await call(gate, grant)).toBe('ran');
    after(60);
    await replaceWalletKeys(newListKey, noteKey);
    await serveList(newListKey);
    expect(await call(gate, grant)).toBe('ran');
    expect([readsOf(person), readsOf(wallet)]).toEqual([1, 2]);
  });

  it('reads a log once in 30 seconds, however many bad grants name its DID', async () => {
    const gate = await newGate();
    expect(await call(gate, await grantedBy(personKey))).toBe('ran');
    after(60);
    for (let i = 0; i < 20; i++) expect(await call(gate, await grantedBy(strangersKey))).toBe('invalid_proof');
    expect(readsOf(person)).toBe(2);
    after(89.999);
    expect(await call(gate, await grantedBy(strangersKey))).toBe('invalid_proof');
    expect(readsOf(person)).toBe(2);
    after(90);
    expect(await call(gate, await grantedBy(strangersKey))).toBe('invalid_proof');
    expect(readsOf(person)).toBe(3);
  });

  it('counts the read made for the call itself, so a bad grant to a gate that keeps nothing costs one read', async () => {
    const gate = await newGate();
    expect(await call(gate, await grantedBy(strangersKey))).toBe('invalid_proof');
    expect(readsOf(person)).toBe(1);
  });

  it('waits out the 30 seconds before it takes a key changed right after a read', async () => {
    const gate = await newGate();
    expect(await call(gate, await grantedBy(personKey))).toBe('ran');
    after(5);
    await replacePersonKey(newPersonKey);
    const grant = await grantedBy(newPersonKey);
    expect(await call(gate, grant)).toBe('invalid_proof');
    after(30);
    expect(await call(gate, grant)).toBe('ran');
    expect(readsOf(person)).toBe(2);
  });

  it.each<[string, () => string | undefined]>([
    ['cannot be read', () => undefined],
    ['is no log', () => 'not a log'],
  ])('keeps the document it has when the log %s', async (_what, served) => {
    const gate = await newGate();
    expect(await call(gate, await grantedBy(personKey))).toBe('ran');
    after(60);
    const url = webvhLogUrl(person.did);
    const body = served();
    if (body === undefined) delete files[url];
    else files[url] = body;
    expect(await call(gate, await grantedBy(strangersKey))).toBe('invalid_proof');
    expect(readsOf(person)).toBe(2);
    expect(await call(gate, await grantedBy(personKey))).toBe('ran');
    expect(readsOf(person)).toBe(2);
  });

  it('drops the document it has when the log ends in a deactivation', async () => {
    const gate = await newGate();
    const grant = await grantedBy(personKey);
    expect(await call(gate, grant)).toBe('ran');
    after(60);
    person = await deactivateWebvhLog(person, updateKey, '2026-12-01T12:00:59Z');
    serve(person);
    expect(await call(gate, await grantedBy(strangersKey))).not.toBe('ran');
    expect(await call(gate, await grantedBy(personKey))).not.toBe('ran');
  });

  it('has every other gate of the process drop the document it keeps, once one has read the log', async () => {
    const [first, second] = [await newGate(), await newGate()];
    expect(await call(first, await grantedBy(personKey))).toBe('ran');
    expect(await call(second, await grantedBy(personKey))).toBe('ran');
    expect(readsOf(person)).toBe(2);
    after(60);
    await replacePersonKey(newPersonKey);
    expect(await call(second, await grantedBy(personKey))).toBe('ran'); // Neither has read the change yet.
    expect(await call(first, await grantedBy(newPersonKey))).toBe('ran');
    expect(readsOf(person)).toBe(3);
    expect(await call(second, await grantedBy(personKey))).toBe('invalid_proof');
    expect(await call(second, await grantedBy(newPersonKey))).toBe('ran');
    expect(readsOf(person)).toBe(4);
  });
});

describe('a resolver the host gives the gate', () => {
  const ISSUER = 'did:web:issuer.example';
  /** A gate that trusts the issuer, reading its DID through a resolver that keeps the document of `old`. */
  const gateWith = async (anew?: (did: string) => Promise<DIDDocument | null>) => {
    const old = await personAt(ISSUER);
    const resolve = vi.fn(async (did: string) => (did === ISSUER ? old.document([]) : null));
    const gate = await delegationGate({
      server, trustedRootIssuers: [ISSUER],
      resolution: { didResolver: { resolve, ...(anew === undefined ? {} : { resolveAnew: anew }) }, fetchProvider } as Resolution,
    });
    return { gate, resolve };
  };
  const signedBy = (signer: Person) => signedCredential(signer.key, { record: delegationRecord(ISSUER) });

  it('is asked for the document anew, and it alone, when a proof fails', async () => {
    const changed = await personAt(ISSUER);
    const anew = vi.fn(async () => changed.document([]));
    const { gate, resolve } = await gateWith(anew);
    expect(await gate.coded(await signedBy(changed))).toBe('ran');
    expect([resolve.mock.calls, anew.mock.calls]).toEqual([[[ISSUER]], [[ISSUER]]]);
    expect(asked).toEqual([]);
  });

  it('is asked nothing more when it cannot read one anew, and the proof is refused as before', async () => {
    const { gate, resolve } = await gateWith();
    expect(await gate.coded(await signedBy(await personAt(ISSUER)))).toBe('invalid_proof');
    expect(resolve).toHaveBeenCalledTimes(1);
    expect(asked).toEqual([]);
  });
});
