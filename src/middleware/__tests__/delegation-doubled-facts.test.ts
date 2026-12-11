/**
 * The facts a grant states twice, where the two differ. A delegation names its agent as
 * `credentialSubject.id`, which the call runs as, and as `delegation.subjectDid`, which the operator's
 * list is asked about and a re-delegation is linked by; as a VC-JWT it may name it once more, as
 * `sub`, and states its id as `vc.id` and as `jti`. A grant whose two differ is refused as
 * `delegation_malformed`, whoever signed it. A VC-JWT need not state `jti` or `sub` at all, and one
 * that leaves them out is taken as before.
 *
 * A VC-JWT may name the servers it is for twice too, as `constraints.audience` and as `aud`. One whose
 * `aud` does not name this server is refused, as RFC 7519 section 4.1.3 has a reader do, whatever
 * `constraints.audience` says, and before anything is read for it.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type GrantPayload, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { delegationRecord, resignedCredential, signedCredential, signedJwt } from '../../__tests__/utils/delegation-credentials.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { createDidKeyResolver } from '../../delegation/did-key-resolver.js';
import type { DIDDocument, DIDResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import { MemoryGrantStore } from '../../providers/grant-store.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { createPresentedGrantCheck } from '../presented-grant-check.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';
const CALL = { toolName: 'orders.place', args: {} };
/** Each way this server takes the person's root: by name, or by the wallet's note. */
const ROOTS: readonly KyaOsDelegationConfig[] = [{ trustedRootIssuers: [PERSON] }, { trustedRootWallets: [WALLET] }];

let wallet: Wallet;
let person: Person;
let agent: Agent;
/** An agent that makes no call, whom a grant names beside the one that does. */
let another: Agent;
let server: GateServer;
const documents = new Map<string, DIDDocument>();
const didKeys = createDidKeyResolver();
/** Every DID asked for, in order. */
const resolved: string[] = [];
const resolver: DIDResolver = {
  resolve: async (did) => {
    resolved.push(did);
    return documents.get(did) ?? didKeys.resolve(did);
  },
};
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
const reading = { statusListResolver: { checkStatus: async () => false }, fetchProvider: nothingServed, didResolver: resolver };

beforeAll(async () => {
  [wallet, person, agent, another, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), anAgent(), gateServer()]);
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

/** What a gate that kept `grant` for the agent's session, before a later call in it that presents none, makes of that call. */
async function answerToKept(grant: Grant): Promise<string> {
  const grantStore = new MemoryGrantStore();
  const gate = await delegationGate({ server, grantStore, config: { ...reading, trustedRootIssuers: [PERSON] } });
  const sessionId = await gate.session();
  await grantStore.bind({
    id: 'grant-kept', agentDid: agent.did, responsibleParty: PERSON, scopes: ['orders:place'], sessionId,
    credentialJwt: grant.jwt, issuedAt: Date.now(), status: 'active',
  });
  return gate.callIn(sessionId);
}

/** A grant to the agent as the person signs it once `change` has changed its payload. */
const grantWith = (change: (payload: GrantPayload) => void = () => undefined): Promise<Grant> =>
  grantBy(person, agent.did, entryOn(LIST), server.did, change);

/** What the gate and the exported check each make of the agent's own call under `grant`, for each of {@link ROOTS}, with `more` options. */
async function answers(grant: Grant, more: KyaOsDelegationConfig = {}) {
  const entryNote = await entryNoteOf(wallet, grant);
  const proof = () => proofBy(agent, { ...CALL, audience: server.did, grant: grant.jwt });
  const { operatorList, ...options } = more;
  const all = [];
  for (const root of ROOTS) {
    const gate = await delegationGate({ server, config: { ...reading, ...root, ...more } });
    const requestMeta = { [KYA_OS_ENTRY_NOTE_META_KEY]: entryNote, [KYA_OS_HOLDER_PROOF_META_KEY]: await proof() };
    const check = createPresentedGrantCheck({
      cryptoProvider: new NodeCryptoProvider(), nonceCache: new MemoryNonceCacheProvider(), delegation: { ...reading, ...options },
    });
    const { trustedRootIssuers, trustedRootWallets } = root;
    const verdict = await check.check(
      { ...CALL, grant: grant.jwt, entryNote, holderProof: await proof() },
      { serverDid: server.did, ...(trustedRootIssuers ? { trustedRootIssuers } : { trustedRootWallets }), ...(operatorList ? { operatorList } : {}) },
    );
    all.push(await gate.logged(grant.jwt, { requestMeta }), verdict.valid ? 'valid' : verdict.code);
  }
  return all;
}

/** The answers to a grant every check refuses, and to one every check takes. */
const REFUSED = ['delegation_malformed', 'delegation_malformed', 'delegation_malformed', 'delegation_malformed'];
const TAKEN = ['ran', 'valid', 'ran', 'valid'];

describe('a grant that names two agents', () => {
  it('is refused, so a denied agent does not pass because its grant names another to the operator\'s list', async () => {
    const operatorList = { isDenied: async ({ agentDid }: { agentDid: string }) => agentDid === agent.did };
    const twoNames = await grantWith((payload) => {
      payload.vc.credentialSubject.delegation.subjectDid = another.did;
    });
    expect({
      denied: await answers(await grantWith(), { operatorList }),
      twoNames: await answers(twoNames, { operatorList }),
      undenied: await answers(twoNames),
    }).toEqual({
      denied: ['delegation_revoked', 'delegation_revoked', 'delegation_revoked', 'delegation_revoked'],
      twoNames: REFUSED,
      undenied: REFUSED,
    });
  });

  it('is refused where the second name is the JWT\'s sub, and taken where the JWT has none', async () => {
    const withSub = (sub: unknown) => grantWith((payload) => {
      if (sub === undefined) delete payload.sub;
      else payload.sub = sub;
    });
    expect({
      other: await answers(await withSub(another.did)),
      notText: await answers(await withSub(7)),
      same: await answers(await withSub(agent.did)),
      none: await answers(await withSub(undefined)),
    }).toEqual({ other: REFUSED, notText: REFUSED, same: TAKEN, none: TAKEN });
  });

  it('is refused as an object with a Data Integrity proof, as it is as a VC-JWT', async () => {
    const record = delegationRecord(PERSON, { subjectDid: agent.did });
    const agreed = await signedCredential(person.key, { record });
    const { credentialSubject } = agreed;
    const twoNames = await resignedCredential(
      agreed, { credentialSubject: { ...credentialSubject, delegation: { ...credentialSubject.delegation, subjectDid: another.did } } }, person.key,
    );
    const gate = await delegationGate({ server, config: { ...reading, trustedRootIssuers: [PERSON] } });
    expect([await gate.logged(agreed), await gate.logged(twoNames)]).toEqual(['ran', 'delegation_malformed']);
  });

  it('is refused as the parent of a re-delegation the agent it links to made', async () => {
    const constraints = { scopes: ['orders:place'], notAfter: Math.floor(Date.now() / 1000) + 3600, audience: server.did };
    const agreed = await signedCredential(person.key, { record: delegationRecord(PERSON, { id: 'del-parent', subjectDid: agent.did, constraints }) });
    // The link to the child holds: the parent's subjectDid is the child's issuer still.
    const twoNames = await resignedCredential(agreed, { credentialSubject: { ...agreed.credentialSubject, id: another.did } }, person.key);
    const child = await signedJwt(agent.key, {
      record: delegationRecord(agent.did, { id: 'del-child', parentId: 'del-parent', subjectDid: another.did, constraints }), kid: agent.key.kid,
    });
    const under = async (parent: typeof agreed) => {
      const gate = await delegationGate({ server, config: { ...reading, trustedRootIssuers: [PERSON], resolveDelegationChain: async () => [parent] } });
      return gate.logged(child);
    };
    expect([await under(agreed), await under(twoNames)]).toEqual(['ran', 'delegation_malformed']);
  });

  it('is not reused where the gate kept it before, when it took such a grant', async () => {
    const twoNames = await grantWith((payload) => {
      payload.vc.credentialSubject.delegation.subjectDid = another.did;
    });
    expect([await answerToKept(await grantWith()), await answerToKept(twoNames)]).toEqual(['ran', 'needs_authorization']);
  });
});

describe('a VC-JWT that states two ids', () => {
  it('is refused, and one that states either alone is taken', async () => {
    const withIds = (jti: unknown, id: unknown) => grantWith((payload) => {
      if (jti === undefined) delete payload.jti;
      else payload.jti = jti;
      if (id === undefined) delete payload.vc.id;
      else payload.vc.id = id;
    });
    const pinned = async (grant: Grant) => (await answers(grant)).slice(0, 2);
    expect({
      differ: await answers(await withIds('urn:uuid:one', 'urn:uuid:two')),
      // A note names its grant by jti, so one a wallet admits is refused for its note first, or with no jti at all.
      notText: await pinned(await withIds(7, 'urn:uuid:two')),
      same: await answers(await withIds('urn:uuid:one', 'urn:uuid:one')),
      onlyTheCredentials: await pinned(await withIds(undefined, 'urn:uuid:two')),
      onlyTheJwts: await answers(await withIds('urn:uuid:one', undefined)),
      neither: await pinned(await withIds(undefined, undefined)),
    }).toEqual({
      differ: REFUSED, notText: REFUSED.slice(0, 2), same: TAKEN, onlyTheCredentials: ['ran', 'valid'], onlyTheJwts: TAKEN, neither: ['ran', 'valid'],
    });
  });
});

describe('a VC-JWT as an issuer mints one that writes no jti', () => {
  it('is taken: one agent in all three names, and one server as aud and as constraints.audience', async () => {
    const minted = await grantWith((payload) => {
      delete payload.jti;
      payload.sub = agent.did;
      payload.aud = server.did;
    });
    expect((await answers(minted)).slice(0, 2)).toEqual(['ran', 'valid']);
  });
});

describe('a VC-JWT whose aud', () => {
  const withAud = (aud: unknown) => grantWith((payload) => {
    if (aud === undefined) delete payload.aud;
    else payload.aud = aud;
  });

  it('names no server, or not this one, is refused for every root, and nothing is read for it', async () => {
    const elsewhere = ['did:web:else.example', 'https://orders.example/mcp', ['did:web:else.example'], [], '', 7, null];
    const refused = [];
    resolved.length = 0;
    for (const aud of elsewhere) refused.push(await answers(await withAud(aud)));
    const any = await delegationGate({ server, config: { ...reading, allowAnyRootIssuer: true } });
    const unlisted = await any.logged((await withAud('did:web:else.example')).jwt);
    expect({ refused, unlisted, resolved }).toEqual({
      refused: elsewhere.map(() => Array(4).fill('chain_invalid')), unlisted: 'chain_invalid', resolved: [],
    });
  });

  it('names this server, alone or in a list, or is left out, is taken', async () => {
    const taken = [];
    for (const aud of [server.did, [server.did], ['did:web:else.example', server.did], undefined]) taken.push(await answers(await withAud(aud)));
    expect(taken).toEqual([TAKEN, TAKEN, TAKEN, TAKEN]);
  });

  it('names another server is refused as a re-delegation, whose constraints.audience names this one', async () => {
    const constraints = { scopes: ['orders:place'], notAfter: Math.floor(Date.now() / 1000) + 3600, audience: server.did };
    const parent = await signedCredential(person.key, { record: delegationRecord(PERSON, { id: 'del-parent', subjectDid: agent.did, constraints }) });
    const gate = await delegationGate({ server, config: { ...reading, trustedRootIssuers: [PERSON], resolveDelegationChain: async () => [parent] } });
    const childFor = (aud: string) => signedJwt(agent.key, {
      record: delegationRecord(agent.did, { id: 'del-child', parentId: 'del-parent', subjectDid: another.did, constraints }),
      kid: agent.key.kid,
      edit: (json) => JSON.stringify({ ...(JSON.parse(json) as object), aud }),
    });
    expect([await gate.logged(await childFor(server.did)), await gate.logged(await childFor('did:web:else.example'))]).toEqual(['ran', 'chain_invalid']);
  });

  it('names another server is not reused where the gate kept it before', async () => {
    expect([await answerToKept(await withAud(server.did)), await answerToKept(await withAud('did:web:else.example'))]).toEqual(['ran', 'needs_authorization']);
  });
});
