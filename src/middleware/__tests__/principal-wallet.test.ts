/**
 * The wallet that admitted a call's root, handed to the tool (`context.principal.wallet`): the DID of the wallet whose entry note
 * admitted the grant's root, only where one did. A server that reports its calls names the root (`principal.responsibleParty`)
 * and the wallet that vouched for it, and the gate verified both, so the tool is given both rather than decoding the call's
 * `_meta` itself. A root that `trustedRootIssuers` admits was admitted by no wallet, so it hands none, even where the call also
 * carries a note. The first call under a grant and a call that reuses the grant the gate kept are each held.
 */

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type Carried, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';

let wallet: Wallet;
let person: Person;
let agent: Agent;
let server: GateServer;
let grant: Grant;
const documents = new Map<string, DIDDocument>();
const resolver: DIDResolver = { resolve: (did) => Promise.resolve(documents.get(did) ?? null) };
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
const clear: StatusListResolver = { checkStatus: async () => false };

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
});

beforeEach(() => {
  documents.clear();
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

/** `carried`, with the proof the agent makes for the one call, naming `presented`, or no grant for a call that presents none. */
const proved = async (carried: Carried, presented: unknown): Promise<Carried> => ({
  ...carried,
  requestMeta: { ...carried.requestMeta, [KYA_OS_HOLDER_PROOF_META_KEY]: await proofBy(agent, { audience: server.did, grant: typeof presented === 'string' ? presented : 'none' }) },
});
const noted = async (): Promise<Carried> => ({ requestMeta: { [KYA_OS_ENTRY_NOTE_META_KEY]: await entryNoteOf(wallet, grant) } });

const gateWith = (delegation: { trustedRootWallets?: string[]; trustedRootIssuers?: string[] }) =>
  delegationGate({ server, config: { statusListResolver: clear, fetchProvider: nothingServed, ...delegation }, resolution: { didResolver: resolver } });

describe('context.principal.wallet', () => {
  it('is the wallet whose entry note admitted the root, on the first call under a grant', async () => {
    const gate = await gateWith({ trustedRootWallets: [WALLET] });

    const outcome = await gate.logged(grant.jwt, await proved(await noted(), grant.jwt));

    expect(outcome).toBe('ran');
    expect(gate.contexts[0]?.principal).toMatchObject({ agentDid: agent.did, responsibleParty: PERSON, wallet: WALLET });
  });

  it('is the wallet again on a call that reuses the grant the gate kept, which checked the note anew', async () => {
    const gate = await gateWith({ trustedRootWallets: [WALLET] });
    const session = await gate.session();

    const first = await gate.logged(grant.jwt, await proved(await noted(), grant.jwt), session);
    const reused = await gate.logged(undefined, await proved({}, undefined), session);

    expect([first, reused]).toEqual(['ran', 'ran']);
    expect(gate.contexts.map((context) => context?.principal?.wallet)).toEqual([WALLET, WALLET]);
  });

  it('is absent for a root that trustedRootIssuers admits, on the first call and on the reuse', async () => {
    const gate = await gateWith({ trustedRootIssuers: [PERSON] });
    const session = await gate.session();

    const first = await gate.logged(grant.jwt, {}, session);
    const reused = await gate.logged(undefined, {}, session);

    expect(first).toBe('ran');
    expect(reused).toBe('ran');
    for (const context of gate.contexts) {
      expect(context?.principal).toMatchObject({ responsibleParty: PERSON });
      expect(context?.principal && 'wallet' in context.principal).toBe(false);
    }
  });

  it('is absent where the root is pinned, though the call also carries a listed wallet\'s note: the note did not admit it', async () => {
    const gate = await gateWith({ trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET] });

    const outcome = await gate.logged(grant.jwt, await proved(await noted(), grant.jwt));

    expect(outcome).toBe('ran');
    expect(gate.contexts[0]?.principal && 'wallet' in gate.contexts[0].principal).toBe(false);
  });

  it("is beside the grant's own id, which is context.authorization.delegationRef on both paths, as a report needs it", async () => {
    const gate = await gateWith({ trustedRootWallets: [WALLET] });
    const session = await gate.session();

    await gate.logged(grant.jwt, await proved(await noted(), grant.jwt), session);
    await gate.logged(undefined, await proved({}, undefined), session);

    expect(gate.contexts.map((context) => context?.authorization?.delegationRef)).toEqual([grant.payload.jti, grant.payload.jti]);
  });
});
