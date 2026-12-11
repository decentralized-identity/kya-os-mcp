/**
 * The grants the gate keeps of a verified delegation, so a client need not present it on each call,
 * where a listed wallet's entry note admitted the root. Such a grant is reused only by a call that
 * carries the agent's own proof, as the first call did: its session alone is a bearer's word, and
 * whoever can name a session could otherwise act as the agent. This holds whatever
 * `delegation.holderBinding` and `delegation.requestBinding` say. A grant of a root
 * `trustedRootIssuers` names is reused as those options say, by its session alone among them.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt,
  type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import { proofStating } from '../../delegation/__tests__/helpers/request-proofs.js';
import type { DIDDocument, DIDResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import { MemoryGrantStore } from '../../providers/grant-store.js';
import { KYA_OS_ENTRY_NOTE_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../request-meta.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';

const WALLET = 'did:web:wallet.example';
const PERSON = 'did:web:person.example';
const LIST = 'https://lists.wallet.example/1';
const MODES = ['off', 'warn', 'enforce'] as const;
const WALLETS: KyaOsDelegationConfig = { trustedRootWallets: [WALLET] };

let wallet: Wallet;
let person: Person;
let agent: Agent;
let server: GateServer;
let grant: Grant;
const documents = new Map<string, DIDDocument>();
const resolver: DIDResolver = { resolve: async (did) => documents.get(did) ?? null };
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

const proofNaming = (named: string, by: Agent = agent) => proofBy(by, { audience: server.did, grant: named });
const withProof = (proof: unknown) => ({ requestMeta: { [KYA_OS_HOLDER_PROOF_META_KEY]: proof } });

/**
 * A gate under `delegation`, and a session in which the agent has presented each of `grants` with its
 * note and its proof, so the gate keeps them; `first` is what it did with each. `again` is a later
 * call in that session that presents no grant and carries `proof`, or none.
 */
async function kept(delegation: KyaOsDelegationConfig = WALLETS, grants: readonly Grant[] = [grant]) {
  const gate = await delegationGate({
    server,
    config: { statusListResolver: { checkStatus: async () => false }, fetchProvider: nothingServed, didResolver: resolver, ...delegation },
  });
  const session = await gate.session();
  const first: string[] = [];
  for (const one of grants) {
    const requestMeta = { [KYA_OS_ENTRY_NOTE_META_KEY]: await entryNoteOf(wallet, one), ...withProof(await proofNaming(one.jwt)).requestMeta };
    first.push(await gate.callWith(one.jwt, { requestMeta }, session));
  }
  return { first, again: (proof?: unknown) => gate.callWith(undefined, proof === undefined ? {} : withProof(proof), session), runs: gate.runs };
}

describe('a grant the gate kept, of a root a wallet admitted', () => {
  it('is not reused by its session alone, and is by a call that carries the agent\'s proof, whatever holderBinding says', async () => {
    const answers = [];
    for (const holderBinding of MODES) {
      const { first, again } = await kept({ ...WALLETS, holderBinding });
      answers.push([...first, await again(), await again(await proofNaming('none')), await again(await proofNaming(grant.jwt))]);
    }
    const each = ['ran', 'needs_authorization', 'ran', 'ran'];
    expect(answers).toEqual([each, each, each]);
  });

  it('is not reused by a proof of another agent\'s, one used before, one naming another grant, or one that says nothing of a grant', async () => {
    const [other, another] = await Promise.all([anAgent(), grantBy(person, agent.did, entryOn(LIST), server.did)]);
    const { first, again } = await kept();
    const used = await proofNaming('none');
    const call = { toolName: 'orders.place', args: {} };
    const answers = [
      await again(await proofNaming('none', other)),
      await again(used),
      await again(used),
      await again(await proofNaming(another.jwt)),
      await again(await proofStating(agent.key, undefined, {}, server.did, call)),
    ];
    expect({ first, answers }).toEqual({
      first: ['ran'],
      answers: ['needs_authorization', 'ran', 'needs_authorization', 'needs_authorization', 'needs_authorization'],
    });
  });

  it('is not chosen between for a proof that names none, where the gate keeps two of the agent\'s, and is reused by one that names it', async () => {
    const wider = await grantBy(person, agent.did, entryOn(LIST), server.did, (payload) => {
      payload.vc.credentialSubject.delegation.constraints.scopes = ['orders:place', 'orders:cancel'];
    });
    const answers = [];
    for (const holderBinding of MODES) {
      const { first, again } = await kept({ ...WALLETS, holderBinding }, [grant, wider]);
      answers.push([...first, await again(await proofNaming('none')), await again(await proofNaming(wider.jwt)), await again(await proofNaming(grant.jwt))]);
    }
    const each = ['ran', 'ran', 'needs_authorization', 'ran', 'ran'];
    expect(answers).toEqual([each, each, each]);
  });

  it('is reused by its session alone, as before, when trustedRootIssuers names the root, unless holderBinding is enforce', async () => {
    const answers = [];
    for (const holderBinding of MODES) {
      const { first, again } = await kept({ trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET], holderBinding });
      answers.push([...first, await again()]);
    }
    expect(answers).toEqual([['ran', 'ran'], ['ran', 'ran'], ['ran', 'needs_authorization']]);
  });

  it('is not decided by a proof with holderBinding off, when trustedRootIssuers names the root, though a wallet is listed too', async () => {
    const another = await grantBy(person, agent.did, entryOn(LIST), server.did);
    const answers = [];
    for (const holderBinding of ['off', 'warn'] as const) {
      const delegation = { trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET], holderBinding };
      // By its session, whatever grant the call's proof names.
      const { again } = await kept(delegation);
      // Kept for the agent and for no session, so only the agent's proof can resolve it.
      const grantStore = new MemoryGrantStore();
      await grantStore.bind({
        id: 'grant-kept', agentDid: agent.did, responsibleParty: PERSON, scopes: ['orders:place'],
        credentialJwt: grant.jwt, issuedAt: Date.now(), status: 'active',
      });
      const gate = await delegationGate({
        server, grantStore, config: { statusListResolver: { checkStatus: async () => false }, fetchProvider: nothingServed, didResolver: resolver, ...delegation },
      });
      answers.push([await again(await proofNaming(another.jwt)), await gate.callWith(undefined, withProof(await proofNaming(grant.jwt)))]);
    }
    expect(answers).toEqual([['ran', 'needs_authorization'], ['needs_authorization', 'ran']]);
  });
});
