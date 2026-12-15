/**
 * The status list of a root a listed wallet's entry note admitted (`delegation.trustedRootWallets`).
 * The note states the root's own status entry, so the list at the URL that entry names is kept by the
 * note's wallet, the person's list signer: a list the wallet signed is read with no
 * `statusListIssuers` entry, and one the person or another wallet signed is refused. Where
 * `statusListIssuers` binds that list, it must name the same wallet; another signer is a
 * `configuration_error`. A root `trustedRootIssuers` pins keeps its list as before, the note unread.
 * The gate's status list resolver holds each list to its keeper as the docs tell a custom resolver to,
 * `acceptStatusList(list, statusListExpectationFor(status, context, statusListIssuers))`, and checks
 * no proof here. Each case reads the code the gate logged for the operator.
 */

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import {
  anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt, type Agent, type Grant, type Person, type Wallet,
} from './helpers/entry-notes.js';
import type { KyaOsDelegationConfig } from '../with-kya-os.config-types.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import { acceptStatusList, statusListExpectationFor } from '../../utils/statuslist-acceptance.js';
import type { StatusListIssuers } from '../../utils/statuslist-keeper.js';
import { RefusalError } from '../../utils/refusal.js';

const WALLET = 'did:web:wallet.example';
const OTHER_WALLET = 'did:web:other-wallet.example';
const PERSON = 'did:web:person.example';
const ORIGIN = 'https://lists.wallet.example';
const LIST = `${ORIGIN}/1`;

let wallet: Wallet;
let person: Person;
let agent: Agent;
/** The server every gate here is, which the grant names as its audience. */
let server: GateServer;
let grant: Grant;
let note: string;
const documents = new Map<string, DIDDocument>();
const resolver: DIDResolver = { resolve: async (did) => documents.get(did) ?? null };
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
/** The status list at {@link LIST}, as a case has it signed. */
let list: Record<string, unknown> = {};

/** A resolver that finds every entry clear, once the list at its URL is held to the entry's keeper under `statusListIssuers`. */
function heldToKeeper(statusListIssuers?: StatusListIssuers): StatusListResolver {
  return {
    checkStatus: async (status, context) => {
      if (context === undefined) throw new RefusalError('configuration_error', 'no credential named');
      const verdict = acceptStatusList(list, statusListExpectationFor(status, context, statusListIssuers));
      if (!verdict.valid) throw new RefusalError('status_signer_untrusted', verdict.reason);
      return false;
    },
  };
}

/** The list at {@link LIST}, signed by `issuer`, stating its URL as its id. */
const signedBy = (issuer: string) => ({ id: LIST, issuer, credentialSubject: { statusPurpose: 'revocation' } });

/**
 * What the gate did with the grant and its note, its list signed by `signer`, under `delegation` and
 * `statusListIssuers`, or the error building the gate threw, as a value.
 */
async function answer(signer: string, delegation: KyaOsDelegationConfig = { trustedRootWallets: [WALLET] }, statusListIssuers?: StatusListIssuers) {
  list = signedBy(signer);
  const gate = await delegationGate({
    server,
    config: { statusListResolver: heldToKeeper(statusListIssuers), fetchProvider: nothingServed, ...delegation },
    resolution: { didResolver: resolver },
  }).catch((error: Error) => `threw ${error.name}: ${error.message}`);
  if (typeof gate === 'string') return gate;
  const proof = await proofBy(agent, { audience: server.did, grant: grant.jwt });
  return gate.logged(grant.jwt, { args: { _kyaos_entry_note: note, _kyaos_proof: proof } });
}

beforeAll(async () => {
  [wallet, person, agent, server] = await Promise.all([walletAt(WALLET), personAt(PERSON), anAgent(), gateServer()]);
  grant = await grantBy(person, agent.did, entryOn(LIST), server.did);
  note = await entryNoteOf(wallet, grant);
});

beforeEach(() => {
  documents.clear();
  for (const document of [wallet.document, person.document([listSignerService(WALLET)])]) documents.set(document.id, document);
});

describe("the status list of a root a wallet's note admitted", () => {
  it('is read when the wallet signed it, with no statusListIssuers entry, and refused when the person or another wallet did', async () => {
    expect([await answer(WALLET), await answer(PERSON), await answer(OTHER_WALLET)]).toEqual(['ran', 'status_signer_untrusted', 'status_signer_untrusted']);
  });

  it('is read under a statusListIssuers binding of it, or of its origin, to the wallet, and refused as configuration_error under one to another signer', async () => {
    const outcomes = [
      await answer(WALLET, undefined, { [WALLET]: [LIST] }),
      await answer(WALLET, undefined, { [WALLET]: [ORIGIN] }),
      await answer(PERSON, undefined, { [PERSON]: [LIST] }),
      await answer(OTHER_WALLET, undefined, { [OTHER_WALLET]: [ORIGIN] }),
    ];
    expect(outcomes).toEqual(['ran', 'ran', 'configuration_error', 'configuration_error']);
  });

  it('is kept as before, by the person, for a root trustedRootIssuers pins, its note unread', async () => {
    const pinned = { trustedRootIssuers: [PERSON], trustedRootWallets: [WALLET] };
    expect([await answer(PERSON, pinned), await answer(WALLET, pinned)]).toEqual(['ran', 'status_signer_untrusted']);
  });
});
