/**
 * A person who moved to another wallet, at a gate that lists both. Their DID document then names the
 * new wallet as `#list-signer`, as any person's names theirs, and the one before as
 * `#list-signer-before`, `until` the moment of the move (`../../delegation/list-signer.ts`):
 * - a grant from before the move, with the note the wallet before gave it then, runs the tool for 30
 *   days more, and its status list is still that wallet's;
 * - what the wallet before says from the move on admits nothing, and neither does a note of an
 *   earlier time for a grant made since;
 * - a document that names the wallet before in another form names none.
 * Every call here carries the proof its agent makes for it, and each status list is held to its
 * keeper. Each case reads the code the gate logged for the operator, or the reason.
 */

import { beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { delegationGate, gateServer, type GateServer } from './helpers/delegation-gate.js';
import { anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt, type Agent, type Person, type Wallet } from './helpers/entry-notes.js';
import type { DIDDocument, DIDResolver, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import type { FetchProvider } from '../../providers/base.js';
import { RefusalError } from '../../utils/refusal.js';
import { acceptStatusList, statusListExpectationFor } from '../../utils/statuslist-acceptance.js';

const BEFORE = 'did:web:wallet.example';
const AFTER = 'did:web:new-wallet.example';
const PERSON = 'did:web:person.example';
const LIST = { [BEFORE]: 'https://lists.wallet.example/1', [AFTER]: 'https://lists.new-wallet.example/1' } as const;
const MINUTE = 60;
const THIRTY_DAYS = 2_592_000;

/** This moment, in whole seconds since the epoch. */
const now = (): number => Math.floor(Date.now() / 1000);
/** `seconds` as a DID document and a credential write a moment. */
const dateTime = (seconds: number): string => new Date(seconds * 1000).toISOString().replace('.000Z', 'Z');

let wallets: Record<typeof BEFORE | typeof AFTER, Wallet>;
let person: Person;
let agent: Agent;
let server: GateServer;
const documents = new Map<string, DIDDocument>();
const didResolver: DIDResolver = { resolve: async (did) => documents.get(did) ?? null };
const nothingServed = { fetch: async () => new Response('not found', { status: 404 }) } as unknown as FetchProvider;
/** Who signed the status list at each URL. */
const signers = new Map<string, string>();
/** Finds every entry clear, once the list at its URL is held to the entry's keeper, as the docs tell a custom resolver to. */
const statusListResolver: StatusListResolver = {
  checkStatus: async (status, context) => {
    const id = status.statusListCredential;
    const verdict = acceptStatusList({ id, issuer: signers.get(id), credentialSubject: { statusPurpose: 'revocation' } }, statusListExpectationFor(status, context!));
    if (!verdict.valid) throw new RefusalError('status_signer_untrusted', verdict.reason);
    return false;
  },
};
const gateOf = () => delegationGate({ server, config: { trustedRootWallets: [BEFORE, AFTER], statusListResolver, fetchProvider: nothingServed }, resolution: { didResolver } });

beforeAll(async () => {
  const [before, after] = await Promise.all([walletAt(BEFORE), walletAt(AFTER)]);
  wallets = { [BEFORE]: before, [AFTER]: after };
  [person, agent, server] = await Promise.all([personAt(PERSON), anAgent(), gateServer()]);
});

beforeEach(() => {
  documents.clear();
  signers.clear();
  for (const did of [BEFORE, AFTER] as const) {
    documents.set(did, wallets[did].document);
    signers.set(LIST[did], did);
  }
});

/** The service that names the wallet before a move made at `until`, with `changes`. */
const before = (until: unknown, changes: Record<string, unknown> = {}) => ({ ...listSignerService(BEFORE, '#list-signer-before'), until, ...changes });
/** Has the person's document name the new wallet, beside `services`. */
const nowAt = (...services: unknown[]) => void documents.set(PERSON, person.document([listSignerService(AFTER), ...services]));
/** Has the person moved at `until`, in seconds. */
const movedAt = (until: number) => nowAt(before(dateTime(until)));

/** A grant that says of itself that it was made at `issuanceDate`, on `wallet`'s list, and the note that wallet gave it at `noted`. */
async function stating(wallet: typeof BEFORE | typeof AFTER, issuanceDate: unknown, noted: number) {
  const grant = await grantBy(person, agent.did, entryOn(LIST[wallet]), server.did, (payload) => {
    payload.vc.issuanceDate = issuanceDate;
  });
  return { jwt: grant.jwt, note: await entryNoteOf(wallets[wallet], grant, { payload: (payload) => ({ ...payload, iat: noted }) }) };
}
/** A grant the person made at `made`, on `wallet`'s list, and the note that wallet gave it at `noted` (default: then too). */
const given = (wallet: typeof BEFORE | typeof AFTER, made: number, noted = made) => stating(wallet, dateTime(made), noted);
type Given = Awaited<ReturnType<typeof given>>;
const carried = async ({ jwt, note }: Given) => ({ args: { _kyaos_entry_note: note, _kyaos_proof: await proofBy(agent, { audience: server.did, grant: jwt }) } });
/** What the gate did with a call under what was given: `ran`, or the code it logged. */
const outcomeOf = async (what: Given) => (await gateOf()).logged(what.jwt, await carried(what));
/** The reason the gate logged for refusing it, after the words every refusal of an unpinned root opens with. */
const reasonFor = async (what: Given) => (await (await gateOf()).loggedReason(what.jwt, await carried(what)))?.split(', which is not a trusted root issuer, and ')[1];

describe('a grant from before its person moved to another wallet', () => {
  it('runs the tool with the note the wallet before gave it, as a grant of the new wallet does, and the tool is told which of the two it was', async () => {
    const moved = now() - 10 * MINUTE;
    movedAt(moved);
    const gate = await gateOf();
    const [old, fresh] = [await given(BEFORE, moved - MINUTE), await given(AFTER, moved + MINUTE)];
    expect([await gate.logged(old.jwt, await carried(old)), await gate.logged(fresh.jwt, await carried(fresh))]).toEqual(['ran', 'ran']);
    expect(gate.contexts.map((context) => context?.principal?.wallet)).toEqual([BEFORE, AFTER]);
  });

  it('is refused with a note of the moment of the move or later, and taken with one of the second before', async () => {
    const moved = now() - 10 * MINUTE;
    movedAt(moved);
    const outcomes = [];
    for (const noted of [moved - 1, moved, moved + 1, now()]) outcomes.push(await outcomeOf(await given(BEFORE, moved - MINUTE, noted)));
    expect(outcomes).toEqual(['ran', 'untrusted_root', 'untrusted_root', 'untrusted_root']);
  });

  it('is no grant made at the move or since, whatever time the note of the wallet before says', async () => {
    const moved = now() - 10 * MINUTE;
    movedAt(moved);
    const outcomes = [];
    for (const made of [moved - 1, moved, moved + 1]) outcomes.push(await outcomeOf(await given(BEFORE, made, moved - MINUTE)));
    expect(outcomes).toEqual(['ran', 'untrusted_root', 'untrusted_root']);
  });

  it('is no grant that does not say when it was made, in a form that is a date', async () => {
    const moved = now() - 10 * MINUTE;
    movedAt(moved);
    const outcomes = [];
    for (const issuanceDate of [undefined, 'last week', moved - MINUTE]) outcomes.push(await outcomeOf(await stating(BEFORE, issuanceDate, moved - MINUTE)));
    expect(outcomes).toEqual(['untrusted_root', 'untrusted_root', 'untrusted_root']);
  });

  it('goes on for 30 days after the move, and no longer', async () => {
    const outcomes = [];
    for (const moved of [now() - THIRTY_DAYS + MINUTE, now() - THIRTY_DAYS]) {
      movedAt(moved);
      outcomes.push(await outcomeOf(await given(BEFORE, moved - MINUTE)));
    }
    expect(outcomes).toEqual(['ran', 'untrusted_root']);
  });

  it('is refused under a move that is still to come, but for the two minutes by which a clock may be behind', async () => {
    const outcomes = [];
    for (const moved of [now() + MINUTE, now() + 3 * MINUTE]) {
      movedAt(moved);
      outcomes.push(await outcomeOf(await given(BEFORE, now() - MINUTE)));
    }
    expect(outcomes).toEqual(['ran', 'untrusted_root']);
  });

  it('has its status list from the wallet before, and from no one else', async () => {
    const moved = now() - 10 * MINUTE;
    movedAt(moved);
    const old = await given(BEFORE, moved - MINUTE);
    const outcomes = [];
    for (const signer of [BEFORE, AFTER, PERSON]) {
      signers.set(LIST[BEFORE], signer);
      outcomes.push(await outcomeOf(old));
    }
    expect(outcomes).toEqual(['ran', 'status_signer_untrusted', 'status_signer_untrusted']);
  });

  it('is used again in its session over the move, until the 30 days have passed', async () => {
    const made = now() - 5 * MINUTE;
    documents.set(PERSON, person.document([listSignerService(BEFORE)]));
    const gate = await gateOf();
    const session = await gate.session();
    const old = await given(BEFORE, made);
    const again = async () => gate.logged(undefined, { args: { _kyaos_proof: await proofBy(agent, { audience: server.did, grant: 'none' }) } }, session);
    const outcomes = [await gate.logged(old.jwt, await carried(old), session)];
    movedAt(made + MINUTE);
    outcomes.push(await again());
    movedAt(now() - THIRTY_DAYS);
    outcomes.push(await again());
    expect(outcomes).toEqual(['ran', 'ran', 'needs_authorization']);
  });
});

describe('a document that names the wallet before a move', () => {
  it('names it under its own id, relative or whole, once, with its type, its DID and an RFC 3339 time with a zone, and names none in any other form', async () => {
    const moved = now() - 10 * MINUTE;
    const until = dateTime(moved);
    const old = await given(BEFORE, moved - MINUTE);
    const named = [[before(until)], [before(until, { id: `${PERSON}#list-signer-before` })], [before(until.replace('Z', '+00:00'))]];
    const unnamed = [
      [],
      [before(undefined)],
      [before(moved)],
      [before('yesterday')],
      [before(until.replace('Z', ''))],
      [before(until, { type: 'LinkedDomains' })],
      [before(until, { serviceEndpoint: 'did:web:third-wallet.example' })],
      [before(until, { serviceEndpoint: [BEFORE] })],
      [before(until), before(until, { id: `${PERSON}#list-signer-before` })],
    ];
    const under = async (cases: readonly (readonly unknown[])[]) => {
      const outcomes = [];
      for (const services of cases) {
        nowAt(...services);
        outcomes.push(await outcomeOf(old));
      }
      return [...new Set(outcomes)];
    };
    expect([await under(named), await under(unnamed)]).toEqual([['ran'], ['untrusted_root']]);
  });

  it('keeps the wallet it names now free of any time, one the person moved back to included', async () => {
    const moved = now() - 10 * MINUTE;
    documents.set(PERSON, person.document([listSignerService(BEFORE), { ...listSignerService(AFTER, '#list-signer-before'), until: dateTime(moved) }]));
    expect([await outcomeOf(await given(BEFORE, moved - THIRTY_DAYS)), await outcomeOf(await given(BEFORE, now())), await outcomeOf(await given(AFTER, now()))]).toEqual(['ran', 'ran', 'untrusted_root']);
  });

  it("tells the operator's log why a note of the wallet before admits nothing", async () => {
    const moved = now() - 10 * MINUTE;
    const named = `its DID document names "${BEFORE}" as its list signer before a move`;
    const reasons = [];
    nowAt();
    reasons.push(await reasonFor(await given(BEFORE, moved - MINUTE)));
    nowAt(before('yesterday'));
    reasons.push(await reasonFor(await given(BEFORE, moved - MINUTE)));
    movedAt(now() + 3 * MINUTE);
    reasons.push(await reasonFor(await given(BEFORE, moved - MINUTE)));
    movedAt(now() - THIRTY_DAYS);
    reasons.push(await reasonFor(await given(BEFORE, now() - THIRTY_DAYS - MINUTE)));
    movedAt(moved);
    reasons.push(await reasonFor(await given(BEFORE, moved - MINUTE, moved)));
    reasons.push(await reasonFor(await given(BEFORE, moved, moved - MINUTE)));
    expect(reasons).toEqual([
      `its DID document does not name "${BEFORE}" as its one list signer`,
      `${named}, and gives no time for the move`,
      `${named} that is still to come`,
      `${named} made 30 days ago or more`,
      `${named}, and the note is not from before it`,
      `${named}, and the grant is not from before it`,
    ]);
  });
});
