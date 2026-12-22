/**
 * An agent at a server with a tool for checked people only: it says that it carries what a person
 * shows, takes the showing from their wallet with the grant, brings it with each call, and has the
 * person asked again where what it holds is not enough.
 */
import { randomUUID } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkedPerson, makeShowing } from '../../checked-person/index.js';
import { checkedIdentity, checkedPersonAt, ISSUER, issuerAt, type CredentialChanges } from '../../checked-person/__tests__/helpers/showings.js';
import type { GrantRequest } from '../../delegation/grant-request.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { entryOn, listSignerService } from '../../middleware/__tests__/helpers/entry-notes.js';
import type { GrantAgent, GrantAgentOutcome, GrantApproval } from '../index.js';
import { aWorld, callOf, carries, PERSON, WALLET, WALLET_SERVICE, type ToolResult, type World } from './helpers/world.js';

const CHECK_LIST = 'https://checks.example/status/1';
/** Another issuer, whose check one tool takes and no other. */
const ABROAD = 'did:web:abroad.example';
const PURPOSE = 'We sell this medicine to checked people only.';
const CHECK = checkedPerson({ issuers: [ISSUER], minLevel: 'IAL2', purpose: PURPOSE });
const STRICTER = checkedPerson({ issuers: [ISSUER], minLevel: 'IAL3', purpose: PURPOSE });
const TOOLS = {
  order_medicine: { scopeId: 'medicine:order', attestations: CHECK },
  order_opiates: { scopeId: 'medicine:order', attestations: STRICTER },
  order_abroad: { scopeId: 'medicine:order', attestations: checkedPerson({ issuers: [ABROAD], purpose: PURPOSE }) },
  repeat_order: { scopeId: 'medicine:order' },
};
const ORDER = callOf('order_medicine');
const REPEAT = callOf('repeat_order');

let world: World;
let agent: GrantAgent<ToolResult>;
/** What the person's wallet keeps of them: the credential it shows next. */
let credential: (changes?: CredentialChanges) => string;
let presentationKey: string;
let shows: (request: GrantRequest, grant: string, changes?: CredentialChanges) => Promise<string>;

/** The wallet says that it shows `kinds`, or says nothing. */
function sayTheWalletShows(kinds?: readonly string[]): void {
  const { serviceEndpoint } = WALLET_SERVICE;
  const service = { ...WALLET_SERVICE, serviceEndpoint: { ...serviceEndpoint, ...(kinds === undefined ? {} : { attestations: kinds }) } };
  world.documents.set(WALLET, { ...world.documents.get(WALLET), service: [service] } as DIDDocument);
}

beforeEach(async () => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
  world = await aWorld({}, TOOLS);
  const { presentation, document } = await checkedPersonAt(PERSON, world.person.key);
  const { issuer, document: issuerDocument } = issuerAt();
  presentationKey = presentation.privateKey;
  world.documents.set(PERSON, { ...document, service: [listSignerService(WALLET)] } as DIDDocument);
  world.documents.set(ISSUER, issuerDocument);
  sayTheWalletShows(['KYCCredential']);
  credential = (changes) => checkedIdentity(issuer, PERSON, { ...changes, members: { id: `urn:uuid:${randomUUID()}`, credentialStatus: entryOn(CHECK_LIST) } });
  shows = (request, grant, changes) => makeShowing({
    request, grant, person: { did: PERSON, privateKey: presentation.privateKey }, credentials: { KYCCredential: credential(changes) },
  });
  world.wallet.showing = async (request, grant) => (request.attestations === undefined ? undefined : shows(request, grant));
  agent = world.agentWith();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function approvalOf(outcome: GrantAgentOutcome<ToolResult>): GrantApproval {
  if (outcome.state !== 'approval-needed') return expect.fail(`no approval is asked for: ${JSON.stringify(outcome)}`);
  return outcome.approval;
}
/** The person approves what `outcome` asks, and the agent collects; what that came to, or why it did not. */
async function approves(outcome: GrantAgentOutcome<ToolResult>): Promise<unknown> {
  const approval = approvalOf(outcome);
  return approval.collect(world.wallet.approve(approval.id)).catch((error: { fault?: string }) => error.fault);
}
const asked = (): number => world.wallet.kept.size;
/** What the agent told the shop it accepts, call by call. */
const said = (): unknown[] => world.sent.map(({ params }) => (params._meta as Record<string, unknown> | undefined)?.['org.kya-os/agent-accepts']);
/** Moves the clock on by `seconds`: only the date is faked, so that nothing waits. */
function pass(seconds: number): void {
  const at = Date.now() + seconds * 1000;
  vi.useFakeTimers({ toFake: ['Date'], now: at });
}

describe('a tool for checked people', () => {
  it('runs with what the person showed, which the agent holds and brings with each call', async () => {
    expect(await approves(await agent.request(ORDER))).toEqual({ state: 'held' });
    expect((await agent.request(ORDER)).state).toBe('answered');
    expect(carries(world.sent.at(-1)!)).toEqual(['delegation-credential', 'entry-note', 'holder-proof', 'showing']);
    expect(agent.grants[0]!.showing).toMatch(/^[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/);
    expect((await agent.request(ORDER)).state).toBe('answered');
    expect(asked()).toBe(1);
  });

  it('runs after a restart, with the grants the host saved', async () => {
    await approves(await agent.request(ORDER));
    const later = world.agentWith({ grants: JSON.parse(JSON.stringify(agent.grants)) as typeof agent.grants, serverDid: 'did:web:shop.example' });
    expect((await later.request(ORDER)).state).toBe('answered');
    expect(asked()).toBe(1);
  });

  it('has the person asked once by two calls before they answer, and once more by a tool that asks for more', async () => {
    const [one, two] = [approvalOf(await agent.request(ORDER)), approvalOf(await agent.request(ORDER))];
    expect(two.id).toBe(one.id);
    expect(approvalOf(await agent.request(callOf('order_opiates'))).id).not.toBe(one.id);
  });

  it('names the reason of a server that cannot ask, which is not the agent\'s to mend', async () => {
    sayTheWalletShows();
    const why = await agent.request(ORDER).catch(({ fault, message }: { fault: string; message: string }) => ({ fault, message }));
    expect(why).toEqual({ fault: 'request_missing', message: expect.stringMatching(/none of the wallets this server lists shows one/) });
  });
});

describe('what the agent says it accepts', () => {
  it('is that it carries what a person shows, with every call that brings no grant, and that it takes less at the first meeting alone', async () => {
    await approves(await agent.request(REPEAT));
    await agent.request(REPEAT);
    await agent.request(callOf('save_note'));
    expect(said()).toEqual([undefined, 'narrower-grant, attestations', undefined, 'attestations']);
  });
});

describe('a grant that came with nothing shown', () => {
  beforeEach(async () => { await approves(await agent.request(REPEAT)); });

  it('has the person asked at once by a tool that asks for a check, and is not brought to it again', async () => {
    const before = world.sent.length;
    expect(await approves(await agent.request(ORDER))).toEqual({ state: 'held' });
    expect(world.sent.slice(before).map(carries)).toEqual([['agent-accepts', 'holder-proof']]);
    expect((await agent.request(ORDER)).state).toBe('answered');
  });

  it('is not used in place of an older one that came with a showing', async () => {
    const holding = world.agentWith();
    await approves(await holding.request(ORDER));
    const [shown] = holding.grants;
    const both = world.agentWith({ grants: [shown!, ...agent.grants], serverDid: 'did:web:shop.example' });
    expect((await both.request(ORDER)).state).toBe('answered');
    expect((await both.request(ORDER)).state).toBe('answered');
  });
});

describe('a tool the agent knew before', () => {
  it('has the person asked at once when it begins to ask for a check, and nobody when it ends', async () => {
    // Until the shop asks for the check, its tool answers as the one of the same scope that never does.
    let asks = false;
    let plain: ToolResult | undefined;
    agent = world.agentWith({
      send: async (request) => {
        const brings = carries(request as Parameters<typeof carries>[0]).includes('delegation-credential');
        if (request.params.name === 'order_medicine' && !asks) return brings ? { content: [{ type: 'text', text: 'Ordered.' }] } : plain!;
        const answer = await world.shop(request);
        if (JSON.stringify(answer).includes('signedRequest')) plain ??= answer;
        return answer;
      },
    });
    await approves(await agent.request(REPEAT));
    expect((await agent.request(ORDER)).state).toBe('answered');
    asks = true;
    expect((await agent.request(ORDER)).state).toBe('approval-needed');
    asks = false;
    expect((await agent.request(ORDER)).state).toBe('answered');
  });
});

describe('what was shown, once the server refuses it', () => {
  const REFUSED = { state: 'refused', error: 'attestation_required', reason: expect.stringContaining('KYCCredential') };

  it('is told first, and the person is asked at the next call, while the grant goes on for the tools that ask for nothing', async () => {
    await approves(await agent.request(ORDER));
    expect((await agent.request(ORDER)).state).toBe('answered');
    world.lists[CHECK_LIST] = 'stopped';
    expect(await agent.request(ORDER)).toEqual(REFUSED);
    // A call that does not need the check says nothing of what was shown.
    expect((await agent.request(REPEAT)).state).toBe('answered');
    const [first] = agent.grants;
    const outcome = await agent.request(ORDER);
    expect(approvalOf(outcome).scopes).toEqual(['medicine:order']);
    expect(agent.grants).toEqual([first]);
    delete world.lists[CHECK_LIST];
    await approves(outcome);
    expect((await agent.request(ORDER)).state).toBe('answered');
    expect(asked()).toBe(2);
  });

  it('does not have the person asked in a loop where each new showing is refused', async () => {
    world.wallet.showing = (request, grant) => shows(request, grant, { level: 'IAL1' });
    await approves(await agent.request(ORDER));
    for (let call = 0; call < 5; call += 1) expect(await agent.request(ORDER)).toEqual(REFUSED);
    expect(asked()).toBe(1);
    pass(31);
    expect((await agent.request(ORDER)).state).toBe('approval-needed');
    expect(asked()).toBe(2);
  });

  it('is tried again where the server could not check it, and the person is asked after five minutes of that, whatever other tools ran', async () => {
    await approves(await agent.request(ORDER));
    await agent.request(ORDER);
    world.lists[CHECK_LIST] = 'down';
    expect(await agent.request(ORDER)).toMatchObject({ state: 'refused', error: 'attestation_required', unchecked: true });
    expect((await agent.request(REPEAT)).state).toBe('answered');
    pass(299);
    expect(await agent.request(ORDER)).toMatchObject({ state: 'refused', unchecked: true });
    pass(2);
    expect((await agent.request(ORDER)).state).toBe('approval-needed');
  });
});

describe('what was shown, once the server takes it again', () => {
  it('is a showing the server never refused', async () => {
    await approves(await agent.request(ORDER));
    for (const state of ['down', 'clear', 'stopped', 'clear'] as const) {
      world.lists[CHECK_LIST] = state;
      expect((await agent.request(ORDER)).state).toBe(state === 'clear' ? 'answered' : 'refused');
      pass(301);
    }
    world.lists[CHECK_LIST] = 'down';
    expect(await agent.request(ORDER)).toMatchObject({ state: 'refused', unchecked: true });
    world.lists[CHECK_LIST] = 'stopped';
    expect(await agent.request(ORDER)).toMatchObject({ state: 'refused' });
    expect(asked()).toBe(1);
  });
});

describe('two tools of one scope that ask for different checks', () => {
  /** What `rounds` rounds of a call to each tool came to, where the person approves whatever is asked and shows `showsFor` it. */
  async function rounds(tools: readonly string[], showsFor: (asked: NonNullable<GrantRequest['attestations']>[number]) => string): Promise<string[][]> {
    world.wallet.showing = async (request, grant) =>
      makeShowing({ request, grant, person: { did: PERSON, privateKey: presentationKey }, credentials: { KYCCredential: showsFor(request.attestations![0]!) } });
    const states: string[][] = [];
    for (let round = 0; round < 4; round += 1) {
      const came: string[] = [];
      for (const tool of tools) {
        const outcome = await agent.request(callOf(tool));
        came.push(outcome.state);
        if (outcome.state === 'approval-needed') await approves(outcome);
      }
      states.push(came);
    }
    return states;
  }

  it('has the person asked for the higher one, whatever calls the other tool takes meanwhile, and once', async () => {
    expect(await rounds(['order_medicine', 'order_opiates'], ({ minLevel }) => credential({ level: minLevel }))).toEqual([
      ['approval-needed', 'refused'], ['answered', 'approval-needed'], ['answered', 'answered'], ['answered', 'answered'],
    ]);
    expect(asked()).toBe(2);
  });

  it('uses for each the grant that came with what it takes, and has nobody asked in turns', async () => {
    const { issuer: abroad, document } = issuerAt(ABROAD);
    world.documents.set(ABROAD, document);
    expect(await rounds(['order_medicine', 'order_abroad'], ({ issuers }) => (issuers.includes(ABROAD) ? checkedIdentity(abroad, PERSON) : credential()))).toEqual([
      ['approval-needed', 'refused'], ['answered', 'approval-needed'], ['answered', 'answered'], ['answered', 'answered'],
    ]);
    expect(asked()).toBe(2);
    // Each is found at the first try by now.
    const before = world.sent.length;
    await agent.request(ORDER);
    await agent.request(callOf('order_abroad'));
    expect(world.sent.length - before).toBe(2);
  });
});

describe('an answer of the wallet to a request that asks for a check', () => {
  it.each([['nothing shown', undefined], ['what is no showing', 'a.b.c'], ['a showing too long to carry', `a..${'b'.repeat(17_000)}.c.d`]])('is not held with %s', async (_what, showing) => {
    world.wallet.showing = async () => showing;
    expect(await approves(await agent.request(ORDER))).toBe('grant_invalid');
    expect(agent.grants).toEqual([]);
  });

  it('is held without a showing nobody asked for', async () => {
    world.wallet.showing = async () => 'a..b.c.d';
    expect(await approves(await agent.request(REPEAT))).toEqual({ state: 'held' });
    expect(agent.grants[0]).not.toHaveProperty('showing');
  });
});
