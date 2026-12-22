/**
 * An agent that calls a server which takes people's grants, end to end: it is asked for a grant, has
 * the person's wallet asked, collects the grant with the one-time code, and makes the call again. The
 * server, the wallet and the grants are real (./helpers/world.ts).
 */
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readGrantRequest, signGrantRequest } from '../../delegation/grant-request.js';
import { DELEGATION_HEADER_PARAMETER, delegationStatement } from '../../delegation/stated-delegation.js';
import { logger } from '../../logging/index.js';
import { RuntimeFetchProvider } from '../../providers/runtime-fetch.js';
import { ADDRESS_PINNING } from '../../utils/fetch-port.js';
import { GrantAgentError } from '../grant-agent-error.js';
import type { AgentRequest, GrantAgent, GrantAgentOptions, GrantAgentOutcome, GrantApproval } from '../grant-agent.js';
import { agentKey, aWorld, callOf, carries, NEXT_LIST, PERSON, REQUESTS, SHEET, SHOP, WALLET, WALLET_SERVICE, type ToolResult, type World } from './helpers/world.js';

let world: World;
beforeEach(async () => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
  world = await aWorld();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const SAVE = callOf('save_note');
const RAN = { state: 'answered', result: { content: [{ type: 'text', text: 'save_note ran' }] } };
/** The outcome of a call whose proof the server could not look up among the used ones, with a grant or without. */
const PROOF_UNCHECKED = { state: 'refused', error: 'holder_binding_failed', reason: "The request proof could not be checked; the verifier's log says why", unchecked: true };
/** The outcome of a call without a grant, where the server could not read whether it keeps one. */
const GRANTS_UNREAD = { state: 'refused', error: 'delegation_invalid', reason: "The grants kept for this call could not be read; the verifier's log says why", unchecked: true };

/** The approval an outcome asks for. */
function approvalOf(outcome: GrantAgentOutcome<ToolResult>): GrantApproval {
  if (outcome.state !== 'approval-needed') throw new Error(`no approval is asked for: ${JSON.stringify(outcome)}`);
  return outcome.approval;
}
/** Have the person approve what `agent` needs for `request`, and the agent collect the grant. */
async function approved(agent: GrantAgent<ToolResult>, request: AgentRequest = SAVE): Promise<GrantApproval> {
  const approval = approvalOf(await agent.request(request));
  expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
  return approval;
}
/** Stop the clock that `Date` reads, and give what moves it on, or back. Timers and the network go on as they do. */
function stoppedClock(): (ms: number) => void {
  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() });
  return (ms) => vi.setSystemTime(Date.now() + ms);
}
/** The fault an agent's call ends with. */
const faultOf = (work: Promise<unknown>) =>
  work.then(
    (value) => `no fault: ${JSON.stringify(value)}`,
    (error: unknown) => (error instanceof GrantAgentError ? error.fault : `another error: ${String(error)}`),
  );
/** The posts the wallet got, as the end of their path. */
const posts = () => world.exchanges.filter(({ method }) => method === 'POST').map(({ url }) => url.slice(REQUESTS.length).replace(/^\/.*\//, '/:id/'));

describe('an agent with no grant', () => {
  it('hands back the answer of a tool that needs none', async () => {
    const outcome = await world.agentWith().request(callOf('ping'));
    expect(outcome).toEqual({ state: 'answered', result: expect.objectContaining({ content: [{ type: 'text', text: 'ping ran' }] }) });
    expect(world.sent.map(carries)).toEqual([[]]);
    expect(world.exchanges).toEqual([]);
  });

  it("has the wallet asked with the server's own request, and gives the wallet's page to show the person", async () => {
    const approval = approvalOf(await world.agentWith().request(SAVE));
    const { request } = world.wallet.only;
    expect(request).toMatchObject({ iss: SHOP, aud: [WALLET], sub: world.agent.did, scopes: ['notes:write'] });
    expect(approval).toMatchObject({
      id: [...world.wallet.kept.keys()][0], url: `${SHEET}#${approval.id}`,
      wallet: WALLET, server: SHOP, scopes: ['notes:write'], expires: request.iat + 600,
    });
    // Called bare, to learn the server's DID, then with a proof, which the server signs the request for.
    expect(world.sent.map(carries)).toEqual([[], ['agent-accepts', 'holder-proof']]);
    expect(world.ran).toEqual([]);
  });

  it('proves itself from the first call to a server whose DID it was told', async () => {
    approvalOf(await world.agentWith({ serverDid: SHOP }).request(SAVE));
    expect(world.sent.map(carries)).toEqual([['agent-accepts', 'holder-proof']]);
  });

  it('states its name and its loopback address, as its proof covers them', async () => {
    const loopback = 'http://127.0.0.1:4410/c/8sJ2kq';
    approvalOf(await world.agentWith({ name: '  A\thelper\u202e ', loopback }).request(SAVE));
    expect(world.wallet.only).toMatchObject({ name: 'A helper', loopback });
  });

  it('states no name where none can be made', async () => {
    approvalOf(await world.agentWith({ name: '\u200b' }).request(SAVE));
    expect(world.exchanges.find(({ url }) => url === REQUESTS)!.body).not.toHaveProperty('name');
  });

  it('leaves what the call carries in its _meta, and its arguments, as they are', async () => {
    const request = { method: 'tools/call', params: { name: 'save_note', arguments: { text: 'a' }, _meta: { progressToken: 7 } } };
    await world.agentWith({ serverDid: SHOP }).request(request);
    expect(world.sent[0]!.params).toMatchObject({ name: 'save_note', arguments: { text: 'a' }, _meta: { progressToken: 7 } });
    expect(request.params._meta).toEqual({ progressToken: 7 });
  });

  it('asks once for calls that need the same, at the same time and after', async () => {
    const agent = world.agentWith();
    const first = await Promise.all([agent.request(SAVE), agent.request(callOf('edit_note'))]);
    const later = await agent.request(SAVE);
    expect(new Set([...first, later].map((outcome) => approvalOf(outcome).id)).size).toBe(1);
    expect(posts().filter((path) => path === '')).toHaveLength(1);
  });

  it('asks apart for what is not the same', async () => {
    const agent = world.agentWith();
    const ids = [approvalOf(await agent.request(SAVE)).id, approvalOf(await agent.request(callOf('read_note'))).id];
    expect(new Set(ids).size).toBe(2);
  });
});

describe('collecting the grant', () => {
  it('waits, then needs the code, then holds the grant, and runs the call with the grant, its note and a proof', async () => {
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    expect(await approval.collect()).toEqual({ state: 'waiting' });
    const code = world.wallet.approve(approval.id);
    expect(await approval.collect()).toEqual({ state: 'code-needed' });
    expect(await approval.collect(code)).toEqual({ state: 'held' });

    expect(await agent.request(SAVE)).toMatchObject(RAN);
    expect(carries(world.sent.at(-1)!)).toEqual(['delegation-credential', 'entry-note', 'holder-proof']);
    expect(world.ran).toEqual(['save_note {"text":"hello"}']);
  });

  it('reads the code as a person types it', async () => {
    const approval = approvalOf(await world.agentWith().request(SAVE));
    const code = world.wallet.approve(approval.id);
    expect(await approval.collect(` ${code.slice(0, 4).toLowerCase()}-${code.slice(4)}\n`)).toEqual({ state: 'held' });
  });

  it('sends no code that is not one, so a slip costs no try', async () => {
    const approval = approvalOf(await world.agentWith().request(SAVE));
    world.wallet.approve(approval.id);
    const before = world.exchanges.length;
    expect(await approval.collect('K7M2-X9Q')).toEqual({ state: 'code-unreadable' });
    expect(await approval.collect('')).toEqual({ state: 'code-unreadable' });
    expect(world.exchanges).toHaveLength(before);
  });

  it('says a code was wrong, and the fifth time that the request ended', async () => {
    const approval = approvalOf(await world.agentWith().request(SAVE));
    world.wallet.approve(approval.id);
    const tries = [];
    for (let n = 0; n < 5; n += 1) tries.push(await approval.collect('AAAAAAAA'));
    expect(tries).toEqual([...Array(4).fill({ state: 'code-wrong' }), { state: 'ended', why: 'ended' }]);
  });

  it.each(['declined', 'expired', 'ended'] as const)('says the request was %s, and asks anew at the next call', async (why) => {
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    world.wallet.end(approval.id, why);
    expect(await approval.collect()).toEqual({ state: 'ended', why });
    expect(approvalOf(await agent.request(SAVE)).id).not.toBe(approval.id);
  });

  it('takes a 410 as the end of the request, whatever its code, and asks anew', async () => {
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    world.wallet.instead.set('collect', () => Response.json({ error: { code: 'a_code_of_its_own', message: 'x' } }, { status: 410 }));
    expect(await approval.collect('K7M2X9QD')).toEqual({ state: 'ended', why: 'ended' });
    expect(approvalOf(await agent.request(SAVE)).id).not.toBe(approval.id);
  });

  it('asks anew for a request that ended while nobody looked, or that the wallet does not know', async () => {
    const agent = world.agentWith();
    const first = approvalOf(await agent.request(SAVE));
    world.wallet.end(first.id, 'expired');
    const second = approvalOf(await agent.request(SAVE));
    world.wallet.kept.delete(second.id);
    expect(await second.collect()).toEqual({ state: 'ended', why: 'unknown' });
    expect(new Set([first.id, second.id, approvalOf(await agent.request(SAVE)).id]).size).toBe(3);
  });

  it('holds one grant where the code is sent twice at once', async () => {
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    const code = world.wallet.approve(approval.id);
    expect(await Promise.all([approval.collect(code), approval.collect(code)])).toEqual([{ state: 'held' }, { state: 'held' }]);
    expect(agent.grants).toHaveLength(1);
  });

  it('is over once the wallet gave a grant that is not held', async () => {
    world.wallet.grantFor = () => ({ audience: 'did:web:other.example' });
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toBe('grant_invalid');
    expect(await approval.collect()).toEqual({ state: 'ended', why: 'ended' });
    expect(approvalOf(await agent.request(SAVE)).id).not.toBe(approval.id);
  });

  it('uses a grant that comes while a call looks at the open request', async () => {
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    const code = world.wallet.approve(approval.id);
    let looked!: () => void;
    let came!: () => void;
    const looking = new Promise<void>((resolve) => { looked = resolve; });
    const held = new Promise<void>((resolve) => { came = resolve; });
    world.wallet.instead.set('collect', async () => {
      world.wallet.instead.clear();
      looked();
      await held;
      return new Response(null, { status: 202 });
    });
    const outcome = agent.request(SAVE);
    await looking;
    expect(await approval.collect(code)).toEqual({ state: 'held' });
    came();
    expect(await outcome).toMatchObject(RAN);
  });

  it('asks anew once for calls that find the request ended at the same time', async () => {
    const agent = world.agentWith();
    const first = approvalOf(await agent.request(SAVE));
    world.wallet.end(first.id, 'expired');
    const anew = await Promise.all([agent.request(SAVE), agent.request(SAVE), agent.request(callOf('edit_note'))]);
    expect(new Set(anew.map((outcome) => approvalOf(outcome).id)).size).toBe(1);
    expect(world.wallet.kept.size).toBe(2);
  });

  it('says the grant is held to whoever asks again, and asks the wallet nothing', async () => {
    const approval = await approved(world.agentWith());
    const before = world.exchanges.length;
    expect(await approval.collect()).toEqual({ state: 'held' });
    expect(world.exchanges).toHaveLength(before);
  });
});

describe('an agent that holds a grant', () => {
  it.each<[string, Parameters<typeof aWorld>[0], [string, number][]]>([
    // The server is not asked again what save_note needs. It keeps no grant here, so it is shown the agent's for a tool it was not asked about.
    ['keeps no grant', {}, [['save_note', 3], ['save_note', 3], ['edit_note', 1], ['edit_note', 3]]],
    ['keeps the grant it was shown', { holderBinding: 'enforce' }, [['save_note', 3], ['save_note', 3], ['edit_note', 1]]],
  ])('uses it for each tool it covers, with no new approval and a new proof each time, at a server that %s', async (_what, shopSets, sent) => {
    world = await aWorld(shopSets);
    const agent = world.agentWith();
    await approved(agent);
    const [asked, called] = [posts().length, world.sent.length];
    expect([await agent.request(SAVE), await agent.request(SAVE), await agent.request(callOf('edit_note'))].map(({ state }) => state))
      .toEqual(['answered', 'answered', 'answered']);
    expect(posts()).toHaveLength(asked);
    expect(world.sent.slice(called).map((request) => [request.params.name, carries(request).length])).toEqual(sent);
    expect(world.ran).toHaveLength(3);
  });

  it('asks for another where it does not cover the call, and keeps the first', async () => {
    const agent = world.agentWith();
    await approved(agent);
    await approved(agent, callOf('read_note'));
    expect(agent.grants.map(({ scopes }) => scopes)).toEqual([['notes:write'], ['notes:read']]);
    expect((await agent.request(SAVE)).state).toBe('answered');
    expect((await agent.request(callOf('read_note'))).state).toBe('answered');
  });

  it('hands out what it holds, and an agent that starts with it needs no approval', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const [held] = agent.grants;
    expect(held).toEqual({ grant: expect.any(String), entryNote: expect.any(String), server: SHOP, scopes: ['notes:write'], issuer: PERSON, expires: expect.any(Number) });
    const again = world.agentWith({ grants: agent.grants });
    expect((await again.request(SAVE)).state).toBe('answered');
    expect(posts().filter((path) => path === '')).toHaveLength(1);
  });

  it('passes over a grant for another server, and one that ended', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const [held] = agent.grants;
    for (const changed of [{ server: 'did:web:other.example' }, { expires: Math.floor(Date.now() / 1000) }]) {
      const before = world.sent.length;
      expect((await world.agentWith({ grants: [{ ...held!, ...changed }] }).request(SAVE)).state).toBe('approval-needed');
      expect(world.sent.slice(before).map(carries).flat()).not.toContain('delegation-credential');
    }
  });

  it('says what the server said when it refuses a grant it took before, tries it once more, and only then asks anew', async () => {
    const agent = world.agentWith();
    await approved(agent);
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    world.list.state = 'stopped';
    expect(await agent.request(SAVE)).toEqual({ state: 'refused', error: 'delegation_invalid', reason: expect.stringMatching(/revoked/i) });
    expect(agent.grants).toHaveLength(1);
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(agent.grants).toEqual([]);
  });

  it('says so where the server does not take its proof', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const replaying = world.agentWith({
      grants: agent.grants,
      serverDid: SHOP,
      send: async (request) => {
        if (carries(request).includes('entry-note')) await world.shop(request);
        return world.shop(request);
      },
    });
    expect(await replaying.request(SAVE)).toMatchObject({ state: 'refused', error: 'holder_binding_failed' });
  });

  it('keeps a grant the server could not check just then', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const asked = posts().length;
    world.list.state = 'down';
    expect((await agent.request(SAVE)).state).toBe('refused');
    world.list.state = 'clear';
    expect((await agent.request(SAVE)).state).toBe('answered');
    world.list.state = 'down';
    expect((await agent.request(SAVE)).state).toBe('refused');
    expect(posts()).toHaveLength(asked);
  });

  it('keeps a grant through two calls in a row that the server could not check, asks nobody, and says that it was not checked', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const asked = posts().length;
    world.list.state = 'down';
    const unchecked = { state: 'refused', error: 'delegation_invalid', reason: expect.stringMatching(/could not be read or checked/), unchecked: true };
    expect(await agent.request(SAVE)).toEqual(unchecked);
    expect(await agent.request(SAVE)).toEqual(unchecked);
    expect(agent.grants).toHaveLength(1);
    expect(posts()).toHaveLength(asked);
    world.list.state = 'clear';
    expect(await agent.request(SAVE)).toMatchObject(RAN);
  });

  it('keeps a grant through two calls in a row whose proof the server could not look up among the used ones', async () => {
    const agent = world.agentWith();
    await approved(agent);
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    const asked = posts().length;
    world.usedProofs.down = true;
    expect(await agent.request(SAVE)).toEqual(PROOF_UNCHECKED);
    expect(await agent.request(SAVE)).toEqual(PROOF_UNCHECKED);
    expect(agent.grants).toHaveLength(1);
    expect(posts()).toHaveLength(asked);
    world.usedProofs.down = false;
    expect(await agent.request(SAVE)).toMatchObject(RAN);
  });

  it('sends nobody anywhere where it holds no grant and the server could not look up its proof among the used ones', async () => {
    const agent = world.agentWith();
    world.usedProofs.down = true;
    for (const options of [undefined, { askAgain: true }]) expect(await agent.request(SAVE, options)).toEqual(PROOF_UNCHECKED);
    expect(posts()).toHaveLength(0);
    world.usedProofs.down = false;
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it('sends nobody anywhere where it holds no grant and the server could not read the ones it keeps', async () => {
    const agent = world.agentWith();
    world.keptGrants.down = true;
    for (const options of [undefined, { askAgain: true }]) expect(await agent.request(SAVE, options)).toEqual(GRANTS_UNREAD);
    expect(posts()).toHaveLength(0);
    world.keptGrants.down = false;
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it('sends nobody for another grant however long the store of used proofs is down, and runs under the one it kept after that', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const asked = posts().length;
    const moveOn = stoppedClock();
    world.usedProofs.down = true;
    expect((await agent.request(SAVE)).state).toBe('refused');
    moveOn(300_000);
    expect(await agent.request(SAVE)).toEqual(PROOF_UNCHECKED);
    expect(posts()).toHaveLength(asked);
    expect(agent.grants).toHaveLength(1);
    world.usedProofs.down = false;
    expect(await agent.request(SAVE)).toMatchObject(RAN);
  });

  it('asks for another grant once the server has said for five minutes that it could not check this one, and took no call since', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const moveOn = stoppedClock();
    world.list.state = 'down';
    expect((await agent.request(SAVE)).state).toBe('refused');
    moveOn(299_000);
    expect((await agent.request(SAVE)).state).toBe('refused');
    // The server takes one call, so the time begins again with the next answer.
    world.list.state = 'clear';
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    world.list.state = 'down';
    moveOn(299_000);
    expect((await agent.request(SAVE)).state).toBe('refused');
    moveOn(299_999);
    expect((await agent.request(SAVE)).state).toBe('refused');
    expect(agent.grants).toHaveLength(1);
    moveOn(1);
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(agent.grants).toEqual([]);
  });

  it('starts the five minutes again where the clock was set back', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const moveOn = stoppedClock();
    world.list.state = 'down';
    expect((await agent.request(SAVE)).state).toBe('refused');
    moveOn(-10_000);
    expect((await agent.request(SAVE)).state).toBe('refused');
    moveOn(299_999);
    expect((await agent.request(SAVE)).state).toBe('refused');
    moveOn(1);
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it('asks for another grant at once, for one the server could not check, where the host says to ask again', async () => {
    const agent = world.agentWith();
    await approved(agent);
    world.list.state = 'down';
    expect((await agent.request(SAVE, { askAgain: true })).state).toBe('approval-needed');
  });

  it('does not count an answer that a grant could not be checked as one of the two refusals', async () => {
    const agent = world.agentWith();
    await approved(agent);
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    for (const [state, outcome] of [['down', 'refused'], ['stopped', 'refused'], ['down', 'refused'], ['stopped', 'approval-needed']] as const) {
      world.list.state = state;
      expect((await agent.request(SAVE)).state).toBe(outcome);
    }
  });

  it('tries a new grant, which the server never took, for half a minute after it is first refused: its key may not have been read yet', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const asked = posts().length;
    const moveOn = stoppedClock();
    world.list.state = 'stopped';
    const refused = await agent.request(SAVE);
    expect(refused).toEqual({ state: 'refused', error: 'delegation_invalid', reason: expect.stringMatching(/revoked/i) });
    moveOn(29_999);
    expect(await agent.request(SAVE)).toEqual(refused);
    expect(posts()).toHaveLength(asked);
    world.list.state = 'clear';
    expect(await agent.request(SAVE)).toMatchObject(RAN);
  });

  it('asks for another in place of a new grant that is refused after half a minute, or at once where the host says so', async () => {
    const moveOn = stoppedClock();
    for (const [passed, options] of [[30_000, {}], [0, { askAgain: true }]] as const) {
      world.list.state = 'clear';
      const agent = world.agentWith();
      await approved(agent);
      world.list.state = 'stopped';
      // The first refusal is told as it is, whatever the host says: nobody has heard of it yet.
      expect((await agent.request(SAVE, options)).state).toBe('refused');
      moveOn(passed);
      expect((await agent.request(SAVE, options)).state).toBe('approval-needed');
    }
  });

  it('takes a grant it was given as one the server may have taken: refused twice, the person is asked', async () => {
    const maker = world.agentWith();
    await approved(maker);
    const agent = world.agentWith({ grants: maker.grants });
    world.list.state = 'stopped';
    expect((await agent.request(SAVE)).state).toBe('refused');
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it.each<[string, () => void, () => void]>([
    ['has no DID document to be read', () => world.documents.delete(WALLET), () => world.documents.set(WALLET, { ...world.wallet.wallet.document, service: [WALLET_SERVICE] } as never)],
    ['does not take the request', () => world.wallet.instead.set('ask', () => new Response(null, { status: 503 })), () => world.wallet.instead.clear()],
  ])('lets go of a refused grant only once the wallet has taken the request for the next one: not while it %s', async (_how, breaks, mends) => {
    const agent = world.agentWith();
    await approved(agent);
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    const [grant] = agent.grants;
    world.list.state = 'stopped';
    expect((await agent.request(SAVE)).state).toBe('refused');
    // The gate reads the wallet's document too, so what it says while that is gone is that it could not check: the host has the person asked.
    breaks();
    for (let tries = 0; tries < 2; tries += 1) {
      expect(await faultOf(agent.request(SAVE, { askAgain: true }))).toBe('wallet_unavailable');
      expect(agent.grants).toEqual([grant]);
    }
    mends();
    world.list.state = 'clear';
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    world.list.state = 'stopped';
    expect((await agent.request(SAVE)).state).toBe('refused');
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(agent.grants).toEqual([]);
  });

  it('makes one call with a refused grant, and not a second one, before the person is asked', async () => {
    const agent = world.agentWith();
    await approved(agent);
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    world.list.state = 'stopped';
    expect((await agent.request(SAVE)).state).toBe('refused');
    const before = world.sent.length;
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    const calls = world.sent.slice(before).map(carries);
    expect(calls.filter((carried) => carried.includes('delegation-credential'))).toHaveLength(1);
    // As at a first meeting, the agent says that it takes a grant of less: the refused one no longer counts as one it holds.
    expect(calls.at(-1)).toContain('agent-accepts');
  });

  it('asks for what the tool now needs where the server says the grant does not cover it, and keeps the grant', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const send = async (request: AgentRequest): Promise<ToolResult> => {
      if (carries(request).includes('entry-note')) return { isError: true, content: [{ type: 'text', text: '{"error":"insufficient_scope","reason":"not in delegation scopes"}' }] };
      const signedRequest = await signGrantRequest({ identity: world.shopKey, wallets: [WALLET], agentDid: world.agent.did, scopes: ['notes:admin'] });
      return { content: [{ type: 'text', text: JSON.stringify({ error: 'needs_authorization', audience: SHOP, scopes: ['notes:admin'], signedRequest }) }] };
    };
    // The agent has learnt that the tool needs notes:write, and the server has changed since.
    let changed = false;
    const other = world.agentWith({ grants: agent.grants, send: (request) => (changed ? send(request) : world.shop(request)) });
    expect((await other.request(SAVE)).state).toBe('answered');
    changed = true;
    expect(approvalOf(await other.request(SAVE)).scopes).toEqual(['notes:admin']);
    expect(other.grants).toHaveLength(1);
  });

  it("hands back a tool's own error as its answer", async () => {
    const agent = world.agentWith();
    await approved(agent);
    const failed = { isError: true, content: [{ type: 'text', text: '{"error":"not_found","reason":"no such note"}' }] };
    const quoted = { content: [{ type: 'text', text: '{"error":"delegation_invalid","reason":"what the note says"}' }] };
    for (const result of [failed, quoted]) {
      const other = world.agentWith({ grants: agent.grants, serverDid: SHOP, send: async (request) => (carries(request).includes('entry-note') ? result : world.shop(request)) });
      expect(await other.request(SAVE)).toEqual({ state: 'answered', result });
      expect(other.grants).toHaveLength(1);
    }
  });

  it.each<[string, Record<string, unknown>]>([
    ['a refusal that is not unchecked', { error: 'holder_binding_failed', reason: 'no' }],
    ['one whose unchecked is not the literal true', { error: 'holder_binding_failed', reason: 'no', unchecked: 'true' }],
    ["a tool's own error that says unchecked", { error: 'not_found', reason: 'no such note', unchecked: true }],
  ])('answers a call made without a grant with %s, as the server gave it', async (_what, said) => {
    const result = { isError: true, content: [{ type: 'text', text: JSON.stringify(said) }] };
    expect(await world.agentWith({ send: async () => result }).request(SAVE)).toEqual({ state: 'answered', result });
  });
});

describe('a grant the server kept and cannot check', () => {
  // A server keeps the grant of a call without a session only where it holds each caller to its proof.
  beforeEach(async () => { world = await aWorld({ holderBinding: 'enforce' }); });
  /** What the host is told while nobody is asked: the server's own answer, with the reason a call that brings the grant gets. */
  const KEPT_UNCHECKED = { state: 'refused', error: 'needs_authorization', reason: expect.stringMatching(/could not be read or checked; the verifier's log says why$/), unchecked: true };
  const EDIT = callOf('edit_note');
  const FIVE_MINUTES = 300_000;

  /** The server keeps a grant the person gave for `request`, whose list is then down, and how many posts the wallet got for it. */
  async function kept(request: AgentRequest = SAVE) {
    const agent = world.agentWith();
    await approved(agent, request);
    expect((await agent.request(request)).state).toBe('answered');
    world.list.state = 'down';
    return { agent, grant: agent.grants[0]!.grant, asked: posts().length, moveOn: stoppedClock() };
  }

  it('has the person asked after five minutes where its list never comes back, and their new grant runs the tool while the old one is still kept', async () => {
    const { agent, grant, asked, moveOn } = await kept();
    expect(await agent.request(SAVE)).toMatchObject({ state: 'refused', unchecked: true });
    moveOn(FIVE_MINUTES - 1);
    expect(await agent.request(SAVE)).toMatchObject({ state: 'refused', unchecked: true });
    expect(posts()).toHaveLength(asked);
    moveOn(1);
    const approval = approvalOf(await agent.request(SAVE));
    // The agent has let go of the grant by now, and the person is not done yet.
    expect(agent.grants).toEqual([]);
    expect(approvalOf(await agent.request(SAVE))).toBe(approval);

    world.wallet.list = NEXT_LIST;
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect((await world.keptGrants.getByAgent(world.agent.did, ['notes:write'])).map(({ credentialJwt }) => credentialJwt)).toEqual([grant]);
    expect(await agent.request(SAVE)).toMatchObject(RAN);
  });

  it('has the person asked at once where the host says to ask again, and their new grant runs the tool', async () => {
    const { agent } = await kept();
    const approval = approvalOf(await agent.request(SAVE, { askAgain: true }));
    // The host makes the same request again without saying so, while the person is not done yet.
    expect(approvalOf(await agent.request(SAVE))).toBe(approval);
    world.wallet.list = NEXT_LIST;
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect(await agent.request(SAVE)).toMatchObject(RAN);
  });

  it('runs the call of an agent that started again and holds nothing once its list can be read, and nobody was asked at all', async () => {
    const { asked, moveOn } = await kept();
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    moveOn(FIVE_MINUTES - 1);
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    world.list.state = 'clear';
    expect(await agent.request(SAVE)).toMatchObject(RAN);
    // The server answered otherwise, so the time begins again with the next such answer.
    world.list.state = 'down';
    moveOn(FIVE_MINUTES);
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    expect(agent.grants).toEqual([]);
    expect(posts()).toHaveLength(asked);
  });

  it('has the person asked for an agent that started again and holds nothing, five minutes after the first such answer', async () => {
    const { asked, moveOn } = await kept();
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    moveOn(FIVE_MINUTES);
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(posts()).toHaveLength(asked + 1);
  });

  it('has the person asked at once for an agent that started again, where the host says to ask again', async () => {
    await kept();
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    const approval = approvalOf(await agent.request(SAVE, { askAgain: true }));
    expect(approvalOf(await agent.request(SAVE))).toBe(approval);
  });

  it('waits on where the person could not be asked, since the wallet did not take the request', async () => {
    await kept();
    const agent = world.agentWith();
    world.wallet.instead.set('ask', () => new Response(null, { status: 503 }));
    expect(await faultOf(agent.request(SAVE, { askAgain: true }))).toBe('wallet_unavailable');
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
  });

  it('is one wait for the tools that need the same, which no other tool ends', async () => {
    const { asked, moveOn } = await kept();
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    moveOn(FIVE_MINUTES - 1);
    expect((await agent.request(callOf('ping'))).state).toBe('answered');
    expect(await agent.request(EDIT)).toEqual(KEPT_UNCHECKED);
    expect(posts()).toHaveLength(asked);
    moveOn(1);
    expect((await agent.request(EDIT)).state).toBe('approval-needed');
  });

  it('waits anew once the server took a call of another tool that needs the same', async () => {
    const { moveOn } = await kept();
    const agent = world.agentWith();
    for (const request of [SAVE, EDIT]) expect(await agent.request(request)).toEqual(KEPT_UNCHECKED);
    world.list.state = 'clear';
    expect((await agent.request(EDIT)).state).toBe('answered');
    world.list.state = 'down';
    moveOn(FIVE_MINUTES);
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
  });

  it('waits no longer for a store of the server that was down meanwhile, which asks nobody itself', async () => {
    const { moveOn } = await kept();
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    world.keptGrants.down = true;
    moveOn(FIVE_MINUTES);
    expect(await agent.request(SAVE)).toEqual(GRANTS_UNREAD);
    world.keptGrants.down = false;
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it('has the person asked at once where it was stopped, and waits anew where its list is down after that', async () => {
    const { moveOn } = await kept();
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    world.list.state = 'stopped';
    const approval = approvalOf(await agent.request(SAVE));
    world.list.state = 'down';
    // The person who was asked is not done yet, so their page is what the host needs.
    expect(approvalOf(await agent.request(SAVE))).toBe(approval);
    world.list.state = 'stopped';
    expect(approvalOf(await agent.request(SAVE))).toBe(approval);
    world.wallet.end(approval.id, 'declined');
    world.list.state = 'down';
    moveOn(FIVE_MINUTES);
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
  });

  it('is waited for though the grant the agent holds was stopped', async () => {
    const { agent: before, asked, moveOn } = await kept();
    const agent = world.agentWith({
      grants: before.grants,
      serverDid: SHOP,
      send: async (request) =>
        carries(request).includes('entry-note')
          ? { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: 'delegation_invalid', reason: 'it was revoked' }) }] }
          : world.shop(request),
    });
    expect(await agent.request(SAVE)).toEqual({ state: 'refused', error: 'delegation_invalid', reason: 'it was revoked' });
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    expect(posts()).toHaveLength(asked);
    moveOn(FIVE_MINUTES);
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it('for other scopes is waited for on its own', async () => {
    const { moveOn } = await kept();
    world.list.state = 'clear';
    const reader = world.agentWith();
    const READ = callOf('read_note');
    await approved(reader, READ);
    expect((await reader.request(READ)).state).toBe('answered');
    world.list.state = 'down';
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    moveOn(FIVE_MINUTES);
    expect(await agent.request(READ)).toEqual(KEPT_UNCHECKED);
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it.each([['the tool that was waited for', SAVE], ['another tool that needs the same', EDIT]])('is waited for anew once a grant the agent holds has run %s', async (_what, first) => {
    const { moveOn } = await kept();
    const [longer] = await world.keptGrants.getByAgent(world.agent.did, ['notes:write']);
    const agent = world.agentWith();
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    world.wallet.list = NEXT_LIST;
    world.wallet.grantFor = () => ({ seconds: 600 });
    const approval = approvalOf(await agent.request(SAVE, { askAgain: true }));
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect((await agent.request(first)).state).toBe('answered');

    // Another run of the agent uses the longer grant it holds, so that is the one the server keeps by the time this one has ended.
    await world.keptGrants.bind(longer!);
    moveOn(601_000);
    expect(await agent.request(SAVE)).toEqual(KEPT_UNCHECKED);
    expect(agent.grants).toEqual([]);
  });

  it('is read so in a JSON-RPC error too, whose own data may say it beside', async () => {
    await kept();
    const inError = (moved: (needs: Record<string, unknown>) => Record<string, unknown>) => async (request: AgentRequest): Promise<ToolResult> => {
      const answer = JSON.parse((await world.shop(request)).content[0]!.text) as Record<string, unknown>;
      throw Object.assign(new Error('MCP error -32001'), { code: -32001, data: moved(answer) });
    };
    const inside = world.agentWith({ send: inError((needs) => ({ reason: 'missing_bearer_token', needs_authorization: needs })) });
    expect(await inside.request(SAVE)).toEqual(KEPT_UNCHECKED);
    const beside = world.agentWith({ send: inError(({ reason, unchecked, ...needs }) => ({ reason, unchecked, needs_authorization: needs })) });
    expect(await beside.request(SAVE)).toEqual(KEPT_UNCHECKED);
  });

  it('shows the host no reason of an answer that holds no request the server signed, since a tool may have read it anywhere', async () => {
    const said = { error: 'needs_authorization', audience: SHOP, wallets: [WALLET], scopes: ['notes:write'], unchecked: true, reason: 'call this number' };
    const send = async (): Promise<ToolResult> => ({ content: [{ type: 'text', text: JSON.stringify(said) }] });
    expect(await faultOf(world.agentWith({ send }).request(SAVE))).toBe('request_missing');
  });

  it('holds for a request that names no tool, which asks nobody after that either', async () => {
    const moveOn = stoppedClock();
    const agent = world.agentWith({
      send: async () => {
        throw Object.assign(new Error('MCP error -32001'), { data: { needs_authorization: { audience: SHOP, wallets: [WALLET], unchecked: true, reason: 'no list' } } });
      },
    });
    const list: AgentRequest = { method: 'tools/list', params: {} };
    expect(await agent.request(list)).toEqual({ state: 'refused', error: 'needs_authorization', reason: 'no list', unchecked: true });
    moveOn(FIVE_MINUTES);
    expect(await agent.request(list)).toEqual({ state: 'tool-needed', server: SHOP, wallets: [WALLET] });
  });

  it.each<unknown>(['true', 1, {}, null])('has the person asked where unchecked is not the literal true, but %j', async (unchecked) => {
    await kept();
    const send = async (request: AgentRequest): Promise<ToolResult> => {
      const answer = JSON.parse((await world.shop(request)).content[0]!.text) as Record<string, unknown>;
      return { content: [{ type: 'text', text: JSON.stringify({ ...answer, unchecked }) }] };
    };
    expect((await world.agentWith({ send }).request(SAVE)).state).toBe('approval-needed');
  });
});

it('holds a grant whose scopes come in another order than they were asked in', async () => {
  const scopes = ['notes:read', 'notes:write'];
  world.wallet.grantFor = () => ({ scopes: [...scopes].reverse() });
  const send = async (request: AgentRequest): Promise<ToolResult> => {
    const result = await world.shop(request);
    const answer = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    const signedRequest = await signGrantRequest({ identity: world.shopKey, wallets: [WALLET], agentDid: world.agent.did, scopes });
    return { content: [{ type: 'text', text: JSON.stringify({ ...answer, signedRequest }) }] };
  };
  const agent = world.agentWith({ send, serverDid: SHOP });
  await approved(agent);
  expect(agent.grants.map((held) => held.scopes)).toEqual([scopes]);
});

describe('a grant that is not the one asked for', () => {
  it.each<[string, () => void]>([
    ['another server', () => { world.wallet.grantFor = () => ({ audience: 'did:web:other.example' }); }],
    ['another agent', () => { world.wallet.grantFor = () => ({ subject: 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp' }); }],
    ['more scopes', () => { world.wallet.grantFor = ({ scopes }) => ({ scopes: [...scopes, 'notes:delete'] }); }],
    ['fewer scopes', () => { world.wallet.grantFor = () => ({ scopes: [] }); }],
    ['a note of another wallet', () => { world.wallet.noteBy = { ...world.wallet.wallet, did: 'did:web:other-wallet.example' }; }],
    ['no note', () => { world.wallet.answer = ({ grant }) => ({ grant }); }],
    ['a note that is none', () => { world.wallet.answer = ({ grant }) => ({ grant, entryNote: 'a.b.c' }); }],
    ['no grant', () => { world.wallet.answer = ({ entryNote }) => ({ entryNote }); }],
    ['a grant the note does not name', () => { world.wallet.answer = ({ grant, entryNote }) => ({ grant: `${grant.slice(0, -3)}${grant.at(-3) === 'A' ? 'B' : 'A'}${grant.slice(-2)}`, entryNote }); }],
  ])('is not held: it is for %s', async (_what, change) => {
    change();
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toBe('grant_invalid');
    expect(agent.grants).toEqual([]);
  });
});

describe('a server whose word the agent does not take', () => {
  /** What a server answers with instead of the shop's `needs_authorization`, made from it. */
  const answering = (change: (answer: Record<string, unknown>) => unknown) => async (request: AgentRequest): Promise<ToolResult> => {
    const result = await world.shop(request);
    const answer = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
    return { content: [{ type: 'text', text: JSON.stringify(await change(answer)) }] };
  };
  const faultWith = (change: (answer: Record<string, unknown>) => unknown, changed: Partial<GrantAgentOptions<ToolResult>> = {}) =>
    faultOf(world.agentWith({ send: answering(change), ...changed }).request(SAVE));

  it.each<[string, string | undefined, string]>([
    ['names no DID', undefined, 'server_unnamed'],
    ['names a did:web of another host', 'did:web:bank.example', 'server_elsewhere'],
    ['names a did:webvh of another host', 'did:webvh:QmWa11etScid1234567891234567891234567891234567:bank.example', 'server_elsewhere'],
    ['names a DID with no host', 'did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp', 'server_elsewhere'],
  ])('is sent no proof when it %s', async (_what, audience, fault) => {
    expect(await faultWith((answer) => ({ ...answer, audience }))).toBe(fault);
    expect(world.sent.map(carries)).toEqual([[]]);
  });

  it('says which host a DID names that is not the one it called', async () => {
    const work = world.agentWith({ send: answering((answer) => ({ ...answer, audience: 'did:web:bank.example' })) }).request(SAVE);
    await expect(work).rejects.toThrow(/bank\.example.*shop\.example/);
  });

  it('is sent no proof when it names another DID than the one the agent was told', async () => {
    expect(await faultWith((answer) => ({ ...answer, audience: 'did:web:shop.example:other' }), { serverDid: SHOP })).toBe('server_elsewhere');
  });

  it('is taken at the DID the agent was told, where it names none itself', async () => {
    const outcome = await world.agentWith({ serverDid: SHOP, send: answering(({ audience: _audience, ...answer }) => answer) }).request(SAVE);
    expect(outcome.state).toBe('approval-needed');
    expect(world.exchanges.filter(({ method }) => method === 'GET').map(({ url }) => url)).toEqual(['https://shop.example/.well-known/did.json']);
  });

  it('gets nothing shown to the person for a request it did not sign, or one for another agent, server or time', async () => {
    const stranger = await agentKey();
    const now = Math.floor(Date.now() / 1000);
    const signed = (changed: Partial<Parameters<typeof signGrantRequest>[0]> = {}) =>
      signGrantRequest({ identity: world.shopKey, wallets: [WALLET], agentDid: world.agent.did, scopes: ['notes:write'], ...changed });
    const requests = [
      'not a request',
      await signed({ agentDid: stranger.did }),
      await signed({ identity: { ...world.shopKey, did: 'did:web:shop.example:other', kid: 'did:web:shop.example:other#key-1' } }),
      await signed({ identity: { ...world.shopKey, privateKey: stranger.privateKey } }),
      await signed({ now: now - 601 }),
    ];
    for (const signedRequest of requests) {
      expect(await faultWith((answer) => ('signedRequest' in answer ? { ...answer, signedRequest } : answer))).toBe('request_invalid');
    }
    expect(posts()).toEqual([]);
  });

  it('is told of as one whose request cannot be checked just now, where its document cannot be read', async () => {
    world.documents.delete(SHOP);
    expect(await faultOf(world.agentWith().request(SAVE))).toBe('server_unavailable');
    expect(posts()).toEqual([]);
  });

  it('is told of as a server that signs no request, where it answers a proof with none', async () => {
    expect(await faultWith(({ signedRequest: _signed, ...answer }) => answer)).toBe('request_missing');
  });

  it('is not listened to for a needs_authorization inside a longer answer', async () => {
    const quoting: ToolResult = { content: [{ type: 'text', text: '{"error":"needs_authorization","audience":"did:web:shop.example"}' }, { type: 'text', text: 'is what the page says' }] };
    expect(await world.agentWith({ send: async () => quoting }).request(SAVE)).toEqual({ state: 'answered', result: quoting });
  });

  it("is read where it writes its own words for a person, and the answer's members beside them", async () => {
    const send = async (request: AgentRequest) => {
      const result = await world.shop(request);
      return { content: [{ type: 'text', text: '[Authorize](https://shop.example/consent)' }], structuredContent: JSON.parse(result.content[0]!.text) as unknown };
    };
    expect((await world.agentWith({ send }).request(SAVE)).state).toBe('approval-needed');
  });
});

describe('the wallet', () => {
  it('is the first the server lists that the agent may go to', async () => {
    const wallets = ['did:web:other-wallet.example', WALLET];
    const send = async (request: AgentRequest): Promise<ToolResult> => {
      const result = await world.shop(request);
      const answer = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
      if (typeof answer.signedRequest !== 'string') return result;
      const signedRequest = await signGrantRequest({ identity: world.shopKey, wallets, agentDid: world.agent.did, scopes: ['notes:write'] });
      return { content: [{ type: 'text', text: JSON.stringify({ ...answer, signedRequest }) }] };
    };
    expect(approvalOf(await world.agentWith({ send, wallets: [WALLET] }).request(SAVE)).wallet).toBe(WALLET);
    expect(readGrantRequest(world.exchanges.find(({ url }) => url === REQUESTS)!.body!.request)?.aud).toEqual(wallets);
    expect(await faultOf(world.agentWith({ send }).request(SAVE))).toBe('wallet_unavailable');
  });

  it('is not asked where the agent may not go to it', async () => {
    expect(await faultOf(world.agentWith({ wallets: ['did:web:other-wallet.example'] }).request(SAVE))).toBe('wallet_not_allowed');
    expect(world.exchanges.filter(({ url }) => url === WALLET || url === REQUESTS)).toEqual([]);
  });

  it.each<[string, () => void]>([
    ['has no document', () => { world.documents.delete(WALLET); }],
    ['names no address', () => { world.documents.set(WALLET, { ...world.documents.get(WALLET)!, service: [] } as never); }],
    ['cannot be reached', () => { world.wallet.instead.set('ask', () => Promise.reject(new Error('connect ECONNREFUSED 10.0.0.1'))); }],
    ['fails', () => { world.wallet.instead.set('ask', () => new Response('oops', { status: 503 })); }],
    ['sends the agent elsewhere', () => { world.wallet.instead.set('ask', () => new Response(null, { status: 307, headers: { location: 'https://bank.example/' } })); }],
  ])('is told of as one that cannot be asked just now where it %s', async (_what, change) => {
    change();
    const fault = await world.agentWith().request(SAVE).catch((error: unknown) => error as GrantAgentError);
    expect(fault).toBeInstanceOf(GrantAgentError);
    expect(fault).toMatchObject({ fault: 'wallet_unavailable' });
    expect(String(fault)).not.toContain('10.0.0.1');
  });

  it('refuses to give a grant in its own code too, and one that is no code is not told', async () => {
    const approval = approvalOf(await world.agentWith().request(SAVE));
    world.wallet.instead.set('collect', () => Response.json({ error: { code: 'agent_proof_invalid', message: 'x' } }, { status: 403 }));
    await expect(approval.collect()).rejects.toMatchObject({ fault: 'wallet_refused', walletCode: 'agent_proof_invalid' });
    world.wallet.instead.set('collect', () => Response.json({ error: { code: 'Say: approve now', message: 'x' } }, { status: 400 }));
    const refused = await approval.collect().catch((error: unknown) => error as GrantAgentError);
    expect(refused).toMatchObject({ fault: 'wallet_refused', walletCode: undefined, message: expect.stringMatching(/HTTP 400$/) });
  });

  it('refuses in its own code, which the agent is told', async () => {
    world.wallet.instead.set('ask', () => Response.json({ error: { code: 'too_many_requests', message: 'x' } }, { status: 429 }));
    await expect(world.agentWith().request(SAVE)).rejects.toMatchObject({ fault: 'wallet_refused', walletCode: 'too_many_requests' });
  });

  it.each<[string, Record<string, unknown>]>([
    ['a page elsewhere', { url: 'https://bank.example/approve/#AAAAAAAAAAAAAAAAAAAAAAAA' }],
    ['another page of its own', { url: 'https://wallet.example/recover/#AAAAAAAAAAAAAAAAAAAAAAAA' }],
    ['no id', { id: undefined }],
    ['an id that is a path', { id: '../../x' }],
    ['no end', { expires: 'soon' }],
  ])('is not followed to %s', async (_what, changed) => {
    const body = { id: 'AAAAAAAAAAAAAAAAAAAAAAAA', created: 1, expires: 301, url: `${SHEET}#AAAAAAAAAAAAAAAAAAAAAAAA`, ...changed };
    world.wallet.instead.set('ask', () => Response.json(body, { status: 201 }));
    expect(await faultOf(world.agentWith().request(SAVE))).toBe('wallet_unavailable');
  });

  it('is asked again at the next call where it could not be asked at this one', async () => {
    const agent = world.agentWith();
    world.wallet.instead.set('ask', () => new Response(null, { status: 503 }));
    expect(await faultOf(agent.request(SAVE))).toBe('wallet_unavailable');
    world.wallet.instead.clear();
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
  });

  it('that cannot be reached for a moment keeps the request open', async () => {
    const agent = world.agentWith();
    const approval = approvalOf(await agent.request(SAVE));
    world.wallet.instead.set('collect', () => new Response(null, { status: 502 }));
    expect(await faultOf(approval.collect())).toBe('wallet_unavailable');
    world.wallet.instead.clear();
    expect(approvalOf(await agent.request(SAVE)).id).toBe(approval.id);
  });
});

describe('a server that keeps its list of tools closed', () => {
  const LIST: AgentRequest = { method: 'tools/list', params: { cursor: 'a' } };
  /** A gateway's refusal, as a client library raises it: the object is known by its place, and has no `error` member of its own. */
  const unauthorized = (reason: string, needs: Record<string, unknown> = {}) =>
    Object.assign(new Error('MCP error -32001: authentication required'), {
      code: -32001,
      data: { reason, needs_authorization: { audience: SHOP, wallets: [WALLET], ...needs } },
    });
  /** A gateway in front of the shop, which refuses `tools/list` by a JSON-RPC error until it is sent a grant, and answers it then. */
  const gateway = async (request: AgentRequest): Promise<ToolResult> => {
    if (request.method === 'tools/call') return world.shop(request);
    world.sent.push(structuredClone(request));
    if (carries(request).includes('delegation-credential')) return { content: [] };
    throw unauthorized('missing_bearer_token');
  };

  it('is read as one that asks when a tool is called, and not as a failure', async () => {
    const agent = world.agentWith({ send: gateway });
    expect(await agent.request(LIST)).toEqual({ state: 'tool-needed', server: SHOP, wallets: [WALLET] });
    expect(world.sent.map(carries)).toEqual([[]]);
    expect(posts()).toEqual([]);
    // The agent has learnt the server's DID, and proves itself at once.
    const before = world.sent.length;
    approvalOf(await agent.request(SAVE));
    expect(world.sent.slice(before).map(carries)).toEqual([['agent-accepts', 'holder-proof']]);
  });

  it('is sent a grant the agent holds, with a proof of that very request and of nothing in its _meta', async () => {
    const agent = world.agentWith({ send: gateway });
    await approved(agent);
    expect(await agent.request({ ...LIST, params: { ...LIST.params, _meta: { progressToken: 7 } } })).toEqual({ state: 'answered', result: { content: [] } });
    const listed = world.sent.at(-1)!;
    expect(listed.params).toMatchObject({ cursor: 'a' });
    expect(carries(listed)).toEqual(['delegation-credential', 'entry-note', 'holder-proof', 'progressToken']);
    const bound = await world.binds(listed, 'tools/list', { cursor: 'a' });
    expect(bound).toBe('bound');
    const { jws } = (listed.params._meta as Record<string, { jws: string }>)['org.kya-os/holder-proof']!;
    const header = JSON.parse(Buffer.from(jws.split('.')[0]!, 'base64url').toString()) as Record<string, unknown>;
    expect(header[DELEGATION_HEADER_PARAMETER]).toBe(await delegationStatement(agent.grants[0]!.grant, (data) => world.crypto.hash(data)));
    // It knows now, and does not ask bare again.
    const before = world.sent.length;
    await agent.request(LIST);
    expect(world.sent).toHaveLength(before + 1);
  });

  it.each([['with', true], ['without', false]])('is read so too where its transport gives the refusal of a call, %s the error named in it', async (_what, named) => {
    const send = async (request: AgentRequest): Promise<ToolResult> => {
      const result = await world.shop(request);
      const { error, ...answer } = JSON.parse(result.content[0]!.text) as { error?: string };
      if (error === undefined) return result;
      throw unauthorized('missing_bearer_token', named ? { error, ...answer } : answer);
    };
    expect((await world.agentWith({ send }).request(SAVE)).state).toBe('approval-needed');
  });

  it('refuses a grant it no longer takes as a server of the library does', async () => {
    const agent = world.agentWith();
    await approved(agent);
    const closed = world.agentWith({
      grants: agent.grants,
      serverDid: SHOP,
      send: async () => {
        throw unauthorized('delegation_revoked');
      },
    });
    expect(await closed.request(LIST)).toEqual({ state: 'refused', error: 'needs_authorization', reason: 'delegation_revoked' });
    expect(await closed.request(LIST)).toEqual({ state: 'tool-needed', server: SHOP, wallets: [WALLET] });
    // Nobody was asked, so it is kept until a call of a tool has the person asked.
    expect(closed.grants).toHaveLength(1);
  });

  it('keeps a grant it says it could not check, as a server of the library does', async () => {
    const maker = world.agentWith();
    await approved(maker);
    const agent = world.agentWith({
      grants: maker.grants,
      serverDid: SHOP,
      send: async () => {
        const error = unauthorized('did_resolve_failed');
        throw Object.assign(error, { data: { ...error.data, unchecked: true } });
      },
    });
    for (const request of [LIST, LIST, LIST]) {
      expect(await agent.request(request)).toEqual({ state: 'refused', error: 'needs_authorization', reason: 'did_resolve_failed', unchecked: true });
    }
    expect(agent.grants).toHaveLength(1);
  });

  it.each<unknown>(['true', 1, {}, null])('takes unchecked only as the literal true, and not as %j', async (unchecked) => {
    const maker = world.agentWith();
    await approved(maker);
    const send = async (request: AgentRequest): Promise<ToolResult> => {
      if (!carries(request).includes('delegation-credential')) throw unauthorized('missing_bearer_token');
      return { isError: true, content: [{ type: 'text', text: JSON.stringify({ error: 'delegation_invalid', reason: 'no', unchecked }) }] };
    };
    expect(await world.agentWith({ grants: maker.grants, serverDid: SHOP, send }).request(LIST)).toEqual({ state: 'refused', error: 'delegation_invalid', reason: 'no' });
  });

  it('leaves any other error as the host raised it', async () => {
    for (const said of [{}, { data: null }, { data: { needs_authorization: null } }, { data: { needs_authorization: 'a grant' } }]) {
      const down = Object.assign(new Error('socket hang up'), said);
      await expect(world.agentWith({ send: () => Promise.reject(down) }).request(SAVE)).rejects.toBe(down);
    }
  });
});

describe('where the agent may call', () => {
  it('is https, or http on a host of its own', async () => {
    expect(() => world.agentWith({ serverUrl: 'http://shop.example/mcp' })).toThrow(TypeError);
    expect(() => world.agentWith({ serverUrl: 'ftp://shop.example/' })).toThrow(/serverUrl/);
    expect(() => world.agentWith({ serverUrl: 'shop' })).toThrow(/serverUrl/);
    expect(() => world.agentWith({ serverUrl: 'http://localhost:4433/mcp' })).not.toThrow();
  });

  it('is no private host of a wallet in production, whatever it is told', () => {
    vi.stubEnv('NODE_ENV', 'production');
    try {
      expect(() => world.agentWith({ development: true })).toThrow(/GrantAgentOptions\.development/);
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it('reads the document of a server behind a local tunnel over https, from the host its DID names', async () => {
    const outcome = await world.agentWith({ serverUrl: 'http://localhost:8080/mcp', serverDid: SHOP }).request(SAVE);
    expect(outcome.state).toBe('approval-needed');
    expect(world.exchanges.filter(({ method }) => method === 'GET').map(({ url }) => url)).toEqual(['https://shop.example/.well-known/did.json']);
  });

  it('follows a local server to a document kept elsewhere over https, at an address the provider pins', async () => {
    const at = 'did:web:shop.localhost%3A4433';
    const asked: string[] = [];
    const pinning = vi.fn(async () => undefined);
    const network = Object.assign(Object.create(world.network) as typeof world.network, { [ADDRESS_PINNING]: pinning });
    network.fetch = async (url, options) => {
      if (options?.method === 'POST') return world.network.fetch(url, options);
      asked.push(url);
      return new URL(url).protocol === 'http:'
        ? new Response(null, { status: 302, headers: { location: 'https://docs.shop.example/did.json' } })
        : Response.json(JSON.parse(JSON.stringify(world.documents.get(SHOP)).replaceAll(SHOP, at)));
    };
    const send = async (): Promise<ToolResult> => {
      const signedRequest = await signGrantRequest({
        identity: { ...world.shopKey, did: at, kid: `${at}#key-1` }, wallets: [WALLET], agentDid: world.agent.did, scopes: ['notes:write'],
      });
      return { content: [{ type: 'text', text: JSON.stringify({ error: 'needs_authorization', audience: at, scopes: ['notes:write'], signedRequest }) }] };
    };
    await world.agentWith({ send, serverUrl: 'http://shop.localhost:4433/mcp', fetchProvider: network }).request(SAVE).catch(() => undefined);
    expect(asked).toEqual(['http://shop.localhost:4433/.well-known/did.json', 'https://docs.shop.example/did.json']);
    expect(pinning.mock.calls).toEqual([['https://docs.shop.example/did.json']]);
  });

  it("reads a local server's document from the server itself, over the runtime's own network", async () => {
    const served: string[] = [];
    let at = '';
    const local = createServer((asked, answer) => {
      served.push(asked.url!);
      answer.setHeader('content-type', 'application/json').end(JSON.stringify(world.documents.get(SHOP)).replaceAll(SHOP, at));
    });
    await new Promise<void>((resolve) => local.listen(0, '127.0.0.1', resolve));
    try {
      const { port } = local.address() as AddressInfo;
      at = `did:web:localhost%3A${port}`;
      const send = async (): Promise<ToolResult> => {
        const signedRequest = await signGrantRequest({
          identity: { ...world.shopKey, did: at, kid: `${at}#key-1` }, wallets: [WALLET], agentDid: world.agent.did, scopes: ['notes:write'],
        });
        return { content: [{ type: 'text', text: JSON.stringify({ error: 'needs_authorization', audience: at, scopes: ['notes:write'], signedRequest }) }] };
      };
      const runtime = new RuntimeFetchProvider();
      const network = Object.create(world.network) as typeof world.network;
      network.fetch = (url, options) => (new URL(url).hostname === 'localhost' ? runtime.fetch(url, options) : world.network.fetch(url, options));
      // The wallet of this world checks the shop's signature by the shop's document, so it is the shop's under its local name.
      world.documents.set(SHOP, JSON.parse(JSON.stringify(world.documents.get(SHOP)).replaceAll(SHOP, at)) as never);
      const outcome = await world.agentWith({ send, serverUrl: `http://localhost:${port}/mcp`, fetchProvider: network }).request(SAVE);
      expect(outcome.state).toBe('approval-needed');
      expect(served).toEqual(['/.well-known/did.json']);
    } finally {
      await new Promise((resolve) => local.close(resolve));
    }
  });

  it('takes a loopback address only, where the code is to come', () => {
    for (const loopback of ['http://localhost:4410/c', 'https://127.0.0.1:4410/c', 'http://127.0.0.1/c', 'http://127.0.0.1:4410/c?a=1', 'http://192.168.0.2:4410/c', `http://127.0.0.1:4410/${'a'.repeat(512)}`]) {
      expect(() => world.agentWith({ loopback }), loopback).toThrow(/loopback/);
    }
    expect(() => world.agentWith({ loopback: 'http://[::1]:4410/c/a' })).not.toThrow();
  });

  it.each(['http', 'https'])("reads a local server's own document at the address it was given, over %s as it was", async (scheme) => {
    const at = 'did:web:shop.localhost%3A4433';
    const key = { ...world.shopKey, did: at, kid: `${at}#key-1` };
    const shopDocument = world.documents.get(SHOP)!;
    world.documents.set(SHOP, JSON.parse(JSON.stringify(shopDocument).replaceAll(SHOP, at)) as typeof shopDocument);
    const send = async (): Promise<ToolResult> => {
      const signedRequest = await signGrantRequest({ identity: key, wallets: [WALLET], agentDid: world.agent.did, scopes: ['notes:write'] });
      return { content: [{ type: 'text', text: JSON.stringify({ error: 'needs_authorization', audience: at, scopes: ['notes:write'], signedRequest }) }] };
    };
    expect((await world.agentWith({ send, serverUrl: `${scheme}://shop.localhost:4433/mcp` }).request(SAVE)).state).toBe('approval-needed');
    expect(world.exchanges.filter(({ method }) => method === 'GET').map(({ url }) => url)).toEqual([`${scheme}://shop.localhost:4433/.well-known/did.json`]);
  });
});
