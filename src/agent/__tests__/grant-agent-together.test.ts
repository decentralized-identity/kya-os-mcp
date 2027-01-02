/**
 * An agent at a server that asks for scopes together: a person who meets their wallet for the first time is asked once
 * for all of them, and after that only for what one call needs.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import type { GrantAgent, GrantAgentOutcome, GrantApproval } from '../index.js';
import { aWorld, callOf, SHOP, type ToolResult, type World } from './helpers/world.js';

let world: World;
beforeEach(async () => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
  world = await aWorld({ askTogether: ['notes:read', 'notes:write'] });
});
afterEach(() => vi.restoreAllMocks());

const SAVE = callOf('save_note');
const READ = callOf('read_note');
const BOTH = ['notes:read', 'notes:write'];
const NOT_ALLOWED = { state: 'not-allowed', server: SHOP, scopes: ['notes:write'] };

function approvalOf(outcome: GrantAgentOutcome<ToolResult>): GrantApproval {
  if (outcome.state !== 'approval-needed') return expect.fail(`no approval is asked for: ${JSON.stringify(outcome)}`);
  return outcome.approval;
}
/** The person allows `scopes` of what `outcome` asks, or all of it, and the agent collects. */
async function allows(outcome: GrantAgentOutcome<ToolResult>, scopes?: string[]): Promise<void> {
  world.wallet.grantFor = () => (scopes === undefined ? {} : { scopes });
  const approval = approvalOf(outcome);
  expect(await approval.collect(world.wallet.approve(approval.id)).catch((error: unknown) => String(error))).toEqual({ state: 'held' });
}
/** What each request the wallet was handed asks. */
const asked = (): (readonly string[])[] => [...world.wallet.kept.values()].map(({ request }) => request.scopes);
/** What the agent told the shop it accepts, call by call from `since` on. */
const said = (since = 0): unknown[] => world.sent.slice(since).map(({ params }) => (params._meta as Record<string, unknown> | undefined)?.['org.kya-os/agent-accepts']);

describe('at the first meeting', () => {
  it('has the person asked once for all of them, and each tool runs under that one grant', async () => {
    const agent = world.agentWith();
    const outcome = await agent.request(SAVE);
    expect(approvalOf(outcome).scopes).toEqual(BOTH);
    await allows(outcome);
    expect([(await agent.request(SAVE)).state, (await agent.request(READ)).state]).toEqual(['answered', 'answered']);
    expect(asked()).toEqual([BOTH]);
  });

  it('asks once for two tools called before the person answers', async () => {
    const agent = world.agentWith();
    const [save, read] = [approvalOf(await agent.request(SAVE)), approvalOf(await agent.request(READ))];
    expect(read.id).toBe(save.id);
    expect(asked()).toEqual([BOTH]);
  });

  it('knows which scope the call itself needs, so its next call is made with the grant at once', async () => {
    const agent = world.agentWith();
    await allows(await agent.request(SAVE), ['notes:write']);
    const before = world.sent.length;
    expect((await agent.request(SAVE)).state).toBe('answered');
    expect(world.sent.length - before).toBe(1);
  });
});

describe('once the person left one out', () => {
  let agent: GrantAgent<ToolResult>;
  beforeEach(async () => {
    agent = world.agentWith();
    await allows(await agent.request(SAVE), ['notes:read']);
  });

  it('runs what they allowed, and a call for what they left out brings nothing back', async () => {
    expect((await agent.request(READ)).state).toBe('answered');
    expect([await agent.request(SAVE), await agent.request(SAVE)]).toEqual([NOT_ALLOWED, NOT_ALLOWED]);
    expect(asked()).toEqual([BOTH]);
  });

  it('asks again for that one scope alone, and not for all of them, where the host says so', async () => {
    expect(approvalOf(await agent.request(SAVE, { askAgain: true })).scopes).toEqual(['notes:write']);
    expect(asked()).toEqual([BOTH, ['notes:write']]);
  });

  it('does so after a restart too, with the grants it saved', async () => {
    const later = world.agentWith({ grants: agent.grants });
    expect(await later.request(SAVE)).toEqual(NOT_ALLOWED);
    expect(approvalOf(await later.request(SAVE, { askAgain: true })).scopes).toEqual(['notes:write']);
  });

  it('is a first meeting again once that grant has ended', async () => {
    const [held] = agent.grants;
    const later = world.agentWith({ grants: [{ ...held!, expires: Math.floor(Date.now() / 1000) }] });
    expect(approvalOf(await later.request(SAVE)).scopes).toEqual(BOTH);
  });
});

describe('what the agent tells the server', () => {
  it('is that it takes less, beside what it says with every call, only while it holds no grant there and is not asking again', async () => {
    const agent = world.agentWith();
    const outcome = await agent.request(SAVE);
    // Its first call is bare: it learns the server's DID, and proves itself in the second.
    expect(said()).toEqual([undefined, 'narrower-grant, attestations']);
    await allows(outcome, ['notes:read']);
    const held = world.sent.length;
    await agent.request(READ);
    await agent.request(SAVE);
    await agent.request(SAVE, { askAgain: true });
    expect(said(held).length).toBeGreaterThan(3);
    // A call that brings a grant says nothing, and one that brings none says the other word alone.
    expect(new Set(said(held))).toEqual(new Set([undefined, 'attestations']));
  });

  it('is not said beside a request that calls no tool, which has nobody asked', async () => {
    const lists: (readonly string[])[] = [];
    const send = async (request: Parameters<World['shop']>[0]): Promise<ToolResult> => {
      lists.push(Object.keys((request.params._meta as object | undefined) ?? {}));
      return { content: [] };
    };
    await world.agentWith({ serverDid: SHOP, send }).request({ method: 'tools/list', params: {} });
    expect(lists).toEqual([['org.kya-os/holder-proof']]);
  });

  it.each([['knows', { serverDid: SHOP }, ['attestations']], ['has yet to learn', {}, [undefined, 'attestations']]])('is not said where the host asks again, even with no grant, by an agent that %s the server\'s DID', async (_what, options, words) => {
    await world.agentWith(options).request(SAVE, { askAgain: true });
    expect(said()).toEqual(words);
    expect(asked()).toEqual([['notes:write']]);
  });
});

describe("what the answer says the call needs", () => {
  it.each<[string, unknown]>([
    ['a scope the request does not ask', ['notes:delete']],
    ['one it asks and one it does not', ['notes:write', 'notes:delete']],
    ['none', []],
    ['what is no list', 'notes:write'],
  ])('is not taken where the signed request does not bear it out: %s', async (_what, scopes) => {
    const send = async (request: Parameters<World['shop']>[0]): Promise<ToolResult> => {
      const result = await world.shop(request);
      if (!result.content[0]!.text.includes('"needs_authorization"')) return result;
      return { content: [{ type: 'text', text: JSON.stringify({ ...JSON.parse(result.content[0]!.text), scopes }) }] };
    };
    const agent = world.agentWith({ send });
    await allows(await agent.request(SAVE), ['notes:read']);
    expect(await agent.request(SAVE)).toEqual(NOT_ALLOWED);
  });
});
