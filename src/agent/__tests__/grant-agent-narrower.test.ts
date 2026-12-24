/**
 * A grant that gives less than was asked. The person may allow some of what a server asks and not the
 * rest, or for a shorter time: the agent holds such a grant, uses it for what it gives, and says plainly
 * what the person did not allow, without having them asked again on its own.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AGENT_ACCEPTS_HEADER, NARROWER_GRANT } from '../../delegation/agent-accepts.js';
import { signGrantRequest, type GrantRequestTerms } from '../../delegation/grant-request.js';
import { logger } from '../../logging/index.js';
import { GrantAgentError } from '../grant-agent-error.js';
import type { AgentRequest, GrantAgent, GrantAgentOptions, GrantAgentOutcome, GrantApproval, HeldGrant } from '../index.js';
import { aWorld, callOf, carries, NEXT_LIST, REQUESTS, SHOP, WALLET, type ToolResult, type World } from './helpers/world.js';

let world: World;
/** The signed terms and, separately, what this particular tool needs. */
let asks: GrantRequestTerms & { scopes: string[]; needs?: string[]; wallets?: readonly string[]; now?: number };
beforeEach(async () => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
  world = await aWorld();
  asks = { scopes: ['notes:read', 'notes:write'] };
});
afterEach(() => vi.restoreAllMocks());

const SAVE = callOf('save_note');
const READ = callOf('read_note');
const NOT_ALLOWED = { state: 'not-allowed', server: SHOP, scopes: ['notes:write'] };

/** The shop, whose request asks what `asks` says in place of the one scope its tool needs. */
const shop = async (request: AgentRequest): Promise<ToolResult> => {
  const result = await world.shop(request);
  if (!result.content[0]!.text.includes('"needs_authorization"')) return result;
  const answer = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
  const signedRequest = await signGrantRequest({ identity: world.shopKey, wallets: [WALLET], agentDid: world.agent.did, ...asks });
  return { content: [{ type: 'text', text: JSON.stringify({ ...answer, ...(asks.needs === undefined ? {} : { scopes: asks.needs }), signedRequest }) }] };
};
const agentWith = (changed: Partial<GrantAgentOptions<ToolResult>> = {}): GrantAgent<ToolResult> => world.agentWith({ send: shop, serverDid: SHOP, ...changed });

function approvalOf(outcome: GrantAgentOutcome<ToolResult>): GrantApproval {
  if (outcome.state !== 'approval-needed') return expect.fail(`no approval is asked for: ${JSON.stringify(outcome)}`);
  return outcome.approval;
}
/** The person answers `outcome`'s request, allowing `scopes` of what it asks, and the agent collects. */
async function allows(outcome: GrantAgentOutcome<ToolResult>, scopes: string[]): Promise<void> {
  world.wallet.grantFor = () => ({ scopes });
  const approval = approvalOf(outcome);
  const collected = await approval.collect(world.wallet.approve(approval.id)).catch((error: unknown) => String(error));
  expect(collected).toEqual({ state: 'held' });
}
/** How many requests the wallet was handed. */
const asked = (): number => world.wallet.kept.size;
/** The fault `work` ends with, and why. */
const faultOf = (work: Promise<unknown>) =>
  work.then((value) => ['no fault', JSON.stringify(value)], (error: unknown) => (error instanceof GrantAgentError ? [error.fault, error.message] : ['another error', String(error)]));

describe('matching a pending approval', () => {
  const OTHER = 'did:web:second-wallet.example';

  it.each([
    ['grant lifetime', { maxGrantSeconds: 60 }],
    ['assurance', { assurance: ['passkey:webauthn'] }],
    ['return address', { returnTo: 'https://shop.example/finish' }],
    ['wallet audience', { wallets: [WALLET, OTHER] }],
  ] as const)('asks separately when the %s changes, even for the same scopes', async (_term, change) => {
    const agent = agentWith();
    const first = approvalOf(await agent.request(SAVE));
    asks = { ...asks, ...change };
    const second = approvalOf(await agent.request(READ));
    expect(second.id).not.toBe(first.id);
    expect(world.wallet.kept.get(second.id)!.request).toMatchObject('wallets' in change ? { aud: change.wallets } : change);
    world.wallet.end(first.id, 'expired');
    expect(await first.collect()).toEqual({ state: 'ended', why: 'expired' });
    expect(approvalOf(await agent.request(SAVE))).toBe(second);
    expect(asked()).toBe(2);
    expect(world.ran).toEqual([]);
  });

  it('shares equivalent terms across tools, fresh signatures and assurance orderings', async () => {
    const agent = agentWith();
    asks = { ...asks, now: Math.floor(Date.now() / 1000) - 30, assurance: ['passkey:webauthn', 'example:second'] };
    const first = approvalOf(await agent.request(SAVE));
    asks = { scopes: asks.scopes, assurance: ['example:second', 'passkey:webauthn'] };
    expect(approvalOf(await agent.request(READ))).toBe(first);
    expect(asked()).toBe(1);
  });

  it('uses the selected wallet even when the signed list stays the same', async () => {
    world.documents.set(OTHER, { ...world.documents.get(WALLET)!, id: OTHER });
    asks = { ...asks, wallets: [WALLET, OTHER] };
    const wallets = [WALLET];
    const agent = agentWith({ wallets });
    expect(approvalOf(await agent.request(SAVE)).wallet).toBe(WALLET);
    wallets[0] = OTHER;
    expect(approvalOf(await agent.request(SAVE)).wallet).toBe(OTHER);
    expect(asked()).toBe(2);
  });

  it('retries a failed hand-in without losing another pending approval', async () => {
    const agent = agentWith();
    const first = approvalOf(await agent.request(SAVE));
    world.wallet.instead.set('ask', () => new Response(null, { status: 503 }));
    const original = asks;
    asks = { ...asks, maxGrantSeconds: 60 };
    expect(await faultOf(agent.request(SAVE))).toEqual(['wallet_unavailable', expect.any(String)]);
    world.wallet.instead.clear();
    const retry = await Promise.all([agent.request(SAVE), agent.request(READ)]);
    expect(approvalOf(retry[0])).toBe(approvalOf(retry[1]));
    asks = original;
    expect(approvalOf(await agent.request(SAVE))).toBe(first);
    expect(asked()).toBe(2);
  });
});

describe('a grant of some of what was asked', () => {
  it('is held, with what the person did not allow, and used for what it gives', async () => {
    const agent = agentWith();
    await allows(await agent.request(SAVE), ['notes:read']);
    expect(agent.grants).toMatchObject([{ scopes: ['notes:read'], notAllowed: ['notes:write'] }]);
    expect(await agent.request(READ)).toMatchObject({ state: 'answered', result: { content: [{ text: 'read_note ran' }] } });
    expect(world.ran).toEqual(['read_note {"text":"hello"}']);
  });

  it('is used at once for a tool it was found to serve, though the server asks for more than the tool needs', async () => {
    const agent = agentWith();
    await allows(await agent.request(SAVE), ['notes:read']);
    await agent.request(READ);
    const before = world.sent.length;
    expect((await agent.request(READ)).state).toBe('answered');
    expect(world.sent.slice(before).map(carries)).toEqual([['delegation-credential', 'entry-note', 'holder-proof']]);
  });

  it('says nothing of what was not allowed where the person allowed it all', async () => {
    const agent = agentWith();
    await allows(await agent.request(SAVE), ['notes:write', 'notes:read']);
    expect(agent.grants).toHaveLength(1);
    expect(agent.grants[0]).not.toHaveProperty('notAllowed');
  });
});

it('ends the wait for a grant the server keeps, where a part of what the server asks runs the call', async () => {
  world = await aWorld({ holderBinding: 'enforce' });
  asks = { scopes: ['notes:read', 'notes:write'], needs: ['notes:read', 'notes:write'] };
  const before = agentWith();
  await allows(await before.request(READ), ['notes:read', 'notes:write']);
  expect((await before.request(READ)).state).toBe('answered');
  world.list.state = 'down';

  const agent = agentWith();
  const refused = { state: 'refused', error: 'needs_authorization', unchecked: true };
  expect(await agent.request(READ)).toMatchObject(refused);
  const again = await agent.request(READ, { askAgain: true });
  world.wallet.list = NEXT_LIST;
  world.wallet.grantFor = () => ({ scopes: ['notes:read'], seconds: 600 });
  const approval = approvalOf(again);
  expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
  expect((await agent.request(READ)).state).toBe('answered');

  vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 601_000 });
  try {
    expect(await agent.request(READ)).toMatchObject(refused);
  } finally {
    vi.useRealTimers();
  }
});

describe('a call that needs what the person did not allow', () => {
  let agent: GrantAgent<ToolResult>;
  beforeEach(async () => {
    agent = agentWith();
    await allows(await agent.request(SAVE), ['notes:read']);
  });

  it('is answered so, each time, and nobody is asked and nothing runs', async () => {
    expect([await agent.request(SAVE), await agent.request(SAVE)]).toEqual([NOT_ALLOWED, NOT_ALLOWED]);
    expect(asked()).toBe(1);
    expect(world.ran).toEqual([]);
  });

  it('is answered so with no grant sent, where the server asks only for what was left out', async () => {
    asks = { scopes: ['notes:write'] };
    const before = world.sent.length;
    expect(await agent.request(SAVE)).toEqual(NOT_ALLOWED);
    expect(world.sent.slice(before).map(carries).flat()).not.toContain('delegation-credential');
  });

  it('is answered so by an agent that starts with the saved grants', async () => {
    const saved = JSON.parse(JSON.stringify(agent.grants)) as HeldGrant[];
    expect(await agentWith({ grants: saved }).request(SAVE)).toEqual(NOT_ALLOWED);
    expect(asked()).toBe(1);
  });

  it('has the person asked where the host asks again, once for calls that follow, and runs once they allow it', async () => {
    const again = approvalOf(await agent.request(SAVE, { askAgain: true }));
    expect(approvalOf(await agent.request(SAVE)).id).toBe(again.id);
    expect(asked()).toBe(2);
    await allows({ state: 'approval-needed', approval: again }, ['notes:read', 'notes:write']);
    expect(await agent.request(SAVE)).toMatchObject({ state: 'answered' });
    expect(asked()).toBe(2);
  });

  it('requires another explicit retry if the terms change after a partial grant', async () => {
    const original = approvalOf(await agent.request(SAVE, { askAgain: true }));
    asks = { ...asks, assurance: ['passkey:webauthn'] };
    expect(await agent.request(SAVE)).toEqual(NOT_ALLOWED);
    expect(asked()).toBe(2);
    expect(approvalOf(await agent.request(SAVE, { askAgain: true })).id).not.toBe(original.id);
  });

  it.each(['declined', 'expired', 'ended'] as const)('is answered so again where the person was asked again and the request %s', async (how) => {
    world.wallet.end(approvalOf(await agent.request(SAVE, { askAgain: true })).id, how);
    expect([await agent.request(SAVE), await agent.request(SAVE)]).toEqual([NOT_ALLOWED, NOT_ALLOWED]);
    expect(asked()).toBe(2);
  });

  it('is answered so again where they were asked again and left it out again', async () => {
    await allows(await agent.request(SAVE, { askAgain: true }), ['notes:read']);
    expect(await agent.request(SAVE)).toEqual(NOT_ALLOWED);
    expect(asked()).toBe(2);
  });

  it('has the person asked once the grant it was left out of has ended', async () => {
    const [held] = agent.grants;
    const later = agentWith({ grants: [{ ...held!, expires: Math.floor(Date.now() / 1000) }] });
    expect((await later.request(SAVE)).state).toBe('approval-needed');
  });

  it('has the person asked where they left it out at another server, and were not asked for it at this one', async () => {
    const { notAllowed, ...held } = agent.grants[0]!;
    const elsewhere = { ...held, notAllowed: notAllowed!, server: 'did:web:other.example' };
    expect((await agentWith({ grants: [held, elsewhere] }).request(SAVE)).state).toBe('approval-needed');
  });

  it('goes by the newest answer: a scope left out once and allowed since is not held against a call that needs both', async () => {
    asks = { scopes: ['notes:write'] };
    await allows(await agent.request(SAVE, { askAgain: true }), ['notes:write']);
    expect(agent.grants.map(({ scopes }) => scopes)).toEqual([['notes:read'], ['notes:write']]);
    // The tool now needs both at once, which no one grant gives and the person has allowed, each on its own.
    asks = { scopes: ['notes:read', 'notes:write'], needs: ['notes:read', 'notes:write'] };
    const both = agentWith({ grants: agent.grants });
    expect((await both.request(SAVE)).state).toBe('approval-needed');
  });
});

describe('what the agent tells the wallet', () => {
  it('is that it takes such a grant, in a header of the post that hands in the request, and beside no other call', async () => {
    const agent = agentWith();
    await allows(await agent.request(SAVE), ['notes:read']);
    const told = world.exchanges.filter(({ method }) => method === 'POST').map(({ url, headers }) => [url === REQUESTS, headers!.get(AGENT_ACCEPTS_HEADER)]);
    expect(told).toEqual([[true, NARROWER_GRANT], [false, null]]);
  });

  it('is nothing in the body, which a wallet may hold to the members it knows', async () => {
    await agentWith().request(SAVE);
    expect(Object.keys(world.exchanges.find(({ url }) => url === REQUESTS)!.body!).sort()).toEqual(['proof', 'request']);
  });
});

describe('what the person was not asked for', () => {
  it.each<[string, string[]]>([
    ['a scope beside one that was asked', ['notes:delete', 'notes:read']],
    ['another scope alone', ['notes:delete']],
    ['no scope', []],
  ])('is still refused: %s', async (_what, scopes) => {
    const agent = agentWith();
    world.wallet.grantFor = () => ({ scopes });
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toEqual(['grant_invalid', expect.any(String)]);
    expect(agent.grants).toEqual([]);
  });
});

describe('how long a grant lasts', () => {
  const HOUR = 3600;
  beforeEach(() => { asks = { scopes: ['notes:write'], maxGrantSeconds: HOUR }; });
  const lasting = async (seconds: number): Promise<unknown> => {
    const agent = agentWith();
    world.wallet.grantFor = () => ({ seconds });
    const approval = approvalOf(await agent.request(SAVE));
    return faultOf(approval.collect(world.wallet.approve(approval.id)));
  };

  it.each([['as long as was asked', HOUR], ['less', 900]])('may be %s', async (_what, seconds) => {
    expect(await lasting(seconds)).toEqual(['no fault', '{"state":"held"}']);
  });

  it('may not be longer than was asked', async () => {
    expect(await lasting(HOUR + 60)).toEqual(['grant_invalid', expect.stringContaining('lasts longer than was asked')]);
  });

  it("is measured from the grant's own time, so an agent whose clock is slow holds one that lasts as long as was asked", async () => {
    const agent = agentWith();
    world.wallet.grantFor = () => ({ seconds: HOUR });
    const approval = approvalOf(await agent.request(SAVE));
    const code = world.wallet.approve(approval.id);
    const now = Date.now;
    // The wallet answers by its own clock, and the agent then reads the grant by one that is 20 seconds slow, as it may be.
    world.wallet.answer = (body) => {
      vi.spyOn(Date, 'now').mockImplementation(() => now() - 20_000);
      return body;
    };
    expect(await faultOf(approval.collect(code))).toEqual(['no fault', '{"state":"held"}']);
  });

  it('is said: a grant with no end is refused', async () => {
    const agent = agentWith();
    world.wallet.grantFor = () => ({ endless: true });
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toEqual(['grant_invalid', expect.stringContaining('lasts longer than was asked')]);
  });
});
