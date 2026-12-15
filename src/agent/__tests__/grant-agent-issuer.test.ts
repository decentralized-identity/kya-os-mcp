/**
 * An agent takes grants of the person who first granted it, at one server. The issuer it reads is what a grant says: the server checks the
 * signature on every call. So a false `iss` gives a grant the server refuses, and it leaves no issuer behind: the first issuer is the one of the oldest
 * grant held, and is kept for good once the server has taken a call under a grant of it. A grant of another issuer is put to the host's
 * `onIssuerChange`, awaited at collect, and refused without one: it is then neither held nor sent.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { GrantAgentError } from '../grant-agent-error.js';
import type { AgentRequest, GrantAgent, GrantAgentOptions, GrantApproval, HeldGrant, IssuerChange } from '../grant-agent.js';
import { aWorld, callOf, IMPOSTOR, OTHER_PERSON, PERSON, WALLET, SHOP, type ToolResult, type World } from './helpers/world.js';

let world: World;
let warn: ReturnType<typeof vi.spyOn>;
beforeEach(async () => {
  warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
  world = await aWorld();
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const SAVE = callOf('save_note');
const READ = callOf('read_note');
type Agent = GrantAgent<ToolResult>;

const approvalOf = (outcome: Awaited<ReturnType<Agent['request']>>): GrantApproval => {
  if (outcome.state !== 'approval-needed') throw new Error(`no approval is asked for: ${JSON.stringify(outcome)}`);
  return outcome.approval;
};
/** Ask the person for `request`, have them approve, and collect: the outcome, or the error the collect threw. */
async function collected(agent: Agent, request: AgentRequest = SAVE) {
  const approval = approvalOf(await agent.request(request));
  return { approval, outcome: await approval.collect(world.wallet.approve(approval.id)) };
}
const faultOf = (work: Promise<unknown>) =>
  work.then(
    (value) => `no fault: ${JSON.stringify(value)}`,
    (error: unknown) => (error instanceof GrantAgentError ? error.fault : `another error: ${String(error)}`),
  );
const agentWith = (changed: Partial<GrantAgentOptions<ToolResult>> = {}): Agent => world.agentWith(changed);
/** What the shop was sent under a grant, by the person it names: nothing for a call that carried none. */
const grantsSent = (): number => world.sent.filter(({ params }) => (params._meta as Record<string, unknown> | undefined)?.['org.kya-os/delegation'] !== undefined).length;

describe('the first issuer', () => {
  it('is that of the first grant held, and a grant of the same issuer for other scopes is held too', async () => {
    const agent = agentWith();
    expect(agent.issuer).toBeUndefined();
    await collected(agent, SAVE);
    expect(agent.issuer).toBe(PERSON);
    expect((await collected(agent, READ)).outcome).toEqual({ state: 'held' });
    expect(agent.grants).toHaveLength(2);
  });

  it('is kept for good once the server has taken a call under the grant, though every grant has ended', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const agent = agentWith();
    const { approval } = await collected(agent, SAVE);
    expect(await agent.request(SAVE)).toMatchObject({ state: 'answered' });
    // The grant ends, an hour on; the agent has the person asked anew, and the new request is answered by another person.
    vi.setSystemTime(Date.now() + 2 * 3_600_000);
    world.wallet.issuer = () => world.other;
    const again = approvalOf(await agent.request(SAVE));
    expect(again.id).not.toBe(approval.id);
    expect(await faultOf(again.collect(world.wallet.approve(again.id)))).toBe('issuer_changed');
  });
});

describe('a grant of another issuer, where no hook is given', () => {
  it('is refused, and is neither held nor sent: the error names both issuers and says what to do, and the next call asks anew', async () => {
    const agent = agentWith();
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(READ));
    const error = await approval.collect(world.wallet.approve(approval.id)).then(() => undefined, (thrown: unknown) => thrown as GrantAgentError);
    expect(error).toBeInstanceOf(GrantAgentError);
    expect(error!.fault).toBe('issuer_changed');
    expect(error!.message).toContain(PERSON);
    expect(error!.message).toContain(OTHER_PERSON);
    expect(error!.message).toMatch(/issuer/);
    expect(agent.grants).toHaveLength(1);
    expect(agent.issuer).toBe(PERSON);
    const before = grantsSent();
    const next = await agent.request(READ);
    expect(next.state).toBe('approval-needed');
    expect(grantsSent()).toBe(before);
  });
});

describe('a grant of another issuer, where the host gives a hook', () => {
  it('asks it with the server, the wallet and both issuers, holds the grant on a yes, and takes the new issuer as the first from then on', async () => {
    const changes: IssuerChange[] = [];
    const agent = agentWith({ onIssuerChange: async (change) => (changes.push(change), true) });
    await collected(agent, SAVE);
    expect(changes).toEqual([{ server: SHOP, wallet: WALLET, was: undefined, now: PERSON }]);
    world.wallet.issuer = () => world.other;
    expect((await collected(agent, READ)).outcome).toEqual({ state: 'held' });
    expect(changes[1]).toEqual({ server: SHOP, wallet: WALLET, was: PERSON, now: OTHER_PERSON });
    expect(agent.issuer).toBe(OTHER_PERSON);
    // The older grant is not sent, since its issuer is no longer the first: a call it alone covers asks again.
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(await agent.request(READ)).toMatchObject({ state: 'answered' });
  });

  it('refuses on a no, and on a throw, and holds nothing', async () => {
    for (const answer of [async () => false, async () => { throw new Error('the terminal closed'); }]) {
      world = await aWorld();
      const agent = agentWith({ onIssuerChange: async (change) => (change.was === undefined ? true : answer()) });
      await collected(agent, SAVE);
      world.wallet.issuer = () => world.other;
      const approval = approvalOf(await agent.request(READ));
      expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toBe('issuer_changed');
      expect(agent.grants).toHaveLength(1);
      expect(agent.issuer).toBe(PERSON);
    }
  });

  it('is asked about the very first grant too, and a no holds nothing', async () => {
    const agent = agentWith({ onIssuerChange: async () => false });
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toBe('issuer_changed');
    expect(agent.grants).toEqual([]);
    expect(agent.issuer).toBeUndefined();
  });

  it('is not asked for a grant of the issuer already first, nor, with no hook, about the first grant, which is taken', async () => {
    const onIssuerChange = vi.fn(async () => true);
    const agent = agentWith({ onIssuerChange });
    await collected(agent, SAVE);
    await collected(agent, READ);
    expect(onIssuerChange).toHaveBeenCalledTimes(1);
    expect(await collected(agentWith(), SAVE)).toMatchObject({ outcome: { state: 'held' } });
  });

  it('is not left to a hook that never answers: the grant is not held meanwhile, other calls go on, and the question ends as a no', async () => {
    const agent = agentWith({ onIssuerChange: () => new Promise<boolean>(() => undefined), issuerAnswerMs: 150 });
    const approval = approvalOf(await agent.request(SAVE));
    const code = world.wallet.approve(approval.id);
    const pending = faultOf(approval.collect(code));
    expect(await agent.request(callOf('ping'))).toMatchObject({ state: 'answered' });
    expect(agent.grants).toEqual([]);
    expect(await pending).toBe('issuer_changed');
    expect(agent.grants).toEqual([]);
  });

  it('puts two approvals collected at once to the hook in turn, so that they do not both become the first', async () => {
    const changes: IssuerChange[] = [];
    const agent = agentWith({
      onIssuerChange: async (change) => {
        changes.push(change);
        if (changes.length === 1) await new Promise((resolve) => setTimeout(resolve, 80));
        return changes.length === 1;
      },
    });
    const first = approvalOf(await agent.request(SAVE));
    world.wallet.issuer = ({ scopes }) => (scopes.includes('notes:write') ? world.person : world.other);
    const second = approvalOf(await agent.request(READ));
    const results = await Promise.all([first, second].map((one) => faultOf(one.collect(world.wallet.approve(one.id)))));
    expect(changes.map(({ was, now }) => [was, now])).toEqual([[undefined, PERSON], [PERSON, OTHER_PERSON]]);
    expect(results[0]).toMatch(/^no fault/);
    expect(results[1]).toBe('issuer_changed');
    expect(agent.issuer).toBe(PERSON);
    expect(agent.grants).toHaveLength(1);
  });
});

describe('a grant that names a false issuer', () => {
  it('gives a grant the server refuses, and leaves no issuer behind as the first: the right person is not locked out', async () => {
    world.wallet.issuer = () => world.impostor;
    const agent = agentWith();
    await collected(agent, SAVE);
    expect(agent.issuer).toBe(IMPOSTOR);
    expect((await agent.request(SAVE)).state).toBe('refused');
    // Refused a second time, the grant is dropped and the person is asked anew: the first issuer is no one's, so the right person is taken.
    const asked = await agent.request(SAVE);
    expect(asked.state).toBe('approval-needed');
    expect(agent.grants).toEqual([]);
    expect(agent.issuer).toBeUndefined();
    world.wallet.issuer = () => world.person;
    const approval = approvalOf(asked);
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect(agent.issuer).toBe(PERSON);
  });
});

describe('what an agent is given to begin with', () => {
  const heldBy = async (issuerWorld: () => unknown, scopes: AgentRequest, drop?: boolean): Promise<HeldGrant> => {
    const maker = agentWith();
    world.wallet.issuer = issuerWorld as never;
    await collected(maker, scopes);
    const [grant] = maker.grants;
    return drop === true ? ({ ...grant!, issuer: undefined } as unknown as HeldGrant) : grant!;
  };

  it('takes its first issuer from the issuer option, and refuses a grant of another', async () => {
    const agent = agentWith({ issuer: PERSON });
    expect(agent.issuer).toBe(PERSON);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toBe('issuer_changed');
  });

  it('takes it from the oldest grant of the list it is given, by the list\'s order, from the grant when an older one has no issuer field', async () => {
    const older = await heldBy(() => world.person, SAVE, true);
    world = await aWorld();
    const newer = await heldBy(() => world.other, READ);
    const agent = agentWith({ grants: [older, newer] });
    expect(agent.issuer).toBe(PERSON);
    const reversed = agentWith({ grants: [newer, older] });
    expect(reversed.issuer).toBe(OTHER_PERSON);
  });

  it('keeps a newer grant of another issuer in grants and never sends it, and says so once without naming either grant', async () => {
    const older = await heldBy(() => world.person, SAVE);
    world = await aWorld();
    warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const newer = await heldBy(() => world.other, READ);
    warn.mockClear();
    const agent = agentWith({ grants: [older, newer] });
    expect(agent.grants).toEqual([older, newer]);
    const lines = warn.mock.calls.map((call) => String(call[0]));
    expect(lines).toHaveLength(1);
    expect(lines[0]).not.toContain(older.grant);
    expect(lines[0]).not.toContain(newer.grant);
    expect(lines[0]).not.toContain(PERSON);
    expect(lines[0]).not.toContain(OTHER_PERSON);
    // What only the newer covers is asked for again, and the older, which covers other scopes, is not sent in its place.
    const before = grantsSent();
    expect((await agent.request(READ)).state).toBe('approval-needed');
    expect(grantsSent()).toBe(before);
  });
});

describe('the options', () => {
  it.each([
    ['issuer', { issuer: 7 }],
    ['issuer', { issuer: '' }],
    ['onIssuerChange', { onIssuerChange: 'yes' }],
    ['issuerAnswerMs', { issuerAnswerMs: 0 }],
  ])('refuse %s, naming it', (name, bad) => {
    expect(() => agentWith(bad as never)).toThrow(new RegExp(name));
  });
});
