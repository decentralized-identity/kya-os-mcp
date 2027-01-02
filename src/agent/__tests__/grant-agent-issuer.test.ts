/**
 * An agent takes grants of the person who first granted it, at one server. The issuer it reads is what a grant says: the server checks the
 * signature on every call. So a false `iss` gives a grant the server refuses, and it leaves no issuer behind: the first issuer is the one of the oldest
 * grant held, and is kept for good once the server has taken a call under a grant of it. A grant of another issuer is put to the host's
 * `onIssuerChange`, awaited at collect, and refused without one: it is then neither held nor sent.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { entryNoteOf } from '../../middleware/__tests__/helpers/entry-notes.js';
import { GrantAgentError } from '../grant-agent-error.js';
import type { AgentRequest, GrantAgent, GrantAgentOptions, GrantApproval, HeldGrant, IssuerChange } from '../grant-agent.js';
import { aWorld, callOf, carries, IMPOSTOR, OTHER_PERSON, PERSON, WALLET, SHOP, type ToolResult, type World } from './helpers/world.js';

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
const grantsSent = (): number => world.sent.filter(({ params }) => (params._meta as Record<string, unknown> | undefined)?.['org.kya-os/delegation-credential'] !== undefined).length;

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
    // Whichever reaches the hook first is the first, and the other is asked with that one as `was`.
    expect(changes).toHaveLength(2);
    expect(changes[0]!.was).toBeUndefined();
    expect(changes[1]!.was).toBe(changes[0]!.now);
    expect([changes[0]!.now, changes[1]!.now].sort()).toEqual([OTHER_PERSON, PERSON]);
    expect(results.filter((result) => result.startsWith('no fault'))).toHaveLength(1);
    expect(results.filter((result) => result === 'issuer_changed')).toHaveLength(1);
    expect(agent.issuer).toBe(changes[0]!.now);
    expect(agent.grants).toHaveLength(1);
  });
});

describe('a grant that names a false issuer', () => {
  it('gives a grant the server refuses, and leaves no issuer behind as the first: the right person is not locked out', async () => {
    world.wallet.issuer = () => world.impostor;
    const agent = agentWith();
    await collected(agent, SAVE);
    expect(agent.issuer).toBe(IMPOSTOR);
    // The DID the grant names has no document, so the server says that it could not check the grant. The agent keeps to it for five minutes.
    expect(await agent.request(SAVE)).toMatchObject({ state: 'refused', unchecked: true });
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 300_000 });
    // Then the grant is dropped and the person is asked anew: the first issuer is no one's, so the right person is taken.
    const asked = await agent.request(SAVE);
    expect(asked.state).toBe('approval-needed');
    expect(agent.grants).toEqual([]);
    expect(agent.issuer).toBeUndefined();
    world.wallet.issuer = () => world.person;
    const approval = approvalOf(asked);
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect(agent.issuer).toBe(PERSON);
  });

  it('lets the right person in at once where the host says to ask again', async () => {
    world.wallet.issuer = () => world.impostor;
    const agent = agentWith();
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.person;
    const approval = approvalOf(await agent.request(SAVE, { askAgain: true }));
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect(agent.issuer).toBe(PERSON);
    expect(await agent.request(SAVE)).toMatchObject({ state: 'answered' });
  });

  it.each<[string, () => void]>([
    ['cannot be reached', () => undefined],
    ['has ended that request, and takes no other', () => world.wallet.instead.set('collect', () => new Response(null, { status: 410 }))],
  ])('keeps a grant the server cannot check where a request for the next one was open already, and the wallet %s', async (_how, answers) => {
    world = await aWorld({ askTogether: ['notes:read', 'notes:write'] });
    const agent = agentWith();
    // The person leaves the request for all the tools open, and allows one for reading alone.
    approvalOf(await agent.request(SAVE));
    const reading = approvalOf(await agent.request(READ, { askAgain: true }));
    await reading.collect(world.wallet.approve(reading.id));
    const [grant] = agent.grants;
    expect(grant!.scopes).toEqual(['notes:read']);
    world.list.state = 'down';
    expect(await agent.request(READ)).toMatchObject({ state: 'refused', unchecked: true });
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 300_000 });
    world.wallet.instead.set('collect', () => new Response(null, { status: 503 })).set('ask', () => new Response(null, { status: 503 }));
    answers();
    expect(await faultOf(agent.request(READ))).toBe('wallet_unavailable');
    expect(agent.grants).toEqual([grant]);
    world.wallet.instead.clear();
    world.list.state = 'clear';
    expect(await agent.request(READ)).toMatchObject({ state: 'answered' });
  });

  it('gives up the false issuer before it looks at what the wallet gave for a request that was open already', async () => {
    world = await aWorld({ askTogether: ['notes:read', 'notes:write'] });
    const agent = agentWith();
    // At the first meeting the server asks for all its tools at once. The person leaves that request open, and allows one for reading alone.
    const all = approvalOf(await agent.request(SAVE));
    world.wallet.issuer = () => world.impostor;
    const reading = approvalOf(await agent.request(READ, { askAgain: true }));
    expect(reading.scopes).not.toEqual(all.scopes);
    expect(await reading.collect(world.wallet.approve(reading.id))).toEqual({ state: 'held' });
    expect(await agent.request(READ)).toMatchObject({ state: 'refused', unchecked: true });
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 300_000 });
    // The right person has approved the open request meanwhile, and their wallet wants no code for it.
    world.wallet.issuer = () => world.person;
    world.wallet.instead.set('collect', async () => {
      const grant = await world.wallet['grant'](world.wallet.kept.get(all.id)!.request);
      return Response.json({ grant: grant.jwt, entryNote: await entryNoteOf(world.wallet.noteBy, grant) });
    });
    // A call does not wait while the grant is taken, so it is given the open request, and the grant is held by then.
    const open = approvalOf(await agent.request(READ));
    expect(open.id).toBe(all.id);
    expect(await open.collect()).toEqual({ state: 'held' });
    expect(agent.issuer).toBe(PERSON);
    expect(await agent.request(READ)).toMatchObject({ state: 'answered' });
  });
});

/** Collect a real grant from a fresh agent, as a host would before saving it. */
async function grantOf(of: 'person' | 'other', request = SAVE): Promise<HeldGrant> {
  const maker = agentWith();
  world.wallet.issuer = () => world[of];
  await collected(maker, request);
  return maker.grants[0]!;
}

describe('what an agent is given to begin with', () => {
  it('takes its first issuer from the issuer option, and refuses a grant of another', async () => {
    const agent = agentWith({ issuer: PERSON });
    expect(agent.issuer).toBe(PERSON);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(SAVE));
    expect(await faultOf(approval.collect(world.wallet.approve(approval.id)))).toBe('issuer_changed');
  });

  it('takes it from the oldest grant of the list it is given, by the list\'s order, from the grant when an older one has no issuer field', async () => {
    const older = { ...(await grantOf('person')) };
    delete older.issuer;
    world = await aWorld();
    const newer = await grantOf('other', READ);
    const agent = agentWith({ grants: [older, newer] });
    expect(agent.issuer).toBe(PERSON);
    const reversed = agentWith({ grants: [newer, older] });
    expect(reversed.issuer).toBe(OTHER_PERSON);
  });

  it('refuses to restore a grant whose saved issuer hides the issuer in the JWT', async () => {
    const other = await grantOf('other');
    const mislabeled = { ...other, issuer: PERSON };
    expect(() => agentWith({ grants: [mislabeled], issuer: PERSON })).toThrow(/issuer/);
    expect(() => agentWith({ grants: [mislabeled] })).toThrow(/issuer/);
  });

  it('rejects missing or inconsistent JWT issuer claims even with saved metadata', async () => {
    const saved = await grantOf('person');
    const [header, payload, signature] = saved.grant.split('.');
    const claims = JSON.parse(Buffer.from(payload!, 'base64url').toString());
    const withClaims = (value: unknown) => [header, Buffer.from(JSON.stringify(value)).toString('base64url'), signature].join('.');
    const missing = withClaims({ ...claims, iss: undefined });
    const changed = withClaims({ ...claims, iss: OTHER_PERSON });
    claims.vc.credentialSubject.delegation.issuerDid = OTHER_PERSON;
    for (const grant of ['unreadable', missing, changed, withClaims(claims)]) {
      expect(() => agentWith({ grants: [{ ...saved, grant }] })).toThrow(/issuer/);
    }
  });

  it('takes a snapshot of restored credentials and reads a legacy issuer from the JWT', async () => {
    const old = { ...(await grantOf('person')) };
    delete old.issuer;
    const agent = agentWith({ grants: [old] });
    old.grant = 'changed after restore';
    expect(Reflect.set(agent.grants[0]!, 'issuer', OTHER_PERSON)).toBe(false);
    expect(Reflect.set(agent.grants[0]!, 'grant', old.grant)).toBe(false);
    expect(agent.grants[0]!.issuer).toBe(PERSON);
    expect((await agent.request(SAVE)).state).toBe('answered');
  });

  it('keeps a newer grant of another issuer in grants and never sends it, and says so once without naming either grant', async () => {
    const older = await grantOf('person');
    world = await aWorld();
    warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const newer = await grantOf('other', READ);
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

describe('a grant set aside', () => {
  it('is not sent once the first grant has ended, and a call that needs it asks the person', async () => {
    const first = await grantOf('person');
    const second = await grantOf('other');
    const agent = agentWith({ grants: [{ ...first, expires: 1 }, second] });
    expect(agent.issuer).toBe(PERSON);
    const before = grantsSent();
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(grantsSent()).toBe(before);
    expect(agent.issuer).toBe(PERSON);
  });

  it('is not sent once the server has refused the first grant twice, and stays aside while the right person is asked', async () => {
    const first = await grantOf('person');
    const second = await grantOf('other');
    const agent = agentWith({ grants: [first, second] });
    world.list.state = 'stopped';
    expect((await agent.request(SAVE)).state).toBe('refused');
    const asked = await agent.request(SAVE);
    expect(asked.state).toBe('approval-needed');
    world.list.state = 'clear';
    const before = grantsSent();
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(grantsSent()).toBe(before);
    expect(agent.grants).toEqual([second]);
  });

  it('is sent where the host gives its issuer, or says yes to it', async () => {
    const first = await grantOf('person');
    const second = await grantOf('other');
    expect((await agentWith({ grants: [first, second], issuer: OTHER_PERSON }).request(SAVE)).state).toBe('answered');
    const asking = agentWith({ grants: [first, second], onIssuerChange: async () => true });
    world.wallet.issuer = () => world.other;
    await collected(asking, READ);
    expect(asking.issuer).toBe(OTHER_PERSON);
    expect((await asking.request(SAVE)).state).toBe('answered');
  });
});

describe('grants of more than one server in one list', () => {
  async function grantsAtTwoServers(): Promise<HeldGrant[]> {
    const elsewhere = { ...(await grantOf('person')), server: 'did:web:elsewhere.example' };
    return [elsewhere, await grantOf('other')];
  }

  it('takes the first issuer from the grants of this server alone, so this server\'s good grant is sent', async () => {
    const grants = await grantsAtTwoServers();
    warn.mockClear();
    const agent = agentWith({ grants, serverDid: SHOP });
    expect(agent.issuer).toBe(OTHER_PERSON);
    expect(warn).not.toHaveBeenCalled();
    expect((await agent.request(SAVE)).state).toBe('answered');
  });

  it('does the same where the server is learned from its answer, and has no issuer before then', async () => {
    const grants = await grantsAtTwoServers();
    warn.mockClear();
    const agent = agentWith({ grants });
    expect(agent.issuer).toBeUndefined();
    expect((await agent.request(SAVE)).state).toBe('answered');
    expect(agent.issuer).toBe(OTHER_PERSON);
    expect(warn).not.toHaveBeenCalled();
  });

  it('keeps the issuer for the agent it belongs to: another agent of one key, as at another server, takes its own first grant with no question', async () => {
    const ours = agentWith();
    await collected(ours, SAVE);
    world.wallet.issuer = () => world.other;
    const asked = vi.fn(async () => true);
    const another = agentWith({ onIssuerChange: asked });
    expect((await collected(another, SAVE)).outcome).toEqual({ state: 'held' });
    // Its hook was told of the first grant only, which is no change.
    expect(asked.mock.calls.map(([change]) => change.was)).toEqual([undefined]);
    expect(ours.issuer).toBe(PERSON);
    expect(another.issuer).toBe(OTHER_PERSON);
  });
});

describe('the host is told its time is up', () => {
  it('gets a signal that fires at issuerAnswerMs, and the grant is not taken', async () => {
    let signal: AbortSignal | undefined;
    const agent = agentWith({
      issuerAnswerMs: 100,
      onIssuerChange: (change, given) => {
        if (change.was === undefined) return true;
        signal = given;
        return new Promise<boolean>(() => undefined);
      },
    });
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(READ));
    const pending = faultOf(approval.collect(world.wallet.approve(approval.id)));
    await vi.waitFor(() => expect(signal).toBeDefined());
    expect(signal!.aborted).toBe(false);
    expect(await pending).toBe('issuer_changed');
    expect(signal!.aborted).toBe(true);
  });
});

describe('a request that ends while the host is deciding', () => {
  it('does not lose the grant: a second collect waits for the same decision, and the first issuer changes with the grant held', async () => {
    let yes: (answer: boolean) => void = () => undefined;
    let asked = false;
    const agent = agentWith({ onIssuerChange: (change) => (change.was === undefined ? true : new Promise<boolean>((resolve) => ((asked = true), (yes = resolve)))) });
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(READ));
    const first = approval.collect(world.wallet.approve(approval.id));
    await vi.waitFor(() => expect(asked).toBe(true));
    world.wallet.end(approval.id, 'expired');
    const second = approval.collect();
    // Time for the wallet to answer the second, which the wallet says has ended.
    await Promise.race([second, new Promise((resolve) => setTimeout(resolve, 80))]);
    expect(agent.issuer).toBe(PERSON);
    expect(agent.grants).toHaveLength(1);
    yes(true);
    expect(await first).toEqual({ state: 'held' });
    expect(await second).toEqual({ state: 'held' });
    expect(agent.grants).toHaveLength(2);
    expect(agent.issuer).toBe(OTHER_PERSON);
  });

  it('on a no, both collects say so, and the first issuer is as it was', async () => {
    let yes: (answer: boolean) => void = () => undefined;
    let asked = false;
    const agent = agentWith({ onIssuerChange: (change) => (change.was === undefined ? true : new Promise<boolean>((resolve) => ((asked = true), (yes = resolve)))) });
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(READ));
    const first = faultOf(approval.collect(world.wallet.approve(approval.id)));
    await vi.waitFor(() => expect(asked).toBe(true));
    const second = faultOf(approval.collect());
    yes(false);
    expect(await first).toBe('issuer_changed');
    expect(await second).toBe('issuer_changed');
    expect(agent.issuer).toBe(PERSON);
    expect(agent.grants).toHaveLength(1);
    // The request is over, and a collect after that says why the grant was not taken.
    expect(await faultOf(approval.collect())).toBe('issuer_changed');
  });
});

describe('a call made while the host is deciding', () => {
  it('is given the open approval at once, and does not wait for the host\'s answer', async () => {
    let yes: (answer: boolean) => void = () => undefined;
    let asked = false;
    const agent = agentWith({ onIssuerChange: (change) => (change.was === undefined ? true : new Promise<boolean>((resolve) => ((asked = true), (yes = resolve)))) });
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(READ));
    const taking = approval.collect(world.wallet.approve(approval.id));
    await vi.waitFor(() => expect(asked).toBe(true));
    const again = await Promise.race([agent.request(READ), new Promise<string>((resolve) => setTimeout(() => resolve('waits'), 300))]);
    expect(again).toMatchObject({ state: 'approval-needed', approval: { id: approval.id } });
    yes(true);
    expect(await taking).toEqual({ state: 'held' });
    expect(await (again as { approval: GrantApproval }).approval.collect()).toEqual({ state: 'held' });
    expect(await agent.request(READ)).toMatchObject({ state: 'answered' });
  });
});

describe('a call already asking the wallet when the grant comes', () => {
  it('is given the open approval and does not wait for the host\'s answer', async () => {
    let yes: (answer: boolean) => void = () => undefined;
    let asked = false;
    let slow = false;
    let reached = false;
    const take = world.wallet.take.bind(world.wallet);
    // The wallet's answer to an ask with no code is held back, so that the call is still asking when the grant comes.
    world.wallet.take = async (url, body) => {
      const answer = await take(url, body);
      if (slow && url.endsWith('/grant') && body.code === undefined) {
        reached = true;
        await new Promise((resolve) => setTimeout(resolve, 150));
      }
      return answer;
    };
    const agent = agentWith({ onIssuerChange: (change) => (change.was === undefined ? true : new Promise<boolean>((resolve) => ((asked = true), (yes = resolve)))) });
    await collected(agent, SAVE);
    world.wallet.issuer = () => world.other;
    const approval = approvalOf(await agent.request(READ));
    const code = world.wallet.approve(approval.id);
    slow = true;
    const again = agent.request(READ);
    await vi.waitFor(() => expect(reached).toBe(true));
    const taking = approval.collect(code);
    await vi.waitFor(() => expect(asked).toBe(true));
    expect(await Promise.race([again, new Promise<string>((resolve) => setTimeout(() => resolve('waits'), 1000))])).toMatchObject({ state: 'approval-needed', approval: { id: approval.id } });
    yes(true);
    expect(await taking).toEqual({ state: 'held' });
  });
});

describe('an answer that comes late', () => {
  it('proves the issuer of the grant it was made under, and not the first issuer of the day it comes', async () => {
    const maker = agentWith();
    await collected(maker, SAVE);
    // The first call under the grant of the first issuer is held back on its way to the agent.
    let release: () => void = () => undefined;
    let held: Promise<void> | undefined;
    const slow = async (request: AgentRequest): Promise<ToolResult> => {
      const answer = await world.shop(request);
      if (held === undefined && carries(request).includes('delegation-credential')) {
        held = new Promise<void>((resolve) => (release = resolve));
        await held;
      }
      return answer;
    };
    const agent = agentWith({ grants: maker.grants, send: slow });
    const late = agent.request(SAVE);
    await vi.waitFor(() => expect(held).toBeDefined());
    // The first grant is stopped, refused twice and dropped. The first issuer is given up, and a false grant of another is taken in its place.
    world.list.state = 'stopped';
    expect((await agent.request(SAVE)).state).toBe('refused');
    const asked = await agent.request(SAVE);
    world.list.state = 'clear';
    world.wallet.issuer = () => world.impostor;
    const approval = approvalOf(asked);
    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect(agent.issuer).toBe(IMPOSTOR);
    release();
    expect(await late).toMatchObject({ state: 'answered' });
    // The server cannot check the false grant for five minutes. No call has taken it, so it leaves no first issuer behind and the right person is taken.
    expect((await agent.request(SAVE)).state).toBe('refused');
    vi.useFakeTimers({ toFake: ['Date'], now: Date.now() + 300_000 });
    expect((await agent.request(SAVE)).state).toBe('approval-needed');
    expect(agent.issuer).toBeUndefined();
  });
});

describe('the options', () => {
  it('take the longest time a timer runs, and no more', () => {
    expect(() => agentWith({ issuerAnswerMs: 2 ** 31 - 1 })).not.toThrow();
    expect(() => agentWith({ issuerAnswerMs: 2 ** 31 })).toThrow(/issuerAnswerMs/);
  });

  it.each([
    ['issuer', { issuer: 7 }],
    ['issuer', { issuer: '' }],
    ['onIssuerChange', { onIssuerChange: 'yes' }],
    ['issuerAnswerMs', { issuerAnswerMs: 0 }],
  ])('refuse %s, naming it', (name, bad) => {
    expect(() => agentWith(bad as never)).toThrow(new RegExp(name));
  });
});
