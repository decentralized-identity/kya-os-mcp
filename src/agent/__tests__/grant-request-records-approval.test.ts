import { expect, it } from 'vitest';
import { signGrantRequest } from '../../delegation/grant-request.js';
import type { AgentRequest, GrantApproval } from '../grant-agent.js';
import { aWorld, callOf, WALLET, type ToolResult } from './helpers/world.js';

/** Both tools need notes:write. The host chooses whether to disclose call records for each. */
async function setup(save?: boolean, edit?: boolean) {
  const world = await aWorld();
  const send = async (request: AgentRequest): Promise<ToolResult> => {
    const response = await world.shop(request);
    const challenge = JSON.parse(response.content[0]!.text) as Record<string, unknown>;
    if (typeof challenge.signedRequest !== 'string') return response;
    const signedRequest = await signGrantRequest({
      identity: world.shopKey,
      wallets: [WALLET],
      agentDid: world.agent.did,
      scopes: ['notes:write'],
      records: request.params.name === 'save_note' ? save : edit,
    });
    return { content: [{ type: 'text', text: JSON.stringify({ ...challenge, signedRequest }) }] };
  };
  const agent = world.agentWith({ send });
  const ask = async (tool: 'save_note' | 'edit_note'): Promise<GrantApproval> => {
    const result = await agent.request(callOf(tool));
    if (result.state !== 'approval-needed') throw new Error(`Expected pending approval for ${tool}`);
    return result.approval;
  };
  return { world, ask };
}

it.each([
  { save: undefined, edit: true, reuse: false },
  { save: true, edit: undefined, reuse: false },
  { save: true, edit: true, reuse: true },
  { save: undefined, edit: undefined, reuse: true },
  { save: false, edit: undefined, reuse: true },
])('pending notes:write approval, records $save to $edit, reuse $reuse', async ({ save, edit, reuse }) => {
  const { world, ask } = await setup(save, edit);
  const first = await ask('save_note');
  const next = await ask('edit_note');
  expect(world.wallet.kept.size).toBe(reuse ? 1 : 2);
  expect(world.wallet.kept.get(first.id)!.request.records).toBe(save || undefined);
  expect(world.wallet.kept.get(next.id)!.request.records).toBe(edit || undefined);
  expect(next.id === first.id).toBe(reuse);
  expect(world.ran).toEqual([]);
});

it('shares concurrent approvals per disclosure and expires them independently', async () => {
  const { world, ask } = await setup(true, undefined);
  const [save, edit, otherSave] = await Promise.all([ask('save_note'), ask('edit_note'), ask('save_note')]);
  expect(otherSave.id).toBe(save.id);
  expect(edit.id).not.toBe(save.id);
  world.wallet.end(save.id, 'expired');
  expect(await save.collect()).toEqual({ state: 'ended', why: 'expired' });
  expect((await ask('edit_note')).id).toBe(edit.id);
  expect((await ask('save_note')).id).not.toBe(save.id);
  expect(world.wallet.kept.size).toBe(3);
});
