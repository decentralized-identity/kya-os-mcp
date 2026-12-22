/**
 * An agent at a server that has an approval page of its own (`delegation.approvalPage`): the person is
 * shown that page, wherever the link is the server's own and is for the request the agent handed the
 * wallet, and the wallet's page for any other link.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { readGrantRequest, signGrantRequest } from '../../delegation/grant-request.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import type { GrantAgentOptions, GrantApproval } from '../index.js';
import { aWorld, callOf, SHEET, SHOP, WALLET, WALLET_SERVICE, type ToolResult, type World } from './helpers/world.js';

const PAGE = 'https://shop.example/approve';
const SAVE = callOf('save_note');

let world: World;
beforeEach(async () => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  world = await aWorld({ approvalPage: PAGE });
});
afterEach(() => vi.restoreAllMocks());

/** The approval an agent of `at` comes back with for {@link SAVE}. */
async function approvalAt(at: World, changed: Partial<GrantAgentOptions<ToolResult>> = {}): Promise<GrantApproval> {
  const outcome = await at.agentWith(changed).request(SAVE);
  if (outcome.state !== 'approval-needed') return expect.fail(`no approval is asked for: ${JSON.stringify(outcome)}`);
  return outcome.approval;
}

/** The shop, whose `needs_authorization` answers have the `approvalUrl` a case makes of the request's id. */
const linkingTo = (link: (id: string) => unknown) => async (request: Parameters<World['shop']>[0]): Promise<ToolResult> => {
  const result = await world.shop(request);
  const said = JSON.parse(result.content[0]!.text) as Record<string, unknown>;
  const signed = readGrantRequest(said.signedRequest);
  return signed === undefined ? result : { content: [{ type: 'text', text: JSON.stringify({ ...said, approvalUrl: link(signed.jti) }) }] };
};

describe('an agent at a server with an approval page of its own', () => {
  it("shows the server's page for the request it handed the wallet, and has the wallet's page beside it", async () => {
    const approval = await approvalAt(world);
    expect(approval.url).toBe(`${PAGE}#${world.wallet.only.request.jti}`);
    expect(approval.walletUrl).toBe(`${SHEET}#${approval.id}`);
    expect(approval.wallet).toBe(WALLET);
  });

  it('meets a page that knows the request by the id in that link, and learns that the agent was let in', async () => {
    const agent = world.agentWith();
    const outcome = await agent.request(SAVE);
    const approval = outcome.state === 'approval-needed' ? outcome.approval : expect.fail(outcome.state);
    const id = new URL(approval.url).hash.slice(1);
    const shown = await world.kyaos.approvalRequest!(id);
    expect(shown).toMatchObject({ agent: world.agent.did, scopes: ['notes:write'], wallet: WALLET, state: 'open' });
    // The page's link opens at the wallet the very request the agent handed in.
    expect(shown!.sheetUrl).toBe(`${SHEET}#request=${String(world.exchanges.find(({ url, body }) => url.endsWith('/agent-requests') && body)!.body!.request)}`);

    expect(await approval.collect(world.wallet.approve(approval.id))).toEqual({ state: 'held' });
    expect(await world.kyaos.approvalRequest!(id)).toMatchObject({ state: 'open' });
    expect((await agent.request(SAVE)).state).toBe('answered');
    expect(await world.kyaos.approvalRequest!(id)).toMatchObject({ state: 'granted' });
  });

  it('shows one page for one approval, whatever the number of calls that wait for it', async () => {
    const agent = world.agentWith();
    const [first, second] = [await agent.request(SAVE), await agent.request(SAVE)];
    expect(second).toEqual(first);
    expect(world.wallet.kept.size).toBe(1);
  });

  it.each<[string, (id: string) => unknown]>([
    ['on another host', (id) => `https://evil.example/approve#${id}`],
    ['on another host, with the server as its user', (id) => `https://shop.example@evil.example/approve#${id}`],
    ['on another port of the host', (id) => `https://shop.example:8443/approve#${id}`],
    ['over http, where the server is called over https', (id) => `http://shop.example/approve#${id}`],
    ['of another scheme', (id) => `javascript://shop.example/%0aalert(1)#${id}`],
    ['with a user', (id) => `https://me@shop.example/approve#${id}`],
    ['with a password', (id) => `https://:secret@shop.example/approve#${id}`],
    ['with no id', () => PAGE],
    ["with another request's id", () => `${PAGE}#${'A'.repeat(24)}`],
    ['with more than the id', (id) => `${PAGE}#${id}&then=https://evil.example`],
    ['with a request in place of the id', (id) => `${PAGE}#request=${id}`],
    ['in another spelling than its own', (id) => `https://SHOP.example/approve#${id}`],
    ['with a line break in it', (id) => `https://shop.example/app\nrove#${id}`],
    ['too long to show', (id) => `${PAGE}/${'a'.repeat(2_048)}#${id}`],
    ['that is no address', (id) => `approve#${id}`],
    ['that is no text', (id) => ({ url: `${PAGE}#${id}` })],
    ['that is nothing', () => null],
  ])("shows the wallet's page for a link %s", async (_what, link) => {
    const approval = await approvalAt(world, { send: linkingTo(link) });
    expect(approval.url).toBe(`${SHEET}#${approval.id}`);
    expect(approval.walletUrl).toBe(approval.url);
  });

  it('takes the longest link there is room for', async () => {
    const link = (id: string): string => `${PAGE}/${'a'.repeat(2_048 - PAGE.length - 2 - id.length)}#${id}`;
    const approval = await approvalAt(world, { send: linkingTo(link) });
    expect(approval.url).toHaveLength(2_048);
    expect(approval.url).toBe(link(world.wallet.only.request.jti));
  });

  it("shows the wallet's page where it asks another wallet than the first, since the server's page offers the first", async () => {
    const first = 'did:web:first-wallet.example';
    world = await aWorld({ approvalPage: PAGE, trustedRootWallets: [first, WALLET] });
    const address = 'https://first-wallet.example/';
    world.documents.set(first, { id: first, service: [{ ...WALLET_SERVICE, serviceEndpoint: { requests: `${address}requests`, sheet: address } }] } as unknown as DIDDocument);
    const approval = await approvalAt(world, { wallets: [WALLET] });
    expect(JSON.parse((await world.shop(world.sent[0]!)).content[0]!.text)).toMatchObject({ wallets: [first, WALLET] });
    expect(approval).toMatchObject({ wallet: WALLET, url: `${SHEET}#${approval.id}` });
  });

  it("shows the wallet's page at a server that has none of its own, or is on an earlier release", async () => {
    world = await aWorld();
    const approval = await approvalAt(world);
    expect(approval.url).toBe(`${SHEET}#${approval.id}`);
    expect(approval.walletUrl).toBe(approval.url);
  });

  it.each<[string, string, boolean]>([
    ['over https', PAGE, true],
    ['over http', 'http://shop.example/approve', false],
  ])("at a server behind a local tunnel, which it calls over http, takes or refuses a page on the server's own host %s", async (_what, page, shown) => {
    const approval = await approvalAt(world, { serverUrl: 'http://localhost:8080/mcp', serverDid: SHOP, send: linkingTo((id) => `${page}#${id}`) });
    expect(approval.url).toBe(shown ? `${page}#${world.wallet.only.request.jti}` : approval.walletUrl);
  });

  it.each<[string, string, string, boolean]>([
    ['over http from a server it calls so', 'http://shop.localhost:4433/mcp', 'http://shop.localhost:4433/approve', true],
    ['over https from a server it calls over http', 'http://shop.localhost:4433/mcp', 'https://shop.localhost:4433/approve', true],
    ['over http from a server it calls over https', 'https://shop.localhost:4433/mcp', 'http://shop.localhost:4433/approve', false],
  ])("on a developer's own machine, takes or refuses a page %s", async (_what, serverUrl, page, shown) => {
    const at = 'did:web:shop.localhost%3A4433';
    const key = { ...world.shopKey, did: at, kid: `${at}#key-1` };
    world.documents.set(SHOP, JSON.parse(JSON.stringify(world.documents.get(SHOP)).replaceAll(SHOP, at)) as DIDDocument);
    const send = async (): Promise<ToolResult> => {
      const signedRequest = await signGrantRequest({ identity: key, wallets: [WALLET], agentDid: world.agent.did, scopes: ['notes:write'] });
      const approvalUrl = `${page}#${readGrantRequest(signedRequest)!.jti}`;
      return { content: [{ type: 'text', text: JSON.stringify({ error: 'needs_authorization', audience: at, scopes: ['notes:write'], signedRequest, approvalUrl }) }] };
    };
    const approval = await approvalAt(world, { send, serverUrl });
    expect(approval.url).toBe(shown ? `${page}#${world.wallet.only.request.jti}` : approval.walletUrl);
  });
});
