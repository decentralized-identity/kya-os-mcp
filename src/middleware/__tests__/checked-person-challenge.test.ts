/**
 * What a server's `needs_authorization` answer asks for a tool that is for checked people only: a request
 * of version two, for an agent that can carry what is shown, to the wallets that can show it.
 */
import { decodeProtectedHeader } from 'jose';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkedPerson } from '../../checked-person/index.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { ASKS, aWorld, requestIn, requestService, SCOPE, SHOP, shopOf, TOOL, WALLET, type World } from './helpers/checked-person-shop.js';
import { createMiddleware } from './helpers/received-proof.js';

const OTHER_WALLET = 'did:web:other-wallet.example';
const CHECK = checkedPerson(ASKS);
const PLAIN = { list_medicine: { scopeId: 'medicine:list' } };

let world: World;
beforeAll(async () => { world = await aWorld(); });
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());
const warned = (): string => vi.mocked(logger.warn).mock.calls.map(([line]) => String(line)).join('\n');

/** A second wallet the shop lists, which shows `kinds`. */
const otherWallet = (kinds?: unknown): DIDDocument => ({ id: OTHER_WALLET, service: [requestService(kinds)] }) as unknown as DIDDocument;

describe('a tool that asks for a checked person', () => {
  it('signs a request that says what it asks and why, with a key for the showing', async () => {
    const answer = await (await shopOf(world)).ask();
    const request = requestIn(answer);
    expect(request).toMatchObject({ iss: SHOP, aud: [WALLET], sub: world.agent.did, scopes: [SCOPE], attestations: [{ type: 'KYCCredential', ...ASKS }] });
    expect(request.encryptTo).toEqual(await CHECK.keyFor(world.server.key, request.jti));
    expect(decodeProtectedHeader((answer as { signedRequest: string }).signedRequest).typ).toBe('kya-grant-request-2+jwt');
  });

  it('leaves the request of a tool beside it as it was', async () => {
    const shop = await shopOf(world, { tools: { [TOOL]: { attestations: CHECK }, ...PLAIN } });
    const answer = await shop.ask('list_medicine');
    expect(requestIn(answer)).not.toHaveProperty('attestations');
    expect(requestIn(answer)).not.toHaveProperty('encryptTo');
    expect(decodeProtectedHeader((answer as { signedRequest: string }).signedRequest).typ).toBe('kya-grant-request+jwt');
  });

  it.each([['nothing', null], ['another word', 'narrower-grant']])('signs none for an agent that says %s, and says what the agent needs', async (_what, accepts) => {
    const shop = await shopOf(world);
    const answer = await shop.ask(TOOL, accepts);
    expect(answer).toMatchObject({ error: 'needs_authorization', audience: SHOP, wallets: [WALLET], reason: expect.stringMatching(/KYCCredential.*newer release/) });
    expect(answer).not.toHaveProperty('signedRequest');
  });
});

describe('the wallets it asks', () => {
  const both = { trustedRootWallets: [OTHER_WALLET, WALLET] };

  it('are those that say they show the kind, and the link goes to the first of them', async () => {
    const shop = await shopOf(world, { delegation: both, tools: { [TOOL]: { attestations: CHECK, consentUrl: undefined } } });
    shop.publish(otherWallet());
    const answer = await shop.ask();
    expect(requestIn(answer).aud).toEqual([WALLET]);
    expect(answer).toMatchObject({ wallets: [WALLET], authorizationUrl: expect.stringMatching(/^https:\/\/wallet\.example\/approve\/#request=/) });
  });

  it('are all of them for a tool that asks for nothing', async () => {
    const shop = await shopOf(world, { delegation: both, tools: { [TOOL]: { attestations: CHECK }, ...PLAIN } });
    shop.publish(otherWallet());
    expect(requestIn(await shop.ask('list_medicine')).aud).toEqual([OTHER_WALLET, WALLET]);
  });

  it('hold one whose document cannot be read just now, which refuses by itself what it cannot show', async () => {
    const shop = await shopOf(world, { delegation: both });
    expect(requestIn(await shop.ask()).aud).toEqual([OTHER_WALLET, WALLET]);
    expect(warned()).toContain(OTHER_WALLET);
  });

  it('are none where no wallet shows it, and the answer says so', async () => {
    const shop = await shopOf(world);
    shop.sayTheWalletShows();
    const answer = await shop.ask();
    expect(answer).toMatchObject({ error: 'needs_authorization', audience: SHOP, reason: expect.stringMatching(/KYCCredential.*none of the wallets/) });
    expect(answer).not.toHaveProperty('signedRequest');
    expect(warned()).toContain('Nobody can be asked');
  });

  it('are read again, so one that learns to show it is asked with no restart', async () => {
    const shop = await shopOf(world);
    shop.sayTheWalletShows();
    expect(await shop.ask()).not.toHaveProperty('signedRequest');
    shop.sayTheWalletShows(['KYCCredential']);
    expect(requestIn(await shop.ask()).aud).toEqual([WALLET]);
  });

  it('are read for nobody who has not proved who they are', async () => {
    const shop = await shopOf(world);
    const handler = shop.kyaos.wrapWithDelegation('sell', { scopeId: SCOPE, consentUrl: 'https://shop.example/consent', attestations: CHECK }, async () => ({ content: [] }));
    await handler({});
    expect(shop.read).toEqual([]);
  });
});

describe('scopes asked together', () => {
  const TOOLS = {
    order_medicine: { scopeId: 'medicine:order', attestations: CHECK },
    order_syringes: { scopeId: 'syringes:order', attestations: checkedPerson(ASKS) },
    order_opiates: { scopeId: 'opiates:order', attestations: checkedPerson({ ...ASKS, minLevel: 'IAL3' }) },
    list_medicine: { scopeId: 'medicine:list' },
    list_shops: { scopeId: 'shops:list' },
  };
  const delegation = { askTogether: Object.values(TOOLS).map(({ scopeId }) => scopeId) };

  it('leave out those that need a check, for a call that needs none', async () => {
    const request = requestIn(await (await shopOf(world, { tools: TOOLS, delegation })).ask('list_medicine'));
    expect(request.scopes).toEqual(['medicine:list', 'shops:list']);
    expect(request).not.toHaveProperty('attestations');
  });

  it('take along those that ask the same or nothing, for a call that needs one', async () => {
    const request = requestIn(await (await shopOf(world, { tools: TOOLS, delegation })).ask('order_medicine'));
    expect(request.scopes).toEqual(['medicine:list', 'medicine:order', 'shops:list', 'syringes:order']);
    expect(request.attestations).toEqual([{ type: 'KYCCredential', ...ASKS }]);
  });

  const LABEL = { read_label: { scopeId: 'medicine:order', maxGrantSeconds: 3600 } };
  it.each([['last', { ...TOOLS, ...LABEL }], ['first', { ...LABEL, ...TOOLS }]])('take along a scope that one tool needs without a check, that tool wrapped %s', async (_when, tools) => {
    const shop = await shopOf(world, { tools, delegation });
    const request = requestIn(await shop.ask('list_medicine'));
    expect(request).toMatchObject({ scopes: ['medicine:list', 'medicine:order', 'shops:list'], maxGrantSeconds: 3600 });
    expect(request).not.toHaveProperty('attestations');
    expect(requestIn(await shop.ask('order_medicine'))).toMatchObject({ scopes: ['medicine:list', 'medicine:order', 'shops:list', 'syringes:order'], attestations: [{ type: 'KYCCredential', ...ASKS }] });
  });
});

describe("the server's own approval page", () => {
  it('is told what the person must show and why, and nothing of it for a tool that asks for nothing', async () => {
    const shop = await shopOf(world, { delegation: { approvalPage: 'https://shop.example/approve' }, tools: { [TOOL]: { attestations: CHECK, consentUrl: undefined }, ...PLAIN } });
    const [asked, plain] = [requestIn(await shop.ask()), requestIn(await shop.ask('list_medicine'))];
    expect(await shop.kyaos.approvalRequest!(asked.jti)).toMatchObject({ scopes: [SCOPE], attestations: [{ type: 'KYCCredential', ...ASKS }] });
    expect(await shop.kyaos.approvalRequest!(plain.jti)).not.toHaveProperty('attestations');
  });
});

describe('a server that could never ask', () => {
  const tool = { scopeId: SCOPE, consentUrl: 'https://shop.example/consent', attestations: CHECK };
  const wrap = (kyaos: Awaited<ReturnType<typeof createMiddleware>>, needs: object = {}) => () => kyaos.wrapWithDelegation(TOOL, { ...tool, ...needs }, async () => ({ content: [] }));

  it('refuses to wrap the tool: it lists no wallet, has a DID that names no host, or needs a scope no person is asked for', async () => {
    expect(wrap(await createMiddleware({ delegation: { trustedRootIssuers: [SHOP] } }))).toThrow(/attestations.*trustedRootWallets/);
    expect(wrap((await shopOf(world, { tools: {}, config: { identity: world.agent.key } })).kyaos)).toThrow(/attestations.*did:web/);
    expect(wrap((await shopOf(world)).kyaos, { scopeId: 'medicine' })).toThrow(/attestations.*"medicine"/);
  });

  it('refuses to wrap a tool that asks with something that is no check', async () => {
    const { kyaos } = await shopOf(world);
    for (const attestations of [ASKS, [CHECK], true]) expect(wrap(kyaos, { attestations })).toThrow(/attestations.*checkedPerson/);
  });
});
