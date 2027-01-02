/**
 * A server that asks a person for several scopes at once (`delegation.askTogether`): what the request it signs then
 * asks, for which agent, and under which terms.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { serverAt, SHOP } from '../../delegation/__tests__/helpers/grant-requests.js';
import { readGrantRequest, type GrantRequest } from '../../delegation/grant-request.js';
import { generateRequestProof } from '../../delegation/holder-binding.js';
import { logger } from '../../logging/index.js';
import type { AgentIdentity } from '../../providers/base.js';
import type { NeedsAuthorizationError } from '../../types/protocol.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import type { DelegationGateConfig } from '../with-kya-os.challenge.js';
import { createKyaOsMiddleware, type KyaOsDelegationConfig } from '../with-kya-os.js';
import { crypto, served } from './helpers/received-proof.js';

const WALLET = 'did:web:wallet.example';
const CONSENT = 'https://shop.example/consent';
const DAY = 86_400;
const PASSKEY = 'passkey:webauthn';
const NARROWER = 'narrower-grant';

let server: AgentIdentity;
let agent: AgentIdentity;
beforeAll(async () => {
  ({ key: server } = await serverAt());
  const keys = await crypto.generateKeyPair();
  const did = generateDidKeyFromBase64(keys.publicKey);
  agent = { did, kid: `${did}#${didKeyFragment(did)}`, type: 'development', createdAt: '', ...keys };
});
let warn: ReturnType<typeof vi.spyOn>;
beforeEach(() => { warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined); });
afterEach(() => vi.restoreAllMocks());

type Tools = Readonly<Record<string, Partial<DelegationGateConfig> & { scopeId: string }>>;
/** Three tools with no terms of their own. */
const NOTES: Tools = { read_note: { scopeId: 'notes:read' }, save_note: { scopeId: 'notes:write' }, share_note: { scopeId: 'notes:share' } };
const ALL = ['notes:read', 'notes:write', 'notes:share'];
const middleware = (delegation: KyaOsDelegationConfig) =>
  createKyaOsMiddleware({ identity: server, session: { sessionTtlMinutes: 60 }, delegation: { trustedRootWallets: [WALLET], ...delegation } }, crypto);

/** A server with `tools` that asks for `askTogether`, and a proven call of one of them by an agent that says it accepts `accepts`. */
async function shop(tools: Tools, askTogether?: readonly string[]) {
  const kyaos = await served(middleware(askTogether === undefined ? {} : { askTogether }));
  const handlers = Object.fromEntries(Object.entries(tools).map(([name, config]) =>
    [name, kyaos.wrapWithDelegation(name, { consentUrl: CONSENT, ...config }, async () => ({ content: [{ type: 'text', text: 'ran' }] }))]));
  return async (tool: string, accepts?: unknown): Promise<{ answer: NeedsAuthorizationError; asked: GrantRequest }> => {
    const proof = await generateRequestProof({ identity: agent, crypto, toolName: tool, args: {}, audience: SHOP });
    const said = accepts === undefined ? {} : { 'org.kya-os/agent-accepts': accepts };
    const result = await handlers[tool]!({}, undefined, { requestMeta: { 'org.kya-os/holder-proof': proof, ...said } });
    const answer = JSON.parse(result.content[0]!.text) as NeedsAuthorizationError;
    return { answer, asked: readGrantRequest(answer.signedRequest) ?? expect.fail(`no request: ${JSON.stringify(answer)}`) };
  };
}
/** What a request asks, less what every request has of its own. */
const asksOf = ({ jti: _jti, iat: _iat, exp: _exp, ...rest }: GrantRequest) => rest;

describe('a call that needs one of the scopes asked together', () => {
  it('asks for them all, and its answer still says which one the call needs', async () => {
    const { answer, asked } = await (await shop(NOTES, ALL))('save_note', NARROWER);
    expect(asked.scopes).toEqual([...ALL].sort());
    expect(answer.scopes).toEqual(['notes:write']);
    expect(answer.authorizationUrl).toBe(`${CONSENT}#request=${answer.signedRequest}`);
  });

  it('asks so whichever of them it needs', async () => {
    const call = await shop(NOTES, ALL);
    for (const tool of Object.keys(NOTES)) expect((await call(tool, NARROWER)).asked.scopes).toEqual([...ALL].sort());
  });

  it('asks for its own scope alone where that is not one of them', async () => {
    const call = await shop({ ...NOTES, wipe: { scopeId: 'notes:wipe', maxGrantSeconds: 60, assurance: [PASSKEY] } }, ALL);
    expect((await call('wipe', NARROWER)).asked).toMatchObject({ scopes: ['notes:wipe'], maxGrantSeconds: 60, assurance: [PASSKEY] });
    // And its terms, stricter than theirs, are not asked of them.
    expect((await call('read_note', NARROWER)).asked).toMatchObject({ maxGrantSeconds: 30 * DAY, assurance: [] });
  });
});

describe('an agent that does not say it takes less', () => {
  it.each<[string, unknown]>([
    ['nothing, as an agent of 1.30.0 or earlier', undefined],
    ['another word', 'later-word'],
    ['a longer word that holds it', 'no-narrower-grant'],
    ['what is no text', { 'narrower-grant': true }],
  ])('is asked for the one scope its call needs, as by a server that asks for none together: it says %s', async (_what, accepts) => {
    const tools: Tools = { ...NOTES, save_note: { scopeId: 'notes:write', maxGrantSeconds: 7 * DAY }, read_note: { scopeId: 'notes:read', maxGrantSeconds: 60, assurance: [PASSKEY] } };
    const [with_, without] = [await (await shop(tools, ALL))('save_note', accepts), await (await shop(tools))('save_note')];
    expect(asksOf(with_.asked)).toEqual(asksOf(without.asked));
    expect(with_.asked).toMatchObject({ scopes: ['notes:write'], maxGrantSeconds: 7 * DAY, assurance: [] });
    expect(Object.keys(with_.answer).sort()).toEqual(Object.keys(without.answer).sort());
  });
});

describe('the terms of what is asked together', () => {
  const MIXED: Tools = {
    read_note: { scopeId: 'notes:read', maxGrantSeconds: 30 * DAY, returnTo: 'https://shop.example/read' },
    save_note: { scopeId: 'notes:write', maxGrantSeconds: 3600, assurance: [PASSKEY], returnTo: 'https://shop.example/saved' },
  };

  it.each([['the loose tool', 'read_note', 'https://shop.example/read'], ['the strict one', 'save_note', 'https://shop.example/saved']])(
    'are the strictest of any tool, though %s is called first, and the way back is that tool\'s', async (_which, tool, returnTo) => {
      const { asked } = await (await shop(MIXED, ['notes:read', 'notes:write']))(tool, NARROWER);
      expect(asked).toMatchObject({ scopes: ['notes:read', 'notes:write'], maxGrantSeconds: 3600, assurance: [PASSKEY], returnTo });
    });

  it('count a tool that sets no length as asking for 30 days, and hold every word any tool asks, once', async () => {
    const call = await shop({
      read_note: { scopeId: 'notes:read' },
      save_note: { scopeId: 'notes:write', maxGrantSeconds: 90 * DAY, assurance: [PASSKEY] },
      share_note: { scopeId: 'notes:share', assurance: ['check:human', PASSKEY] },
    }, ALL);
    const { asked } = await call('read_note', NARROWER);
    expect(asked.maxGrantSeconds).toBe(30 * DAY);
    expect([...asked.assurance].sort()).toEqual(['check:human', PASSKEY]);
  });

  const SECRET: Tools = { read_secret_note: { scopeId: 'notes:read', maxGrantSeconds: 60 } };
  it.each([['last', { ...MIXED, ...SECRET }], ['first', { ...SECRET, ...MIXED }]])('are the strictest of two tools that need one scope, the stricter wrapped %s', async (_when, tools) => {
    const call = await shop(tools, ['notes:read', 'notes:write']);
    expect((await call('save_note', NARROWER)).asked.maxGrantSeconds).toBe(60);
  });
});

describe('a scope asked together that no tool needs', () => {
  it('is not asked, and the operator is told once', async () => {
    const call = await shop(NOTES, [...ALL, 'notes:archive']);
    for (const tool of ['save_note', 'read_note']) expect((await call(tool, NARROWER)).asked.scopes).toEqual([...ALL].sort());
    const told = warn.mock.calls.map(([line]: unknown[]) => String(line)).filter((line: string) => line.includes('askTogether'));
    expect(told).toEqual([expect.stringContaining('"notes:archive"')]);
  });
});

describe('a list that cannot be asked', () => {
  const many = Array.from({ length: 17 }, (_, n) => `notes:s${n}`);
  it.each<[string, KyaOsDelegationConfig, RegExp]>([
    ['one scope', { askTogether: ['notes:read'] }, /askTogether.*2 to 16/],
    ['none', { askTogether: [] }, /askTogether.*2 to 16/],
    ['seventeen', { askTogether: many }, /askTogether.*2 to 16/],
    ['one twice', { askTogether: ['notes:read', 'notes:read', 'notes:write'] }, /askTogether.*"notes:read".*twice/],
    ['one a person cannot be asked for', { askTogether: ['notes:read', 'notes'] }, /askTogether.*"notes"/],
    ['no list', { askTogether: 'notes:read' as unknown as string[] }, /askTogether/],
    ['no wallet to ask', { trustedRootWallets: undefined, trustedRootIssuers: ['did:web:boss.example'], askTogether: ALL }, /askTogether.*trustedRootWallets/],
    ['an empty list of wallets', { trustedRootWallets: [], askTogether: ALL }, /askTogether.*trustedRootWallets/],
  ])('is refused as the middleware is created: %s', (_what, delegation, why) => {
    let thrown: unknown;
    try { middleware(delegation); } catch (error) { thrown = error; }
    expect(thrown).toBeInstanceOf(TypeError);
    expect(String(thrown)).toMatch(why);
  });

  it('is taken with sixteen', () => {
    expect(() => middleware({ askTogether: many.slice(0, 16) })).not.toThrow();
  });
});
