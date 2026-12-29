/**
 * What a server that takes grants from people's wallets adds to its `needs_authorization` answer: its
 * DID, the wallets it lists, and, for an agent that proved itself, the request it signed.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import type { AgentIdentity } from '../../providers/base.js';
import { createNeedsAuthorizationError } from '../../types/protocol.js';
import { offerGrantRequest, type GrantRequestOffer } from '../grant-request-offer.js';
import { readGrantRequest } from '../grant-request.js';
import { anAgent, serverAt, SHOP, WALLET } from './helpers/grant-requests.js';

let key: AgentIdentity;
let agent: string;
beforeAll(async () => {
  ({ key } = await serverAt());
  agent = await anAgent();
});
afterEach(() => vi.restoreAllMocks());

const CONSENT = 'https://shop.example/consent';
const answer = (changed: Record<string, unknown> = {}) => ({
  ...createNeedsAuthorizationError({
    message: 'needs a grant', authorizationUrl: CONSENT, resumeToken: 'token', expiresAt: 7, scopes: ['notes:write'],
  }),
  ...changed,
});
const offer = (changed: Partial<GrantRequestOffer> = {}): GrantRequestOffer => ({ identity: key, wallets: [WALLET], ...changed });

describe('scopes asked together', () => {
  const askTogether = { 'notes:read': { maxGrantSeconds: 86_400 }, 'notes:write': { assurance: ['passkey:webauthn'] }, 'notes:share': {} };
  const asked = async (changed: Partial<GrantRequestOffer>, accepts: unknown = 'narrower-grant', scopes = ['notes:write']) =>
    readGrantRequest((await offerGrantRequest(answer({ scopes }), offer({ askTogether, ...changed }), agent, accepts)).signedRequest);

  it('are asked with the one the answer needs, under the strictest terms among them and the offer', async () => {
    expect(await asked({ maxGrantSeconds: 172_800, assurance: ['check:human'] })).toMatchObject({
      scopes: ['notes:read', 'notes:share', 'notes:write'], maxGrantSeconds: 86_400, assurance: ['check:human', 'passkey:webauthn'],
    });
    expect(await asked({ maxGrantSeconds: 60 })).toMatchObject({ maxGrantSeconds: 60 });
  });

  it('leave the answer saying what the call needs', async () => {
    expect((await offerGrantRequest(answer(), offer({ askTogether }), agent, 'narrower-grant')).scopes).toEqual(['notes:write']);
  });

  it.each<[string, unknown]>([['nothing', undefined], ['another word', 'later-word'], ['no text', 7]])('are not asked of an agent that says %s', async (_what, accepts) => {
    expect(await asked({ maxGrantSeconds: 172_800 }, accepts ?? null)).toMatchObject({ scopes: ['notes:write'], maxGrantSeconds: 172_800, assurance: [] });
  });

  it('are not asked where the answer needs none of them', async () => {
    expect(await asked({}, 'narrower-grant', ['files:read'])).toMatchObject({ scopes: ['files:read'], assurance: [] });
  });

  it('are asked with every scope of an answer that needs several, one of theirs among them', async () => {
    expect((await asked({}, 'narrower-grant', ['files:read', 'notes:read']))?.scopes).toEqual(['files:read', 'notes:read', 'notes:share', 'notes:write']);
  });

  it('are not asked where they are more than a request holds, and the answer keeps its request', async () => {
    const many = Object.fromEntries(Array.from({ length: 16 }, (_, n) => [`notes:s${n}`, { maxGrantSeconds: 60 }]));
    expect(await asked({ askTogether: many }, 'narrower-grant', ['files:read', 'notes:s0'])).toMatchObject({ scopes: ['files:read', 'notes:s0'], maxGrantSeconds: 2_592_000 });
  });
});

describe("the server's own page for a request", () => {
  const PAGE = 'https://shop.example/approve';
  const pageFor = (signedRequest: string): string => `${PAGE}#${readGrantRequest(signedRequest)!.jti}`;

  it('is in the answer once the page was handed the request as it travels, and changes no other member', async () => {
    const approvalPage = vi.fn(async (signedRequest: string): Promise<string | undefined> => pageFor(signedRequest));
    const made = await offerGrantRequest(answer(), offer({ approvalPage }), agent);
    expect(approvalPage.mock.calls).toEqual([[made.signedRequest]]);
    expect(made).toEqual({
      ...answer(), audience: SHOP, wallets: [WALLET], signedRequest: made.signedRequest, approvalUrl: pageFor(made.signedRequest!),
      authorizationUrl: `${CONSENT}#request=${made.signedRequest}`,
    });
  });

  it('is asked for nothing where no request is signed', async () => {
    vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const approvalPage = vi.fn(async () => PAGE);
    await offerGrantRequest(answer(), offer({ approvalPage }));
    await offerGrantRequest(answer({ scopes: ['notes:*'] }), offer({ approvalPage }), agent);
    await offerGrantRequest(answer(), offer({ approvalPage, wallets: [] }), agent);
    expect(approvalPage).not.toHaveBeenCalled();
  });

  it('is left out where it has no address for the request, and where it fails, which the operator is told', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const without = async (approvalPage: () => Promise<undefined>) => {
      const made = await offerGrantRequest(answer(), offer({ approvalPage }), agent);
      expect(made).not.toHaveProperty('approvalUrl');
      expect(readGrantRequest(made.signedRequest)).toBeDefined();
    };
    await without(async () => undefined);
    expect(warn).not.toHaveBeenCalled();
    await without(async () => Promise.reject(new Error('the store is down')));
    await without(() => { throw new Error('the store is down'); });
    expect(warn.mock.calls.map(([line]) => String(line))).toEqual([1, 2].map(() => expect.stringMatching(/approvalUrl.*the store is down/)));
  });
});

describe('offerGrantRequest', () => {
  it("adds the server's DID, its wallets, and the request it signed for the agent, which the link carries too", async () => {
    const made = await offerGrantRequest(answer(), offer(), agent);
    expect(made).toEqual({
      ...answer(), audience: SHOP, wallets: [WALLET], signedRequest: expect.any(String),
      authorizationUrl: `${CONSENT}#request=${made.signedRequest}`,
    });
    expect(readGrantRequest(made.signedRequest)).toMatchObject({ iss: SHOP, aud: [WALLET], sub: agent, scopes: ['notes:write'] });
  });

  it('signs the terms the server sets', async () => {
    const terms = { maxGrantSeconds: 3600, assurance: ['passkey:webauthn'], returnTo: 'https://shop.example/done' };
    expect(readGrantRequest((await offerGrantRequest(answer(), offer(terms), agent)).signedRequest)).toMatchObject(terms);
  });

  it('gives a QR code the link it shows', async () => {
    const made = await offerGrantRequest(answer({ display: { title: 'T', qrUrl: CONSENT } }), offer(), agent);
    expect(made.display).toEqual({ title: 'T', qrUrl: `${CONSENT}#request=${made.signedRequest}` });
  });

  it("leaves a QR code of the server's own as it is", async () => {
    const display = { qrUrl: 'https://shop.example/q' };
    expect((await offerGrantRequest(answer({ display }), offer(), agent)).display).toEqual(display);
  });

  it('signs nothing for an agent that has not proved itself', async () => {
    expect(await offerGrantRequest(answer(), offer())).toEqual({ ...answer(), audience: SHOP, wallets: [WALLET] });
  });

  it('names the first eight wallets of a longer list, each once', async () => {
    const wallets = Array.from({ length: 9 }, (_, n) => `did:web:w${n}.example`);
    const made = await offerGrantRequest(answer(), offer({ wallets: [wallets[0]!, ...wallets] }), agent);
    expect(made.wallets).toEqual(wallets.slice(0, 8));
    expect(readGrantRequest(made.signedRequest)?.aud).toEqual(wallets.slice(0, 8));
  });

  it('changes nothing where no wallet is listed, or where the DID of the server names no host', async () => {
    expect(await offerGrantRequest(answer(), offer({ wallets: [] }), agent)).toEqual(answer());
    const keyed = { did: agent, kid: `${agent}#key`, privateKey: key.privateKey };
    expect(await offerGrantRequest(answer(), offer({ identity: keyed }), agent)).toEqual(answer());
  });

  it('answers without a request it cannot sign, and tells the operator why', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const made = await offerGrantRequest(answer({ scopes: ['notes:*'] }), offer(), agent);
    expect(made).toEqual({ ...answer({ scopes: ['notes:*'] }), audience: SHOP, wallets: [WALLET] });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0])).toContain('scopes');
  });

  it('answers without a request too long for the format, never with a part of one, and tells the operator once', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const scopes = Array.from({ length: 16 }, (_, n) => `${String.fromCharCode(97 + n)}${'a'.repeat(127)}:${'a'.repeat(128)}`);
    const short = await offerGrantRequest(answer({ scopes }), offer(), agent);
    expect(readGrantRequest(short.signedRequest)).toMatchObject({ scopes });
    expect(warn).not.toHaveBeenCalled();

    const wallets = [1, 2].map((n) => `did:web:w${n}.example:${'a'.repeat(1000)}`);
    expect(await offerGrantRequest(answer({ scopes }), offer({ wallets }), agent)).toEqual({ ...answer({ scopes }), audience: SHOP, wallets });
    expect(warn).toHaveBeenCalledTimes(1);
    expect(String(warn.mock.calls[0])).toContain('8192');
  });

  it('changes nothing in the answer it was given', async () => {
    const given = Object.freeze(answer({ display: Object.freeze({ qrUrl: CONSENT }) }));
    await offerGrantRequest(given, offer(), agent);
    expect(given).toEqual(answer({ display: { qrUrl: CONSENT } }));
  });
});
