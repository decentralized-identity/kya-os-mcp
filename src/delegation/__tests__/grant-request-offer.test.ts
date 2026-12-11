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
