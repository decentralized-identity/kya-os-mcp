/**
 * `verifyOrHints` on a server that takes grants from people's wallets: its answer names the server and
 * the wallets it lists, and holds the grant request it signed for the agent it was asked about.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { anAgent, serverAt, SHOP, WALLET } from '../../delegation/__tests__/helpers/grant-requests.js';
import { readGrantRequest } from '../../delegation/grant-request.js';
import { logger } from '../../logging/index.js';
import type { AgentIdentity } from '../../providers/base.js';
import { MemoryResumeTokenStore, verifyOrHints, type AuthHandshakeConfig } from '../handshake.js';

let key: AgentIdentity;
let agent: string;
beforeAll(async () => {
  ({ key } = await serverAt());
  agent = await anAgent();
});
afterEach(() => vi.restoreAllMocks());

const config = (grantRequest?: AuthHandshakeConfig['grantRequest'], valid = false): AuthHandshakeConfig => ({
  delegationVerifier: { verify: async () => ({ valid, reason: 'No delegation' }) },
  resumeTokenStore: new MemoryResumeTokenStore(),
  authorization: { authorizationUrl: 'https://shop.example/consent' },
  ...(grantRequest === undefined ? {} : { grantRequest }),
});
const hints = async (grantRequest?: AuthHandshakeConfig['grantRequest'], scopes = ['notes:write', 'notes:read']) =>
  (await verifyOrHints(agent, scopes, config(grantRequest))).authError!;

describe('verifyOrHints with grantRequest', () => {
  it('holds a request the server signed for the agent and its scopes, in the link and the QR code too', async () => {
    const answer = await hints({ identity: key, wallets: [WALLET], maxGrantSeconds: 3600 });
    expect(answer).toMatchObject({ error: 'needs_authorization', audience: SHOP, wallets: [WALLET], scopes: ['notes:write', 'notes:read'] });
    expect(readGrantRequest(answer.signedRequest)).toMatchObject({
      iss: SHOP, sub: agent, scopes: ['notes:read', 'notes:write'], maxGrantSeconds: 3600,
    });
    const link = new URL(answer.authorizationUrl);
    expect(link.searchParams.get('resume_token')).toBe(answer.resumeToken);
    expect(link.hash).toBe(`#request=${answer.signedRequest}`);
    expect(answer.display?.qrUrl).toBe(answer.authorizationUrl);
  });

  it("names the host's own page for that request, where the host has one", async () => {
    const approvalPage = async (signed: string): Promise<string> => `https://shop.example/approve#${readGrantRequest(signed)!.jti}`;
    const answer = await hints({ identity: key, wallets: [WALLET], approvalPage });
    expect(answer.approvalUrl).toBe(`https://shop.example/approve#${readGrantRequest(answer.signedRequest)!.jti}`);
  });

  it('answers without one, and tells the operator why, for a scope a person cannot be asked for', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const answer = await hints({ identity: key, wallets: [WALLET] }, ['Notes']);
    expect(answer).toMatchObject({ error: 'needs_authorization', audience: SHOP });
    expect(answer).not.toHaveProperty('signedRequest');
    expect(warn.mock.calls.map(([line]) => String(line))).toEqual([expect.stringMatching(/scopes/)]);
  });

  it('is what it was without the setting', async () => {
    const answer = await hints();
    expect(Object.keys(answer).sort()).toEqual(['authorizationUrl', 'display', 'error', 'expiresAt', 'message', 'resumeToken', 'scopes']);
    expect(new URL(answer.authorizationUrl).hash).toBe('');
  });
});
