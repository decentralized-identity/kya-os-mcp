/**
 * An agent's two calls of a wallet, at the edges a whole agent does not reach: where its address is, what
 * its proof is addressed to, and an answer that is slow, long, or not the one asked for.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { crypto } from '../../middleware/__tests__/helpers/received-proof.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { FetchProvider } from '../../providers/base.js';
import type { DetachedProof } from '../../types/protocol.js';
import { collect, handIn, walletAddress, type WalletCaller } from '../wallet-client.js';
import { agentKey } from './helpers/world.js';

beforeEach(() => void vi.spyOn(logger, 'warn').mockImplementation(() => undefined));
afterEach(() => vi.restoreAllMocks());

const WALLET = 'did:web:wallet.example:people';
const ID = 'AAAAAAAAAAAAAAAAAAAAAAAA';

/** A wallet whose service is at `origin`, which answers every POST with `answer`, and a caller of it. */
async function aWallet({ origin = 'https://api.wallet.example:8443', answer, development = false, timeoutMs = 5_000 }: {
  origin?: string; answer?: (url: string) => Response | Promise<Response>; development?: boolean; timeoutMs?: number;
} = {}) {
  const sheet = `${origin}/approve/`;
  const taken = { id: ID, created: 1, expires: 301, url: `${sheet}#request=${ID}` };
  const sent: { url: string; init: RequestInit; body: Record<string, unknown> }[] = [];
  class Provider extends FetchProvider {
    async resolveDID(): Promise<DIDDocument> {
      const service = [{ id: '#grant-requests', type: 'KyaOsGrantRequests', serviceEndpoint: { requests: `${origin}/agent-requests`, sheet } }];
      return { id: WALLET, service } as unknown as DIDDocument;
    }
    async fetchStatusList(): Promise<null> { return null; }
    async fetchDelegationChain(): Promise<never[]> { return []; }
    async fetch(url: string, init: RequestInit = {}): Promise<Response> {
      sent.push({ url, init, body: JSON.parse(init.body as string) as Record<string, unknown> });
      return answer?.(url) ?? Response.json(taken, { status: 201 });
    }
  }
  const caller: WalletCaller = { identity: await agentKey(), crypto, fetchProvider: new Provider(), development, timeoutMs };
  return {
    sent, taken,
    ask: async () => handIn(await walletAddress(WALLET, caller), 'the request', {}, caller),
    collect: async (code?: string) => collect(await walletAddress(WALLET, caller), ID, code, caller),
  };
}

describe("an agent's calls of a wallet", () => {
  it('go to the address its document names, with a proof addressed to the did:web of that origin', async () => {
    const wallet = await aWallet();
    expect(await wallet.ask()).toEqual({ id: ID, expires: 301, url: wallet.taken.url });
    const [{ url, init, body }] = wallet.sent as [(typeof wallet.sent)[0]];
    expect(url).toBe('https://api.wallet.example:8443/agent-requests');
    expect(init).toMatchObject({ method: 'POST', headers: { 'content-type': 'application/json' } });
    expect((body.proof as DetachedProof).meta.audience).toBe('did:web:api.wallet.example%3A8443');
  });

  it('are not carried on to another origin, and keep to POST on their own', async () => {
    const moved = await aWallet({
      answer: (url) => (new URL(url).pathname === '/agent-requests' ? new Response(null, { status: 308, headers: { location: '/v2/requests' } }) : Response.json(moved.taken, { status: 201 })),
    });
    expect(await moved.ask()).toMatchObject({ id: ID });
    expect(moved.sent.map(({ url, init }) => [new URL(url).pathname, init.method, init.redirect])).toEqual([
      ['/agent-requests', 'POST', 'manual'], ['/v2/requests', 'POST', 'manual'],
    ]);
    const away = await aWallet({ answer: () => new Response(null, { status: 308, headers: { location: 'https://bank.example/' } }) });
    await expect(away.ask()).rejects.toMatchObject({ fault: 'wallet_unavailable' });
    expect(away.sent).toHaveLength(1);
  });

  it.each<[string, (wallet: { taken: Record<string, unknown> }) => Response]>([
    ['a page with no request in its fragment', ({ taken }) => Response.json({ ...taken, url: String(taken.url).split('#')[0] }, { status: 201 })],
    ['an answer that does not say it took the request', ({ taken }) => Response.json(taken, { status: 200 })],
    ['an answer longer than one is', ({ taken }) => Response.json({ ...taken, more: 'a'.repeat(262_144) }, { status: 201 })],
    ['an answer that is not JSON', () => new Response('<html>', { status: 201 })],
  ])('take no %s', async (_what, made) => {
    const wallet: Awaited<ReturnType<typeof aWallet>> = await aWallet({ answer: () => made(wallet) });
    await expect(wallet.ask()).rejects.toMatchObject({ fault: 'wallet_unavailable' });
  });

  it('read a status that says nothing of the request as a wallet that cannot be asked now', async () => {
    for (const status of [204, 502]) {
      await expect((await aWallet({ answer: () => new Response(null, { status }) })).collect()).rejects.toMatchObject({ fault: 'wallet_unavailable' });
    }
  });

  it('wait no longer than they were told', async () => {
    const wallet = await aWallet({ answer: () => new Promise(() => undefined), timeoutMs: 30 });
    await expect(wallet.ask()).rejects.toMatchObject({ fault: 'wallet_unavailable' });
    await vi.waitFor(() => expect(wallet.sent[0]!.init.signal!.aborted).toBe(true));
  });

  it.each(['http://127.0.0.1:4433', 'https://wallet.localhost:4433'])('reach a wallet at %s in development alone', async (origin) => {
    await expect((await aWallet({ origin })).ask()).rejects.toMatchObject({ fault: 'wallet_unavailable' });
    expect(await (await aWallet({ origin, development: true })).ask()).toMatchObject({ id: ID });
  });
});
