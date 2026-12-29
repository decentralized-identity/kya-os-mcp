/**
 * What an operator is told, as their server connects, of the wallets they list that cannot show what a
 * tool asks for, before a person meets it.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkedPerson } from '../../checked-person/index.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { createKyaOsMiddleware } from '../with-kya-os.js';
import { ASKS, aWorld, nothingServed, requestService, SCOPE, shopOf, TOOL, WALLET, type World } from './helpers/checked-person-shop.js';
import { crypto, served } from './helpers/received-proof.js';

const OTHER_WALLET = 'did:web:other-wallet.example';
const CONSENT = 'https://shop.example/consent';

let world: World;
beforeAll(async () => { world = await aWorld(); });
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());
const errors = (): string[] => vi.mocked(logger.error).mock.calls.map(([line]) => String(line));
/** Let the reads a connection started come to their end. */
const settled = (): Promise<void> => new Promise((resolve) => { setTimeout(resolve, 5); });

/** A server that lists both wallets, wraps one tool and then connects; `documents` is what its resolver answers. */
async function connected(asks: boolean, documents: readonly unknown[], resolve = async (did: string) => (documents as DIDDocument[]).find(({ id }) => id === did) ?? null) {
  const read: string[] = [];
  const kyaos = createKyaOsMiddleware({
    identity: world.server.key,
    session: { sessionTtlMinutes: 60 },
    delegation: { trustedRootWallets: [WALLET, OTHER_WALLET], fetchProvider: nothingServed, didResolver: { resolve: (did) => { read.push(did); return resolve(did); } } },
  }, crypto);
  kyaos.wrapWithDelegation(TOOL, { scopeId: SCOPE, consentUrl: CONSENT, ...(asks ? { attestations: checkedPerson(ASKS) } : {}) }, async () => ({ content: [] }));
  expect(read).toEqual([]);
  await served(kyaos);
  return read;
}
const showing = (id: string, kinds?: unknown) => ({ id, service: [requestService(kinds)] });

describe('a server with a tool for checked people, as it connects', () => {
  it('tells its operator which wallet does not show the kind, and nothing of the one that does', async () => {
    await connected(true, [showing(WALLET, ['KYCCredential']), showing(OTHER_WALLET)]);
    await settled();
    expect(errors()).toEqual([expect.stringMatching(/did:web:other-wallet\.example.*KYCCredential/)]);
  });

  it('warns of a wallet it could not read, and says no more of it', async () => {
    await connected(true, [showing(WALLET, ['KYCCredential'])]);
    await settled();
    expect(errors()).toEqual([]);
    expect(vi.mocked(logger.warn).mock.calls.map(([line]) => String(line)).join()).toContain(OTHER_WALLET);
  });

  it('waits for none of it', async () => {
    const read = await connected(true, [], () => new Promise(() => undefined));
    expect(read).toEqual([WALLET, OTHER_WALLET]);
  });

  it('reads nothing where no tool asks', async () => {
    const read = await connected(false, []);
    await settled();
    expect(read).toEqual([]);
  });

  it('tells it at the first call that asks for a tool wrapped after that, once', async () => {
    const shop = await shopOf(world);
    shop.sayTheWalletShows();
    expect(shop.read).toEqual([]);
    for (let call = 0; call < 2; call += 1) await shop.ask();
    await settled();
    expect(errors()).toEqual([expect.stringContaining(WALLET)]);
  });
});
