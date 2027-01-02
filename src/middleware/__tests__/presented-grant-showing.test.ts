/**
 * What a person showed, as `createPresentedGrantCheck` checks it for a host with a gate of its own: the
 * gate's own check, with the server's identity said with each call.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkedPerson } from '../../checked-person/index.js';
import type { DIDDocument } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import type { CredentialStatus } from '../../types/protocol.js';
import { createPresentedGrantCheck, type PresentedGrantCall, type PresentedGrantServer } from '../presented-grant-check.js';
import { approve, ASKS, aWorld, CHECK_LIST, ISSUER, nothingServed, requestIn, SHOP, shopOf, TOOL, WALLET, type Given, type World } from './helpers/checked-person-shop.js';
import { proofBy } from './helpers/entry-notes.js';
import { crypto } from './helpers/received-proof.js';

const CHECK = checkedPerson(ASKS);
let world: World;
let made: Given;
let server: PresentedGrantServer;
beforeAll(async () => {
  world = await aWorld();
  made = await approve(world, requestIn(await (await shopOf(world)).ask()));
  server = { serverDid: SHOP, trustedRootWallets: [WALLET], identity: world.server.key };
});
beforeEach(() => {
  vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  vi.spyOn(logger, 'error').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());

/** The verdict on a call of the tool with what the wallet gave, changed as a case asks. `list` is what the list of the credential answers. */
async function verdictOn(changes: Partial<PresentedGrantCall> = {}, to: PresentedGrantServer = server, list: 'good' | 'revoked' | 'fails' = 'good') {
  const documents = [world.server.document, world.wallet.document, world.person.published, world.issuer.document] as DIDDocument[];
  const read: string[] = [];
  const check = createPresentedGrantCheck({
    cryptoProvider: crypto,
    nonceCache: new MemoryNonceCacheProvider(),
    delegation: {
      fetchProvider: nothingServed,
      didResolver: { resolve: async (did) => { read.push(did); return documents.find(({ id }) => id === did) ?? null; } },
      statusListResolver: {
        checkStatus: async ({ statusListCredential }: CredentialStatus) => {
          if (statusListCredential !== CHECK_LIST || list === 'good') return false;
          if (list === 'fails') throw new Error('connect ECONNREFUSED 10.1.2.3:443');
          return true;
        },
      },
    },
  });
  const { grant: { jwt }, entryNote, showing } = made;
  const holderProof = await proofBy(world.agent, { toolName: TOOL, audience: SHOP, grant: jwt });
  const verdict = await check.check({ toolName: TOOL, args: {}, grant: jwt, entryNote, holderProof, showing, attestations: CHECK, ...changes }, to);
  return { verdict, read };
}

describe('a call of a tool for checked people, checked for its host', () => {
  it('is valid with what the person showed, and says what it came to', async () => {
    expect((await verdictOn()).verdict).toMatchObject({ valid: true, holder: 'bound', attestations: [{ type: 'KYCCredential', issuer: ISSUER, level: 'IAL2' }] });
  });

  it.each([['nothing shown', { showing: undefined }, 'good'], ['a credential withdrawn since', {}, 'revoked']] as const)('is refused with %s, at a stage of its own, with words for the caller and words for the log', async (_what, changes, list) => {
    const { verdict } = await verdictOn(changes, server, list);
    expect(verdict).toMatchObject({
      valid: false, stage: 'showing', transient: false, reason: expect.stringMatching(/KYCCredential.*IAL2/), why: expect.any(String), grant: { agentDid: world.agent.did },
    });
    expect(verdict).not.toHaveProperty('unchecked');
  });

  it('is said to be unchecked where the list cannot be read just now', async () => {
    const { verdict } = await verdictOn({}, server, 'fails');
    expect(verdict).toMatchObject({ valid: false, stage: 'showing', code: 'status_unavailable', transient: true, unchecked: true });
    expect(JSON.stringify(verdict)).not.toContain('10.1.2.3');
  });

  it('reads none of what was shown for a tool that asks for nothing', async () => {
    const { verdict, read } = await verdictOn({ attestations: undefined });
    expect(verdict).toMatchObject({ valid: true });
    expect(verdict).not.toHaveProperty('attestations');
    expect(read).not.toContain(ISSUER);
  });

  it.each([
    ['no identity', () => ({ ...server, identity: undefined })],
    ["another server's identity", () => ({ ...server, identity: { ...world.server.key, did: 'did:web:other.example' } })],
  ])('is refused where its server is given with %s, which its operator is told', async (_what, to) => {
    expect((await verdictOn({}, to())).verdict).toMatchObject({ valid: false, stage: 'grant', code: 'configuration_error' });
    expect(vi.mocked(logger.error).mock.calls.map(([line]) => String(line)).join()).toMatch(/identity/);
  });
});
