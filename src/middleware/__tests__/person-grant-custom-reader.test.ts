/**
 * The refusal suite (`../person-grant-refusals.ts`) on a server that reads status lists with its own `statusListResolver`.
 * The suite's list is served nowhere, so a reader that takes only the lists it knows refuses it, and is right to: the suite
 * then reads its list itself, for its own grants and no other, and says so.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import type { DIDDocument, StatusListResolver } from '../../delegation/vc-verifier.types.js';
import { logger } from '../../logging/index.js';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { RefusalError } from '../../utils/refusal.js';
import { didKeyFragment, generateDidKeyFromBase64 } from '../../utils/did-helpers.js';
import { createPresentedGrantCheck, type PresentedGrantServer } from '../presented-grant-check.js';
import { serveInProcess } from '../serve-in-process.js';
import { personGrantRefusals, runPersonGrantRefusals } from '../testing/index.js';
import { createKyaOsMiddleware } from '../with-kya-os.js';
import { anAgent, entryNoteOf, entryOn, grantBy, listSignerService, personAt, proofBy, walletAt } from './helpers/entry-notes.js';

const crypto = new NodeCryptoProvider();
const WALLET = 'did:web:wallet.example';
const SERVER: PresentedGrantServer = { serverDid: 'did:web:shop.example', trustedRootWallets: [WALLET] };
const SUITE_LIST = 'https://lists.wallet.probe.invalid/status/1';
const SIGNER_CASE = 'a list another DID signed';

const checkOf = (statusListResolver?: StatusListResolver, more: Record<string, unknown> = {}) =>
  createPresentedGrantCheck({
    cryptoProvider: crypto,
    nonceCache: new MemoryNonceCacheProvider(),
    delegation: { ...(statusListResolver === undefined ? {} : { statusListResolver }), ...more } as never,
    statusListCacheTtlMs: 0,
  });

const entryOf = (status: unknown) => status as { statusListCredential: string; statusListIndex: string };

/** A reader of one wallet's lists alone, as a business that takes one wallet's grants writes it. */
const knownListsOnly = () => {
  const asked: string[] = [];
  const reader: StatusListResolver = {
    checkStatus: async (status) => {
      const { statusListCredential } = entryOf(status);
      asked.push(statusListCredential);
      if (!statusListCredential.startsWith('https://lists.wallet.example/')) throw new RefusalError('delegation_malformed', 'not a list of the wallet');
      return false;
    },
  };
  return { asked, reader };
};

const info = vi.spyOn(logger, 'info');
beforeEach(() => void info.mockImplementation(() => undefined));
afterEach(() => void info.mockReset());

describe('a server whose own reader refuses a list it does not know', () => {
  it('is judged on every case, with the suite\'s list read by the suite: the report says so, and one log line says why', async () => {
    const every = (await runPersonGrantRefusals(checkOf(), SERVER)).cases.map((one) => one.name);
    expect(every).toContain(SIGNER_CASE);
    const report = await runPersonGrantRefusals(checkOf(knownListsOnly().reader), SERVER);
    expect(report.cases.filter((one) => one.outcome !== 'refused')).toEqual([]);
    expect(report).toMatchObject({ status: 'passed', control: 'admitted', customStatusReader: 'refused' });
    expect(report.cases.map((one) => one.name)).toEqual(every);
    expect(info).toHaveBeenCalledTimes(1);
    expect(String(info.mock.calls[0]![0])).toMatch(/statusListResolver.*not a list of the wallet/);
  });

  it('starts under "strict"', async () => {
    const keys = await crypto.generateKeyPair();
    const did = generateDidKeyFromBase64(keys.publicKey);
    const kyaos = createKyaOsMiddleware(
      {
        identity: { did, kid: `${did}#${didKeyFragment(did)}`, ...keys },
        session: { sessionTtlMinutes: 60 },
        delegation: { trustedRootWallets: [WALLET], statusListResolver: knownListsOnly().reader, refusalSuite: personGrantRefusals('strict') },
      } as never,
      crypto,
    );
    const answered = { content: [{ type: 'text' as const, text: 'ok' }] };
    expect(await serveInProcess(kyaos).tool('t', async () => answered)({})).toBeDefined();
    expect(kyaos.refusalReport?.()).toMatchObject({ status: 'passed', customStatusReader: 'refused' });
  });

  it('is still found where it clears an entry of a list it said it cannot read', async () => {
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const reader: StatusListResolver = {
      checkStatus: async (status) => {
        if (entryOf(status).statusListIndex === '3') throw new Error('not found');
        return false;
      },
    };
    const report = await runPersonGrantRefusals(checkOf(reader), SERVER);
    expect(report.status).toBe('failed');
    expect(report.cases.filter((one) => one.outcome === 'admitted').map((one) => one.name)).toEqual(['a revoked entry']);
    error.mockRestore();
  });
});

describe('a server whose own reader answers for the suite\'s list', () => {
  it('is judged by those answers on every case but the signer of a list, which the reader is never asked about', async () => {
    const reader: StatusListResolver = {
      checkStatus: async (status) => {
        if (entryOf(status).statusListCredential !== SUITE_LIST) throw new Error('not found');
        return entryOf(status).statusListIndex === '7';
      },
    };
    const every = (await runPersonGrantRefusals(checkOf(), SERVER)).cases.map((one) => one.name);
    const report = await runPersonGrantRefusals(checkOf(reader), SERVER);
    expect(report.cases.filter((one) => one.outcome !== 'refused')).toEqual([]);
    expect(report).toMatchObject({ status: 'passed', customStatusReader: 'answered' });
    expect(report.cases.map((one) => one.name)).toEqual(every.filter((name) => name !== SIGNER_CASE));
    expect(info).not.toHaveBeenCalled();
  });

  it('is not covered for: where it reads the good entry and fails on the revoked one, that case is left unexercised', async () => {
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const reader: StatusListResolver = {
      checkStatus: async (status) => {
        if (entryOf(status).statusListIndex === '7') throw new Error('not found');
        return false;
      },
    };
    const report = await runPersonGrantRefusals(checkOf(reader), SERVER);
    expect(report.cases.find((one) => one.name === 'a revoked entry')).toMatchObject({ outcome: 'unexercised', code: 'status_unavailable' });
    expect(report.customStatusReader).toBe('answered');
    error.mockRestore();
  });
});

describe('the suite\'s own list', () => {
  it('answers for no real grant: one that names it is refused by the server\'s own reader, before a run and after it', async () => {
    const [wallet, person, agent] = await Promise.all([walletAt(WALLET), personAt('did:web:person.example'), anAgent()]);
    const documents = new Map<string, DIDDocument>([wallet.document, person.document([listSignerService(WALLET)])].map((document) => [document.id, document]));
    const { asked, reader } = knownListsOnly();
    const check = checkOf(reader, { didResolver: { resolve: async (did: string) => documents.get(did) ?? null } });
    const call = { toolName: 'orders.place', args: { item: 'tea' } };
    // Entry 3 of the suite's list is clear: were the suite to answer here, the grant would be taken.
    const present = async (list: string) => {
      const grant = await grantBy(person, agent.did, { ...entryOn(list), id: `${list}#3`, statusListIndex: '3' }, SERVER.serverDid);
      const holderProof = await proofBy(agent, { ...call, audience: SERVER.serverDid, grant: grant.jwt });
      const verdict = await check.check({ ...call, grant: grant.jwt, entryNote: await entryNoteOf(wallet, grant), holderProof }, SERVER);
      return verdict.valid ? 'valid' : verdict.code;
    };
    // The same grant on a list the reader knows is taken, so what refuses the other is the list it names.
    expect(await present('https://lists.wallet.example/1')).toBe('valid');
    expect(await present(SUITE_LIST)).toBe('delegation_malformed');
    expect((await runPersonGrantRefusals(check, SERVER)).status).toBe('passed');
    asked.length = 0;
    expect(await present(SUITE_LIST)).toBe('delegation_malformed');
    expect(asked).toEqual([SUITE_LIST]);
  });

  it('is said to be read by nobody\'s own reader where the server has none', async () => {
    expect(await runPersonGrantRefusals(checkOf(), SERVER)).not.toHaveProperty('customStatusReader');
    expect(info).not.toHaveBeenCalled();
  });
});
