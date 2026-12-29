/**
 * The refusal suite of `kya-person-grant-1` (`../person-grant-refusals.ts`): a fixed set of bad grants, each a good one with one defect, run through
 * a server's OWN check with its own settings. Startup enforcement requires explicit opt-in.
 */
import { describe, expect, it, vi } from 'vitest';
import { MemoryNonceCacheProvider } from '../../providers/memory.js';
import { NodeCryptoProvider } from '../../__tests__/utils/node-crypto-provider.js';
import { logger } from '../../logging/index.js';
import type { StatusListResolver } from '../../delegation/vc-verifier.types.js';
import { sharedWebvhVersionsSeen } from '../../delegation/did-webvh-seen.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { generateDidKeyFromBase64, didKeyFragment } from '../../utils/did-helpers.js';
import { createKyaOsMiddleware } from '../with-kya-os.js';
import { withKyaOs } from '../with-kya-os-server.js';
import { toMcpToolCallback } from '../mcp-tool-callback.js';
import { withTimersHeld } from './helpers/delegation-gate-server.js';
import { serveInProcess } from '../serve-in-process.js';
import { createPresentedGrantCheck, type PresentedGrantServer } from '../presented-grant-check.js';
import { PersonGrantRefusalError, personGrantRefusals, runPersonGrantRefusals } from '../testing/index.js';

const crypto = new NodeCryptoProvider();
const SERVER: PresentedGrantServer = { serverDid: 'did:web:shop.example', trustedRootWallets: ['did:web:real-wallet.example'] };

const checkOf = (delegation: Record<string, unknown> = {}, nonceCache = new MemoryNonceCacheProvider()) =>
  createPresentedGrantCheck({ cryptoProvider: crypto, nonceCache, delegation: delegation as never, statusListCacheTtlMs: 0 });

describe('a correct server', () => {
  it('refuses every bad grant for the rule it breaks, and admits the one good grant it is compared with', async () => {
    const report = await runPersonGrantRefusals(checkOf(), SERVER);
    expect(report.status).toBe('passed');
    expect(report.control).toBe('admitted');
    expect(report.cases).toHaveLength(22);
    expect(report.cases.filter((one) => one.outcome !== 'refused')).toEqual([]);
    for (const one of report.cases) expect(one.expected, one.name).toContain(one.code);
  });

  it('checks the fixture wallet and lists in isolation even with production signer assignments', async () => {
    const statusListIssuers = { 'did:web:real-wallet.example': ['https://lists.example'] };
    const report = await runPersonGrantRefusals(checkOf(), { ...SERVER, statusListIssuers });
    expect(report.status).toBe('passed');
    expect(report.control).toBe('admitted');
    expect(report.cases).toHaveLength(22);
  });

  it('has a case for each part of the profile: the note, the audience and end, the agent\'s proof taken once, and the status list', async () => {
    const { cases } = await runPersonGrantRefusals(checkOf(), SERVER);
    const names = new Set(cases.map((one) => one.name));
    for (const wanted of ['no entry note', 'a wallet the server does not list', 'no audience', 'an audience of another server', 'no end', 'an end that has passed', 'no holder proof', 'a proof used twice', 'a revoked entry', 'a list that cannot be read', 'a list another DID signed', 'no status entry']) {
      expect(names.has(wanted), wanted).toBe(true);
    }
  });
});

describe('the wallet list of the server', () => {
  it('is replaced for a probe, not read: a list a host gives as a function, which may read the network, is not called by a run', async () => {
    let calls = 0;
    const server: PresentedGrantServer = { serverDid: 'did:web:shop.example', trustedRootWallets: async () => { calls += 1; return ['did:web:real-wallet.example']; } };
    const report = await runPersonGrantRefusals(checkOf(), server);
    expect(report.status).toBe('passed');
    expect(calls).toBe(0);
  });
});

describe('a server that would admit a bad grant', () => {
  it('fails, naming the case, where its own status resolver says every entry is clear', async () => {
    const clearEverything: StatusListResolver = { checkStatus: async () => false };
    const report = await runPersonGrantRefusals(checkOf({ statusListResolver: clearEverything }), SERVER);
    expect(report.status).toBe('failed');
    // A resolver that clears everything admits each grant whose refusal rests on its answer: the revoked entry and the list no one can read.
    expect(report.cases.filter((one) => one.outcome === 'admitted').map((one) => one.name)).toEqual(['a revoked entry', 'a list that cannot be read']);
  });

  it('is told apart from one that cannot be exercised: a status resolver that says every entry is revoked leaves the whole run unexercised, never passed', async () => {
    const revokesEverything: StatusListResolver = { checkStatus: async () => true };
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const report = await runPersonGrantRefusals(checkOf({ statusListResolver: revokesEverything }), SERVER);
    expect(report.status).toBe('unexercised');
    expect(report.control).toBe('refused');
    expect(report.controlCode).toBe('delegation_revoked');
    expect(error).toHaveBeenCalledTimes(1);
    expect(String(error.mock.calls[0]![0])).toMatch(/delegation_revoked/);
    error.mockRestore();
  });
});

describe('what a run leaves behind', () => {
  it('writes no log line, uses none of the server\'s own replay store, and leaves its caches as they were', async () => {
    const store = new MemoryNonceCacheProvider();
    const consume = vi.spyOn(store, 'consume');
    const listKept = vi.spyOn(sharedWebvhVersionsSeen(), 'admitStatusList');
    // What an operator reads is what reaches the console, below the logger.
    const spies = (['debug', 'info', 'warn', 'error'] as const).map((level) => vi.spyOn(console, level).mockImplementation(() => undefined));
    logger.configure({ level: 'debug' });
    const report = await runPersonGrantRefusals(checkOf({}, store), SERVER);
    expect(report.status).toBe('passed');
    expect(spies.map((spy) => spy.mock.calls.length)).toEqual([0, 0, 0, 0]);
    expect(consume).not.toHaveBeenCalled();
    expect(listKept, 'the list times that every check of the process shares').not.toHaveBeenCalled();
    for (const spy of [...spies, listKept]) spy.mockRestore();
  });

  it('is nothing another run meets: a server whose run is under way passes, though another in its process starts one and signs its list later', async () => {
    const start = Date.now();
    const meanwhile: string[] = [];
    // A run signs its list first, and then the good grant with the server's own crypto: the other run comes between the two.
    class AnotherServerStarts extends NodeCryptoProvider {
      override async sign(...signed: Parameters<NodeCryptoProvider['sign']>): Promise<Uint8Array> {
        if (meanwhile.length === 0) {
          meanwhile.push('started');
          vi.setSystemTime(start + 1000);
          meanwhile.push((await runPersonGrantRefusals(checkOf(), { ...SERVER, serverDid: 'did:web:other-shop.example' })).status);
        }
        return super.sign(...signed);
      }
    }
    const check = createPresentedGrantCheck({ cryptoProvider: new AnotherServerStarts(), nonceCache: new MemoryNonceCacheProvider(), statusListCacheTtlMs: 0 });
    vi.useFakeTimers({ toFake: ['Date'], now: start });
    try {
      const { status, controlCode } = await runPersonGrantRefusals(check, SERVER);
      expect({ status, controlCode, meanwhile }).toEqual({ status: 'passed', controlCode: undefined, meanwhile: ['started', 'passed'] });
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('a probe cannot be switched on for a real call', () => {
  it('is no member a caller can set: a trust object carrying any probe-looking member changes nothing, and a real call that presents the probe\'s grant is refused', async () => {
    const check = checkOf();
    const captured: { grant?: string; note?: string } = {};
    const { createGrantFixtures } = await import('../person-grant-fixtures.js');
    const prepare = await createGrantFixtures(crypto, SERVER.serverDid);
    const good = await prepare();
    captured.grant = good.grant;
    captured.note = good.note;
    const verdict = await check.check({ toolName: 'probe.run', args: {}, grant: good.grant, entryNote: good.note, holderProof: good.proof }, { ...SERVER, probe: true, kit: {}, trustedRootWallets: ['did:web:real-wallet.example', 'did:web:wallet.probe.invalid'] } as never);
    expect(verdict.valid).toBe(false);
    // The DIDs of the probe are not anywhere a real call can resolve them.
    const real = await check.check({ toolName: 'probe.run', args: {}, grant: good.grant, entryNote: good.note, holderProof: good.proof }, SERVER);
    expect(real).toMatchObject({ valid: false });
  });

  it('exports nothing that registers a probe: no entry point of the package names the registry', async () => {
    const entries = await Promise.all([import('../../index.js'), import('../index.js'), import('../../delegation/index.js')]);
    const names = entries.flatMap((entry) => Object.keys(entry));
    expect(names.filter((name) => /probe(kit|trust|host)|registerProbe/i.test(name))).toEqual([]);
  });
});

describe('a run that cannot finish', () => {
  it.each([0, -1, Number.NaN, Infinity, 2 ** 31])('rejects an invalid run budget of %s before invoking hooks', async totalTimeoutMs => {
    const checkStatus = vi.fn(async () => false);
    await expect(runPersonGrantRefusals(checkOf({ statusListResolver: { checkStatus } }), SERVER, { totalTimeoutMs }))
      .rejects.toThrow(/totalTimeoutMs/);
    expect(checkStatus).not.toHaveBeenCalled();
  });

  it('is unfinished, not failed, where the server\'s own status resolver does not answer within its timeout, and is never silent', async () => {
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    const hangs: StatusListResolver = {
      checkStatus: () => {
        vi.advanceTimersByTime(100);
        return new Promise<boolean>(() => undefined);
      },
    };
    try {
      await withTimersHeld(async () => {
        const report = await runPersonGrantRefusals(checkOf({ statusListResolver: hangs, dependencyTimeoutMs: 100 }), SERVER);
        expect(report.status).toBe('unfinished');
        expect(report.control).toBe('unfinished');
        expect(error).toHaveBeenCalledTimes(1);
      });
    } finally {
      error.mockRestore();
    }
  });
});

describe('the report errors', () => {
  it('names every failed case in a PersonGrantRefusalError that carries the report', () => {
    const report = { status: 'failed', control: 'admitted', cases: [{ name: 'a revoked entry', rule: 'status', outcome: 'admitted', expected: ['delegation_revoked'] }], elapsedMs: 1 } as never;
    const error = new PersonGrantRefusalError(report);
    expect(error.message).toMatch(/a revoked entry/);
    expect(error.report).toBe(report);
  });
});

describe('a server that lists wallets, at its start', () => {
  const WALLET = 'did:web:real-wallet.example';
  /** A middleware over one fixed identity, so that servers built for one DID read grants alike. */
  async function gateOf(delegation: Record<string, unknown>) {
    const keys = await crypto.generateKeyPair();
    const did = generateDidKeyFromBase64(keys.publicKey);
    const identity = { did, kid: `${did}#${didKeyFragment(did)}`, ...keys };
    const make = (over: Record<string, unknown> = {}) =>
      createKyaOsMiddleware({ identity, session: { sessionTtlMinutes: 60 }, delegation: { trustedRootWallets: [WALLET], ...delegation, ...over } as never }, crypto);
    return { make, did };
  }
  const reply = async () => ({ content: [{ type: 'text' as const, text: 'ok' }] });
  const counting = () => {
    const counter = { asked: 0 };
    const resolver: StatusListResolver = { checkStatus: async () => { counter.asked += 1; return false; } };
    return { counter, resolver };
  };

  it('skips startup probes by default and runs an independent check on every deployment invocation', async () => {
    const isRevoked = vi.fn(async () => ({ revoked: false }));
    const { make } = await gateOf({ revocationChecker: { isRevoked } });
    const middleware = make();
    const local = serveInProcess(middleware);
    await local.tool('t', reply)({});
    expect(isRevoked).not.toHaveBeenCalled();
    expect(middleware.refusalReport?.()).toBeUndefined();
    const first = await runPersonGrantRefusals(middleware);
    const calls = isRevoked.mock.calls.length;
    expect(first.status).toBe('passed');
    expect(calls).toBeGreaterThan(0);
    expect((await runPersonGrantRefusals(middleware)).status).toBe('passed');
    expect(isRevoked).toHaveBeenCalledTimes(2 * calls);
    expect(middleware.refusalReport?.()).toBeUndefined();
    await local.close();
  });

  it('does not repeat the revocation probes for tool calls or equivalent starts', async () => {
    const isRevoked = vi.fn(async () => ({ revoked: false }));
    const { make } = await gateOf({ revocationChecker: { isRevoked }, refusalSuite: personGrantRefusals('strict') });
    const middleware = make();
    const tool = serveInProcess(middleware).tool('t', reply);
    await tool({});
    expect(middleware.refusalReport?.()?.status).toBe('passed');
    const calls = isRevoked.mock.calls.length;
    expect(calls).toBeGreaterThan(0);
    await tool({});
    await serveInProcess(make({ refusalSuite: personGrantRefusals('strict') })).tool('t', reply)({});
    expect(isRevoked).toHaveBeenCalledTimes(calls);
  });

  it('serves where its own check refuses every bad grant, and keeps the report', async () => {
    const { make } = await gateOf({ refusalSuite: personGrantRefusals('strict') });
    const kyaos = make();
    const local = serveInProcess(kyaos);
    expect(await local.tool('t', reply)({})).toBeDefined();
    expect(kyaos.refusalReport?.()?.status).toBe('passed');
    await local.close();
  });

  it('does not start where its own check would admit a bad grant: every call is refused with the report, and connect() of a real server rejects', async () => {
    const { resolver } = counting();
    const { make } = await gateOf({ statusListResolver: resolver, refusalSuite: personGrantRefusals('enforce') });
    const local = serveInProcess(make());
    await expect(local.tool('t', reply)({})).rejects.toBeInstanceOf(PersonGrantRefusalError);
    const server = new McpServer({ name: 'shop', version: '1.0.0' });
    const kyaos = await withKyaOs(server, { crypto, identity: (await gateOf({})).make().identity as never, delegation: { trustedRootWallets: [WALLET], statusListResolver: resolver, refusalSuite: personGrantRefusals('enforce') } });
    server.registerTool('t', { inputSchema: {} }, toMcpToolCallback(kyaos.wrapWithProof('t', reply)));
    await expect(server.connect({ start: async () => undefined, close: async () => undefined, send: async () => undefined } as never)).rejects.toBeInstanceOf(PersonGrantRefusalError);
  });

  it('checks strict policy before a raw transport starts when automatic proofs are disabled', async () => {
    const server = new McpServer({ name: 'shop', version: '1.0.0' });
    const start = vi.fn(async () => undefined);
    const delegation = {
      trustedRootWallets: [WALLET],
      statusListResolver: { checkStatus: async () => true },
      refusalSuite: personGrantRefusals('strict'),
    };
    const middleware = await withKyaOs(server, { crypto, proofAllTools: false, delegation });
    await expect(server.connect({ start, close: async () => {}, send: async () => {} })).rejects.toBeInstanceOf(PersonGrantRefusalError);
    expect(middleware.refusalReport?.()?.status).toBe('unexercised');
    expect(start).not.toHaveBeenCalled();
  });

  it('rejects a startup check installed after connect', async () => {
    const server = { isConnected: () => true, registerTool: vi.fn(), connect: vi.fn() };
    const delegation = { trustedRootWallets: [WALLET], refusalSuite: personGrantRefusals('strict') };
    await expect(withKyaOs(server, { crypto, proofAllTools: false, delegation })).rejects.toThrow(/before server\.connect/);
    expect(server.registerTool).not.toHaveBeenCalled();
  });

  it('keeps a startup failure for delayed in-process calls and close', async () => {
    const { make } = await gateOf({ statusListResolver: counting().resolver, refusalSuite: personGrantRefusals('strict') });
    const middleware = make();
    const local = serveInProcess(middleware);
    await vi.waitFor(() => expect(middleware.refusalReport?.()?.status).toBe('failed'));
    const handler = vi.fn(reply);
    await expect(local.tool('t', handler)({})).rejects.toBeInstanceOf(PersonGrantRefusalError);
    await expect(local.close()).rejects.toBeInstanceOf(PersonGrantRefusalError);
    expect(handler).not.toHaveBeenCalled();
  });

  it('serves under "warn", does not run under "off" or where no wallet is listed, and refuses to serve on a run that did not pass under "strict"', async () => {
    const { resolver, counter } = counting();
    const warn = await gateOf({ statusListResolver: resolver, refusalSuite: personGrantRefusals('warn') });
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    expect(await serveInProcess(warn.make()).tool('t', reply)({})).toBeDefined();
    expect(error).toHaveBeenCalled();
    error.mockRestore();
    const before = counter.asked;
    const off = await gateOf({ statusListResolver: resolver, refusalSuite: 'off' });
    expect(await serveInProcess(off.make()).tool('t', reply)({})).toBeDefined();
    const unlisted = await gateOf({ statusListResolver: resolver, refusalSuite: personGrantRefusals('strict') });
    expect(await serveInProcess(unlisted.make({ trustedRootWallets: undefined, trustedRootIssuers: ['did:web:acme.example'] })).tool('t', reply)({})).toBeDefined();
    expect(counter.asked).toBe(before);
    const revokesEverything: StatusListResolver = { checkStatus: async () => true };
    const strict = await gateOf({ statusListResolver: revokesEverything, refusalSuite: personGrantRefusals('strict') });
    const quiet = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    await expect(serveInProcess(strict.make()).tool('t', reply)({})).rejects.toBeInstanceOf(PersonGrantRefusalError);
    quiet.mockRestore();
  });

  it('runs once for a server and its settings however often it is built or started at once: fifty fresh gates, one run', async () => {
    const { resolver, counter } = counting();
    const { make } = await gateOf({ statusListResolver: resolver, refusalSuite: personGrantRefusals('warn') });
    const error = vi.spyOn(logger, 'error').mockImplementation(() => undefined);
    await Promise.all(Array.from({ length: 5 }, () => serveInProcess(make()).tool('t', reply)({})));
    const once = counter.asked;
    expect(once).toBeGreaterThan(0);
    for (let i = 0; i < 50; i += 1) await serveInProcess(make()).tool('t', reply)({});
    expect(counter.asked).toBe(once);
    // The same server DID with another setting is another run.
    await serveInProcess(make({ dependencyTimeoutMs: 4321 })).tool('t', reply)({});
    expect(counter.asked).toBeGreaterThan(once);
    error.mockRestore();
  });

  it('rejects invalid modes, bare mode strings and startup options on the standalone check', async () => {
    const { make } = await gateOf({});
    expect(() => personGrantRefusals('sometimes' as never)).toThrow(/personGrantRefusals/);
    for (const value of ['strict', false, null, {}, () => undefined]) {
      expect(() => make({ refusalSuite: value })).toThrow(/delegation\.refusalSuite/);
    }
    expect(() => checkOf({ refusalSuite: personGrantRefusals('warn') })).toThrow(/refusalSuite/);
  });
});
