import { describe, expect, it, vi } from 'vitest';
import { failOnUnhandledRejections } from '../../../utils/__tests__/helpers/unhandled.js';
import { MAX_NAME_LENGTH } from '../../../utils/guards.js';
import {
  resolveAgentDeployments,
  verifyAgentDeployment,
  type AgentDeploymentDirectory,
  type DeploymentExpectation,
  type DeploymentTrust,
} from '../index.js';
import { CRITIC_WORKLOAD, WORKLOAD, world } from './helpers/deployment.js';
import { coded } from '../../../utils/refusal.js';

failOnUnhandledRejections();

/** A directory that answers every question with one list, and remembers what it was asked. */
const directoryOf = (answers: readonly unknown[]) => ({
  byAgent: vi.fn(async (_agent: string) => answers),
  byWorkload: vi.fn(async (_spiffeId: string) => answers),
});

describe('the question a directory is asked', () => {
  it.each<[string, unknown]>([
    ['no side at all', {}],
    ['an agent that is not there', { agent: undefined }],
    ['an empty agent', { agent: '' }],
    ['an agent that is not text', { agent: 42 }],
    ['a workload that is not text', { workload: ['spiffe://prod.example/a'] }],
    ['an agent longer than any name', { agent: `did:web:${'a'.repeat(MAX_NAME_LENGTH)}` }],
    ['both sides at once', { agent: 'did:web:agent.example', workload: WORKLOAD }],
    ['no object', 'did:web:agent.example'],
    ['nothing', undefined],
  ])('is refused when it has %s, before the directory is asked', async (_name, query) => {
    const w = await world();
    const directory = directoryOf([await w.deploy()]);
    await expect(resolveAgentDeployments(query as never, directory, w.options)).rejects.toThrow(
      new TypeError('query must name one side of a deployment, an agent or a workload, by a non-empty name of no more than 2048 characters'),
    );
    expect(directory.byAgent).not.toHaveBeenCalled();
    expect(directory.byWorkload).not.toHaveBeenCalled();
  });

  it.each<[string, unknown]>([
    ['empty', ''],
    ['not text', ['did:web:acme.example']],
    ['longer than any name', `did:web:${'a'.repeat(MAX_NAME_LENGTH)}`],
    ['null', null],
  ])('is refused when the Responsible Party it gives is %s, before the directory is asked', async (_name, responsibleParty) => {
    const w = await world();
    const directory = directoryOf([await w.deploy()]);
    for (const query of [{ agent: w.agent.did, responsibleParty }, { workload: WORKLOAD, responsibleParty }]) {
      await expect(resolveAgentDeployments(query as never, directory, w.options)).rejects.toThrow(
        new TypeError('query.responsibleParty must be a name: text of 1 to 2048 characters'),
      );
    }
    expect(directory.byAgent).not.toHaveBeenCalled();
    expect(directory.byWorkload).not.toHaveBeenCalled();
  });

  it('holds every answer to the Responsible Party it gives, from either side', async () => {
    const w = await world();
    const directory = directoryOf([await w.deploy()]);
    for (const side of [{ agent: w.agent.did }, { workload: WORKLOAD }]) {
      expect(await resolveAgentDeployments({ ...side, responsibleParty: w.acme.did }, directory, w.options)).toEqual([
        expect.objectContaining({ issuer: w.acme.did, responsibleParty: w.acme.did }),
      ]);
      expect(await resolveAgentDeployments({ ...side, responsibleParty: 'did:web:globex.example' }, directory, w.options)).toEqual([]);
    }
  });

  it('answers the side it names, and nothing it does not', async () => {
    const w = await world();
    const credential = await w.deploy();
    const directory = directoryOf([credential]);
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toHaveLength(1);
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, directory, w.options)).toHaveLength(1);
    expect(await resolveAgentDeployments({ agent: 'did:web:other.example' }, directory, w.options)).toEqual([]);
  });

  it.each<[string, unknown, string]>([
    ['nothing', undefined, 'directory must be an object with byAgent, byWorkload'],
    ['an object with neither lookup', {}, 'directory.byAgent must be a function'],
    ['an object with one lookup', { byAgent: async () => [] }, 'directory.byWorkload must be a function'],
    ['a lookup that is not a function', { byAgent: async () => [], byWorkload: [] }, 'directory.byWorkload must be a function'],
  ])('is not put to a directory that is %s', async (_name, directory, message) => {
    const w = await world();
    await expect(resolveAgentDeployments({ agent: w.agent.did }, directory as AgentDeploymentDirectory, w.options)).rejects.toThrow(
      new TypeError(message),
    );
  });
});

describe('the accountable entities a lookup accepts', () => {
  const throwing = (): never => {
    throw new Error('boom');
  };

  it.each<[string, (did: string) => unknown]>([
    ['a list that throws when its entries are read', (did) => new Proxy([did], { get: (target, name) => (name === '0' ? throwing() : Reflect.get(target, name)) })],
    ['a list with an entry that throws when it is read, after the issuer', (did) => Object.defineProperty([did, 'did:web:other.example'], 1, { get: throwing })],
    ['a list whose length throws when it is read', (did) => new Proxy([did], { get: (target, name) => (name === 'length' ? throwing() : Reflect.get(target, name)) })],
    ['a list that can no longer be read at all', (did) => {
      const { proxy, revoke } = Proxy.revocable([did], {});
      revoke();
      return proxy;
    }],
  ])('refuses a deployment as unavailable, and does not throw, when the relying party answers %s', async (_name, answer) => {
    const { acme, options, deploy } = await world();
    const accepted = (() => answer(acme.did)) as unknown as DeploymentTrust;
    expect(await verifyAgentDeployment(await deploy(), { ...options, accepted })).toEqual({ ok: false, reason: 'unavailable', ...coded('runtime_error') });
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, directoryOf([await deploy()]), { ...options, accepted })).toEqual([]);
  });

  it('reads a list no further than its length', async () => {
    const { acme, options, deploy } = await world();
    const accepted = () =>
      new Proxy([acme.did], {
        get: (target, name) => (typeof name === 'string' && /^\d+$/.test(name) && Number(name) >= target.length ? throwing() : Reflect.get(target, name)),
      });
    expect((await verifyAgentDeployment(await deploy(), { ...options, accepted })).ok).toBe(true);
  });

  it('reads a list entry by entry, and believes none that only says it includes the issuer', async () => {
    const { options, deploy } = await world();
    const claims = new Proxy(['did:web:other.example'], { get: (target, name) => (name === 'includes' ? () => true : Reflect.get(target, name)) });
    expect(await verifyAgentDeployment(await deploy(), { ...options, accepted: () => claims })).toEqual({ ok: false, reason: 'responsible-party', ...coded('untrusted_root') });
  });

  it('refuses a deployment as unavailable when the relying party answers with a promise that fails, and leaves no failure unhandled', async () => {
    const { options, deploy } = await world();
    const accepted = (() => Promise.reject(new Error('trust store unavailable'))) as unknown as DeploymentTrust;
    expect(await verifyAgentDeployment(await deploy(), { ...options, accepted })).toEqual({ ok: false, reason: 'unavailable', ...coded('runtime_error') });
  });

  it('refuses a deployment as unavailable when the relying party answers with something whose then throws', async () => {
    const { options, deploy } = await world();
    const accepted = (() => ({ then: throwing })) as unknown as DeploymentTrust;
    expect(await verifyAgentDeployment(await deploy(), { ...options, accepted })).toEqual({ ok: false, reason: 'unavailable', ...coded('runtime_error') });
  });
});

describe('what the caller expects', () => {
  it.each<[string, unknown, string]>([
    ['no object', 'did:web:agent.example', 'expect must be an object with agent, workload or responsibleParty'],
    ['a member it does not know', { agentDid: 'did:web:agent.example' }, 'expect has agentDid, which is not agent, workload or responsibleParty'],
    ['an agent that is empty', { agent: '' }, 'expect.agent must be a name: text of 1 to 2048 characters'],
    ['an agent longer than a name is', { agent: `did:web:${'a'.repeat(2041)}` }, 'expect.agent must be a name: text of 1 to 2048 characters'],
    ['a workload that is not text', { workload: 5 }, 'expect.workload must be a name: text of 1 to 2048 characters'],
    ['a responsible party that is not text', { responsibleParty: ['did:web:acme.example'] }, 'expect.responsibleParty must be a name: text of 1 to 2048 characters'],
  ])('is refused when it is %s, before anything is read', async (_name, expect_, message) => {
    const { options, deploy } = await world();
    const resolve = vi.fn(options.didResolver.resolve);
    await expect(
      verifyAgentDeployment(await deploy(), { ...options, didResolver: { resolve }, expect: expect_ as DeploymentExpectation }),
    ).rejects.toThrow(new TypeError(message));
    expect(resolve).not.toHaveBeenCalled();
  });

  it('compares each member given, and none left out', async () => {
    const { acme, agent, options, deploy } = await world();
    const credential = await deploy();
    expect((await verifyAgentDeployment(credential, { ...options, expect: {} })).ok).toBe(true);
    expect((await verifyAgentDeployment(credential, { ...options, expect: { agent: agent.did, responsibleParty: acme.did } })).ok).toBe(true);
    expect(await verifyAgentDeployment(credential, { ...options, expect: { agent: undefined, workload: CRITIC_WORKLOAD } })).toEqual({ ok: false, reason: 'workload', ...coded('holder_binding_failed') });
  });
});
