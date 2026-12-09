import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_DIRECTORY_WAIT_MS,
  MAX_DIRECTORY_ANSWERS,
  MAX_DIRECTORY_ISSUER_WAITS,
  resolveAgentDeployments,
  verifyAgentDeployment,
  type AgentDeploymentCredential,
  type AgentDeploymentDirectory,
  type AgentDeploymentVerifyOptions,
  type DeploymentTrust,
} from '../index.js';
import { createTestIdentity, testDidResolver } from '../testing.js';
import { CRITIC_WORKLOAD, T0, WORKLOAD, world } from './helpers/deployment.js';

describe('resolution in both directions', () => {
  /** A directory that answers every question with one list, and remembers what it was asked. */
  const directoryOf = (answers: unknown) => ({
    byAgent: vi.fn(async (_agent: string) => answers as readonly unknown[]),
    byWorkload: vi.fn(async (_spiffeId: string) => answers as readonly unknown[]),
  });

  it('resolves an agent to the workloads it runs as, and a workload to the agents that run as it', async () => {
    const w = await world();
    const critic = await createTestIdentity();
    const planner = await w.deploy();
    const batch = await w.deploy({ workload: 'spiffe://prod.example/ns/batch/sa/planner' });
    const shared = await w.deploy({ agent: critic.did });
    const elsewhere = await w.deploy({ agent: critic.did, workload: CRITIC_WORKLOAD });
    // The directory answers every question with everything it has.
    const directory = directoryOf([planner, batch, shared, elsewhere]);

    const workloads = await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options);
    expect(workloads.map((deployment) => deployment.workload.id)).toEqual([WORKLOAD, 'spiffe://prod.example/ns/batch/sa/planner']);
    const agents = await resolveAgentDeployments({ workload: WORKLOAD }, directory, w.options);
    expect(agents.map((deployment) => deployment.agent)).toEqual([w.agent.did, critic.did]);

    // From either side it is the same credential, verified as a relying party verifies it.
    const verified = await verifyAgentDeployment(planner, w.options);
    expect(verified.ok).toBe(true);
    expect(workloads[0]).toEqual(verified.ok && verified.deployment);
    expect(agents[0]).toEqual(workloads[0]);
  });

  it('asks the directory about the side it was asked about, and only that', async () => {
    const w = await world();
    const directory = directoryOf([await w.deploy()]);
    await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options);
    expect(directory.byAgent).toHaveBeenCalledTimes(1);
    expect(directory.byAgent).toHaveBeenCalledWith(w.agent.did);
    expect(directory.byWorkload).not.toHaveBeenCalled();
    await resolveAgentDeployments({ workload: WORKLOAD }, directory, w.options);
    expect(directory.byWorkload).toHaveBeenCalledTimes(1);
    expect(directory.byWorkload).toHaveBeenCalledWith(WORKLOAD);
    expect(directory.byAgent).toHaveBeenCalledTimes(1);
  });

  it('drops an answer about another agent or another workload than the one asked', async () => {
    const w = await world();
    const critic = await createTestIdentity();
    const theirs = await w.deploy({ agent: critic.did, workload: CRITIC_WORKLOAD });
    const directory = directoryOf([theirs]);
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toEqual([]);
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, directory, w.options)).toEqual([]);
    // The same answer to the question it does answer is a deployment.
    expect(await resolveAgentDeployments({ agent: critic.did }, directory, w.options)).toHaveLength(1);
    expect(await resolveAgentDeployments({ workload: CRITIC_WORKLOAD }, directory, w.options)).toHaveLength(1);
  });

  it('believes nothing a directory answers until it has verified: what is forged, unaccepted, expired or no credential is dropped, and the good one beside it is kept', async () => {
    const w = await world();
    const mallory = await createTestIdentity('did:web:mallory.example');
    const good = await w.deploy();
    // The entity's credential, edited to say its agent runs as the admin workload.
    const forged = structuredClone(good);
    forged.credentialSubject.workload.spiffeId = 'spiffe://prod.example/ns/agents/sa/admin';
    // A genuine credential that says the same, from an entity nobody accepts for this trust domain.
    const unaccepted = await w.deploy({ workload: 'spiffe://prod.example/ns/agents/sa/admin' }, mallory.signer);
    const expired = await w.deploy({ workload: 'spiffe://prod.example/ns/agents/sa/retired', validFrom: T0 - 120_000, validUntil: T0 - 60_000 });
    const planted = [forged, unaccepted, expired, { junk: true }, null, 'a credential', 42];
    const options = { ...w.options, didResolver: testDidResolver(w.acme, mallory) };

    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf([...planted, good, ...planted]), options);
    expect(resolved.map((deployment) => deployment.workload.id)).toEqual([WORKLOAD]);
    expect(resolved[0]?.id).toBe(good.id);
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directoryOf(planted), options)).toEqual([]);
  });

  it('resolves nothing once the deployment has run out', async () => {
    const w = await world();
    const directory = directoryOf([await w.deploy({ validUntil: T0 + 300_000 })]);
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toHaveLength(1);
    w.advance(400);
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toEqual([]);
  });

  it.each<[string, () => unknown]>([
    ['throws', () => {
      throw new Error('directory unavailable');
    }],
    ['fails later', () => Promise.reject(new Error('directory unavailable'))],
  ])('takes a directory that %s to have answered nothing', async (_name, answer) => {
    const w = await world();
    const failing = { byAgent: answer, byWorkload: answer } as unknown as AgentDeploymentDirectory;
    expect(await resolveAgentDeployments({ agent: w.agent.did }, failing, w.options)).toEqual([]);
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, failing, w.options)).toEqual([]);
  });

  it.each<[string, (credential: AgentDeploymentCredential) => unknown]>([
    ['null', () => null],
    ['nothing', () => undefined],
    ['an object', (credential) => ({ deployments: [credential] })],
    ['an object that looks like a list', (credential) => ({ 0: credential, length: 1 })],
    ['the credential itself, in no list', (credential) => credential],
    ['text', () => 'no deployments'],
    ['a list written out as text', (credential) => JSON.stringify([credential])],
    ['a number', () => 20_000],
    ['a set', (credential) => new Set([credential])],
  ])('takes a directory that answers %s to have answered nothing, and does not throw', async (_name, answer) => {
    const w = await world();
    const directory = directoryOf(answer(await w.deploy())) as unknown as AgentDeploymentDirectory;
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toEqual([]);
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, directory, w.options)).toEqual([]);
  });

  it('takes a directory that answers at once as it takes one that answers later', async () => {
    const w = await world();
    const credential = await w.deploy();
    const directory: AgentDeploymentDirectory = { byAgent: () => [credential], byWorkload: () => Object.freeze([credential]) };
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toHaveLength(1);
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, directory, w.options)).toHaveLength(1);
  });

  it('counts a credential answered twice as one deployment', async () => {
    const w = await world();
    const credential = await w.deploy();
    // The same document with its members in another order is the same credential.
    const backwards = Object.fromEntries(Object.entries(credential).reverse());
    const another = await w.deploy({ workload: 'spiffe://prod.example/ns/batch/sa/planner' });
    const resolved = await resolveAgentDeployments(
      { agent: w.agent.did },
      directoryOf([credential, credential, another, backwards, structuredClone(credential), another]),
      w.options,
    );
    expect(resolved.map((deployment) => deployment.id)).toEqual([credential.id, another.id]);
  });

  it('looks at the first 64 answers and at none after them', async () => {
    const w = await world();
    expect(MAX_DIRECTORY_ANSWERS).toBe(64);
    // The last answer is from a second accepted entity, so a resolver sees whether anyone looked at it.
    const late = await createTestIdentity('did:web:late.example');
    const resolve = vi.fn(testDidResolver(w.acme, late).resolve);
    const accepted = vi.fn((trustDomain: string) => (trustDomain === 'prod.example' ? [w.acme.did, late.did] : undefined));
    const first = await w.deploy();
    const last = await w.deploy({ workload: 'spiffe://prod.example/ns/batch/sa/planner' }, late.signer);
    const ask = (before: number) =>
      resolveAgentDeployments(
        { agent: w.agent.did },
        directoryOf([...Array.from({ length: before }, () => first), last]),
        { didResolver: { resolve }, accepted, now: w.now },
      );

    // The sixty-fourth answer is looked at.
    expect((await ask(MAX_DIRECTORY_ANSWERS - 1)).map((deployment) => deployment.issuer)).toEqual([w.acme.did, late.did]);
    expect(accepted).toHaveBeenCalledTimes(MAX_DIRECTORY_ANSWERS);
    expect(resolve).toHaveBeenCalledWith(late.did);
    accepted.mockClear();
    resolve.mockClear();
    // The sixty-fifth is not: nobody is asked whose word it is, and no DID is resolved for it.
    expect((await ask(MAX_DIRECTORY_ANSWERS)).map((deployment) => deployment.issuer)).toEqual([w.acme.did]);
    expect(accepted).toHaveBeenCalledTimes(MAX_DIRECTORY_ANSWERS);
    expect(resolve).not.toHaveBeenCalledWith(late.did);
  });

  it('checks no more answers for twenty thousand than for sixty-four, and resolves their one issuer once', async () => {
    const w = await world();
    const resolve = vi.fn(w.options.didResolver.resolve);
    const accepted = vi.fn(w.accepted);
    const credential = await w.deploy();
    const flood = Array.from({ length: 20_000 }, () => credential);
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf(flood), { ...w.options, accepted, didResolver: { resolve } });
    expect(resolved).toHaveLength(1);
    expect(accepted).toHaveBeenCalledTimes(MAX_DIRECTORY_ANSWERS);
    expect(resolve).toHaveBeenCalledTimes(1);
  });

  it('resolves each issuer at most once for one question, whatever its answer was', async () => {
    const w = await world();
    const globex = await createTestIdentity('did:web:globex.example');
    const resolver = testDidResolver(w.acme, globex);
    const asked: string[] = [];
    const didResolver = {
      resolve: (did: string) => {
        asked.push(did);
        return did === globex.did ? Promise.reject(new Error('globex resolver unavailable')) : resolver.resolve(did);
      },
    };
    const accepted: DeploymentTrust = () => [w.acme.did, globex.did];
    const theirs = await Promise.all([1, 2, 3].map((n) => w.deploy({ workload: `spiffe://prod.example/ns/batch/sa/globex-${n}` }, globex.signer)));
    const ours = await Promise.all([1, 2, 3].map((n) => w.deploy({ workload: `spiffe://prod.example/ns/batch/sa/acme-${n}` })));
    const answers = theirs.flatMap((one, index) => [one, ours[index]]);
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf(answers), { ...w.options, accepted, didResolver });
    expect(resolved.map((deployment) => deployment.id)).toEqual(ours.map((credential) => credential.id));
    expect(asked).toEqual([globex.did, w.acme.did]);
  });

  it('waits for each issuer once, and for no more than eight in all, however many answers name an issuer that does not answer', async () => {
    const w = await world();
    // Sixty-four answers, each from an issuer of its own, none of whose DIDs ever resolves.
    const issuers = await Promise.all(Array.from({ length: MAX_DIRECTORY_ANSWERS }, (_, index) => createTestIdentity(`did:web:issuer-${index}.example`)));
    const answers = await Promise.all(issuers.map((issuer, index) => w.deploy({ workload: `spiffe://prod.example/ns/batch/sa/w-${index}` }, issuer.signer)));
    let resolutions = 0;
    const silent = {
      resolve: () => {
        resolutions += 1;
        return new Promise<never>(() => {});
      },
    };
    const accepted: DeploymentTrust = () => issuers.map((issuer) => issuer.did);
    // Waits long beside the signature checks, so that what is measured is the waits, on a busy machine too.
    const keyWaitMs = 150;
    const started = performance.now();
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directoryOf(answers), { ...w.options, accepted, didResolver: silent, keyWaitMs })).toEqual([]);
    // A wait of its own for each of the sixty-four would come to 9.6 s; eight of them come to 1.2 s.
    expect(performance.now() - started).toBeLessThan(2 * MAX_DIRECTORY_ISSUER_WAITS * keyWaitMs);
    expect(MAX_DIRECTORY_ISSUER_WAITS).toBe(8);
    // Once eight waits are spent, no other issuer is asked about. The signature checks take some of
    // them, so how many issuers are asked within them depends on how fast the machine is.
    expect(resolutions).toBeLessThanOrEqual(MAX_DIRECTORY_ISSUER_WAITS);
    expect(resolutions).toBeGreaterThanOrEqual(MAX_DIRECTORY_ISSUER_WAITS / 2);
  });

  it('lets no slow or hanging issuer hide a later deployment: each issuer is waited for once, on its own wait', async () => {
    const w = await world();
    const hanging = await Promise.all([1, 2, 3, 4, 5].map((n) => createTestIdentity(`did:web:hanging-${n}.example`)));
    // Five answers from each of five accepted issuers that never answer, and then the deployment.
    const theirs = await Promise.all(
      hanging.flatMap((issuer, index) => [1, 2, 3, 4, 5].map((n) => w.deploy({ workload: `spiffe://prod.example/ns/batch/sa/h-${index}-${n}` }, issuer.signer))),
    );
    const ours = await w.deploy();
    const asked: string[] = [];
    const didResolver = {
      resolve: (did: string) => {
        asked.push(did);
        return did === w.acme.did ? w.options.didResolver.resolve(did) : new Promise<never>(() => {});
      },
    };
    const accepted: DeploymentTrust = () => [w.acme.did, ...hanging.map((issuer) => issuer.did)];
    // Waits long beside the signature checks, so that the three waits left over hold them on a busy machine too.
    const keyWaitMs = 300;
    const started = performance.now();
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf([...theirs, ours]), { ...w.options, accepted, didResolver, keyWaitMs });
    expect(resolved.map((deployment) => deployment.id)).toEqual([ours.id]);
    // Each hanging issuer was asked once and waited for once: five waits, where one for each of the
    // twenty-five answers would be twenty-five.
    expect(asked).toEqual([...hanging.map((issuer) => issuer.did), w.acme.did]);
    expect(performance.now() - started).toBeLessThan(2 * 5 * keyWaitMs);
  });

  it('keeps no wait open past the question for an issuer that never answers', async () => {
    const w = await world();
    const hanging = await createTestIdentity('did:web:hanging.example');
    const theirs = await w.deploy({ workload: 'spiffe://prod.example/ns/batch/sa/h' }, hanging.signer);
    const accepted: DeploymentTrust = () => [w.acme.did, hanging.did];
    const didResolver = { resolve: (did: string) => (did === w.acme.did ? w.options.didResolver.resolve(did) : new Promise<never>(() => {})) };
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      let found: unknown[] | undefined;
      void resolveAgentDeployments({ agent: w.agent.did }, directoryOf([theirs, await w.deploy()]), { ...w.options, accepted, didResolver, keyWaitMs: 50 }).then(
        (result) => {
          found = result;
        },
      );
      await vi.advanceTimersByTimeAsync(50);
      await vi.waitFor(() => expect(found).toHaveLength(1));
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each<[string, (credential: AgentDeploymentCredential) => unknown]>([
    [
      'a list that throws when an answer is read',
      (credential) =>
        new Proxy([credential, credential], {
          get: (target, name, receiver) => {
            if (name === '1') throw new Error('directory unavailable');
            return Reflect.get(target, name, receiver) as unknown;
          },
        }),
    ],
    [
      'a list whose length throws',
      (credential) =>
        new Proxy([credential], {
          get: (target, name, receiver) => {
            if (name === 'length') throw new Error('directory unavailable');
            return Reflect.get(target, name, receiver) as unknown;
          },
        }),
    ],
  ])('takes a directory that answers %s to have answered nothing, and does not throw', async (_name, answer) => {
    const w = await world();
    const directory = directoryOf(answer(await w.deploy())) as unknown as AgentDeploymentDirectory;
    expect(await resolveAgentDeployments({ agent: w.agent.did }, directory, w.options)).toEqual([]);
  });

  it('drops an answer that throws when it is read, and keeps the ones beside it', async () => {
    const w = await world();
    const credential = await w.deploy();
    const throwing = Object.defineProperty({ ...structuredClone(credential) }, 'issuer', {
      enumerable: true,
      get: () => {
        throw new Error('boom');
      },
    });
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf([throwing, credential]), w.options);
    expect(resolved.map((deployment) => deployment.id)).toEqual([credential.id]);
  });

  it('leaves no timer behind once a question is answered', async () => {
    const w = await world();
    const credential = await w.deploy();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf([credential]), w.options);
      expect(resolved).toHaveLength(1);
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it('verifies the answers one at a time: no more than one DID is being resolved at any moment', async () => {
    const w = await world();
    let resolving = 0;
    let most = 0;
    const didResolver = {
      resolve: async (did: string) => {
        resolving += 1;
        most = Math.max(most, resolving);
        // Long enough for the next answer to start, were it not waiting for this one.
        await new Promise((resolve) => setTimeout(resolve, 2));
        resolving -= 1;
        return w.options.didResolver.resolve(did);
      },
    };
    const answers = await Promise.all(
      Array.from({ length: 8 }, (_, index) => w.deploy({ workload: `spiffe://prod.example/ns/batch/sa/planner-${index}` })),
    );
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf(answers), { ...w.options, didResolver });
    expect(resolved).toHaveLength(8);
    expect(most).toBe(1);
  });

  it('keeps the answers in the order the directory gave them', async () => {
    const w = await world();
    const paths = ['c', 'a', 'd', 'b'].map((name) => `spiffe://prod.example/ns/batch/sa/${name}`);
    const answers = await Promise.all(paths.map((workload) => w.deploy({ workload })));
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf(answers), w.options);
    expect(resolved.map((deployment) => deployment.workload.id)).toEqual(paths);
  });

  it('asks its own question, whatever expectation rides in on the options', async () => {
    const w = await world();
    const critic = await createTestIdentity();
    const directory = directoryOf([await w.deploy(), await w.deploy({ agent: critic.did })]);
    // Options kept from another call, which expected another agent on another workload.
    const kept: AgentDeploymentVerifyOptions = { ...w.options, expect: { agent: critic.did, workload: CRITIC_WORKLOAD } };
    const mine = await resolveAgentDeployments({ agent: w.agent.did }, directory, kept);
    expect(mine.map((deployment) => deployment.agent)).toEqual([w.agent.did]);
    const here = await resolveAgentDeployments({ workload: WORKLOAD }, directory, kept);
    expect(here.map((deployment) => deployment.agent)).toEqual([w.agent.did, critic.did]);
  });

  it.each([Number.NaN, -1, Number.POSITIVE_INFINITY])('finds a clock tolerance of %s before the directory is asked, and not by its first answer', async (clockToleranceSec) => {
    const w = await world();
    // A directory with nothing to answer, so no answer is there to find the mistake.
    const directory = directoryOf([]);
    await expect(resolveAgentDeployments({ agent: w.agent.did }, directory, { ...w.options, clockToleranceSec })).rejects.toThrow(RangeError);
    await expect(resolveAgentDeployments({ workload: WORKLOAD }, directory, { ...w.options, clockToleranceSec })).rejects.toThrow(RangeError);
    expect(directory.byAgent).not.toHaveBeenCalled();
    expect(directory.byWorkload).not.toHaveBeenCalled();
  });

  it.each<[string, number | string]>([
    ['keyWaitMs', Number.NaN],
    ['keyWaitMs', 2 ** 31],
    ['directoryWaitMs', Number.NaN],
    ['directoryWaitMs', -1],
    ['directoryWaitMs', 2 ** 31],
    ['directoryWaitMs', '50'],
  ])('finds a %s of %s before the directory is asked', async (option, value) => {
    const w = await world();
    const directory = directoryOf([]);
    await expect(resolveAgentDeployments({ agent: w.agent.did }, directory, { ...w.options, [option]: value })).rejects.toThrow(RangeError);
    expect(directory.byAgent).not.toHaveBeenCalled();
  });

  it('waits for a directory no longer than it is told, and takes one that has not answered to have answered nothing', async () => {
    const w = await world();
    const credential = await w.deploy();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const silent = { byAgent: vi.fn(() => new Promise<never>(() => {})), byWorkload: vi.fn(() => new Promise<never>(() => {})) };
      let settled: unknown;
      void resolveAgentDeployments({ agent: w.agent.did }, silent, w.options).then((result) => {
        settled = result;
      });
      await vi.advanceTimersByTimeAsync(DEFAULT_DIRECTORY_WAIT_MS - 1);
      expect(settled).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(settled).toEqual([]);
      settled = undefined;
      void resolveAgentDeployments({ workload: WORKLOAD }, silent, { ...w.options, directoryWaitMs: 50 }).then((result) => {
        settled = result;
      });
      await vi.advanceTimersByTimeAsync(49);
      expect(settled).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(settled).toEqual([]);
      // One that answers inside the wait is heard.
      const slow = { byAgent: () => new Promise<unknown[]>((resolve) => setTimeout(() => resolve([credential]), 49)), byWorkload: () => [] };
      let found: unknown[] | undefined;
      void resolveAgentDeployments({ agent: w.agent.did }, slow, { ...w.options, directoryWaitMs: 50 }).then((result) => {
        found = result;
      });
      await vi.advanceTimersByTimeAsync(50);
      await vi.waitFor(() => expect(found).toHaveLength(1));
    } finally {
      vi.useRealTimers();
    }
    expect(DEFAULT_DIRECTORY_WAIT_MS).toBe(5000);
  });

  it('drops an answer whose issuer cannot be resolved, and keeps the ones it could verify', async () => {
    const w = await world();
    const globex = await createTestIdentity('did:web:globex.example');
    const theirs = await w.deploy({ workload: 'spiffe://prod.example/ns/batch/sa/planner' }, globex.signer);
    const ours = await w.deploy();
    const resolver = testDidResolver(w.acme, globex);
    const didResolver = {
      resolve: (did: string) => (did === globex.did ? Promise.reject(new Error('globex resolver unavailable')) : resolver.resolve(did)),
    };
    const accepted: DeploymentTrust = () => [w.acme.did, globex.did];
    const resolved = await resolveAgentDeployments({ agent: w.agent.did }, directoryOf([theirs, ours]), { ...w.options, accepted, didResolver });
    expect(resolved.map((deployment) => deployment.id)).toEqual([ours.id]);
  });
});
