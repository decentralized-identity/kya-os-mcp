import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_DEPLOYMENT_KEY_WAIT_MS,
  resolveAgentDeployments,
  verifyAgentDeployment,
  type AgentDeploymentVerifyOptions,
} from '../index.js';
import { WORKLOAD, world } from './helpers/deployment.js';
import { coded } from '../../../utils/refusal.js';

describe('a lookup that fails', () => {
  it.each<[string, () => unknown]>([
    ['fails later', () => Promise.reject(new Error('resolver unavailable'))],
    ['throws', () => {
      throw new Error('resolver unavailable');
    }],
    ['answers a number', () => Promise.resolve(42)],
    ['answers text', () => Promise.resolve('did:web:acme.example')],
    ['answers a list', () => Promise.resolve([])],
    ['answers a document with no id', () => Promise.resolve({ verificationMethod: [] })],
    ['answers a document whose keys are in no list', () => Promise.resolve({ id: 'did:web:acme.example', verificationMethod: {} })],
    ['answers a document whose list of keys holds nothing', () => Promise.resolve({ id: 'did:web:acme.example', verificationMethod: [null] })],
    ['answers a document with a key that has no id', () => Promise.resolve({ id: 'did:web:acme.example', verificationMethod: [{ id: 42 }] })],
    // A DID document as every reader of this package reads one: its id is not blank, and what it is also known as is text.
    ['answers a document whose id is blank', () => Promise.resolve({ id: '  ', verificationMethod: [] })],
    ['answers a document whose other names are in no list', () => Promise.resolve({ id: 'did:web:acme.example', alsoKnownAs: 'did:web:acme.example' })],
    ['answers a document with another name that is not text', () => Promise.resolve({ id: 'did:web:acme.example', alsoKnownAs: [7] })],
    // An answer is read as every key lookup's answer is: one that throws when read has said nothing.
    [
      'answers a document whose keys throw when read',
      () =>
        Promise.resolve({
          id: 'did:web:acme.example',
          get verificationMethod(): never {
            throw new Error('document unavailable');
          },
        }),
    ],
    [
      'answers a document whose id throws when read',
      () =>
        Promise.resolve({
          get id(): never {
            throw new Error('document unavailable');
          },
        }),
    ],
  ])('vouches for no key when the resolver %s, and says nothing against the credential: it is unavailable', async (_name, answer) => {
    const { options, deploy } = await world();
    const credential = await deploy();
    expect(await verifyAgentDeployment(credential, { ...options, didResolver: { resolve: answer } as never })).toEqual({
      ok: false,
      reason: 'unavailable',
      ...coded('did_unavailable'),
    });
    // Once the resolver answers, the same credential holds.
    expect((await verifyAgentDeployment(credential, options)).ok).toBe(true);
  });

  it('reads a document with a hole among its keys as no DID document, and says nothing against the credential', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    const resolve = async (did: string): Promise<unknown> => {
      const document = await options.didResolver.resolve(did);
      return { ...document, verificationMethod: [, ...(document?.verificationMethod ?? [])] };
    };
    expect(await verifyAgentDeployment(credential, { ...options, didResolver: { resolve } as never })).toEqual({ ok: false, reason: 'unavailable', ...coded('did_unavailable') });
  });

  it.each<[string, () => Promise<unknown>]>([
    ['null', () => Promise.resolve(null)],
    ['nothing', () => Promise.resolve(undefined)],
    ['a document with no keys', () => Promise.resolve({ id: 'did:web:acme.example' })],
    ['a document with no key the proof names', () => Promise.resolve({ id: 'did:web:acme.example', verificationMethod: [] })],
  ])('finds no key for an issuer whose DID resolves to %s: the proof does not hold', async (_name, answer) => {
    const { options, deploy } = await world();
    expect(await verifyAgentDeployment(await deploy(), { ...options, didResolver: { resolve: answer } as never })).toEqual({
      ok: false,
      reason: 'signature',
      ...coded('invalid_proof'),
    });
  });

  it.each([
    ['too short to be a signature', 'z1'],
    ['not base58', 'z0OIl'],
    ['longer than any signature', `z${'2'.repeat(101)}`],
  ])('refuses a proof whose value is %s as a bad signature before any key is asked for, whatever the resolver would do', async (_name, proofValue) => {
    const { options, deploy } = await world();
    const credential = (await deploy()) as Record<string, any>;
    const resolve = vi.fn(() => Promise.reject(new Error('resolver unavailable')));
    const unsigned = { ...credential, proof: { ...credential.proof, proofValue } };
    expect(await verifyAgentDeployment(unsigned, { ...options, didResolver: { resolve } })).toEqual({ ok: false, reason: 'signature', ...coded('invalid_proof') });
    expect(resolve).not.toHaveBeenCalled();
  });

  it('waits for the resolver no longer than it is told, and refuses the credential as unavailable', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      // The credential is hashed before its issuer is resolved, so the wait starts when the resolver is asked.
      let asked = (): void => {};
      const didResolver = {
        resolve: () => {
          asked();
          return new Promise<never>(() => {});
        },
      };
      const reached = (): Promise<void> =>
        new Promise((resolve) => {
          asked = resolve;
        });
      let settled: unknown;
      let reaching = reached();
      void verifyAgentDeployment(credential, { ...options, didResolver }).then((result) => {
        settled = result;
      });
      await reaching;
      await vi.advanceTimersByTimeAsync(DEFAULT_DEPLOYMENT_KEY_WAIT_MS - 1);
      expect(settled).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(settled).toEqual({ ok: false, reason: 'unavailable', ...coded('deadline_exceeded') });
      settled = undefined;
      reaching = reached();
      void verifyAgentDeployment(credential, { ...options, didResolver, keyWaitMs: 50 }).then((result) => {
        settled = result;
      });
      await reaching;
      await vi.advanceTimersByTimeAsync(49);
      expect(settled).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(settled).toEqual({ ok: false, reason: 'unavailable', ...coded('deadline_exceeded') });
    } finally {
      vi.useRealTimers();
    }
    expect(DEFAULT_DEPLOYMENT_KEY_WAIT_MS).toBe(5000);
  });

  it.each([Number.NaN, -1, Number.POSITIVE_INFINITY, 2 ** 31, '50'])('does not wait %s ms for the resolver, and reads no credential', async (keyWaitMs) => {
    const { options, deploy } = await world();
    const accepted = vi.fn(options.accepted);
    const resolve = vi.fn(options.didResolver.resolve);
    const held = { ...options, accepted, didResolver: { resolve }, keyWaitMs: keyWaitMs as number };
    await expect(verifyAgentDeployment(await deploy(), held)).rejects.toThrow(RangeError);
    await expect(verifyAgentDeployment('not a credential', held)).rejects.toThrow(RangeError);
    expect(accepted).not.toHaveBeenCalled();
    expect(resolve).not.toHaveBeenCalled();
  });

  it.each<[string, Partial<AgentDeploymentVerifyOptions>, string]>([
    ['no resolver', { didResolver: undefined as never }, 'didResolver.resolve must be a function'],
    ['a resolver that cannot resolve', { didResolver: {} as never }, 'didResolver.resolve must be a function'],
    ['no lookup of whom it accepts', { accepted: undefined as never }, 'accepted must be a function'],
    ['a list where the lookup goes', { accepted: ['did:web:acme.example'] as never }, 'accepted must be a function'],
  ])('verifies nothing with %s', async (_name, over, message) => {
    const { options, deploy } = await world();
    await expect(verifyAgentDeployment(await deploy(), { ...options, ...over })).rejects.toThrow(message);
    await expect(resolveAgentDeployments({ workload: WORKLOAD }, { byAgent: () => [], byWorkload: () => [] }, { ...options, ...over })).rejects.toThrow(
      message,
    );
  });
});
