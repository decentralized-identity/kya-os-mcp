import { describe, expect, it } from 'vitest';
import { MAX_DOCUMENT_WEIGHT, issueAgentDeployment, resolveAgentDeployments, verifyAgentDeployment } from '../index.js';
import { T0, WORKLOAD, resigned, world } from './helpers/deployment.js';
import { coded } from '../../../utils/refusal.js';

const ADMIN = 'spiffe://prod.example/ns/agents/sa/admin';

/** A credential that answers `get` as `claims` says, and lists its members as the credential does. */
const reading = (credential: object, claims: (name: string | symbol) => unknown): object =>
  new Proxy(credential, {
    get: (target, name, receiver) => {
      const claimed = claims(name);
      return claimed === undefined ? (Reflect.get(target, name, receiver) as unknown) : claimed;
    },
  });

describe('a deployment credential handed over as something other than plain data', () => {
  it('is verified when it is read through a Proxy that answers as the credential does', async () => {
    const { options, deploy } = await world();
    expect(await verifyAgentDeployment(new Proxy(await deploy(), {}), options)).toMatchObject({ ok: true, deployment: { workload: { id: WORKLOAD } } });
  });

  it.each<[string, (credential: object) => object]>([
    [
      'a member that throws when it is read',
      (credential) =>
        Object.defineProperty({ ...credential }, 'note', {
          enumerable: true,
          get: () => {
            throw new Error('boom');
          },
        }),
    ],
    [
      'a Proxy that throws when a member is read',
      (credential) =>
        reading(credential, (name) => {
          if (name === 'credentialSubject') throw new Error('boom');
          return undefined;
        }),
    ],
    [
      'a Proxy that throws when its members are listed',
      (credential) =>
        new Proxy(credential, {
          ownKeys: () => {
            throw new Error('boom');
          },
        }),
    ],
    [
      'a Proxy that throws when a member is looked at',
      (credential) =>
        new Proxy(credential, {
          getOwnPropertyDescriptor: () => {
            throw new Error('boom');
          },
        }),
    ],
    [
      'a member read through a getter, which has no canonical form though it answers as the credential does',
      (credential) => {
        const { issuer, ...rest } = credential as { issuer: string };
        return Object.defineProperty(rest, 'issuer', { enumerable: true, get: () => issuer });
      },
    ],
  ])('refuses one with %s as malformed, and does not throw', async (_name, handed) => {
    const { options, deploy } = await world();
    expect(await verifyAgentDeployment(handed(await deploy()), options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });

  it('holds one that answers one thing when it is read and another when its members are looked at to the one reading its signature was checked against', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    // Read, it says its agent runs as the admin workload; looked at, it is the credential the entity signed.
    const claimed = { ...credential.credentialSubject, workload: { spiffeId: ADMIN } };
    const twoFaced = reading(credential, (name) => (name === 'credentialSubject' ? claimed : undefined));
    const verified = await verifyAgentDeployment(twoFaced, options);
    expect(verified).toMatchObject({ ok: true, deployment: { workload: { id: WORKLOAD } } });
    expect(verified.ok && verified.deployment.workload.id).not.toBe(ADMIN);
  });

  it('refuses one that weighs more when its members are looked at than when they are read', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    const heavy = new Proxy(credential, {
      getOwnPropertyDescriptor: (target, name) => {
        const descriptor = Reflect.getOwnPropertyDescriptor(target, name);
        return name === 'id' && descriptor !== undefined ? { ...descriptor, value: `urn:${'x'.repeat(MAX_DOCUMENT_WEIGHT)}` } : descriptor;
      },
    });
    expect(await verifyAgentDeployment(heavy, options)).toEqual({ ok: false, reason: 'malformed', ...coded('deployment_malformed') });
  });
});

describe('a deployment credential that names __proto__, as JSON it was read from can', () => {
  /** `into` with an own member named `__proto__` of `value`, as `JSON.parse` makes one. */
  const naming = (into: object, value: unknown): void => void Object.defineProperty(into, '__proto__', { value, enumerable: true, writable: true, configurable: true });

  it.each<[string, (unsigned: Record<string, any>) => void]>([
    ['at its top', (unsigned) => naming(unsigned, { validUntil: '2099-01-01T00:00:00Z' })],
    ['in its subject', (unsigned) => naming(unsigned.credentialSubject, { id: 'did:web:other.example' })],
    ['in its workload', (unsigned) => naming(unsigned.credentialSubject.workload, { spiffeId: ADMIN })],
  ])('is refused as malformed, saying so, when it names one %s, though its issuer signed it', async (_name, change) => {
    const { options, deploy, acme } = await world();
    const credential = await resigned(await deploy(), acme.signer, change);
    const detail = 'A member is named "__proto__", which a copy drops without a word';
    expect(await verifyAgentDeployment(credential, options)).toEqual({ ok: false, reason: 'malformed', detail, ...coded('deployment_malformed') });
    const directory = { byAgent: async () => [credential], byWorkload: async () => [credential] };
    expect(await resolveAgentDeployments({ workload: WORKLOAD }, directory, options)).toEqual([]);
  });
});

describe('the clock and the dates a deployment credential is issued with', () => {
  it.each<[string, unknown, string]>([
    ['NaN', Number.NaN, 'gives no instant: got NaN'],
    ['infinity', Number.POSITIVE_INFINITY, 'gives no instant: got Infinity'],
    ['a millisecond past the range of a date', 8.64e15 + 1, 'gives no instant: got 8640000000000001'],
    ['a word', 'now', 'gives no instant: got string'],
  ])('is refused, as the clock’s fault, on a clock that gives %s', async (_name, instant, says) => {
    const { acme, agent, deploy } = await world();
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, acme.signer, { now: () => instant as number })).rejects.toThrow(
      new RangeError(`The clock a deployment credential is dated by ${says}`),
    );
    // The same input on a clock that gives an instant is a credential.
    await expect(deploy()).resolves.toMatchObject({ validFrom: new Date(T0).toISOString() });
  });

  it('is refused on a clock that throws, with what it threw as the cause', async () => {
    const { acme, agent } = await world();
    const cause = new Error('clock unavailable');
    const issuing = issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, acme.signer, {
      now: () => {
        throw cause;
      },
    });
    await expect(issuing).rejects.toThrow(new RangeError('The clock a deployment credential is dated by failed: clock unavailable'));
    await expect(issuing).rejects.toMatchObject({ cause });
  });

  it.each<[string, Record<string, unknown>, string]>([
    ['a start that is NaN', { validFrom: Number.NaN }, 'validFrom'],
    ['a start past the range of a date', { validFrom: 8.64e15 + 1 }, 'validFrom'],
    ['an end that is infinite', { validUntil: Number.POSITIVE_INFINITY }, 'validUntil'],
    ['an end written as text', { validUntil: '2026-11-12T10:00:00Z' }, 'validUntil'],
  ])('is refused for %s, which names no moment, and says which', async (_name, over, member) => {
    const { deploy } = await world();
    await expect(deploy(over)).rejects.toThrow(new RangeError(`${member} must be an instant: epoch milliseconds a date can hold`));
  });
});
