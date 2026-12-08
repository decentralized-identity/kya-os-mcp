import { describe, expect, it, vi } from 'vitest';
import { issueAgentDeployment, verifyAgentDeployment, type StatusEntry } from '../index.js';
import type { TestIdentity } from '../testing.js';
import { T0, WORKLOAD, world } from './helpers/deployment.js';

const ENTRY: StatusEntry = {
  id: 'https://acme.example/status/deployments#5',
  type: 'BitstringStatusListEntry',
  statusPurpose: 'suspension',
  statusListIndex: '5',
  statusListCredential: 'https://acme.example/status/deployments',
};

/** The signer, with a count of the documents it was asked to sign. */
function counting(signer: TestIdentity['signer']): { signer: TestIdentity['signer']; signed: () => number } {
  const signRaw = vi.fn(signer.signRaw);
  return { signer: { ...signer, signRaw }, signed: () => signRaw.mock.calls.length };
}

describe('what a deployment credential is issued from', () => {
  it.each<[string, Record<string, unknown>]>([
    ['a status entry', { status: [{ ...ENTRY, statusReference: 'https://acme.example/why' }] }],
    ['a registration entry', { registration: [{ ...ENTRY, statusReference: 'https://acme.example/why' }] }],
  ])('is refused, before anything is signed, when %s has a member a credential does not carry', async (_name, over) => {
    const { acme, agent } = await world();
    const { signer, signed } = counting(acme.signer);
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD, ...over }, signer, { now: () => T0 })).rejects.toThrow(
      new TypeError(
        'A deployment credential cannot carry what the input says: a member no verifier reads, such as one a status entry does not have, would be signed',
      ),
    );
    expect(signed()).toBe(0);
  });

  it('is refused before anything is signed when the schema refuses it', async () => {
    const { acme } = await world();
    const { signer, signed } = counting(acme.signer);
    await expect(issueAgentDeployment({ agent: 'not-a-did', workload: WORKLOAD }, signer, { now: () => T0 })).rejects.toThrow();
    await expect(issueAgentDeployment({ agent: acme.did, workload: 'spiffe://prod.example' }, signer, { now: () => T0 })).rejects.toThrow();
    expect(signed()).toBe(0);
  });

  it('makes a credential its own verifier takes, whatever members of a status entry it is given that a credential carries', async () => {
    const { options, deploy } = await world();
    const sized = { ...ENTRY, statusSize: 2, statusMessage: [0, 1, 2, 3].map((status) => ({ status: `0x${status}`, message: `state ${status}` })) };
    const credential = await deploy({ status: [ENTRY, sized], registration: [{ ...ENTRY, statusPurpose: 'revocation' }] });
    expect(await verifyAgentDeployment(credential, options)).toMatchObject({ ok: true, deployment: { status: [ENTRY, sized] } });
  });

  it('is refused, before anything is signed, when it ends before it starts', async () => {
    const { acme, agent } = await world();
    const { signer, signed } = counting(acme.signer);
    const issuing = issueAgentDeployment({ agent: agent.did, workload: WORKLOAD, validFrom: T0, validUntil: T0 - 1 }, signer, { now: () => T0 });
    await expect(issuing).rejects.toThrow(new RangeError('validUntil must not be before validFrom'));
    // Ending when it starts is a window of one instant, and is issued.
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD, validUntil: T0 }, signer, { now: () => T0 })).resolves.toMatchObject({
      validFrom: new Date(T0).toISOString(),
      validUntil: new Date(T0).toISOString(),
    });
    expect(signed()).toBe(1);
  });

  it('is dated by the system clock when it is given none', async () => {
    const { acme, agent } = await world();
    const before = Date.now();
    const credential = await issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, acme.signer);
    const validFrom = Date.parse(credential.validFrom);
    expect(validFrom).toBeGreaterThanOrEqual(before - (before % 1000));
    expect(validFrom).toBeLessThanOrEqual(Date.now());
  });

  it('is not made with a clock that is not a function', async () => {
    const { acme, agent } = await world();
    await expect(issueAgentDeployment({ agent: agent.did, workload: WORKLOAD }, acme.signer, { now: 5 as never })).rejects.toThrow(
      new TypeError('now must be a function'),
    );
  });

  it('keeps nothing the caller holds: changing the input after it is issued changes nothing in the credential', async () => {
    const { deploy } = await world();
    const status = [{ ...ENTRY }];
    const credential = await deploy({ status });
    (status[0] as { statusListIndex: string }).statusListIndex = '6';
    expect(credential.credentialStatus?.[0]?.statusListIndex).toBe('5');
  });
});
