/**
 * A deployment credential another party than the agent's Responsible Party issued: the party that
 * runs the workload, believed as a deployment issuer for its trust domain, beside a Responsible
 * Party the relying party accepts for it.
 */
import { describe, expect, it } from 'vitest';
import { verifyAgentDeployment, type AgentDeploymentVerifyOptions, type DeploymentTrust } from '../index.js';
import { createTestIdentity, testDidResolver } from '../testing.js';
import { T0, WORKLOAD, world as base } from './helpers/deployment.js';
import { coded, type RefusalCode } from '../../../utils/refusal.js';

const forDomain =
  (...dids: string[]): DeploymentTrust =>
  (trustDomain) =>
    trustDomain === 'prod.example' ? dids : undefined;

/**
 * The Responsible Parties `acme` and `globex`, both accepted; `platform`, a deployment issuer; and
 * `stranger`, neither. `asked` is what the verifier read, in order: each lookup by its option's
 * name, and each DID it resolved.
 */
async function world() {
  const w = await base();
  const globex = await createTestIdentity('did:web:globex.example');
  const platform = await createTestIdentity('did:web:platform.example');
  const stranger = await createTestIdentity('did:web:stranger.example');
  const asked: string[] = [];
  const resolver = testDidResolver(w.acme, globex, platform, stranger);
  const read = (name: string, lookup: DeploymentTrust): DeploymentTrust => (trustDomain) => (asked.push(name), lookup(trustDomain));
  const options: AgentDeploymentVerifyOptions = {
    didResolver: { resolve: (did) => (asked.push(did), resolver.resolve(did)) },
    accepted: read('accepted', forDomain(w.acme.did, globex.did)),
    deploymentIssuers: read('deploymentIssuers', forDomain(platform.did)),
    now: w.now,
  };
  return { ...w, globex, platform, stranger, asked, options };
}
const refusedAs = (reason: string, code: RefusalCode) => ({ ok: false, reason, ...coded(code) });

describe('whose word it is that an agent runs as a workload, where the relying party names deployment issuers', () => {
  it('takes a deployment issuer for an agent of a Responsible Party it accepts, and names the deployment issuer', async () => {
    const { acme, platform, options, deploy } = await world();
    const expect_ = { workload: WORKLOAD, responsibleParty: acme.did };
    expect(await verifyAgentDeployment(await deploy({}, platform.signer), { ...options, expect: expect_ })).toMatchObject({ ok: true, deployment: { issuer: platform.did } });
  });

  it('still takes a Responsible Party for its own agent', async () => {
    const { acme, options, deploy } = await world();
    expect(await verifyAgentDeployment(await deploy(), { ...options, expect: { responsibleParty: acme.did } })).toMatchObject({ ok: true, deployment: { issuer: acme.did } });
  });

  it.each<[string, 'platform' | 'stranger' | 'globex', 'acme' | 'globex' | 'platform' | 'stranger', string]>([
    ['a party it believes as nothing', 'stranger', 'acme', 'deployment-issuer'],
    ['a Responsible Party it accepts, for the agent of another: accepted is not believed as a deployment issuer', 'globex', 'acme', 'deployment-issuer'],
    ['a deployment issuer, for a Responsible Party it does not accept', 'platform', 'stranger', 'responsible-party'],
    ['a deployment issuer, for its own agent: believed as a deployment issuer is not accepted', 'platform', 'platform', 'responsible-party'],
  ])('refuses %s', async (_name, signedBy, rootedAt, reason) => {
    const w = await world();
    const credential = await w.deploy({}, w[signedBy].signer);
    expect(await verifyAgentDeployment(credential, { ...w.options, expect: { responsibleParty: w[rootedAt].did } })).toEqual(refusedAs(reason, 'untrusted_issuer'));
  });

  it('believes a deployment issuer about its own trust domain only', async () => {
    const { acme, platform, options, deploy } = await world();
    const elsewhere = await deploy({ workload: 'spiffe://staging.example/ns/agents/sa/planner' }, platform.signer);
    const accepted: DeploymentTrust = () => [acme.did];
    expect(await verifyAgentDeployment(elsewhere, { ...options, accepted, expect: { responsibleParty: acme.did } })).toEqual(refusedAs('deployment-issuer', 'untrusted_issuer'));
  });

  it('with no Responsible Party expected, takes an issuer either lookup believes', async () => {
    const { platform, stranger, options, deploy } = await world();
    expect(await verifyAgentDeployment(await deploy(), options)).toMatchObject({ ok: true });
    expect(await verifyAgentDeployment(await deploy({}, platform.signer), options)).toMatchObject({ ok: true, deployment: { issuer: platform.did } });
    expect(await verifyAgentDeployment(await deploy({}, stranger.signer), options)).toEqual(refusedAs('deployment-issuer', 'untrusted_issuer'));
  });

  it('is unchanged where it names none: a credential is believed only from the Responsible Party', async () => {
    const { acme, platform, options, deploy } = await world();
    const { deploymentIssuers: _none, ...alone } = options;
    const byPlatform = await deploy({}, platform.signer);
    expect(await verifyAgentDeployment(byPlatform, { ...alone, expect: { responsibleParty: acme.did } })).toEqual(refusedAs('responsible-party', 'untrusted_issuer'));
    const acceptingBoth = { ...alone, accepted: forDomain(acme.did, platform.did) };
    expect(await verifyAgentDeployment(byPlatform, { ...acceptingBoth, expect: { responsibleParty: acme.did } })).toEqual(refusedAs('responsible-party', 'untrusted_issuer'));
  });

  it('reads whose word it is before any key, and the Responsible Party it deployed for only once the credential is in its window', async () => {
    const { acme, platform, stranger, asked, advance, options, deploy } = await world();
    const expected = { expect: { responsibleParty: acme.did } };
    // A party it believes as nothing: its DID is never resolved.
    expect(await verifyAgentDeployment(await deploy({}, stranger.signer), { ...options, ...expected })).toEqual(refusedAs('deployment-issuer', 'untrusted_issuer'));
    expect(asked.splice(0)).toEqual(['deploymentIssuers']);
    expect(await verifyAgentDeployment(await deploy({}, platform.signer), { ...options, ...expected })).toMatchObject({ ok: true });
    // Both lists are read before the deployment issuer's DID is resolved.
    expect(asked.splice(0)).toEqual(['deploymentIssuers', 'accepted', platform.did]);
    // Out of its window, for a Responsible Party it does not accept: refused as expired, the list never read.
    const expiring = await deploy({ validUntil: T0 + 60_000 }, platform.signer);
    advance(3600);
    expect(await verifyAgentDeployment(expiring, { ...options, expect: { responsibleParty: stranger.did } })).toEqual(refusedAs('expired', 'deployment_expired'));
    expect(asked).not.toContain('accepted');
  });

  it('reads only its own list, before its key, where the Responsible Party expected signed', async () => {
    const { acme, asked, options, deploy } = await world();
    expect(await verifyAgentDeployment(await deploy(), { ...options, expect: { responsibleParty: acme.did } })).toMatchObject({ ok: true });
    expect(asked).toEqual(['accepted', acme.did]);
  });

  it('refuses as unavailable when a lookup it needs fails', async () => {
    const { acme, platform, stranger, options, deploy } = await world();
    const failing: DeploymentTrust = () => {
      throw new Error('down');
    };
    const byPlatform = await deploy({}, platform.signer);
    const expected = { expect: { responsibleParty: acme.did } };
    expect(await verifyAgentDeployment(byPlatform, { ...options, ...expected, deploymentIssuers: failing })).toEqual(refusedAs('unavailable', 'runtime_error'));
    expect(await verifyAgentDeployment(byPlatform, { ...options, ...expected, accepted: failing })).toEqual(refusedAs('unavailable', 'runtime_error'));
    // With nothing expected, one lookup that believes the issuer is enough; one that failed has not said no.
    expect(await verifyAgentDeployment(byPlatform, { ...options, accepted: failing })).toMatchObject({ ok: true });
    expect(await verifyAgentDeployment(await deploy(), { ...options, deploymentIssuers: failing })).toMatchObject({ ok: true });
    // Nor has it said no where the other lookup says no, whichever of the two failed.
    const byStranger = await deploy({}, stranger.signer);
    expect(await verifyAgentDeployment(byStranger, { ...options, deploymentIssuers: failing })).toEqual(refusedAs('unavailable', 'runtime_error'));
    expect(await verifyAgentDeployment(byStranger, { ...options, accepted: failing })).toEqual(refusedAs('unavailable', 'runtime_error'));
  });

  it('is held to what `accepted` is before any credential is read', async () => {
    const { options, deploy } = await world();
    const credential = await deploy();
    await expect(verifyAgentDeployment(credential, { ...options, deploymentIssuers: 'did:web:platform.example' as never })).rejects.toThrow(TypeError);
    await expect(verifyAgentDeployment(credential, { ...options, deploymentIssuers: (async () => []) as never })).rejects.toThrow(
      'deploymentIssuers must answer at once, with a list or nothing: an async or generator function answers something else, and every credential would be refused as unavailable',
    );
  });
});
