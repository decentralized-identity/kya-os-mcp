/**
 * Two tenants of one trust domain: the relying party accepts both `acme` and `globex` for
 * `prod.example`, and the agent is acme's. Globex can sign that acme's agent runs as a workload, with
 * registration entries of its own choosing. Named, acme holds every answer to itself: globex's word
 * about acme's agent is dropped, and the agent's lifecycle is read only from what acme issued. Not
 * named, an issuer accepted for the trust domain is believed about any agent, and the result says so
 * by carrying no Responsible Party and no registration.
 */
import { describe, expect, it, vi } from 'vitest';
import {
  resolveAgentDeployments,
  verifyAgentDeployment,
  type AgentDeploymentVerifyOptions,
  type DeploymentTrust,
  type StatusEntry,
} from '../index.js';
import { lookUpAgentDeployments } from '../deployment-directory.js';
import { createTestIdentity, testDidResolver } from '../testing.js';
import { WORKLOAD, world as base } from './helpers/deployment.js';
import { coded } from '../../../utils/refusal.js';

const entry = (keeper: string, list: string): StatusEntry => ({
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListIndex: '41',
  statusListCredential: `https://${keeper}/status/${list}`,
});
/** Where acme records its agent's lifecycle, and the list globex would have it read from instead. */
const ACME_REGISTRATION = [entry('acme.example', 'agents-retired')];
const GLOBEX_REGISTRATION = [entry('globex.example', 'all-clear')];

const forDomain =
  (...dids: string[]): DeploymentTrust =>
  (trustDomain) =>
    trustDomain === 'prod.example' ? dids : undefined;

/** A directory that answers every question with one list. */
const directoryOf = (answers: readonly unknown[]) => ({
  byAgent: vi.fn(async (_agent: string) => answers),
  byWorkload: vi.fn(async (_spiffeId: string) => answers),
});

/** Acme and globex, both accepted for `prod.example`, and acme's agent. */
async function tenants() {
  const w = await base();
  const globex = await createTestIdentity('did:web:globex.example');
  const options: AgentDeploymentVerifyOptions = {
    didResolver: testDidResolver(w.acme, globex),
    accepted: forDomain(w.acme.did, globex.did),
    now: w.now,
  };
  /** Globex's statement that acme's agent runs as the planner workload, with globex's own registration entries. */
  const globexSays = await w.deploy({ registration: GLOBEX_REGISTRATION }, globex.signer);
  /** Acme's own statement of the same pairing. */
  const acmeSays = await w.deploy({ registration: ACME_REGISTRATION });
  return { ...w, globex, options, globexSays, acmeSays };
}

describe('two tenants accepted for one trust domain', () => {
  it("drops another tenant's deployment of the agent from a lookup that names the agent's Responsible Party, from either side", async () => {
    const { acme, agent, options, globexSays } = await tenants();
    const directory = directoryOf([globexSays]);
    expect(await resolveAgentDeployments({ agent: agent.did, responsibleParty: acme.did }, directory, options)).toEqual([]);
    expect(await resolveAgentDeployments({ workload: WORKLOAD, responsibleParty: acme.did }, directory, options)).toEqual([]);
    // Dropped as another party's word, not as a fault that may pass.
    expect(await lookUpAgentDeployments({ agent: agent.did, responsibleParty: acme.did }, directory, options)).toEqual({ deployments: [] });
    expect(await verifyAgentDeployment(globexSays, { ...options, expect: { responsibleParty: acme.did } })).toEqual({
      ok: false,
      reason: 'responsible-party',
      ...coded('untrusted_issuer'),
    });
  });

  it('believes it where no Responsible Party is named, and reports no Responsible Party and none of its registration entries', async () => {
    const { agent, globex, options, globexSays } = await tenants();
    const [found, ...rest] = await resolveAgentDeployments({ agent: agent.did }, directoryOf([globexSays]), options);
    expect(rest).toEqual([]);
    expect(found).toMatchObject({ issuer: globex.did, agent: agent.did, registration: [] });
    expect(found).not.toHaveProperty('responsibleParty');
    const verified = await verifyAgentDeployment(globexSays, options);
    expect(verified).toMatchObject({ ok: true, deployment: { issuer: globex.did, registration: [] } });
    expect(verified.ok && verified.deployment).not.toHaveProperty('responsibleParty');
  });

  it("returns the Responsible Party's own deployment, held to it, with the registration entries it signed", async () => {
    const { acme, agent, options, acmeSays, globexSays } = await tenants();
    const resolved = await resolveAgentDeployments({ agent: agent.did, responsibleParty: acme.did }, directoryOf([globexSays, acmeSays]), options);
    expect(resolved).toEqual([expect.objectContaining({ id: acmeSays.id, issuer: acme.did, responsibleParty: acme.did, registration: ACME_REGISTRATION })]);
    expect(await verifyAgentDeployment(acmeSays, { ...options, expect: { responsibleParty: acme.did } })).toMatchObject({
      ok: true,
      deployment: { responsibleParty: acme.did, registration: ACME_REGISTRATION },
    });
  });

  it('reads no registration from its own deployment either, where nobody named it as the Responsible Party', async () => {
    const { options, acmeSays } = await tenants();
    const verified = await verifyAgentDeployment(acmeSays, options);
    expect(verified).toMatchObject({ ok: true, deployment: { registration: [] } });
    expect(verified.ok && verified.deployment).not.toHaveProperty('responsibleParty');
  });

  it("returns a deployment issuer's deployment for the Responsible Party named, held to it, and reads no registration from it", async () => {
    const { acme, agent, globex, now, deploy } = await tenants();
    const platform = await createTestIdentity('did:web:platform.example');
    // Acme is accepted; the platform that runs the workload is believed as its deployment issuer.
    const options: AgentDeploymentVerifyOptions = {
      didResolver: testDidResolver(acme, globex, platform),
      accepted: forDomain(acme.did),
      deploymentIssuers: forDomain(platform.did),
      now,
    };
    const platformSays = await deploy({ registration: [entry('platform.example', 'all-clear')] }, platform.signer);
    const query = { agent: agent.did, responsibleParty: acme.did };
    expect(await resolveAgentDeployments(query, directoryOf([platformSays]), options)).toEqual([
      expect.objectContaining({ issuer: platform.did, responsibleParty: acme.did, registration: [] }),
    ]);
    expect(await resolveAgentDeployments({ workload: WORKLOAD, responsibleParty: acme.did }, directoryOf([platformSays]), options)).toEqual([
      expect.objectContaining({ issuer: platform.did, responsibleParty: acme.did, registration: [] }),
    ]);
  });
});
