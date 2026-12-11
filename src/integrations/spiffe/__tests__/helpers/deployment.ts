/**
 * Test helpers: an accountable entity, one of its agents, and a relying party that accepts the
 * entity for `prod.example`, on one clock a test can move, with the status entries a deployment
 * credential carries and a credential changed and signed again by hand.
 */

import { signEddsaJcs2022 } from '../../../../card/data-integrity.js';
import { sha256 } from '../../../../card/proof/canonical.js';
import { base58Encode } from '../../../../utils/base58.js';
import { base64urlDecodeToBytes } from '../../../../utils/base64.js';
import { canonicalizeJsonBytes } from '../../../../utils/canonical-json.js';
import {
  issueAgentDeployment,
  type AgentDeploymentCredential,
  type AgentDeploymentInput,
  type AgentDeploymentVerifyOptions,
  type DeploymentTrust,
} from '../../index.js';
import { createTestIdentity, testDidResolver, type TestIdentity } from '../../testing.js';

export const T0 = Date.parse('2026-11-12T09:00:00Z');
export const PATH = '/ns/agents/sa/planner';
export const WORKLOAD = `spiffe://prod.example${PATH}`;
export const CRITIC_WORKLOAD = 'spiffe://prod.example/ns/agents/sa/critic';

/**
 * An accountable entity, one of its agents, and a relying party that accepts the entity for
 * `prod.example`, on one clock a test can move.
 */
export async function world() {
  let nowMs = T0;
  const now = (): number => nowMs;
  const advance = (sec: number): void => {
    nowMs += sec * 1000;
  };
  const agent = await createTestIdentity();
  const acme = await createTestIdentity('did:web:acme.example');
  const didResolver = testDidResolver(acme);
  const accepted: DeploymentTrust = (trustDomain) => (trustDomain === 'prod.example' ? [acme.did] : undefined);
  const options: AgentDeploymentVerifyOptions = { didResolver, accepted, now };
  /** The entity deploys its agent as the planner workload, unless a test says otherwise. */
  const deploy = (over: Partial<AgentDeploymentInput> = {}, signer: TestIdentity['signer'] = acme.signer): Promise<AgentDeploymentCredential> =>
    issueAgentDeployment({ agent: agent.did, workload: WORKLOAD, ...over }, signer, { now });
  return { now, advance, agent, acme, didResolver, accepted, options, deploy };
}

/** A credential with a change made to it and signed again: what `signer` could have issued by hand. */
export async function resigned(
  credential: object,
  signer: TestIdentity['signer'],
  change: (unsigned: Record<string, any>) => void,
): Promise<Record<string, unknown>> {
  const { proof: _proof, ...unsigned } = structuredClone(credential) as Record<string, any>;
  change(unsigned);
  return signEddsaJcs2022(unsigned, signer, { proofPurpose: 'assertionMethod', created: new Date(T0).toISOString() });
}

/**
 * A credential signed again by `signer` with a proof whose configuration holds `extra` beside what
 * `signEddsaJcs2022` writes, such as an `expires`, each signed as VC-DI-EDDSA §3.3.1 signs a proof
 * configuration's members. `extra` may also drop a member the package writes, as `undefined`.
 */
export async function resignedWithProof(
  credential: object,
  signer: TestIdentity['signer'],
  extra: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const { proof: _proof, ...unsigned } = structuredClone(credential) as Record<string, any>;
  const configuration: Record<string, unknown> = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: new Date(T0).toISOString(),
    verificationMethod: signer.kid,
    proofPurpose: 'assertionMethod',
    '@context': unsigned['@context'],
    ...extra,
  };
  for (const [name, value] of Object.entries(configuration)) if (value === undefined) delete configuration[name];
  const configurationHash = await sha256(canonicalizeJsonBytes(configuration));
  const documentHash = await sha256(canonicalizeJsonBytes(unsigned));
  const data = new Uint8Array([...configurationHash, ...documentHash]);
  if (signer.signRaw === undefined) throw new Error('a test identity signs with signRaw');
  const signature = base64urlDecodeToBytes(await signer.signRaw(data));
  return { ...unsigned, proof: { ...configuration, proofValue: `z${base58Encode(signature)}` } };
}
