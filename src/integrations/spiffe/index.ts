/**
 * `@kya-os/mcp/spiffe`: workload identity for KYA-OS agents.
 *
 * SPIFFE says which workload is calling. KYA-OS says which agent it is, who answers for it and
 * what it was delegated. This module joins the two, so an enforcement point can require that the
 * agent presenting a delegation chain is the workload its accountable entity deployed it as:
 *
 * - `parseSpiffeId`, `verifyJwtSvid` and `verifyX509Svid` read the platform's statement, a
 *   JWT-SVID or the X.509-SVID of a mutual TLS peer, read from the connection's own socket
 *   (`TlsPeer`), each against the authorities of its own kind in one trust bundle source.
 * - `workloadApiBundles` is that source over the SPIFFE Workload API, through a seam
 *   (`WorkloadApiClient`) that the library's own client fills, `connectWorkloadApi` of
 *   `@kya-os/mcp/spiffe/workload-api`, or an adopter's, and `bundleDocumentSource` is that source
 *   over one trust domain's SPIFFE bundle document, read again for each question, those asked
 *   while a read is under way sharing it.
 * - `issueAgentDeployment` and `verifyAgentDeployment` are the accountable entity's:
 *   one signed credential that pairs the agent with the workload, and says where the agent's own
 *   lifecycle and the deployment's are recorded.
 * - `resolveAgentDeployments` looks the pairing up from either side, the agent or the
 *   workload, and believes nothing a directory answers until it has verified.
 *
 * The deployment credential is experimental: the KYA-OS specification does not define it yet,
 * so its shape may change in a minor release until it does. The SVID verifiers follow the SPIFFE
 * specifications and are not.
 *
 * Nothing here talks to SPIRE or to the network: the Workload API client, which does, is an entry of
 * its own, so this one loads no socket. Trust bundles and DID documents are injected, so the same
 * code runs in a sidecar, a gateway or an offline audit. WIMSE workload identity tokens,
 * and the one rule that accepts every form, are in `@kya-os/mcp/wimse`.
 */

export { parseSpiffeId, parseWorkloadId, type SpiffeId } from '../../utils/spiffe-id.js';
export { MAX_CLOCK_TOLERANCE_SEC } from '../../utils/clock-tolerance.js';
export { documentDigest } from './digest.js';
export { sha256Digest, type Sha256Digest } from '../../utils/digest.js';
export {
  DEFAULT_MAX_JWT_SVID_LIFETIME_SEC,
  DEFAULT_SVID_DEPENDENCY_TIMEOUT_MS,
  JWT_SVID_ALGORITHMS,
  MAX_JWT_SVID_LIFETIME_SEC,
  verifyJwtSvid,
  type JwtSvidRejection,
  type JwtSvidResult,
  type JwtSvidVerifyOptions,
  type VerifiedJwtSvid,
} from './jwt-svid.js';
export { MAX_BUNDLE_ENTRIES, MAX_CANDIDATE_KEYS, type BundleUse, type TrustBundleSource } from '../../utils/trust-bundle.js';
export { bundleDocumentSource, type BundleDocumentSourceOptions } from './bundle-document.js';
export { MAX_X509_CHAIN_LENGTH, peerCertificateChain, type TlsPeer } from './x509-peer.js';
export { verifyX509Svid, type VerifiedX509Svid, type X509SvidRejection, type X509SvidResult, type X509SvidVerifyOptions } from './x509-svid.js';
export {
  certificatesIn,
  workloadApiBundles,
  type WorkloadApiClient,
  type WorkloadApiJwtBundlesResponse,
  type WorkloadApiJwtSvidRequest,
  type WorkloadApiJwtSvidResponse,
  type WorkloadApiWitBundlesResponse,
  type WorkloadApiWitSvidRequest,
  type WorkloadApiWitSvidResponse,
  type WorkloadApiX509BundlesResponse,
  type WorkloadApiX509Svid,
  type WorkloadApiX509SvidResponse,
} from './workload-api.js';
export {
  CREDENTIALS_CONTEXT,
  DEFAULT_CLOCK_TOLERANCE_SEC,
  MAX_DOCUMENT_DEPTH,
  MAX_DOCUMENT_WEIGHT,
  MAX_STATUS_ENTRIES,
  StatusEntrySchema,
  WORKLOAD_CONTEXT,
  type StatusEntry,
} from './signed-document.js';
export {
  AGENT_DEPLOYMENT_TYPE,
  AgentDeploymentCredentialSchema,
  DEFAULT_DEPLOYMENT_KEY_WAIT_MS,
  KYA_OS_DEPLOYMENT_META_KEY,
  issueAgentDeployment,
  verifyAgentDeployment,
  type AgentDeploymentCredential,
  type AgentDeploymentInput,
  type AgentDeploymentRejection,
  type AgentDeploymentResult,
  type AgentDeploymentVerifyOptions,
  type DeploymentExpectation,
  type DeploymentTrust,
  type VerifiedAgentDeployment,
} from './deployment.js';
export {
  DEFAULT_DIRECTORY_WAIT_MS,
  MAX_DIRECTORY_ANSWERS,
  MAX_DIRECTORY_ISSUER_WAITS,
  resolveAgentDeployments,
  type AgentDeploymentDirectory,
} from './deployment-directory.js';
