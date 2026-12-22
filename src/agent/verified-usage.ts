/** Offline evidence of a decision on one tool call made under a wallet grant. */
import { delegationCredentialDigest } from '../delegation/chain-digest.js';
import { extractPublicKeyFromDidKey, publicKeyToJwk } from '../delegation/did-key-resolver.js';
import { isDigest } from '../delegation/digest-form.js';
import { statedDelegationOf } from '../delegation/stated-delegation.js';
import { parseVCJWT } from '../delegation/utils.js';
import { KYA_OS_DELEGATION_META_KEY, KYA_OS_HOLDER_PROOF_META_KEY } from '../middleware/request-meta.js';
import { coveredRequest } from '../proof/covered-request.js';
import { extractProofFromMeta, type ProofVerifier } from '../proof/verifier.js';
import { RESPONSE_PROOF_PROFILE_ENVELOPE, validateDelegationCredential, validateDetachedProof } from '../types/protocol.js';
import { jwsProtectedHeader, type Ed25519JWK } from '../utils/crypto-service.js';
import { didKeyFragment } from '../utils/did-helpers.js';
import { webCryptoSha256 } from '../utils/domain-digest.js';
import { isRecord } from '../utils/guards.js';
import type { AgentRequest } from './grant-agent.js';

/** The caller pins the server's assertion method independently of the tool response. */
export interface UsageTrust {
  readonly serverDid: string;
  readonly agentDid: string;
  /** The full assertion method JWK, including its absolute kid. Never take it from a result. */
  readonly serverKey: Ed25519JWK;
  readonly verifier: ProofVerifier;
}

/** An authorization decision. The signed request proof digest identifies one call across repeated observations. */
export interface VerifiedUsage {
  readonly grant: string;
  readonly at: number;
  readonly outcome: 'allowed' | 'denied';
  readonly id: string;
}

const GRANT_ID = /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/** Match the original single-hop grant at the time of the decision. Issuer and status checks stay at the server. */
function grantOf(jwt: string, at: number, { agentDid, serverDid }: UsageTrust): string | undefined {
  const parsed = parseVCJWT(jwt);
  if (parsed?.header.alg !== 'EdDSA' || parsed.header.typ !== 'JWT') return;
  const { vc, iss, sub, jti, iat, exp } = parsed.payload;
  const grant = validateDelegationCredential(vc).data;
  if (!grant || typeof jti !== 'string' || !GRANT_ID.test(jti) || jti !== grant.id) return;
  const { subjectDid, issuerDid, constraints, parentId } = grant.credentialSubject.delegation;
  if (parentId !== undefined || issuerDid !== iss || grant.issuer !== iss || constraints.audience !== serverDid) return;
  if (sub !== agentDid || subjectDid !== agentDid || grant.credentialSubject.id !== agentDid) return;
  if (iat === undefined || iat !== Math.floor(Date.parse(grant.issuanceDate) / 1000) || at < iat) return;
  if (exp === undefined || exp !== constraints.notAfter || !grant.expirationDate || exp !== Date.parse(grant.expirationDate) / 1000 || at >= exp) return;
  if (constraints.notBefore !== undefined && at < constraints.notBefore) return;
  return jti;
}

/**
 * Verify both sides against the actual exchange, without key discovery or replay-cache writes.
 * The only value retained is a small summary. An absent or unsupported proof leaves no entry.
 */
export async function verifiedUsage(request: AgentRequest, result: unknown, trust: UsageTrust): Promise<VerifiedUsage | undefined> {
  try {
    const { method, params } = request;
    if (method !== 'tools/call' || typeof params.name !== 'string' || !params.name || !isRecord(params._meta)) return;
    if (params.arguments !== undefined && !isRecord(params.arguments)) return;
    if (!isRecord(result) || !isRecord(result._meta)) return;
    const jwt = params._meta[KYA_OS_DELEGATION_META_KEY];
    const holder = validateDetachedProof(params._meta[KYA_OS_HOLDER_PROOF_META_KEY]).data;
    const read = extractProofFromMeta(result._meta);
    if (typeof jwt !== 'string' || !holder || !read.success) return;
    const { proof } = read;
    const outcome = proof.meta.outcome ?? 'allowed';
    if (outcome !== 'allowed' && outcome !== 'denied') return;
    if (outcome === 'allowed' && (!proof.meta.responseHash || !Array.isArray(result.content))) return;

    const { verifier, serverDid, serverKey, agentDid } = trust;
    const grant = grantOf(jwt, proof.meta.ts, trust);
    const key = extractPublicKeyFromDidKey(agentDid);
    if (!grant || !key || proof.meta.did !== serverDid || proof.meta.kid !== serverKey.kid || proof.meta.audience !== serverDid) return;
    const call = coveredRequest(request);
    const agentKey = publicKeyToJwk(key) as Ed25519JWK;
    agentKey.kid = `${agentDid}#${didKeyFragment(agentDid)}`;
    const { jws, meta: holderMeta } = holder;
    const sent = await verifier.verifyProofArtifact({ jws, meta: holderMeta }, agentKey, { request: call });
    if (!sent.valid || sent.meta?.did !== agentDid || sent.meta.audience !== serverDid) return;
    const requestProof = { jws, meta: sent.meta };
    const named = statedDelegationOf(jwsProtectedHeader(requestProof.jws));
    if (named.kind !== 'credential' || named.digest !== await delegationCredentialDigest(jwt, webCryptoSha256)) return;

    // A denial may have no signed body. Do not ascribe any unsigned result or reason to it.
    const data = proof.meta.prf === RESPONSE_PROOF_PROFILE_ENVELOPE ? result : result.content;
    const { valid, meta } = await verifier.verifyProofArtifact(proof, serverKey, {
      request: call, requestProof, delegationChain: [jwt], outcome,
      ...(proof.meta.responseHash === undefined ? {} : { response: { data } }),
    });
    if (!valid || !meta || !isDigest(meta.requestProofDigest)) return;
    return { grant, at: meta.ts, outcome, id: meta.requestProofDigest };
  } catch {
    // Receipt collection is optional and never changes a tool response.
    return;
  }
}
