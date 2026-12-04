/**
 * Outbound Delegation Proof
 *
 * Builds signed delegation proof JWTs for injection on outbound HTTP requests.
 * Enables downstream services to independently verify the delegation chain.
 *
 * Wire format: signed compact EdDSA JWT (60s TTL, per-call jti)
 * Header injection: KYA-OS-Delegation-Id, KYA-OS-Delegation-Chain, KYA-OS-Delegation-Proof, KYA-OS-Granted-Scopes
 *
 * Related Spec: KYA-OS §2 — Outbound Delegation Propagation
 */

import { SignJWT, importJWK } from 'jose';
import type { DelegationRecord } from '../types/protocol.js';

export interface Ed25519PrivateJWK {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  d: string;
  kid?: string;
  use?: string;
}

/** Who the delegation proof JWT names (SPEC.md §8.2). */
export type DelegationProofParties =
  | {
      /** The JWT's `iss`: the DID of the server that forwards the call. */
      issuerDid: string;
      /**
       * The JWT's `sub`: the DID of the agent whose call is forwarded, sent beside the JWT as
       * `KYA-OS-Agent-DID` (SPEC.md §8.1, §8.2).
       */
      subjectDid: string;
      agentDid?: never;
      userDid?: never;
    }
  | {
      /**
       * @deprecated Use `issuerDid`. Despite its name, this is the forwarding server's DID, the
       * JWT's `iss`.
       */
      agentDid: string;
      /**
       * @deprecated Use `subjectDid`. Despite its name, this is the agent's DID, the JWT's `sub`.
       */
      userDid: string;
      issuerDid?: never;
      subjectDid?: never;
    };

export type DelegationProofOptions = DelegationProofParties & {
  delegationId: string;
  delegationChain: string;
  scopes: string[];
  privateKeyJwk: Ed25519PrivateJWK;
  kid: string;
  targetHostname: string;
};

/** The JWT's `iss` and `sub`, from the current option names or the deprecated ones, never a mix. */
function proofParties(options: DelegationProofParties): { issuerDid: string; subjectDid: string } {
  const current = options.issuerDid !== undefined || options.subjectDid !== undefined;
  const deprecated = options.agentDid !== undefined || options.userDid !== undefined;
  if (current && deprecated) {
    throw new Error(
      'buildDelegationProofJWT: give issuerDid and subjectDid, or the deprecated agentDid and userDid, not both',
    );
  }
  const issuerDid = current ? options.issuerDid : options.agentDid;
  const subjectDid = current ? options.subjectDid : options.userDid;
  if (typeof issuerDid !== 'string' || issuerDid === '' || typeof subjectDid !== 'string' || subjectDid === '') {
    throw new Error('buildDelegationProofJWT: issuerDid and subjectDid are required');
  }
  return { issuerDid, subjectDid };
}

/**
 * Build a signed delegation proof JWT for outbound HTTP requests.
 *
 * Creates a short-lived (60s) EdDSA-signed JWT containing delegation context
 * that can be verified by downstream services without access to the MCP server.
 *
 * @param options - Proof options including DIDs, delegation info, scopes, and signing key
 * @returns Compact JWS string (header.payload.signature)
 * @throws {Error} If key import or signing fails
 */
export async function buildDelegationProofJWT(
  options: DelegationProofOptions
): Promise<string> {
  const { issuerDid, subjectDid } = proofParties(options);
  const {
    delegationId,
    delegationChain,
    scopes,
    privateKeyJwk,
    kid,
    targetHostname,
  } = options;

  const privateKey = await importJWK(privateKeyJwk, 'EdDSA');

  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + 60;

  const jwt = await new SignJWT({
    delegation_id: delegationId,
    delegation_chain: delegationChain,
    scope: scopes.join(','),
  })
    .setProtectedHeader({ alg: 'EdDSA', kid })
    .setIssuer(issuerDid)
    .setSubject(subjectDid)
    .setJti(crypto.randomUUID())
    .setAudience(targetHostname)
    .setIssuedAt(iat)
    .setExpirationTime(exp)
    .sign(privateKey);

  return jwt;
}

export function buildChainString(delegation: DelegationRecord): string {
  if (!delegation.id && !delegation.vcId) {
    return '';
  }
  if (!delegation.vcId) {
    return delegation.id;
  }
  return `${delegation.vcId}>${delegation.id}`;
}
