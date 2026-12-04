/**
 * Proof Verification Error Codes and Types
 *
 * Specific error codes for proof verification failures to enable
 * better error handling and debugging.
 */

/**
 * Error codes for proof verification
 */
export const PROOF_VERIFICATION_ERROR_CODES = {
  // Proof structure errors
  INVALID_PROOF_STRUCTURE: "INVALID_PROOF_STRUCTURE",
  MISSING_REQUIRED_FIELD: "MISSING_REQUIRED_FIELD",

  // Security errors
  NONCE_REPLAY_DETECTED: "NONCE_REPLAY_DETECTED",
  TIMESTAMP_SKEW_EXCEEDED: "TIMESTAMP_SKEW_EXCEEDED",
  TIMESTAMP_INVALID: "TIMESTAMP_INVALID",
  // Content binding: the proof's signature is valid, but the recomputed hash of
  // the request/response the verifier actually received does not match the hash
  // bound in the (authentic) proof — i.e. the content was substituted in transit.
  CONTENT_BINDING_MISMATCH: "CONTENT_BINDING_MISMATCH",
  // Request proof: the proof is authentic and binds the request, but names no
  // request proof, or another one than the request proof the verifier sent with
  // the call. Two calls with the same tool and arguments share a requestHash, so
  // this is what tells one call's response proof from another's (SPEC §7.8).
  REQUEST_PROOF_BINDING_MISMATCH: "REQUEST_PROOF_BINDING_MISMATCH",
  // Outcome: the proof is authentic and binds the content, but states another
  // outcome than the one required of it. A refusal is a signed proof too, so a
  // verifier that takes a proof for evidence that a call was allowed, or that
  // a delegation was accepted, requires the outcome (SPEC §7.8).
  OUTCOME_MISMATCH: "OUTCOME_MISMATCH",
  // Delegation binding: the delegation chain the verifier supplied is not the
  // one the proof binds, the proof binds none, or its `delegationRef` is not
  // the reference of that chain's last credential (SPEC §7.8).
  DELEGATION_BINDING_MISMATCH: "DELEGATION_BINDING_MISMATCH",
  // Signer binding: `kid` names a key of a DID other than the claimed `did`,
  // or the proof's `did` / `audience` is not the one the caller expected.
  KID_DID_MISMATCH: "KID_DID_MISMATCH",
  DID_MISMATCH: "DID_MISMATCH",
  AUDIENCE_MISMATCH: "AUDIENCE_MISMATCH",

  // Signature errors
  INVALID_JWS_SIGNATURE: "INVALID_JWS_SIGNATURE",
  INVALID_JWS_FORMAT: "INVALID_JWS_FORMAT",
  INVALID_JWS_HEADER: "INVALID_JWS_HEADER",
  INVALID_JWS_PAYLOAD: "INVALID_JWS_PAYLOAD",
  INVALID_JWS_SIGNATURE_BASE64: "INVALID_JWS_SIGNATURE_BASE64",
  UNSUPPORTED_ALGORITHM: "UNSUPPORTED_ALGORITHM",

  // JWK errors
  INVALID_JWK_FORMAT: "INVALID_JWK_FORMAT",
  INVALID_JWK_KTY: "INVALID_JWK_KTY",
  INVALID_JWK_CRV: "INVALID_JWK_CRV",
  INVALID_JWK_X_FIELD: "INVALID_JWK_X_FIELD",
  INVALID_JWK_KEY_LENGTH: "INVALID_JWK_KEY_LENGTH",
  JWK_KID_MISMATCH: "JWK_KID_MISMATCH",

  // DID resolution errors
  DID_RESOLUTION_FAILED: "DID_RESOLUTION_FAILED",
  DID_DOCUMENT_NOT_FOUND: "DID_DOCUMENT_NOT_FOUND",
  VERIFICATION_METHOD_NOT_FOUND: "VERIFICATION_METHOD_NOT_FOUND",
  PUBLIC_KEY_NOT_FOUND: "PUBLIC_KEY_NOT_FOUND",
  UNSUPPORTED_DID_METHOD: "UNSUPPORTED_DID_METHOD",

  // Meta policy errors
  META_POLICY_VIOLATION: "META_POLICY_VIOLATION",

  // Generic errors
  VERIFICATION_ERROR: "VERIFICATION_ERROR",
  INTERNAL_ERROR: "INTERNAL_ERROR",
} as const;

export type ProofVerificationErrorCode =
  typeof PROOF_VERIFICATION_ERROR_CODES[keyof typeof PROOF_VERIFICATION_ERROR_CODES];

/**
 * Proof verification error with specific error code
 */
export class ProofVerificationError extends Error {
  constructor(
    public readonly code: ProofVerificationErrorCode,
    message: string,
    public readonly details?: Record<string, unknown>
  ) {
    super(message);
    this.name = "ProofVerificationError";
  }
}

/**
 * Create a proof verification error
 */
export function createProofVerificationError(
  code: ProofVerificationErrorCode,
  message: string,
  details?: Record<string, unknown>
): ProofVerificationError {
  return new ProofVerificationError(code, message, details);
}
