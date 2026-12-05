/**
 * KYA-OS Middleware - what a response proof says of the call it answers,
 * beyond the request hash: the request proof the call carried and the
 * delegation chain it presented (SPEC.md §7.2, §7.8), signed when the
 * server opts in (`bindResponseProofs`).
 *
 * The delegation gate finds both, and hands them on with the call, under a
 * member of the call context no other module names. Every proof about the
 * call, an allowed call's or an outcome's, reads them from there, so the
 * gates and the wrapper that proves the result cannot name two calls.
 */

import { requestProofDigest } from "../proof/request-proof-digest.js";
import { NoSignedFormError } from "../delegation/signed-form.js";
import { logger } from "../logging/index.js";
import type { Digest } from "../audit/types.js";
import type { KyaOsCallContext } from "./with-kya-os.types.js";

/** The call-context member the binding rides under. Never exported from the package. */
const CALL_BINDING: unique symbol = Symbol("kya-os.call-binding");

/** What a proof about one call says of the call, as the delegation gate found it. */
export interface CallBinding {
  /** The digest of the request proof the call carried, where it has a signed form. */
  requestProofDigest?: Digest;
  /** Whether the server verified that request proof as the call's own (holder binding). */
  requestProofVerified?: boolean;
  /** The reference of the credential the call presented, where it shows an id (SPEC.md §7.8). */
  delegationRef?: string;
  /** The digest of the delegation chain the server evaluated, or examined before it refused. */
  delegationChainDigest?: Digest;
}

/** A call context carrying {@link CallBinding}. */
type BoundCallContext = KyaOsCallContext & { [CALL_BINDING]?: CallBinding };

/** The claims a response proof signs from a binding: as `ProofOptions` members. */
export interface CallBindingClaims {
  requestProofDigest?: Digest;
  delegationRef?: string;
  delegationChainDigest?: Digest;
}

/** `context`, or an empty one, carrying `binding` with the call. */
export function withCallBinding(
  context: KyaOsCallContext | undefined,
  binding: CallBinding | undefined,
): KyaOsCallContext | undefined {
  if (binding === undefined) return context;
  const bound: BoundCallContext = { ...context, [CALL_BINDING]: binding };
  return bound;
}

/** The binding `context` carries, if it carries one. */
function callBindingOf(context: KyaOsCallContext | undefined): CallBinding | undefined {
  return (context as BoundCallContext | undefined)?.[CALL_BINDING];
}

/**
 * The claims of a proof about an allowed call: the request proof the server
 * verified for it, and none it did not verify, and the chain that authorized
 * the call.
 */
export function allowedCallClaims(context: KyaOsCallContext | undefined): CallBindingClaims {
  const binding = callBindingOf(context);
  if (binding === undefined) return {};
  return {
    ...(binding.requestProofVerified === true && binding.requestProofDigest !== undefined
      ? { requestProofDigest: binding.requestProofDigest }
      : {}),
    ...delegationClaims(binding),
  };
}

/**
 * The claims of a proof about any other outcome: the request proof the call
 * carried, and the chain it presented, whatever the server made of either.
 * They are evidence of what was put before the server (SPEC.md §7.8).
 */
export function outcomeClaims(context: KyaOsCallContext | undefined): CallBindingClaims {
  const binding = callBindingOf(context);
  if (binding === undefined) return {};
  return {
    ...(binding.requestProofDigest === undefined ? {} : { requestProofDigest: binding.requestProofDigest }),
    ...delegationClaims(binding),
  };
}

/**
 * What a proof says of the delegation the call presented: the reference and the chain digest
 * together, as a verifier that holds the chain compares them (SPEC.md §7.8).
 */
function delegationClaims(binding: CallBinding): CallBindingClaims {
  return {
    ...(binding.delegationRef === undefined ? {} : { delegationRef: binding.delegationRef }),
    ...(binding.delegationChainDigest === undefined ? {} : { delegationChainDigest: binding.delegationChainDigest }),
  };
}

/**
 * The digest of the request proof a call carried, read as the gates read it:
 * an object, or the JSON text of one. Undefined for a value with no signed
 * form, which no proof names. Any other failure (a hash provider's) is
 * logged and names none either: the proof then answers no request proof,
 * which a caller that asks for one refuses.
 */
export async function carriedRequestProofDigest(
  carried: unknown,
  hash: (bytes: Uint8Array) => Promise<string>,
): Promise<Digest | undefined> {
  if (carried === undefined || carried === null) return undefined;
  let proof: unknown = carried;
  if (typeof carried === "string") {
    try {
      proof = JSON.parse(carried);
    } catch {
      return undefined;
    }
  }
  try {
    return await requestProofDigest(proof, hash);
  } catch (error) {
    if (!(error instanceof NoSignedFormError)) {
      logger.error("[kya-os] The request proof a call carried could not be digested", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
    return undefined;
  }
}
