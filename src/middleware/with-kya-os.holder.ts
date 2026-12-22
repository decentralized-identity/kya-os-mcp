/**
 * KYA-OS Middleware: whether the caller of a delegated call proved it holds the key of the agent the
 * delegation was made to (SPEC §11.8). One check, for the gate and for a host that authorizes a call
 * itself (`./presented-grant-check.ts`); `./with-kya-os.grants.ts` holds a stored grant to the same rule.
 *
 * `delegation.holderBinding` says whether a proof is asked for, and for a root `trustedRootIssuers`
 * names it alone decides. A delegation whose root a listed wallet's entry note admitted always needs
 * one, whatever that option says: the note admits any person of the wallet and travels with every call,
 * so without the proof the two together would be good for whoever copied them. Its proof must name the
 * delegation too, as under `requestBinding: 'require'`, and its agent must be a did:key, the one kind
 * whose proof can be checked.
 */

import { isHolderBindingApplicable, toHolderBindingRequest } from "../delegation/holder-binding.js";
import { verifyDelegatedCallProof } from "../delegation/delegated-call-proof.js";
import { statedDelegationOf, type RequestBindingMode, type StatedDelegation } from "../delegation/stated-delegation.js";
import { warnOfUnnamedProof } from "../delegation/unnamed-proof-warning.js";
import { logger, type Logger } from "../logging/index.js";
import type { ProofVerifier } from "../proof/verifier.js";
import type { DetachedProof } from "../types/protocol.js";
import { jwsProtectedHeader } from "../utils/crypto-service.js";
import { DeadlineExceededError } from "../utils/deadline.js";
import { describeValue } from "../utils/describe-value.js";
import { isRecord } from "../utils/guards.js";
import { coded, type RefusalCode } from "../utils/refusal.js";
import { CHECKER_REASON_LENGTH } from "../utils/revocation-answer.js";
import { loggedWords, WITHHELD_SUFFIX } from "../utils/thrown-words.js";
import type { DelegationCheck } from "./with-kya-os.delegation-check.js";
import { sanitizeForMessage } from "./with-kya-os.helpers.js";

/**
 * Why a call is refused whose proof the store of used proofs could not look up. It is the same for a
 * store that failed and one that did not answer: the log alone tells them apart, by {@link uncheckedCode}.
 */
export const PROOF_UNCHECKED = `The request proof could not be checked${WITHHELD_SUFFIX}`;

/** The code of such a refusal, for the operator, by what that store failed with. */
export const uncheckedCode = (error: unknown): RefusalCode =>
  error instanceof DeadlineExceededError ? "deadline_exceeded" : "runtime_error";

/** The call a proof must be made for, and the proof as it was carried, `undefined` when there was none. */
export interface ProvedRequest {
  readonly toolName: string;
  readonly args: Record<string, unknown>;
  readonly proof: unknown;
}

/** What a proof is held to: the server it must be addressed to, the host's two options, and what checks it. */
export interface HolderRule {
  readonly serverDid: string;
  readonly holderBinding: "off" | "warn" | "enforce";
  readonly requestBinding: RequestBindingMode;
  /** Absent only where no call needs a proof; a call that does is then refused. */
  readonly proofVerifier: ProofVerifier | undefined;
  readonly hash: (bytes: Uint8Array) => Promise<string>;
}

/**
 * Whether the caller proved it, and why the call is refused where it had to and did not. A refusal is
 * `unchecked` where the store of used proofs could not be asked, and its `code` then says how it failed.
 */
export type HolderOutcome =
  | { readonly proved: true }
  | { readonly proved: false; readonly refused?: string; readonly code?: RefusalCode; readonly unchecked?: true };

/**
 * Refuse, with a `TypeError` that opens with `opening`, a store of used proofs that cannot take a nonce
 * once when two copies of it arrive together.
 */
export function assertAtomicNonces(store: { readonly consume?: unknown } | null | undefined, opening: string): void {
  if (typeof store?.consume === "function") return;
  throw new TypeError(
    `[kya-os] ${opening} nonceCache has no atomic consume(), so two copies of one holder proof sent together could both pass. ` +
      "Give your nonceCache a consume() that takes each nonce once, or use a MemoryNonceCacheProvider on a single instance.",
  );
}

/** The proof a call carried, its JSON text read; text that is not JSON is read as a proof of nothing. */
function readProof(proof: unknown): DetachedProof {
  if (typeof proof !== "string") return proof as DetachedProof;
  try {
    return JSON.parse(proof) as DetachedProof;
  } catch {
    return {} as DetachedProof;
  }
}

/** Check the holder of the delegation `check` verified, for `request`, under `rule`. */
export async function checkHolder(
  check: Extract<DelegationCheck, { valid: true }>,
  { toolName, args, proof }: ProvedRequest,
  { serverDid, holderBinding, requestBinding, proofVerifier, hash }: HolderRule,
  diagnostics: Pick<Logger, "warn"> | null = logger,
): Promise<HolderOutcome> {
  const byWallet = check.rootWallet !== undefined;
  if (holderBinding === "off" && !byWallet) return { proved: false };
  const enforced = holderBinding === "enforce" || byWallet;

  /**
   * Log a call whose proof is missing or does not bind, as `what` says. A refusal's line carries its
   * code; under `warn` the call is let through, so the line says so and carries none. `uncheckedAs` is
   * the code of a proof that could not be checked.
   */
  const unproved = (what: string, refused: string, logged?: string, uncheckedAs?: RefusalCode): HolderOutcome => {
    const why = logged === undefined ? "" : `: ${sanitizeForMessage(logged, CHECKER_REASON_LENGTH)}`;
    if (enforced) {
      diagnostics?.warn(`[kya-os] Holder binding${what}${why}`, coded(uncheckedAs ?? "holder_binding_failed"));
      return { proved: false, refused, ...(uncheckedAs && { code: uncheckedAs, unchecked: true }) };
    }
    diagnostics?.warn(`[kya-os] Holder binding${what}; the call was allowed, as holderBinding is "warn"${why}`);
    return { proved: false };
  };

  const subjectDid = check.vc.credentialSubject.id;
  if (!isHolderBindingApplicable(subjectDid)) {
    // A subject that is not a did:key has no key here to check a proof with. Its text is quoted, as
    // its credential's issuer wrote it.
    if (byWallet) {
      const reason = "A delegation a wallet's entry note admits must be made to a did:key, whose holder-of-key proof can be checked";
      return unproved(`: subject ${describeValue(subjectDid)} is not did:key`, reason);
    }
    diagnostics?.warn(
      `[kya-os] Holder binding: subject ${describeValue(subjectDid)} is not did:key; deferring to cnf binding (phase 2)`,
    );
    return { proved: false };
  }
  if (proof === undefined || proofVerifier === undefined) {
    // Adopters match this reason and line word for word, so both stay as 1.26.0 gave
    // them for the 1.x line, whichever carrier the call used.
    return unproved(
      `: "${toolName}" called without _kyaos_proof`,
      "Holder-of-key proof (_kyaos_proof) is required for this delegation subject",
    );
  }
  // The proof is held to the delegation presented beside it (SPEC §7.8): one made for another
  // delegation of the subject does not bind, so none can be swapped in beside it.
  const holder = await verifyDelegatedCallProof({
    proof: readProof(proof),
    subjectDid,
    request: toHolderBindingRequest(toolName, args),
    expectedAudience: serverDid,
    proofVerifier,
    presented: check.presented,
    ancestors: check.ancestors,
    mode: byWallet ? "require" : requestBinding,
    hash,
  });
  if (diagnostics) warnOfUnnamedProof(holder);
  if (holder.status === "bound") return { proved: true };
  if (holder.unchecked) {
    return unproved(` unchecked for "${toolName}"`, PROOF_UNCHECKED, loggedWords(holder.error), uncheckedCode(holder.error));
  }
  const reason = holder.reason ?? "Holder-of-key proof did not bind the delegation subject";
  return unproved(` ${holder.status} for "${toolName}"`, reason, reason);
}

/** Whose proof a call that presents no delegation carries, or why it is taken as nobody's. */
export type BareCallProver =
  | { readonly agentDid: string }
  /** The proof names a delegation, so it is one for a call that presents it, and is left unspent for the check of that call. */
  | { readonly namesDelegation: true }
  | { readonly refused: string };

/** What `proof` states of its call's delegation, or `undefined` where it is no proof to read. Nothing of it is verified. */
function statementIn(proof: DetachedProof): StatedDelegation | undefined {
  try {
    return statedDelegationOf(jwsProtectedHeader(proof.jws));
  } catch {
    return undefined;
  }
}

/**
 * Whose proof the call `request`, which presents no delegation, carries: the did:key that signed it
 * for this call and this server, stating that the call presents none. Its nonce is then spent.
 *
 * What the proof states is read before it is verified, and only to refuse it: one that names a
 * delegation must reach the check of that delegation unspent. The signature then covers what was read.
 *
 * @throws what the store of used proofs failed with, where it could not say whether this one was used
 */
export async function proveBareCall(
  { toolName, args, proof }: ProvedRequest,
  { serverDid, proofVerifier, hash }: Pick<HolderRule, "serverDid" | "hash"> & { readonly proofVerifier: ProofVerifier },
): Promise<BareCallProver> {
  const read = readProof(proof);
  const stated = statementIn(read);
  if (stated === undefined) return { refused: "what it carries is no proof" };
  const meta: unknown = read.meta;
  const { did, delegationRef, delegationChainDigest } = isRecord(meta) ? meta : {};
  if (stated.kind === "credential" || delegationRef !== undefined || delegationChainDigest !== undefined) return { namesDelegation: true };
  if (typeof did !== "string") return { refused: "it names no agent" };
  const holder = await verifyDelegatedCallProof({
    proof: read,
    subjectDid: did,
    request: toHolderBindingRequest(toolName, args),
    expectedAudience: serverDid,
    proofVerifier,
    presented: null,
    mode: "require",
    hash,
  });
  if (holder.unchecked) throw holder.error;
  return holder.status === "bound" ? { agentDid: did } : { refused: holder.reason ?? "it did not bind its agent" };
}
