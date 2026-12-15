/**
 * Delegation chain enforcement — framework-agnostic core (E3 · #2888).
 *
 * The leaf→root chain walk, scope-attenuation, audience binding, confused-deputy
 * guard (KYA-OS §11.6), and ancestor-revocation rules, lifted out of the
 * `with-kya-os` middleware closure so the SAME logic runs in every host (MCP
 * middleware, an HTTP PEP, the conformance harness) against one implementation
 * rather than a per-transport fork.
 *
 * Dependencies are injected as ports (interface-first): a per-credential
 * verifier, an optional ancestor resolver, and an optional graph-backed
 * `RevocationChecker`. Nothing here imports a transport or framework.
 */
import {
  extractDelegationFromVC,
  type DelegationCredential,
  type DelegationRecord,
} from "../types/protocol.js";
import { logger } from "../logging/index.js";
import type { RefusalCode } from "../refusal-codes.js";
import {
  askWithin, DEFAULT_TOTAL_TIMEOUT_MS, delegationCheckBudget, dependencyTimeoutRefusal, totalTimeoutRefusal, type Ask,
} from "../utils/deadline.js";
import { describeValue } from "../utils/describe-value.js";
import { OUTBOUND_READ_TIMEOUT_MS } from "../utils/outbound-read-limits.js";
import { coded, refusal, refusalCodeOf, type Passed, type Refusal } from "../utils/refusal.js";
import { OPERATOR_REASON_LENGTH } from "../utils/revocation-answer.js";
import { readVerdict } from "../utils/verdict.js";
import { attenuationWarnings, checkScopeAttenuation, statedExpiry } from "./chain-attenuation.js";
import {
  chainResolutionFailure,
  credentialVerificationFailure,
  presentedReason,
  revocationCheckFailure,
  revocationRefusal,
  unreadableChainAnswer,
} from "./chain-reasons.js";
import { chainCommitmentRefusal, chainLinkageRefusal } from "./chain-linkage.js";
import { checkConstraintAttenuation } from "./constraint-attenuation.js";
import { operatorListRefusal, type OperatorList } from "./operator-list.js";
import { audienceRefusal, chainRootAdmission, type RootAdmission } from "./root-admission.js";
import { hasDelegationShape, resolvedAncestors } from "./resolved-chain.js";
import type { AncestorReading, EvaluatedCredentials } from "./resolved-chain.js";
import type { RefusalCoding, VerifyDelegationVCOptions } from "./vc-verifier.types.js";
import type { NotedRoot } from "./wallet-admission.js";

export { attenuationWarnings, getDelegationScopes, validateScopeAttenuation } from "./chain-attenuation.js";

/**
 * Per-credential verifier port (signature / schema / expiry / own status). A credential passes
 * only on an answer whose `valid` is the literal `true`; any other answer refuses the chain. A
 * refusal takes the `code` the answer names when it is one of the catalog's, as the library's
 * `DelegationCredentialVerifier` names one, else `delegation_invalid`; an answer that is not a
 * verdict is `runtime_error`. Each call gets `dependencyTimeoutMs` to answer: one that has not
 * answered by then refuses the chain as `deadline_exceeded`, and one that throws refuses it as
 * `runtime_error`, or with the code of a `RefusalError` it throws.
 */
export interface DelegationCredentialVerifierPort {
  /** `statusContext` names the wallet whose entry note admitted the root, for the root it admitted (`trustedRootWallets`). */
  verifyDelegationCredential(
    credential: DelegationCredential,
    options?: Pick<VerifyDelegationVCOptions, "skipSignature" | "statusContext">,
  ): Promise<{ valid: boolean; reason?: string; code?: RefusalCode }>;
}

/**
 * Graph-backed ancestor-revocation port. The reference adapter is
 * `CascadingRevocationManager` (./cascading-revocation), whose `isRevoked()`
 * walks root→target over the delegation graph + StatusList, detecting a
 * cascade-revoked ANCESTOR independently of how the chain was resolved.
 *
 * Wiring this is the E3.1 correctness fix: the prior closure checked only each
 * credential's OWN `credentialStatus` bit via the resolver, so an ancestor
 * cascade-revocation that hadn't flipped the leaf's own bit could be missed.
 *
 * The answer is read strictly: a chain passes only on `revoked: false`, is revoked only on
 * `revoked: true`, and is refused as unreadable on anything else. Each call gets
 * `dependencyTimeoutMs` to answer, and one that has not answered by then fails the check.
 */
export interface RevocationChecker {
  isRevoked(delegationId: string): Promise<{
    revoked: boolean;
    reason?: string;
    revokedAncestor?: string;
    /**
     * The code the chain is refused with when `revoked` is `true`: a code of `REFUSAL_CODES`, else
     * `delegation_revoked`, as it is when the answer states none. Not read when `revoked` is `false`.
     * Typed `string`, so a code read from a variable or from JSON compiles; only the catalog's is read.
     */
    code?: string;
    /**
     * Whether `code` is transient. Optional, so an answer built as any refusal is fits: the verifier
     * takes it from `code`, as every refusal's is, and does not read this.
     */
    transient?: boolean;
  }>;
}

/** What the walk takes. The root is admitted by the {@link RootAdmission} members (`./root-admission.ts`). */
export interface ChainEnforcementDeps extends AncestorReading, RootAdmission {
  /** The verifying server's DID — every chain credential's audience must include it. */
  serverDid: string;
  /** Per-credential verifier (signature / schema / expiry / own status). */
  verifier: DelegationCredentialVerifierPort;
  /**
   * Resolve ancestor credentials for a re-delegated leaf. May return ancestors
   * only (root→parent) or the full chain (root→leaf). Required when the leaf has
   * a `parentId`. It gets `dependencyTimeoutMs` to answer: a chain it has not
   * returned by then is refused as one that could not be resolved, and an
   * answer that is not an array is refused as `runtime_error`.
   */
  resolveDelegationChain?: (
    leafCredential: DelegationCredential,
  ) => Promise<DelegationCredential[]>;
  /**
   * Whether a StatusList resolver is configured downstream. A credential bearing
   * `credentialStatus` is rejected when false (fail-closed).
   */
  statusListConfigured: boolean;
  /** Optional graph-backed ancestor-revocation check (see {@link RevocationChecker}). */
  revocationChecker?: RevocationChecker;
  /**
   * The operator's list, asked about every credential of a verified chain after the revocation
   * checker, root first, by the id the credential shows in the form it came in and the DID it was
   * granted to: only a literal `false` lets the chain pass ({@link operatorListRefusal}).
   */
  operatorList?: OperatorList;
  /**
   * Local cost limit: the most credentials this verifier will verify in one
   * chain, root to leaf inclusive. Each credential costs a signature check and
   * possibly a DID resolution, and a resolver may return a chain of any length.
   * This bounds the verifier's own work; it is not a protocol rule about how far
   * authority may be delegated, which the base profile leaves unbounded. Omit to
   * verify any length. A value that is not a positive integer rejects every
   * chain.
   *
   * It is checked after `resolveDelegationChain` returns, so it does not bound
   * the resolver itself: a resolver that walks `parentId` one fetch at a time
   * should apply its own limit. More values from the resolver than the limit
   * refuse the chain before any of them is read, as one of at least that many
   * credentials (see `snapshotAncestor`). The Entity Card profile's
   * `validateDelegationChain` (`@kya-os/mcp/card`) takes the same option and
   * counts the same way.
   */
  maxChainLength?: number;
  /**
   * How long, in milliseconds, `resolveDelegationChain`, each `verifier` call, each `revocationChecker` call and each `operatorList` call may take to answer: a number greater than 0 and at most
   * 2,147,483,647. Default 5,000. Any other value rejects every chain.
   */
  dependencyTimeoutMs?: number;
  /**
   * Explicit opt-in to admit chains from any signed root issuer (including self-signed roots)
   * when neither `trustedRootIssuers` nor `trustedRootWallets` is configured.
   *
   * In 1.x, omitting both pin lists without this flag still admits any root for backward
   * compatibility but emits a one-time operator warning. In v2.0, unpinned low-level chain
   * validation requires setting `allowAnyRootIssuer: true` explicitly.
   */
  allowAnyRootIssuer?: boolean;
  /**
   * How long, in milliseconds, the whole check may take, every one of those answers together: a
   * number greater than 0 and at most 2,147,483,647. Default 30,000. A chain may be any length, so
   * this, and no count of credentials, keeps dependencies that each answer inside
   * `dependencyTimeoutMs` from holding a check open. A check out of time is refused as
   * `deadline_exceeded` and asks nothing more. Any other value rejects every chain.
   */
  totalTimeoutMs?: number;
}

/** The verdict on a delegation chain, with its code and whether it is transient when it is refused. */
export interface ChainValidationResult extends EvaluatedCredentials, RefusalCoding {
  valid: boolean;
  reason?: string;
  /** Earliest verified credential/constraint expiry across the chain (ms epoch). */
  expiresAt?: number;
  /** The wallet whose entry note admitted the root, on a chain that validated or that the operator's list denied. Absent for a root no note admitted. */
  rootWallet?: string;
  /**
   * Set only on a chain the operator's list denied. The list is asked only once everything else held
   * (every signature, the root admitted, the audience, the status), so a chain refused for this reason
   * was a real grant, and no other refusal says so.
   */
  operatorDenied?: true;
  /**
   * Non-fatal findings worth logging on a chain that validated: each way a
   * re-delegation is wider than its parent ({@link attenuationWarnings}).
   */
  warnings?: string[];
}

/**
 * Validate a delegation credential and (if re-delegated) its full chain:
 * structural shape, per-credential verification, audience binding to the server,
 * the §11.6 re-delegation audience-constraint requirement, parent↔child linkage
 * (parentId + issuerDid==parent.subjectDid), cycle detection, scope attenuation,
 * and — when a {@link RevocationChecker} is supplied — graph-backed ancestor
 * revocation. `skipSignature` applies only to the presented leaf whose JWT
 * envelope the caller has verified; ancestors always require verification.
 * Each child must also be signed by its parent's subject: the claimed
 * `issuerDid` alone is not signed evidence of who issued it. The root must be
 * signed by the `issuerDid` it names, so that DID is the chain's Responsible
 * Party, and by one of `trustedRootIssuers` when that is set, or as the presented VC-JWT for which
 * `entryNote` holds a note of a wallet `trustedRootWallets` lists.
 * With neither list set it admits a root from any issuer, one an
 * agent signs for itself included, and emits a one-time warning unless
 * `allowAnyRootIssuer: true` is passed: unlike the `withKyaOs` gate, which
 * refuses to run with no root pinned, it leaves pinning the root to its caller
 * through 1.x (v2.0 requires explicit opt-in).
 * A re-delegation must also narrow its parent's CRISP budget and replicate
 * every constraint the walk does not interpret (`./constraint-attenuation.ts`).
 * The presented credential is verified before any ancestor, and a refusal of the
 * chain the resolver returned tells the presenter only what the presented
 * credential states, the ancestors it withholds going to the operator's log.
 * Success includes the earliest applicable expiry for downstream grant storage.
 * Never throws on a malformed input, nor when a dependency throws or answers
 * what it may not; returns `{ valid, reason }`, and on a refusal the `code`
 * and `transient` of the rule or dependency that refused.
 */
export async function validateDelegationChain(
  leafCredential: DelegationCredential,
  deps: ChainEnforcementDeps,
  options?: { skipSignature?: boolean },
): Promise<ChainValidationResult> {
  return enforceChain(leafCredential, deps, options);
}

/** What the walk of a chain comes to: a chain that validated, with what it found, or a coded refusal. */
type ChainVerdict =
  | (Passed & { readonly expiresAt?: number; readonly rootWallet?: string; readonly warnings?: string[] })
  | (Refusal & { readonly operatorDenied?: true; readonly rootWallet?: string });

let warnedUnpinnedRootIssuer = false;

/** {@link validateDelegationChain}, with a refusal that cannot be built without its code. */
async function enforceChain(
  leafCredential: DelegationCredential,
  deps: ChainEnforcementDeps,
  options?: { skipSignature?: boolean },
): Promise<ChainVerdict & EvaluatedCredentials> {
  if (
    !warnedUnpinnedRootIssuer &&
    deps.trustedRootIssuers === undefined &&
    deps.trustedRootWallets === undefined &&
    deps.allowAnyRootIssuer !== true
  ) {
    warnedUnpinnedRootIssuer = true;
    logger.warn(
      "[kya-os] validateDelegationChain called without trustedRootIssuers or trustedRootWallets: " +
        "admitting any signed root issuer (including self-signed roots). Pin trustedRootIssuers / " +
        "trustedRootWallets, or set allowAnyRootIssuer: true to opt in explicitly (required in v2.0).",
    );
  }
  // Shape guard (validate* never-throw contract): a structurally malformed leaf
  // returns a { valid, reason } result rather than letting extractDelegationFromVC
  // or the downstream scope check throw.
  if (!hasDelegationShape(leafCredential)) {
    return refusal(
      "delegation_malformed",
      "Malformed delegation credential: missing credentialSubject.delegation or its constraints",
    );
  }
  const { dependencyTimeoutMs: timeoutMs = OUTBOUND_READ_TIMEOUT_MS, totalTimeoutMs = DEFAULT_TOTAL_TIMEOUT_MS } = deps;
  const timeoutRefusal = dependencyTimeoutRefusal(timeoutMs) ?? totalTimeoutRefusal(totalTimeoutMs);
  if (timeoutRefusal !== undefined) return refusal("configuration_error", timeoutRefusal);
  // One budget for the whole check, from here: the chain's length is not bounded, so its time is.
  const ask = askWithin(timeoutMs, delegationCheckBudget(totalTimeoutMs));
  const leafDelegation = extractDelegationFromVC(leafCredential);
  let chain: DelegationCredential[] = [leafCredential];

  if (leafDelegation.parentId) {
    if (!deps.resolveDelegationChain) {
      return refusal(
        "configuration_error",
        `Delegation ${leafDelegation.id} references parent ${leafDelegation.parentId} but no resolveDelegationChain handler is configured`,
      );
    }

    let resolvedChain: unknown;
    try {
      const resolve = deps.resolveDelegationChain;
      resolvedChain = await ask("the chain resolver", () => resolve(leafCredential));
    } catch (error) {
      return refusal(refusalCodeOf(error, "runtime_error"), chainResolutionFailure(error));
    }
    if (!Array.isArray(resolvedChain)) return refusal("runtime_error", unreadableChainAnswer(resolvedChain));

    if (resolvedChain.length === 0) {
      return refusal(
        "chain_invalid",
        `Delegation ${describeValue(leafDelegation.id)} references parent ${describeValue(leafDelegation.parentId)} ` +
          "but the resolved chain is empty",
      );
    }

    const resolved = resolvedAncestors(resolvedChain, leafDelegation.id, deps);
    if ("valid" in resolved) {
      return resolved;
    }

    // Always validate the presented leaf. A resolver may return a copy, but it
    // must not replace the credential whose JWT envelope was authenticated.
    chain = [...resolved.ancestors, leafCredential];
  }

  // Checked before any credential is verified, so an over-long chain costs no
  // signature checks or DID resolutions.
  const { maxChainLength } = deps;
  if (maxChainLength !== undefined) {
    if (!Number.isInteger(maxChainLength) || maxChainLength < 1) {
      return refusal("configuration_error", `maxChainLength must be a positive integer (got ${String(maxChainLength)})`);
    }
    if (chain.length > maxChainLength) {
      return refusal("chain_invalid", `Delegation chain of ${chain.length} credentials exceeds the maximum of ${maxChainLength}`);
    }
  }

  // Structure, then trust, then proofs. The linkage of every credential, the presented one's
  // audience, and then the root by the issuer it names, are checked before any credential is
  // verified, so a broken chain, a credential for another server or an untrusted root costs no
  // signature or status resolution, and none but an entry note's two DID resolutions
  // (`./wallet-admission.ts`); verifying each credential below authenticates the issuer it names.
  // Only the root is admitted, not a delegated leaf. What `resolveDelegationChain` answered above is
  // the operator's to read: the presenter is told only what the presented credential states.
  // Then each parent commitment a credential states (SPEC §6.2), against the credential before it as held.
  let linkage = chainLinkageRefusal(chain);
  try {
    linkage ??= await chainCommitmentRefusal(chain);
  } catch (error) {
    return refusal(refusalCodeOf(error, "runtime_error"), "Delegation chain could not be checked: a parent credential could not be digested");
  }
  if (linkage !== undefined) {
    return refusal("chain_invalid", linkage.logged === undefined ? linkage.reason : presentedReason(linkage.reason, linkage.logged));
  }
  const admitted = await chainRootAdmission(chain, deps, ask, timeoutMs);
  if ("valid" in admitted) return admitted;

  // Every result of the walk carries the credentials it reached, root first.
  const reached: Reached = { ancestors: 0 };
  const verdict = await walkChain(chain, reached, leafDelegation, deps, ask, { ...options, noted: admitted.noted });
  // The walk examines the presented credential first, so every verdict covers it.
  const evaluated = [...chain.slice(0, reached.ancestors), leafCredential];
  return { ...verdict, evaluated };
}

/** How far the walk of a chain reached: how many of its ancestors, root first, past the presented credential. */
interface Reached {
  ancestors: number;
}

/**
 * The per-credential and per-link checks of a chain, recording in `reached` each credential they
 * reach. The presented credential, the chain's last, is verified first, so a presenter who cannot
 * sign as its parent's subject costs no ancestor's verification and learns nothing of an
 * ancestor's standing; then each ancestor, root first, with the link from the one before it; then
 * the presented credential's link from its parent. Each credential verification and each
 * revocation check is asked through `ask`, so under its own deadline and within the time the whole
 * check has.
 */
async function walkChain(
  chain: readonly DelegationCredential[],
  reached: Reached,
  leafDelegation: DelegationRecord,
  deps: ChainEnforcementDeps,
  ask: Ask,
  options: { skipSignature?: boolean; noted?: NotedRoot },
): Promise<ChainVerdict> {
  const leafCredential = chain[chain.length - 1]!;
  const expiry: { at?: number } = {};
  const warnings: string[] = [];

  // A noted root is the presented credential, a chain of one: its list is the note's wallet's to keep.
  const { noted } = options;
  const statusContext = noted === undefined ? undefined : { rootWallet: noted.wallet, ...(noted.list === undefined ? {} : { rootWalletList: noted.list }) };
  const presentedRefusal = await credentialRefusal(leafCredential, expiry, deps, ask, options.skipSignature === true, statusContext);
  if (presentedRefusal !== undefined) return presentedRefusal;

  let previousCredential: DelegationCredential | undefined;
  for (const credential of chain.slice(0, -1)) {
    reached.ancestors += 1;
    const ancestorRefusal = await credentialRefusal(credential, expiry, deps, ask, false);
    if (ancestorRefusal !== undefined) return ancestorRefusal;
    if (previousCredential !== undefined) {
      const linkRefusal = attenuationRefusal(previousCredential, credential, warnings);
      if (linkRefusal !== undefined) return linkRefusal;
    }
    previousCredential = credential;
  }
  if (previousCredential !== undefined) {
    const linkRefusal = attenuationRefusal(previousCredential, leafCredential, warnings);
    if (linkRefusal !== undefined) return linkRefusal;
  }
  const expiresAt = expiry.at;

  // Read again after the walk: a leaf that is not stable data may answer another id by now.
  const finalDelegation = extractDelegationFromVC(leafCredential);
  if (finalDelegation.id !== leafDelegation.id) {
    return refusal(
      "chain_invalid",
      `Resolved delegation chain ended at ${finalDelegation.id} instead of leaf ${leafDelegation.id}`,
    );
  }

  // E3.1: graph-backed ancestor revocation. Independent of how the chain above
  // was resolved — catches a cascade-revoked ANCESTOR even when the leaf's own
  // credentialStatus bit was never flipped. Every credential in the verified
  // chain is asked about, root first: a leaf minted after its ancestor was
  // revoked was never registered, so the graph cannot reach the ancestor
  // from the leaf's id alone. Opt-in: only runs when a checker is wired, so
  // existing callers are unaffected.
  if (deps.revocationChecker) {
    for (const credential of chain) {
      const delegationId = credential.credentialSubject.delegation.id;
      let answer: unknown;
      try {
        const checker = deps.revocationChecker;
        answer = await ask("the revocation checker", () => checker.isRevoked(delegationId));
      } catch (error) {
        return refusal(refusalCodeOf(error, "status_unavailable"), revocationCheckFailure(delegationId, error));
      }
      // Only an answer whose `revoked` is the literal `false` lets the chain go on.
      const revoked = revocationRefusal(leafDelegation.id, delegationId, answer);
      if (revoked !== undefined) return revoked;
    }
  }
  if (deps.operatorList) {
    const denied = await operatorListRefusal(chain, deps.operatorList, ask);
    if (denied !== undefined) return { ...denied, ...(denied.operatorDenied && noted !== undefined ? { rootWallet: noted.wallet } : {}) };
  }

  return {
    valid: true,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    ...(noted !== undefined ? { rootWallet: noted.wallet } : {}),
    ...(warnings.length > 0 ? { warnings } : {}),
  };
}

/**
 * Why `credential` is refused on its own: a status entry with no status list resolver configured,
 * the verifier's answer (with `skipSignature` when the caller authenticated its envelope, and the
 * `statusContext` of a root an entry note admitted), an
 * audience that does not admit the server, or a re-delegation that states no audience. A
 * credential that passes lowers `expiry.at` to the earliest expiry it states.
 */
async function credentialRefusal(
  credential: DelegationCredential,
  expiry: { at?: number },
  deps: ChainEnforcementDeps,
  ask: Ask,
  skipSignature: boolean,
  statusContext?: VerifyDelegationVCOptions["statusContext"],
): Promise<Refusal | undefined> {
  const delegation = extractDelegationFromVC(credential);

  if (credential.credentialStatus && !deps.statusListConfigured) {
    return refusal(
      "configuration_error",
      `Delegation ${delegation.id} has credentialStatus but no statusListResolver is configured`,
    );
  }

  // The verifier is a port the host may supply, under the same deadline as every other: a
  // credential passes only on the literal `true`. Its reason is kept as far as the operator reads
  // one, so a status reason it ends with stays whole.
  let verdict: unknown;
  try {
    const { verifier } = deps;
    const told = { ...(skipSignature ? { skipSignature: true } : {}), ...(statusContext === undefined ? {} : { statusContext }) };
    verdict = await ask("the credential verifier", () => verifier.verifyDelegationCredential(credential, told));
  } catch (error) {
    return refusal(refusalCodeOf(error, "runtime_error"), credentialVerificationFailure(delegation.id, error));
  }
  const credentialVerification = readVerdict("the credential verifier", verdict, "delegation_invalid", OPERATOR_REASON_LENGTH);
  if (!credentialVerification.valid) {
    return {
      valid: false,
      reason: `Delegation ${delegation.id} invalid: ${credentialVerification.reason}`,
      ...coded(credentialVerification.code),
    };
  }

  // Use the already-verified walk so grant lifetime cannot outlive a shorter
  // ancestor or constraint. Expiry/status are still rechecked on every call.
  const deadline = statedExpiry(credential);
  if (deadline !== undefined) {
    expiry.at = Math.min(expiry.at ?? deadline, deadline);
  }

  const elsewhere = audienceRefusal(credential, deps.serverDid);
  if (elsewhere !== undefined) return elsewhere;

  // Every non-root credential in the chain MUST carry an `audience` constraint
  // binding it to the verifying server. This closes the confused-deputy class
  // where a re-delegated credential is forwarded to an unintended server
  // (KYA-OS §11.6). Unconditional as of 1.4.0.
  if (delegation.parentId && !delegation.constraints.audience) {
    return refusal(
      "chain_invalid",
      `Delegation ${delegation.id} is a re-delegation (parentId: ${delegation.parentId}) but has no audience constraint. Re-delegations MUST include an audience constraint (KYA-OS §11.6)`,
    );
  }
  return undefined;
}

/**
 * Why `child` is wider than `parent`, its parent in a chain whose linkage was checked before any
 * verification (`chainLinkageRefusal`), so each credential's issuerDid is the issuer whose key the
 * verifier checked: by its scopes or by its other constraints. A child that is not refused adds to
 * `warnings` each way it may still be wider ({@link attenuationWarnings}).
 */
function attenuationRefusal(
  parent: DelegationCredential,
  child: DelegationCredential,
  warnings: string[],
): Refusal | undefined {
  const scopeValidation = checkScopeAttenuation(parent, child);
  if (!scopeValidation.valid) return scopeValidation;
  const constraintValidation = checkConstraintAttenuation(parent, child);
  if (!constraintValidation.valid) return constraintValidation;
  warnings.push(...attenuationWarnings(parent, child));
  return undefined;
}
