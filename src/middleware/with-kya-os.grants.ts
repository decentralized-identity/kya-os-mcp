/**
 * KYA-OS Middleware — durable-grant resolution (the no-paste retry).
 *
 * Resolves and mints agent-anchored / session-bound authorization grants so a
 * verified delegation need not be re-pasted on the next call — even on a fresh
 * instance with empty memory. Extracted from `./with-kya-os.ts`; depends only on
 * the immutable {@link MiddlewareDeps} (no shared session state).
 */

import type { Grant } from "../providers/grant-store.js";
import type {
  DelegationCredential,
  DetachedProof,
} from "../types/protocol.js";
import { isShowing, type AttestationCheck, type PersonAttestation } from "../delegation/attestations-asked.js";
import { scopeSatisfies } from "../delegation/scope-matcher.js";
import type {
  DelegationRecords,
  DelegationVerification,
} from "./with-kya-os.delegation-verify.js";
import { getDelegationScopes } from "../delegation/chain-enforcement.js";
import { isHolderBindingApplicable, toHolderBindingRequest } from "../delegation/holder-binding.js";
import {
  admitsRetainedDelegation,
  verifyDelegatedCallProof,
  type ProofDelegationClaims,
} from "../delegation/delegated-call-proof.js";
import { delegationCredentialDigest, type ReceivedCredential } from "../delegation/chain-digest.js";
import { warnOfNoneAmongGrants, warnOfUnnamedProof } from "../delegation/unnamed-proof-warning.js";
import { KYA_OS_ERROR_CODES } from "../errors.js";
import { logger } from "../logging/index.js";
import { answerWithinDeadline } from "../utils/deadline.js";
import { coded, type Coded } from "../utils/refusal.js";
import { loggedWords, WITHHELD_SUFFIX } from "../utils/thrown-words.js";
import { OPERATOR_REASON_LENGTH } from "../utils/revocation-answer.js";
import type { Digest } from "../audit/types.js";
import type { DelegationCheck } from "./with-kya-os.delegation-check.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { sanitizeForMessage, type MessageText } from "./with-kya-os.helpers.js";
import { PROOF_UNCHECKED, uncheckedCode } from "./with-kya-os.holder.js";
import { carried, KYA_OS_HOLDER_PROOF_META_KEY } from "./request-meta.js";

/**
 * A durable grant whose retained delegation re-verified for this call, with
 * how the audit trail refers to that delegation.
 */
export interface ResolvedGrant extends DelegationRecords {
  grant: Grant;
  /** The scopes the re-verified credential grants (not the store's copy). */
  delegatedScopes: string[];
  /** The credential the grant's delegation verified as just now. */
  vc: DelegationCredential;
  /** The root issuer the grant's delegation verified to just now: the call's Responsible Party. */
  rootIssuer: string;
  /** The listed wallet whose entry note admitted that root just now, where one did. */
  rootWallet?: string;
  /** Set when the call's holder proof bound it, and resolved the grant by its holder. */
  holderProofBound?: true;
  /** What the person showed beside the grant, checked again just now, for a tool that asks for it. */
  attestations?: readonly PersonAttestation[];
}

/** What a call that presents no delegation came to: the grant that authorizes it, if one does, and who proved to make it. */
export interface GrantLookup {
  readonly resolved?: ResolvedGrant;
  /** The agent whose holder proof over this call verified. Its nonce is spent, so nothing after this can check it again. */
  readonly provenAgent?: string;
  /**
   * Set, with what the caller is told, where whether a grant is kept for this call is not known: the
   * store of used proofs could not look up its proof and no grant resolved without it, or the grant
   * store could not be read. Refuse the call: the person may have given a grant already.
   */
  readonly unchecked?: { readonly error: string; readonly reason: string };
  /**
   * What the challenge says where a grant kept for this call could not be verified again just now, and
   * none authorizes it: the reason is the one a call that brings that grant is refused with. What cannot
   * be read may never come back, so a refusal would leave the person no way to give another grant.
   */
  readonly keptUnchecked?: { readonly unchecked: true; readonly reason: MessageText };
}

/** What trying kept grants for a call came to: one that authorizes it, or the refusal of one that could not be verified again just now. */
interface Tried {
  readonly resolved?: ResolvedGrant | undefined;
  readonly unchecked?: Unchecked | undefined;
}

/** The refusal of a kept grant, or of what was shown with it, that says it could not be checked: `why` is for the operator's log where the caller is told less. */
type Unchecked = Coded & { readonly reason: string; readonly why?: string };

const UNCHECKED_PROOF = { error: KYA_OS_ERROR_CODES.holder_binding_failed, reason: PROOF_UNCHECKED };
/** The same for a grant store that failed and one that did not answer: the log alone tells them apart. */
const UNREAD_GRANTS = {
  error: KYA_OS_ERROR_CODES.delegation_invalid,
  reason: `The grants kept for this call could not be read${WITHHELD_SUFFIX}`,
};

export interface GrantResolution {
  /**
   * Resolve an existing durable grant for a no-delegation (retry) call, so a
   * fresh instance with empty memory authorizes the retry from the shared store.
   * Fail-closed, holder-of-key first (agent-anchored, portable), then session
   * reuse only where the configured binding policy permits it. Every path
   * revalidates the retained delegation. Without a grant the call falls through to
   * the needs_authorization challenge, which is made for the agent it proved, if any, and says where
   * a grant the server keeps could not be checked. It is refused where a store could not be read.
   * With `attestations`, what the tool asks a person to show, a grant authorizes the call only while
   * the showing kept with it does.
   */
  resolveExistingGrant(
    toolName: string,
    args: Record<string, unknown>,
    sessionId: string | undefined,
    scopeId: string,
    requestMeta?: Readonly<Record<string, unknown>>,
    attestations?: AttestationCheck,
  ): Promise<GrantLookup>;
  /**
   * Mint a durable grant from a freshly-verified delegation so the NEXT call —
   * on any instance — resolves via {@link resolveExistingGrant} without
   * re-pasting the VC. Best-effort: a store that fails, or does not answer in
   * time, must not break the already-authorized response. A grant of a VC-JWT keeps `entryNote`, the
   * entry note the call carried beside it, when it is a string, so its root
   * is admitted again as it was. It keeps `showing` too, unread, whatever this tool asks: another may ask for it.
   */
  bindGrantOnSuccess(
    vc: DelegationCredential,
    delegationArg: unknown,
    isVCJWT: boolean,
    sessionId: string | undefined,
    scopeId: string,
    responsibleParty: string,
    expiresAt?: number,
    entryNote?: unknown,
    showing?: unknown,
  ): Promise<void>;
}

/**
 * Whether a stored grant still stands for the delegation it holds, re-verified just now to
 * `rootIssuer`. A grant names the Responsible Party it was minted for, and stands only while its
 * chain verifies to that root. A grant stored before grants named one recorded its leaf's
 * `controller` as `userDid`, and is held to that record as it was then.
 */
function namesItsResponsibleParty(grant: Grant, rootIssuer: string, controller: string | undefined): boolean {
  return grant.responsibleParty !== undefined ? grant.responsibleParty === rootIssuer : controller === grant.userDid;
}

export function createGrantResolution(
  deps: MiddlewareDeps,
  // A grant hands on its credential's values as the gate does, so it refuses those the gate cannot encode.
  { verifyEncodableDelegation, checkShowing }: Pick<DelegationVerification, "verifyEncodableDelegation" | "checkShowing">,
): GrantResolution {
  const {
    identity,
    cryptoProvider,
    grantStore,
    holderBindingMode,
    holderBindingVerifier,
    requestBindingMode,
    callRecords,
    dependencyTimeoutMs,
  } = deps;
  const hash = (bytes: Uint8Array): Promise<string> => cryptoProvider.hash(bytes);

  /**
   * Deterministic grant id from (agentDid, sessionId, sorted scopes). Stable for
   * the same tuple so a repeated VC-paste UPSERTS one grant rather than piling
   * duplicate rows in a durable store.
   */
  async function grantId(
    agentDid: string,
    sessionId: string | undefined,
    scopes: string[],
  ): Promise<string> {
    const key = `${agentDid}|${sessionId ?? ""}|${[...scopes].sort().join(",")}`;
    const digest = await cryptoProvider.hash(new TextEncoder().encode(key));
    return `grant_${digest.replace(/^sha256:/, "")}`;
  }

  /**
   * A grant caches evidence, never a permanent authorization decision. Returns
   * the grant with the scopes of its re-verified credential, or nothing when
   * the grant does not authorize `scopeId` now, or its delegation is not one
   * `claims`, the call's holder proof's, admit (SPEC §7.8). A grant whose root a
   * wallet admitted needs a proof as its delegation did when it was presented:
   * `byHolder` says the call proved it is the grant's agent, and the proof must
   * state what it is made under. Such a grant is never reused by its session alone.
   *
   * A grant that may be this call's, and whose credential could not be verified
   * again just now, authorizes nothing and is returned as `unchecked`. So is one
   * kept with a showing that could not be checked, for a tool that asks for `attestations`.
   */
  async function authorizeGrant(
    grant: Grant,
    scopeId: string,
    claims: ProofDelegationClaims | undefined,
    byHolder: boolean,
    attestations: AttestationCheck | undefined,
  ): Promise<Tried> {
    if (grant.status !== "active" || !grant.scopes.includes(scopeId)) return {};
    if (
      grant.expiresAt !== undefined &&
      (!Number.isFinite(grant.expiresAt) || grant.expiresAt <= Date.now())
    ) return {};

    // Prefer the original JWT wire form when present: its envelope is the proof.
    // Legacy rows without signed evidence intentionally require authorization again.
    const evidence = grant.credentialJwt ?? grant.delegationCredential;
    if (evidence === undefined) return {};
    try {
      // The note the grant kept is checked again with it, its DIDs read anew.
      const check = await verifyEncodableDelegation(evidence, grant.credentialJwt === undefined ? undefined : grant.entryNote);
      if (!check.valid) {
        // The operator's list denied a grant that verified. Its stop is told where the agent's own proof found it, whether or not another grant then resolves.
        if (byHolder && check.denied !== undefined) callRecords?.stopped(check.denied);
        return check.unchecked && (await mayAuthorize(grant, scopeId, claims, check)) ? { unchecked: check } : {};
      }
      if (check.rootWallet !== undefined && (!byHolder || claims === undefined || claims.statement.kind === "absent")) return {};
      const subject = check.vc.credentialSubject;
      if (
        subject.id !== grant.agentDid ||
        !namesItsResponsibleParty(grant, check.rootIssuer, subject.delegation.controller) ||
        !scopeSatisfies(scopeId, check.vc).satisfied
      ) return {};
      const credentialDigest = check.evidence.delegationCredentialDigest;
      if (
        claims !== undefined &&
        (credentialDigest === undefined ||
          !(await admitsRetainedDelegation(claims, {
            credentialDigest,
            delegationRef: check.evidence.delegationRef,
            chainDigest: check.chainDigest,
          })))
      ) return {};
      const shown = attestations && (await checkShowing(attestations, grant.showing, evidence, check.rootIssuer));
      if (shown?.valid === false) return shown.unchecked ? { unchecked: shown } : {};
      const resolved: ResolvedGrant = {
        grant,
        ...(shown && { attestations: shown.attestations }),
        delegatedScopes: getDelegationScopes(check.vc),
        vc: check.vc,
        rootIssuer: check.rootIssuer,
        ...(check.rootWallet === undefined ? {} : { rootWallet: check.rootWallet }),
        evidence: check.evidence,
        chainEvidence: check.chainEvidence,
        // The delegation was verified again for this call, so its proofs may name its chain (SPEC §7.8).
        ...(check.delegationChainDigest === undefined ? {} : { delegationChainDigest: check.delegationChainDigest }),
      };
      return { resolved };
    } catch {
      // Resolver/provider failures must not turn cached authority into a bypass.
      return {};
    }
  }

  /**
   * Whether `grant`, whose credential could not be verified just now, may be the
   * one this call is made under, by what the credential itself says. One that is
   * another agent's, or that `claims` do not name, is refused whatever its
   * verification would have come to. The chain it would be verified under is not
   * known, so a proof that names a chain is not held to that here.
   */
  async function mayAuthorize(
    grant: Grant,
    scopeId: string,
    claims: ProofDelegationClaims | undefined,
    { vc, evidence }: Extract<DelegationCheck, { valid: false }>,
  ): Promise<boolean> {
    if (vc?.credentialSubject.id !== grant.agentDid || !scopeSatisfies(scopeId, vc).satisfied) return false;
    if (claims === undefined) return true;
    const credentialDigest = await retainedDigest(grant);
    return credentialDigest !== undefined && admitsRetainedDelegation(claims, {
      credentialDigest: credentialDigest as Digest,
      delegationRef: evidence.delegationRef,
      chainDigest: async () => claims.delegationChainDigest ?? "",
    });
  }

  /** The holder of a call that presents no delegation, and what its proof says of the delegation it means. */
  interface Holder {
    agentDid: string;
    claims: ProofDelegationClaims;
  }

  /**
   * The holder a no-delegation call proves itself to be, `unchecked` where the
   * store of used proofs could not say whether its proof is new, or undefined. The
   * agent DID is taken from the call's holder proof (`params._meta`, or the
   * 1.x `_kyaos_proof` argument, SPEC.md §14) and re-proven per request
   * (possession of the subject key over THIS request), never trusted from a
   * bearer hint. This is the single most security-sensitive gate of the
   * durable-consent change: without it, any caller who knows agent A's DID
   * could replay A's grant (confused-deputy escalation, spec §A.4).
   */
  async function provenHolder(
    toolName: string,
    args: Record<string, unknown>,
    requestMeta: Readonly<Record<string, unknown>> | undefined,
  ): Promise<Holder | "unchecked" | undefined> {
    if (!holderBindingVerifier) return undefined; // inert unless some call may need a holder proof
    const proofArg = carried(KYA_OS_HOLDER_PROOF_META_KEY, args, requestMeta);
    if (proofArg === undefined) return undefined;
    let parsedProof: unknown = proofArg;
    if (typeof proofArg === "string") {
      try {
        parsedProof = JSON.parse(proofArg);
      } catch {
        return undefined;
      }
    }
    const proof = parsedProof as DetachedProof;
    const agentDid = proof?.meta?.did;
    if (typeof agentDid !== "string" || !isHolderBindingApplicable(agentDid)) {
      return undefined;
    }
    const binding = await verifyDelegatedCallProof({
      proof,
      subjectDid: agentDid,
      request: toHolderBindingRequest(toolName, args),
      expectedAudience: identity.did,
      proofVerifier: holderBindingVerifier,
      presented: null,
      mode: requestBindingMode,
      hash,
    });
    if (binding.unchecked) {
      logger.warn(
        `[kya-os] Holder binding unchecked for "${toolName}", called without a grant: ${loggedWords(binding.error)}`,
        coded(uncheckedCode(binding.error)),
      );
      return "unchecked";
    }
    if (binding.status !== "bound" || binding.claims === undefined) return undefined;
    warnOfUnnamedProof(binding);
    return { agentDid, claims: binding.claims };
  }

  /** The digest of the credential `grant` retains, or undefined when it retains none with a signed form. */
  async function retainedDigest(grant: Grant): Promise<string | undefined> {
    const evidence = grant.credentialJwt ?? grant.delegationCredential;
    try {
      return evidence === undefined ? undefined : await delegationCredentialDigest(evidence as ReceivedCredential, hash);
    } catch {
      return undefined;
    }
  }

  /**
   * The first of `grants` that authorizes `scopeId` under a delegation
   * `holder`'s proof admits. A proof that names a credential resolves only a
   * grant of that one, so the call is not run under another Responsible
   * Party's grant for the agent. One that states `none` names no credential:
   * where the grants hold more than one, `require` resolves none of them, since
   * nothing says which the holder means, and `prefer` takes the first with a
   * warning. A first whose root a wallet admitted is held to `require`. Where
   * none authorizes it, the first that could not be verified just now is returned.
   */
  async function firstAdmitted(grants: readonly Grant[], scopeId: string, holder: Holder, attestations: AttestationCheck | undefined): Promise<Tried> {
    const unnamed = holder.claims.statement.kind === "none";
    let first: ResolvedGrant | undefined;
    let unchecked: Tried["unchecked"];
    for (const grant of grants) {
      if (first === undefined) {
        const tried = await authorizeGrant(grant, scopeId, holder.claims, true, attestations);
        first = tried.resolved;
        unchecked ??= tried.unchecked;
        if (first !== undefined && !unnamed) return { resolved: first };
        continue;
      }
      const own = first.evidence.delegationCredentialDigest;
      if (requestBindingMode === "require" || first.rootWallet !== undefined) {
        const { resolved: another } = await authorizeGrant(grant, scopeId, holder.claims, true, attestations);
        if (another !== undefined && another.evidence.delegationCredentialDigest !== own) {
          logger.warn(
            `[kya-os] No grant resolved for scope "${scopeId}": the request proof names no delegation, and the grants retained for its subject hold more than one`,
          );
          return {};
        }
      } else {
        const other = await retainedDigest(grant);
        if (other === undefined || other === own) continue;
        warnOfNoneAmongGrants();
        return { resolved: first };
      }
    }
    return first === undefined ? { unchecked } : { resolved: first };
  }

  /** The grants `ask` reads from the store, or `unread`, with the store's words in the log, where it fails or does not answer in time. */
  async function readGrants(toolName: string, ask: () => Promise<Grant[]>): Promise<Grant[] | "unread"> {
    try {
      return await answerWithinDeadline("the grant store", ask, dependencyTimeoutMs);
    } catch (error) {
      logger.warn(`[kya-os] The grants kept for "${toolName}" could not be read: ${loggedWords(error)}`, coded(uncheckedCode(error)));
      return "unread";
    }
  }

  async function resolveExistingGrant(
    toolName: string,
    args: Record<string, unknown>,
    sessionId: string | undefined,
    scopeId: string,
    requestMeta?: Readonly<Record<string, unknown>>,
    attestations?: AttestationCheck,
  ): Promise<GrantLookup> {
    const prover = await provenHolder(toolName, args, requestMeta);
    const holder = prover === "unchecked" ? undefined : prover;
    const proven: GrantLookup = prover === "unchecked" ? { unchecked: UNCHECKED_PROOF } : holder === undefined ? {} : { provenAgent: holder.agentDid };
    let unchecked: Tried["unchecked"];
    if (holder !== undefined) {
      // A session-bound grant is usable only from its own session; an
      // agent-anchored (session-less) grant is portable across transports.
      const kept = await readGrants(toolName, () => grantStore.getByAgent(holder.agentDid, [scopeId]));
      if (kept === "unread") return { unchecked: UNREAD_GRANTS };
      const grants = kept.filter(
        (grant) => grant.agentDid === holder.agentDid && (grant.sessionId === undefined || grant.sessionId === sessionId),
      );
      const { resolved: agentGrant, unchecked: uncheckedGrant } = await firstAdmitted(grants, scopeId, holder, attestations);
      // With holderBinding off a proof decides only for a root a wallet admitted: any other grant is
      // resolved by its session below, as a call that carries no proof is.
      if (agentGrant && (holderBindingMode !== "off" || agentGrant.rootWallet !== undefined)) {
        return { ...proven, resolved: { ...agentGrant, holderProofBound: true } };
      }
      unchecked = uncheckedGrant;
    }

    if (sessionId) {
      const grants = await readGrants(toolName, () => grantStore.getBySession(sessionId, [scopeId]));
      if (grants === "unread") return { unchecked: UNREAD_GRANTS };
      for (const grant of grants) {
        if (grant.sessionId !== sessionId) continue;
        // Enforce applies to every did:key retry, even with a session bearer.
        // A verified proof would already have resolved it through the agent path.
        if (
          holderBindingMode === "enforce" &&
          isHolderBindingApplicable(grant.agentDid)
        ) continue;
        // A proof the grant's own agent made is held to here as well: what it
        // names is not answered by a session grant of another delegation.
        const { resolved, unchecked: uncheckedGrant } = await authorizeGrant(
          grant,
          scopeId,
          holderBindingMode !== "off" && holder !== undefined && holder.agentDid === grant.agentDid ? holder.claims : undefined,
          false,
          attestations,
        );
        if (resolved) return { ...proven, resolved };
        unchecked ??= uncheckedGrant;
      }
    }
    if (unchecked === undefined) return proven;
    logger.warn(
      `[kya-os] The grant kept for "${toolName}" could not be checked: ${sanitizeForMessage(unchecked.why ?? unchecked.reason, OPERATOR_REASON_LENGTH)}`,
      { code: unchecked.code, transient: unchecked.transient },
    );
    return { ...proven, keptUnchecked: { unchecked: true, reason: sanitizeForMessage(unchecked.reason) } };
  }

  async function bindGrantOnSuccess(
    vc: DelegationCredential,
    delegationArg: unknown,
    isVCJWT: boolean,
    sessionId: string | undefined,
    scopeId: string,
    responsibleParty: string,
    expiresAt?: number,
    entryNote?: unknown,
    showing?: unknown,
  ): Promise<void> {
    try {
      const agentDid = vc.credentialSubject?.id;
      if (!agentDid) return;

      // A session-less grant minted with holder binding OFF is unresolvable on
      // retry (getByAgent needs a holder-of-key proof; getBySession needs a
      // sessionId), so DON'T bind it — that would only orphan a row in a durable
      // store. Durability for such flows comes from re-presenting the delegation,
      // not from a grant. Enable holderBinding 'enforce' or thread a sessionId to
      // use the grant-backed no-paste retry.
      if (holderBindingMode === "off" && sessionId === undefined) {
        logger.debug(
          `[kya-os] Skipping an unresolvable session-less grant for scope "${scopeId}" (holderBinding 'off', no sessionId).`,
        );
        return;
      }

      let delegatedScopes: string[];
      try {
        delegatedScopes = getDelegationScopes(vc);
      } catch {
        delegatedScopes = [];
      }
      // Store the EXACT required scope alongside the delegated scopes. The retry
      // queries by the tool's exact scopeId, but the delegation may have granted
      // a prefix/regex scope (e.g. "cart:*"); the store's exact `coversScopes`
      // would never match the wildcard, so the no-paste retry would silently
      // re-challenge. Including scopeId makes the grant resolvable.
      const scopes = Array.from(new Set([scopeId, ...delegatedScopes]));
      const grant: Grant = {
        id: await grantId(agentDid, sessionId, scopes),
        agentDid,
        responsibleParty,
        scopes,
        ...(sessionId !== undefined ? { sessionId } : {}),
        authorization: { type: "delegation" },
        ...(isVCJWT && typeof delegationArg === "string"
          ? { credentialJwt: delegationArg, ...(typeof entryNote === "string" ? { entryNote } : {}), ...(isShowing(showing) ? { showing } : {}) }
          : { delegationCredential: structuredClone(vc) }),
        issuedAt: Date.now(),
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        status: "active",
      };
      await answerWithinDeadline("the grant store", () => grantStore.bind(grant), dependencyTimeoutMs);
    } catch (error) {
      logger.error("[kya-os] Grant bind failed", {
        scope: scopeId,
        error: error instanceof Error ? error.message : String(error),
      });
    }
  }

  return { resolveExistingGrant, bindGrantOnSuccess };
}
