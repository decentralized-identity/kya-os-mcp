/**
 * KYA-OS Middleware: the check of a presented delegation, for whichever server a call is to.
 *
 * Built once, it holds how delegations are read: the resolvers, the verifier and its limits. Each call
 * says whose authority it is held to ({@link CallTrust}), so one check serves a gate, which has one
 * server's trust, and a host that answers for many (`./presented-grant-check.ts`).
 */

import { DelegationCredentialVerifier } from "../delegation/vc-verifier.js";
import type { DIDResolver } from "../delegation/vc-verifier.types.js";
import {
  validateDelegationChain as validateDelegationChainCore,
  type ChainValidationResult,
} from "../delegation/chain-enforcement.js";
import { credentialIssuerDid, credentialIssuerRefusal } from "../delegation/credential-issuer.js";
import { readsVcJwtClaims } from "../delegation/delegation-ref.js";
import { embeddedSignatureVerifier } from "../delegation/embedded-signature.js";
import type { OperatorList } from "../delegation/operator-list.js";
import type { TrustedRootWallets } from "../delegation/root-admission.js";
import { parseVCJWT } from "../delegation/utils.js";
import { logger } from "../logging/index.js";
import type { DelegationCredential } from "../types/protocol.js";
import { cacheTtlOption } from "../utils/cache-options.js";
import { dependencyTimeout, totalTimeout } from "../utils/deadline.js";
import { coded } from "../utils/refusal.js";
import { TtlCache } from "../utils/ttl-cache.js";
import { wholeNumberOption } from "../utils/whole-number-option.js";
import {
  checkPresentation,
  readOnce,
  UNVERIFIABLE_DELEGATION,
  verifyEnvelope,
  type Authenticated,
  type DelegationCheck,
} from "./with-kya-os.delegation-check.js";
import { isEncodableDelegation, UNENCODABLE_DELEGATION_REASON } from "./with-kya-os.delegation-encoding.js";
import { createDelegationDescriber } from "./with-kya-os.delegation-records.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { sanitizeForMessage } from "./with-kya-os.helpers.js";
import { delegationReaders } from "./with-kya-os.readers.js";
import { createStatusListReader } from "../delegation/status-list-reader.js";
import { frontedBy, probeKitOf, type ProbeKit } from "./person-grant-probe-kit.js";

/** Whose authority a call is held to: the server it is to, and the roots and the denials that server has. */
export interface CallTrust {
  readonly serverDid: string;
  readonly trustedRootIssuers?: readonly string[];
  readonly trustedRootWallets?: TrustedRootWallets;
  readonly operatorList?: OperatorList;
}

/** What the check is built from. */
export type PresentationDeps = Pick<MiddlewareDeps, "cryptoProvider" | "delegationConfig" | "development" | "audit"> &
  Partial<Pick<MiddlewareDeps, "bindResponseProofs">>;

/** What a host that reads its own documents and lists sets: how long each is kept, and that this check reads the lists. */
export interface PresentationReading {
  readonly didCacheTtlMs?: number;
  /** Set where the check reads status lists itself when the host gives no `statusListResolver`. */
  readonly statusLists?: { readonly cacheTtlMs: number };
}

/** The check of a presented delegation under the trust of the server its call is to. */
export interface PresentationCheck {
  /** See `DelegationVerification.verifyDelegation`. */
  verifyDelegation(delegationArg: unknown, entryNote: unknown, trust: CallTrust): Promise<DelegationCheck>;
  /** See `DelegationVerification.verifyEncodableDelegation`. */
  verifyEncodableDelegation(delegationArg: unknown, entryNote: unknown, trust: CallTrust): Promise<DelegationCheck>;
  /** The resolver delegations are verified with, for the gate's other reads of a DID the operator names. */
  readonly didResolver: DIDResolver;
  /** How long one resolution may take. */
  readonly dependencyTimeoutMs: number;
}

/** The JWT a delegation `check` verified arrived as, or `undefined` for one with a Data Integrity proof. */
function arrivedAsJwt(check: { isJwt: boolean }, delegationArg: unknown): string | undefined {
  return check.isJwt ? delegationArg as string : undefined;
}

/** Build the check, refusing at once any option it could not read a delegation under. */
export function createPresentationCheck(deps: PresentationDeps, reading: PresentationReading = {}): PresentationCheck {
  const { cryptoProvider, delegationConfig, development } = deps;

  // Refused at startup, before anything that waits is built.
  const dependencyTimeoutMs = dependencyTimeout(delegationConfig?.dependencyTimeoutMs, "delegation.");
  const totalTimeoutMs = totalTimeout(delegationConfig?.totalTimeoutMs, "delegation.");
  const { didResolver, statusListResolver } = delegationReaders(delegationConfig, { development, dependencyTimeoutMs, ...reading });

  // Checked here, so a refusal names the option as the middleware takes it.
  const cacheTtl = cacheTtlOption(delegationConfig?.verificationCache?.ttlMs, "delegation.verificationCache.ttlMs");
  const maxCacheSize = wholeNumberOption(delegationConfig?.verificationCache?.maxEntries, "delegation.verificationCache.maxEntries");
  const verifierOver = (resolver: DIDResolver, statuses: typeof statusListResolver, kept: boolean): DelegationCredentialVerifier =>
    new DelegationCredentialVerifier({
      didResolver: resolver,
      signatureVerifier: embeddedSignatureVerifier(cryptoProvider),
      statusListResolver: statuses,
      cacheTtl: kept ? cacheTtl : 0,
      maxCacheSize,
      dependencyTimeoutMs,
    });
  const verifier = verifierOver(didResolver, statusListResolver, true);

  /**
   * What reads for a call: the server's own, or, for a probe of the refusal suite, the same settings with the probe's own DIDs and lists in front.
   * A host's own status list resolver is asked as it is, for the probe's entries too, so a resolver that clears everything is caught; only the
   * package's own reader is given the probe's lists. No cache is kept for a probe, and none is read.
   */
  const probeParts = new WeakMap<ProbeKit, { verifier: DelegationCredentialVerifier; didResolver: DIDResolver; statusListConfigured: boolean }>();
  const partsFor = (trust: CallTrust): { verifier: DelegationCredentialVerifier; didResolver: DIDResolver; statusListConfigured: boolean } => {
    const kit = probeKitOf(trust);
    if (kit === undefined) return { verifier, didResolver, statusListConfigured: statusListResolver !== undefined };
    let parts = probeParts.get(kit);
    if (parts === undefined) {
      const front = frontedBy(kit, didResolver);
      const statuses =
        delegationConfig?.statusListResolver !== undefined || statusListResolver === undefined
          ? statusListResolver
          : createStatusListReader({ fetchProvider: kit.listFetch, didResolver: front, dependencyTimeoutMs, cacheTtlMs: 0, development, reportFailures: false });
      parts = { verifier: verifierOver(front, statuses, false), didResolver: front, statusListConfigured: statuses !== undefined };
      probeParts.set(kit, parts);
    }
    return parts;
  };

  // Refused at startup: a bad value would otherwise boot cleanly and then deny
  // every delegated call, echoing the config detail back to the caller.
  const maxChainLength = delegationConfig?.maxChainLength;
  if (maxChainLength !== undefined && (!Number.isInteger(maxChainLength) || maxChainLength < 1)) {
    throw new RangeError(
      `[kya-os] delegation.maxChainLength must be a positive integer (got ${String(maxChainLength)})`,
    );
  }

  // A re-delegation that is wider than its parent (attenuationWarnings) is
  // accepted for compatibility but reported: each distinct message at most
  // once an hour, with the oldest evicted first so the set stays bounded.
  const reportedChainWarnings = new TtlCache<true>({ ttlMs: 60 * 60 * 1000, maxEntries: 256 });
  const reportChainWarnings = (warnings: readonly string[] | undefined): void => {
    for (const warning of warnings ?? []) {
      if (reportedChainWarnings.get(warning)) continue;
      reportedChainWarnings.set(warning, true);
      logger.warn(`[kya-os] ${sanitizeForMessage(warning)}`);
    }
  };

  const resolveDelegationChain = delegationConfig?.resolveDelegationChain;

  /**
   * The chain walk over one presentation, with what it examined: the
   * ancestors it reached, root first, then the presented credential when it
   * got that far.
   *
   * Each value the resolver returns is read as the presentation is (see
   * {@link readOnce}), in every configuration, as soon as it is returned and
   * before anything else reads it. One that is not read refuses the chain
   * before any of it is verified, and `unreadAncestor` says so.
   */
  const validateDelegationChain = async (
    leafCredential: DelegationCredential,
    jwt: string | undefined,
    entryNote: unknown,
    trust: CallTrust,
  ): Promise<{ chain: ChainValidationResult; examined: readonly unknown[]; unreadAncestor?: true }> => {
    let unreadAncestor = false;
    const { serverDid, operatorList, trustedRootIssuers, trustedRootWallets } = trust;
    const reading = partsFor(trust);
    const { verifier, didResolver } = reading;
    const snapshotAncestor = (ancestor: DelegationCredential): DelegationCredential => {
      const read = readOnce(ancestor);
      if ("copy" in read) return read.copy as DelegationCredential;
      unreadAncestor = true;
      throw new TypeError(`A resolved ancestor ${read.unread}`);
    };
    let envelopeFailure: string | undefined;
    const walked = await validateDelegationChainCore(
      leafCredential,
      {
        serverDid,
        verifier: jwt === undefined ? verifier : {
          verifyDelegationCredential: async (credential, options) => {
            if (credential !== leafCredential) {
              return verifier.verifyDelegationCredential(credential, options);
            }
            // The chain has admitted the claimed root. Verify the actual JWT
            // envelope here, including live time and status checks. Never grant
            // a JWT leaf the embedded-proof skipSignature privilege. A refused
            // envelope gives its own reason; a failed status check reads as any
            // credential's does, `Delegation <id> invalid: <reason>`. The
            // envelope is read as the chain digest reads it (see verifyEnvelope).
            // A root an entry note admitted is this leaf, and its list is kept by the note's wallet.
            const statusContext = options?.statusContext;
            const envelope = await verifyEnvelope(verifier, jwt, statusContext === undefined ? {} : { statusContext });
            if (!envelope.valid && (envelope.stage === "basic" || envelope.stage === "signature")) {
              envelopeFailure = envelope.reason ?? "VC-JWT envelope signature is not valid";
            }
            return envelope;
          },
        },
        ...(resolveDelegationChain !== undefined ? { resolveDelegationChain } : {}),
        snapshotAncestor,
        statusListConfigured: reading.statusListConfigured,
        revocationChecker: delegationConfig?.revocationChecker,
        ...(operatorList !== undefined ? { operatorList } : {}),
        ...(trustedRootIssuers !== undefined ? { trustedRootIssuers } : {}),
        ...(jwt === undefined ? {} : { presentedJwt: jwt }),
        ...(trustedRootWallets !== undefined
          ? { trustedRootWallets, entryNote: { note: entryNote, ...(jwt === undefined ? {} : { presentedJwt: jwt }), didResolver } }
          : {}),
        // withKyaOs already gates and warns once on unpinned roots at startup
        // (development: true or delegation.allowAnyRootIssuer: true); avoid a second
        // low-level process warning from validateDelegationChainCore.
        ...(trustedRootIssuers === undefined && trustedRootWallets === undefined ? { allowAnyRootIssuer: true } : {}),
        ...(maxChainLength !== undefined ? { maxChainLength } : {}),
        dependencyTimeoutMs,
        totalTimeoutMs,
      },
    );
    const chain = !walked.valid && envelopeFailure !== undefined ? { ...walked, reason: envelopeFailure } : walked;
    if (chain.valid) reportChainWarnings(chain.warnings);
    return { chain, examined: chain.evaluated ?? [], ...(unreadAncestor ? { unreadAncestor: true as const } : {}) };
  };

  const describer = createDelegationDescriber(deps);
  const verifyDelegation = (delegationArg: unknown, entryNote: unknown, trust: CallTrust): Promise<DelegationCheck> =>
    checkPresentation(delegationArg, (presented) => authenticate(presented, entryNote, trust), describer);

  /** Authenticate a presentation, with the entry note carried beside it, and report what the verdict was reached on. */
  async function authenticate(delegationArg: unknown, entryNote: unknown, trust: CallTrust): Promise<Authenticated> {
    // Normalize to a DelegationCredential, authenticating by wire form. A VC-JWT
    // string carries its signature in the compact-JWS ENVELOPE; an object carries
    // an embedded Data-Integrity proof (verified inside validateDelegationChain).
    let vc: DelegationCredential;
    let isJwt = false;
    let jwtExpirySeconds: unknown;

    if (typeof delegationArg === "string") {
      const parsed = parseVCJWT(delegationArg);
      // parseVCJWT repairs a payload that is not well-formed UTF-8, and SPEC §7.8 does not read
      // one: a VC-JWT acted on here must also show the id it is recorded by.
      if (!parsed?.payload?.vc || !readsVcJwtClaims(delegationArg)) {
        return { verdict: { valid: false, reason: "Invalid VC-JWT format", ...coded("delegation_malformed") }, ancestors: [] };
      }
      // Parse only here. The chain must admit the claimed root before any
      // issuer document is resolved, including the JWT leaf's. The verifier
      // authenticates the envelope and checks these time claims in the walk.
      jwtExpirySeconds = parsed.payload.exp;
      vc = parsed.payload.vc as DelegationCredential;
      // Admission reads this claim before the envelope verifier. Preserve the
      // JWT basic-stage diagnostic when it cannot name an issuer at all.
      const issuerFailure = credentialIssuerRefusal(vc);
      if (issuerFailure) return { verdict: { valid: false, reason: issuerFailure, vc, ...coded("delegation_malformed") }, ancestors: [] };
      // Preserve the normalized credential's proof marker. It is never used as
      // evidence: the leaf verifier receives the original compact JWT below.
      if (!vc.proof) {
        vc = { ...vc, proof: { type: "JwtProof2020", jwt: delegationArg } };
      }
      isJwt = true;
    } else {
      vc = delegationArg as DelegationCredential;
    }

    // Chain / scope-superset / expiry / status / revocation. The leaf's wire
    // form selects its verifier; ancestors always use their embedded proofs.
    // That call never throws on normal/malformed input; this backstop catches
    // only a truly unexpected throw (a provider fault: what is verified is
    // plain data, so nothing in it can throw) and returns a GENERIC reason so
    // no internal detail leaks to the client/proof.
    let chain: ChainValidationResult;
    let examined: readonly unknown[] = [];
    let unreadAncestor: true | undefined;
    try {
      ({ chain, examined, unreadAncestor } = await validateDelegationChain(vc, isJwt ? delegationArg as string : undefined, entryNote, trust));
    } catch (error) {
      logger.error("[kya-os] Unexpected error verifying delegation", {
        error: error instanceof Error ? error.message : String(error),
        stack: error instanceof Error ? error.stack : undefined,
      });
      chain = {
        valid: false,
        reason: UNVERIFIABLE_DELEGATION,
        ...coded("runtime_error"),
      };
    }

    // The walk lists what it reached, the presented credential last when it
    // got that far. The records take that credential as it was presented.
    const ancestors = examined.filter((credential) => credential !== vc);
    if (!chain.valid) {
      // The operator's list is asked of a chain that verified, root admitted, so its Responsible Party is read as for a valid one.
      const deniedRoot = chain.operatorDenied ? credentialIssuerDid(chain.evaluated?.[0] ?? vc) : undefined;
      return {
        verdict: {
          valid: false,
          reason: chain.reason ?? "Unknown delegation validation error",
          vc,
          ...(deniedRoot === undefined ? {} : { denied: { rootIssuer: deniedRoot, ...(chain.rootWallet === undefined ? {} : { rootWallet: chain.rootWallet }) } }),
          // The chain walk codes every chain it refuses.
          ...coded(chain.code ?? "delegation_invalid"),
        },
        ancestors,
        ...(unreadAncestor ? { unreadAncestor } : {}),
      };
    }
    // Only use the time claim after the envelope verifier has accepted it as
    // a finite NumericDate. Never coerce attacker-supplied objects to numbers.
    const jwtExpiresAt = typeof jwtExpirySeconds === "number" ? jwtExpirySeconds * 1000 : undefined;
    const expiresAt = jwtExpiresAt === undefined
      ? chain.expiresAt
      : Math.min(jwtExpiresAt, chain.expiresAt ?? jwtExpiresAt);
    // The chain validated, so the walk verified its root's signature under a key of the issuer
    // the root names, trustedRootIssuers or a listed wallet's entry note admitted that issuer, and
    // the root's issuerDid is that same DID (chainLinkageRefusal): the Responsible Party, as
    // SPEC.md §2 defines it. A root that named no issuer did not validate, so this refusal is
    // never reached and only keeps the type.
    const rootIssuer = credentialIssuerDid(chain.evaluated?.[0] ?? vc);
    if (rootIssuer === undefined) {
      return { verdict: { valid: false, reason: UNVERIFIABLE_DELEGATION, vc, ...coded("runtime_error") }, ancestors };
    }
    return {
      verdict: {
        valid: true,
        vc,
        isJwt,
        rootIssuer,
        ...(chain.rootWallet !== undefined ? { rootWallet: chain.rootWallet } : {}),
        ...(expiresAt !== undefined ? { expiresAt } : {}),
      },
      ancestors,
    };
  }

  async function verifyEncodableDelegation(delegationArg: unknown, entryNote: unknown, trust: CallTrust): Promise<DelegationCheck> {
    const check = await verifyDelegation(delegationArg, entryNote, trust);
    // Decided INSIDE this trust boundary, so a successful check cannot hand the gate a credential
    // holding a value that later throws while being encoded. Never repair signed credential data.
    if (!check.valid || isEncodableDelegation(check.vc, arrivedAsJwt(check, delegationArg))) return check;
    const { evidence, chainEvidence, delegationChainDigest } = check;
    return {
      valid: false,
      reason: UNENCODABLE_DELEGATION_REASON,
      vc: check.vc,
      evidence,
      chainEvidence,
      // The chain verified, and was refused for what it holds: its proof names the chain examined.
      ...(delegationChainDigest === undefined ? {} : { delegationChainDigest }),
      ...coded("delegation_malformed"),
    };
  }

  return { verifyDelegation, verifyEncodableDelegation, didResolver, dependencyTimeoutMs };
}
