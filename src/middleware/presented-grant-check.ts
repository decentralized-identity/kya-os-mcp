/**
 * The check of a presented grant, for a host that authorizes a call itself: a runtime or a gateway
 * that does not wrap its tools with `wrapWithDelegation`. {@link createPresentedGrantCheck} makes the
 * gate's own check, by the same code: the grant as it was received, its chain, its root, its status,
 * the operator's list, and the proof that the caller holds the key of the agent the grant was made to.
 *
 * One instance may answer for many servers. Each call says which it is for and whose roots that server
 * takes, and the instance keeps between calls the DID documents and status lists it read, never an answer.
 *
 * The host passes in everything the check reads of a call. It never reads an MCP request, so a host
 * may carry the grant, its entry note and the proof where it likes, and may check a request that
 * calls no tool by giving it a name and its arguments.
 *
 * IT DOES NOT COMPARE THE GRANT WITH THE TOOL. A valid verdict says that the grant is real and is this
 * caller's, not that it covers the call: a host that does not then ask `scopeSatisfies` for every scope
 * the tool needs lets any grant run any tool. See {@link PresentedGrantVerdict}.
 */

import type { AttestationCheck, PersonAttestation, ShowingServer } from "../delegation/attestations-asked.js";
import { isCallRecordGrant } from "../delegation/call-record-consent.js";
import { getDelegationScopes } from "../delegation/chain-enforcement.js";
import { credentialIssuerDid } from "../delegation/credential-issuer.js";
import { assertOperatorList, grantIdOf, type OperatorList } from "../delegation/operator-list.js";
import { assertTrustedRootIssuers, assertTrustedRootWallets } from "../delegation/root-admission.js";
import { requestBindingMode } from "../delegation/stated-delegation.js";
import { logger } from "../logging/index.js";
import { ProofVerifier } from "../proof/verifier.js";
import type { CryptoProvider, NonceCacheProvider } from "../providers/base.js";
import { NoopFetchProvider } from "../providers/runtime-fetch.js";
import { ServerNonces } from "../providers/server-nonces.js";
import { SystemClockProvider } from "../providers/system-clock.js";
import type { RefusalCode } from "../refusal-codes.js";
import type { DelegationCredential } from "../types/protocol.js";
import { audienceOption } from "../utils/audience.js";
import { cacheTtlOption, requiredCacheTtlOption } from "../utils/cache-options.js";
import { developmentMode } from "../utils/development-mode.js";
import { describeValue } from "../utils/describe-value.js";
import { isRecord } from "../utils/guards.js";
import { coded } from "../utils/refusal.js";
import { OPERATOR_REASON_LENGTH } from "../utils/revocation-answer.js";
import { loggedWords } from "../utils/thrown-words.js";
import type { KyaOsDelegationConfig } from "./with-kya-os.config-types.js";
import type { DelegationCheck } from "./with-kya-os.delegation-check.js";
import { sanitizeForMessage } from "./with-kya-os.helpers.js";
import { assertAtomicNonces, checkHolder, proveBareCall } from "./with-kya-os.holder.js";
import { createPresentationCheck, type CallTrust, type PresentationCheck } from "./with-kya-os.presentation.js";
import { registerProbeHost } from "./person-grant-probe-kit.js";

/** What {@link createPresentedGrantCheck} is built from: how grants are read, and nothing of whose roots are taken. */
export interface PresentedGrantCheckOptions {
  cryptoProvider: CryptoProvider;
  /**
   * Where used holder proofs are kept, so that each is taken once. The check keys them by server DID:
   * a nonce is kept as `<serverDid> <nonce>`, so one server's proof never uses up another's. Every
   * instance that answers for a server shares one store, and it must have an atomic `consume()`.
   */
  nonceCache: NonceCacheProvider;
  /**
   * The gate's `delegation` options that say how a grant is read, refused when they are wrong as
   * `withKyaOs` refuses them. Whose roots are taken is said with each call ({@link PresentedGrantServer}).
   * With no `statusListResolver` the check reads status lists itself, through `fetchProvider`, and
   * checks each list's proof. Set `statusListIssuers` on the server passed to `check` to assign
   * signers. A custom `statusListResolver` owns signer policy, fetches and caching itself.
   * A wallet or an issuer on a private or local host is read only under `development`, or through a
   * `fetchProvider` that admits such hosts.
   */
  delegation?: Omit<
    KyaOsDelegationConfig,
    | "trustedRootIssuers"
    | "trustedRootWallets"
    | "statusListIssuers"
    | "operatorList"
    | "allowAnyRootIssuer"
    | "verificationCache"
    | "refusalSuite"
    | "callRecords"
  >;
  /** How long a DID document is kept, in milliseconds: a finite number, 0 or more. Default 300,000. */
  didCacheTtlMs?: number;
  /**
   * How long a status list the check reads itself is kept, in milliseconds: a finite number, 0 or
   * more. A revocation may go unseen for this long. Default 0, which reads the list for each call;
   * calls at the same moment share one read.
   */
  statusListCacheTtlMs?: number;
  /** Read DID documents and status lists on private and local hosts. For local development only. */
  development?: boolean;
}

/**
 * The server one call is for, and whose grants it takes. A host that answers for many organisations
 * gives each call its own organisation's. One of the two lists must be given.
 */
export interface PresentedGrantServer {
  /** The DID of this server: a grant must name it as its audience, and a holder proof be addressed to it. */
  serverDid: string;
  /** As `delegation.trustedRootIssuers`. */
  trustedRootIssuers?: readonly string[];
  /**
   * As `delegation.trustedRootWallets`: a list, or a function that gives one, which is called only
   * for a grant for this server whose root `trustedRootIssuers` does not name. An empty list admits
   * no wallet. One that throws, or has not answered within `delegation.dependencyTimeoutMs`, refuses
   * the call.
   */
  trustedRootWallets?: readonly string[] | (() => Promise<readonly string[]>);
  /** As `delegation.statusListIssuers`, specific to this server and snapshotted for this check. */
  statusListIssuers?: KyaOsDelegationConfig["statusListIssuers"];
  /** As `delegation.operatorList`. */
  operatorList?: OperatorList;
  /**
   * The identity the server signs its grant requests with, whose DID is `serverDid`. Needed for a call with
   * `attestations`: what a person shows is encrypted to a key only this identity can derive.
   */
  identity?: ShowingServer;
}

/** One call, as its host read it. */
export interface PresentedGrantCall {
  /** The tool's name, or the name the host gives a request that calls no tool, such as `tools/list`. */
  toolName: string;
  /** The tool's arguments, or the params of such a request without `_meta`. */
  args: Record<string, unknown>;
  /** The grant as it was received: a VC-JWT by its string, or a credential object. */
  grant: unknown;
  /** The holder proof the agent made for this call: an object, or its JSON text. */
  holderProof?: unknown;
  /** The entry note a wallet gave for the grant, which may admit its root under `trustedRootWallets`. */
  entryNote?: unknown;
  /** What the tool asks the person to show, as `wrapWithDelegation` takes it: the value `checkedPerson` of `@kya-os/mcp/checked-person` returns. */
  attestations?: AttestationCheck;
  /** What the person showed, as the call carried it in `_meta["org.kya-os/showing"]`, or as the host kept it with the grant. Read only with `attestations`. */
  showing?: unknown;
}

/** A call that presents no grant, as its host read it. */
export type UngrantedCall = Pick<PresentedGrantCall, "toolName" | "args" | "holderProof">;

/** A grant whose signatures, chain, root, times and status all held. */
export interface VerifiedGrant {
  /** The grant's id, as the operator's list is asked about it. */
  grantId: string;
  /** The agent the grant was made to. */
  agentDid: string;
  /** The issuer of the chain's root: the person or organisation the call is made for. */
  rootIssuer: string;
  /** The listed wallet whose entry note admitted the root. Absent for a root `trustedRootIssuers` names. */
  wallet?: string;
  scopes: string[];
  /** The earliest end the grant and its chain state, in milliseconds since the epoch. */
  expiresAt?: number;
  /** The grant itself, for `scopeSatisfies(scopeId, credential)`: a scope may be a prefix or a pattern. */
  credential: DelegationCredential;
}

/**
 * What a refused grant says of itself. NOTHING HERE IS VERIFIED: whoever sent the grant wrote it. It
 * is for the operator's log, never for the caller and never to act on.
 */
export interface ClaimedGrant {
  grantId?: string;
  agentDid?: string;
  /** The issuer it names. Absent for a re-delegation, whose root it does not name. */
  rootIssuer?: string;
}

/** What every refusal carries. */
interface PresentedGrantRefusal {
  valid: false;
  /**
   * Why, in words the caller may be shown, as the gate shows them: what the grant, its DIDs and its
   * URLs decide, or that a deadline passed. What the network answered goes to the operator's log.
   */
  reason: string;
  /** The refusal's code, for the operator's log. The gate does not tell the caller it. */
  code: RefusalCode;
  /** Whether the same call may pass later, as when a DID document could not be read. For the operator's log, as `code` is. */
  transient: boolean;
  /**
   * Set where the `reason` says only that the grant could not be checked, as against checked and
   * refused. Tell the caller it, as `data.unchecked` of the refusal beside `data.reason`: an agent then
   * keeps the grant and tries again, where it would have the person asked for another.
   */
  unchecked?: true;
}

/**
 * The answer of a {@link PresentedGrantCheck}. A denial by the server's `operatorList` comes as stage
 * `grant` with the code `delegation_revoked`, as a status list's revocation does, so a host that must
 * tell the two apart does it by what its own list answered.
 *
 * `valid: true` says nothing about the tool. Run it only where the grant covers every scope the tool
 * needs, and refuse a tool that names none, as no grant can be said to cover it:
 *
 * ```ts
 * const covered =
 *   verdict.valid && needed.length > 0 && needed.every((scope) => scopeSatisfies(scope, verdict.grant.credential).satisfied);
 * ```
 *
 * `scopeSatisfies` answers with an object, which is never falsy: read its `satisfied`.
 */
export type PresentedGrantVerdict =
  | {
      /** The grant is real and the caller's. Whether it covers the tool is still to be asked, with `scopeSatisfies`. */
      valid: true;
      grant: VerifiedGrant;
      /**
       * `bound` when the caller proved it holds the agent's key, which it always did for a grant
       * whose root a wallet admitted. `unproved` when `delegation.holderBinding` let it through
       * without: such a grant is good for whoever holds a copy of it.
       */
      holder: "bound" | "unproved";
      /** What the person showed, for a call with `attestations`: tell the tool this and nothing else of the person. */
      attestations?: readonly PersonAttestation[];
    }
  /** The grant did not verify. */
  | (PresentedGrantRefusal & {
      stage: "grant";
      claimed: ClaimedGrant;
      /**
       * Only for a reporting opt-in denied by the server's `operatorList`. Non-enumerable for log safety. The list is asked once everything else
       * held, every signature, the root, the audience and the status, so this grant was real, and is
       * verified as a `valid` answer's is, but for its `expiresAt`, which the walk reports only for a chain
       * that passed. No other refusal carries it.
       */
      verified?: VerifiedGrant;
    })
  /**
   * The grant verified, and the caller did not prove it holds the agent's key. The call is not the
   * agent's nor the person's: record which grant was used, and not whose it is.
   */
  | (PresentedGrantRefusal & { stage: "holder-proof"; grant: VerifiedGrant })
  /**
   * The grant is real and the caller's, and what the person showed is not what the tool asks. Refuse the
   * call with the error `attestation_required` and the `reason`, or, without `unchecked`, answer it as one
   * with no grant, so that the person is asked again. `why` is for the operator's log: the agent that
   * carries a showing cannot read it, and is told nothing of the person.
   */
  | (PresentedGrantRefusal & { stage: "showing"; why: string; grant: VerifiedGrant });

/** A check built by {@link createPresentedGrantCheck}. */
export interface PresentedGrantCheck {
  /** Check one call to `server`. It never throws: a `server` that is not one refuses the call as `configuration_error`. */
  check(call: PresentedGrantCall, server: PresentedGrantServer): Promise<PresentedGrantVerdict>;
  /**
   * Whose proof a call to `server` that presents no grant carries: the DID of the agent whose holder
   * proof over this call verified for this server, or `undefined`. It is what `offerGrantRequest` is
   * given as `agentDid`, to answer the call with a request signed for that agent.
   *
   * Ask it of a call that carries no grant, and {@link check} of one that does. A proof states which
   * of the two its call is, and each question takes the nonce of a proof made for it, so one proof
   * answers one call:
   * - a proof that names a grant gives `undefined` here and keeps its nonce, so a host that asks this
   *   first may still check that grant with the same proof;
   * - a proof that names an agent here is spent, and {@link check} then refuses it as used;
   * - a proof {@link check} has verified is spent, and names nobody here.
   *
   * Anyone can make a key and a proof, and each proof that names an agent here is remembered until it
   * ends, so a host open to strangers limits how often it asks.
   *
   * It never throws. A call with no proof, as an agent's first one, is not logged. A proof that does
   * not hold is, with why, and one that names a grant is logged at the `debug` level.
   */
  provenAgent(call: UngrantedCall, server: Pick<PresentedGrantServer, "serverDid">): Promise<string | undefined>;
}

/** The options of `delegation` that say whose roots are taken, or keep an answer, which no instance does. */
const SAID_WITH_EACH_CALL = ["trustedRootIssuers", "trustedRootWallets", "statusListIssuers", "operatorList"] as const;
const NOT_TAKEN = ["allowAnyRootIssuer", "verificationCache", "refusalSuite", "callRecords"] as const;

/** Refuse the options of `delegation` this check takes elsewhere or not at all, which a caller without types could still give. */
function assertReadingOptions(delegation: KyaOsDelegationConfig | undefined): void {
  for (const name of SAID_WITH_EACH_CALL) {
    if (delegation?.[name] === undefined) continue;
    throw new TypeError(`[kya-os] createPresentedGrantCheck: delegation.${name} is said with each call, as check(call, { serverDid, ${name} }), and not here`);
  }
  for (const name of NOT_TAKEN) {
    if (delegation?.[name] !== undefined) throw new TypeError(`[kya-os] createPresentedGrantCheck does not take delegation.${name}`);
  }
}

/** `server` as the trust a call is held to, once it is one; throws a `TypeError` naming what is wrong with it. */
function trustOf(server: PresentedGrantServer, presentation: PresentationCheck): CallTrust {
  if (!isRecord(server)) throw new TypeError("[kya-os] check(call, server) must be given the server the call is to");
  const { serverDid, trustedRootIssuers, trustedRootWallets, operatorList, statusListIssuers } = server;
  if (trustedRootIssuers === undefined && trustedRootWallets === undefined) {
    throw new TypeError("[kya-os] server must say whose roots it takes: give trustedRootIssuers or trustedRootWallets");
  }
  assertTrustedRootIssuers(trustedRootIssuers, "server.");
  if (typeof trustedRootWallets !== "function") assertTrustedRootWallets(trustedRootWallets, "server.");
  assertOperatorList(operatorList, "server.");
  return {
    serverDid: audienceOption("[kya-os] server.serverDid", serverDid),
    ...(trustedRootIssuers === undefined ? {} : { trustedRootIssuers }),
    ...(trustedRootWallets === undefined ? {} : { trustedRootWallets }),
    ...(operatorList === undefined ? {} : { operatorList }),
    ...(statusListIssuers === undefined ? {} : { statusListResolver: presentation.forIssuers(statusListIssuers) }),
  };
}

/** The identity to open a showing with, once `server` gives it; throws a `TypeError` where it does not. */
function openerOf({ identity, serverDid }: PresentedGrantServer): ShowingServer {
  if (!isRecord(identity)) throw new TypeError("[kya-os] server.identity must be given for a call with attestations: only it opens what a person shows");
  if (identity.did !== serverDid) throw new TypeError(`[kya-os] server.identity is ${describeValue(identity.did)}, and must be serverDid's own`);
  return identity as unknown as ShowingServer;
}

/** What the refused credential `vc` says of itself, free of control characters: only what it states as text. */
function claimedBy(vc: DelegationCredential | undefined): ClaimedGrant {
  // A grant that was given as no object is refused with what was given.
  if (!isRecord(vc)) return {};
  const subject: unknown = vc.credentialSubject;
  const delegation: unknown = isRecord(subject) ? subject.delegation : undefined;
  const text = (value: unknown): string | undefined => (typeof value === "string" ? sanitizeForMessage(value) : undefined);
  const grantId = isRecord(delegation) && typeof delegation.id === "string" ? text(grantIdOf(vc, delegation.id)) : undefined;
  const agentDid = isRecord(subject) ? text(subject.id) : undefined;
  const rootIssuer = isRecord(delegation) && delegation.parentId === undefined ? text(credentialIssuerDid(vc)) : undefined;
  return {
    ...(grantId === undefined ? {} : { grantId }),
    ...(agentDid === undefined ? {} : { agentDid }),
    ...(rootIssuer === undefined ? {} : { rootIssuer }),
  };
}

/** The grant `check` verified, as the host is told of it. */
function verifiedBy(check: Pick<Extract<DelegationCheck, { valid: true }>, "vc" | "rootIssuer" | "rootWallet" | "expiresAt">): VerifiedGrant {
  const { vc, rootIssuer, rootWallet, expiresAt } = check;
  return {
    grantId: grantIdOf(vc, vc.credentialSubject.delegation.id),
    agentDid: vc.credentialSubject.id,
    rootIssuer,
    ...(rootWallet === undefined ? {} : { wallet: rootWallet }),
    scopes: getDelegationScopes(vc),
    ...(expiresAt === undefined ? {} : { expiresAt }),
    credential: vc,
  };
}

/** The refusal of a grant, its reason as long as an operator reads one. */
function refusedGrant(
  code: RefusalCode,
  reason: string,
  claimed: ClaimedGrant = {},
  { unchecked, denied }: Pick<Extract<DelegationCheck, { valid: false }>, "unchecked" | "denied"> = {},
): PresentedGrantVerdict {
  const refusal = {
    valid: false,
    stage: "grant",
    reason: sanitizeForMessage(reason, OPERATOR_REASON_LENGTH),
    ...coded(code),
    ...(unchecked && { unchecked }),
    claimed,
  } as const;
  // A host may need to sign a stop. Never serialize a full credential into a refusal log.
  if (denied !== undefined && isCallRecordGrant(denied.vc, denied.rootWallet)) {
    Object.defineProperty(refusal, "verified", { value: verifiedBy(denied) });
  }
  return refusal;
}

/**
 * Build the check of presented grants that `options` describe.
 *
 * @throws {TypeError} for a `nonceCache` with no atomic `consume()`, for a `delegation` option this
 *   check does not take, and for any other option `withKyaOs` refuses
 */
export function createPresentedGrantCheck(options: PresentedGrantCheckOptions): PresentedGrantCheck {
  const { cryptoProvider, nonceCache, didCacheTtlMs, statusListCacheTtlMs } = options;
  assertAtomicNonces(nonceCache, "createPresentedGrantCheck:");
  assertReadingOptions(options.delegation);
  const development = developmentMode(options.development, "PresentedGrantCheckOptions.development");
  const requestBinding = requestBindingMode(options.delegation?.requestBinding, "delegation.requestBinding");
  const holderBinding = options.delegation?.holderBinding ?? "off";
  const presentation = createPresentationCheck(
    // No signature's result is kept either: it would outlive the document its key was read from.
    { cryptoProvider, delegationConfig: { ...options.delegation, verificationCache: { ttlMs: 0 } }, development, audit: undefined },
    {
      ...(didCacheTtlMs === undefined ? {} : { didCacheTtlMs: requiredCacheTtlOption(didCacheTtlMs, "didCacheTtlMs") }),
      statusLists: { cacheTtlMs: cacheTtlOption(statusListCacheTtlMs, "statusListCacheTtlMs") ?? 0 },
    },
  );
  const hash = (bytes: Uint8Array): Promise<string> => cryptoProvider.hash(bytes);

  /** What checks a proof addressed to `serverDid`, over the one store of used proofs, or over `nonces` where a probe gives its own. */
  const proofVerifierFor = (serverDid: string, nonces: NonceCacheProvider = nonceCache): ProofVerifier =>
    new ProofVerifier({
      cryptoProvider,
      clockProvider: new SystemClockProvider(),
      nonceCacheProvider: new ServerNonces(nonces, serverDid),
      requireAtomicNonce: true,
      dependencyTimeoutMs: presentation.dependencyTimeoutMs,
      // A did:key holds its own key, so checking its proof reads nothing.
      fetchProvider: new NoopFetchProvider(),
    });

  const checker: PresentedGrantCheck = {
    async provenAgent({ toolName, args, holderProof }, server) {
      if (holderProof === undefined) return undefined;
      const call = `A call of ${describeValue(toolName)} without a grant`;
      try {
        const serverDid = audienceOption("[kya-os] server.serverDid", server.serverDid);
        const prover = await proveBareCall(
          { toolName, args, proof: holderProof },
          { serverDid, proofVerifier: proofVerifierFor(serverDid), hash },
        );
        if ("agentDid" in prover) return prover.agentDid;
        if ("namesDelegation" in prover) logger.debug(`[kya-os] ${call} carries a proof that names a grant, so it is taken as nobody's`);
        else logger.warn(`[kya-os] ${call} carries a holder proof that does not hold: ${sanitizeForMessage(prover.refused, OPERATOR_REASON_LENGTH)}`);
      } catch (error) {
        logger.error(`[kya-os] ${call} carries a holder proof that could not be checked: ${loggedWords(error)}`);
      }
      return undefined;
    },
    async check(call, server) {
      const { attestations } = call;
      let trust: CallTrust;
      let opener: ShowingServer | undefined;
      try {
        trust = trustOf(server, presentation);
        opener = attestations && openerOf(server);
      } catch (error) {
        logger.error(`[kya-os] A presented grant was refused, as its server is not set up: ${loggedWords(error)}`);
        return refusedGrant("configuration_error", "This server is not set up to check a grant");
      }
      try {
        const check = await presentation.verifyEncodableDelegation(call.grant, call.entryNote, trust);
        if (!check.valid) return refusedGrant(check.code, check.reason, claimedBy(check.vc), check);
        const grant = verifiedBy(check);
        const { serverDid } = trust;
        const holder = await checkHolder(
          check,
          { toolName: call.toolName, args: call.args, proof: call.holderProof },
          { serverDid, holderBinding, requestBinding, proofVerifier: proofVerifierFor(serverDid), hash },
        );
        if (!holder.proved && holder.refused !== undefined) {
          const reason = sanitizeForMessage(holder.refused, OPERATOR_REASON_LENGTH);
          const { code = "holder_binding_failed", unchecked } = holder;
          return { valid: false, stage: "holder-proof", reason, ...coded(code), ...(unchecked && { unchecked }), grant };
        }
        const shown = attestations && (await attestations.check(call.showing, {
          ...presentation,
          statusListResolver: trust.statusListResolver ?? presentation.statusListResolver,
          server: opener!,
          grant: call.grant,
          person: check.rootIssuer,
        }));
        if (shown?.valid === false) return { ...shown, stage: "showing", why: sanitizeForMessage(shown.why, OPERATOR_REASON_LENGTH), grant };
        return { valid: true, holder: holder.proved ? "bound" : "unproved", grant, ...(shown && { attestations: shown.attestations }) };
      } catch (error) {
        logger.error(`[kya-os] A presented grant could not be checked: ${loggedWords(error)}`);
        return refusedGrant("runtime_error", "The grant could not be checked");
      }
    },
  };
  // The suite of `runPersonGrantRefusals` reaches this check by a private entry, never by a member of it, for the server it is given.
  registerProbeHost(checker, (server) => {
    const trust = trustOf(server as PresentedGrantServer, presentation);
    return {
      cryptoProvider,
      serverDid: trust.serverDid,
      trust,
      presentation,
      holderRule: (serverDid, nonces) => ({ serverDid, holderBinding, requestBinding, proofVerifier: proofVerifierFor(serverDid, nonces), hash }),
    };
  });
  return checker;
}
