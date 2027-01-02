/**
 * KYA-OS Middleware — delegation verification plumbing.
 *
 * Builds the DID resolver, the embedded-proof signature verifier, the
 * `DelegationCredentialVerifier`, and the framework-agnostic chain-validation
 * adapter (chain-enforcement.ts) once per middleware instance. Extracted from
 * `wrapWithDelegation` so the gate module holds only the request flow.
 */

import type { AttestationCheck, ShowingVerdict } from "../delegation/attestations-asked.js";
import { assertOperatorList } from "../delegation/operator-list.js";
import { assertTrustedRootIssuers, assertTrustedRootWallets } from "../delegation/root-admission.js";
import type { DIDResolver } from "../delegation/vc-verifier.types.js";
import type { DelegationCheck } from "./with-kya-os.delegation-check.js";
import type { DelegationRecords } from "./with-kya-os.delegation-records.js";
import type { MiddlewareDeps } from "./with-kya-os.deps.js";
import { sanitizeForMessage } from "./with-kya-os.helpers.js";
import { createPresentationCheck, type CallTrust } from "./with-kya-os.presentation.js";
import { noteVerification } from "./person-grant-probe-kit.js";
import type { KyaOsToolHandler } from "./with-kya-os.types.js";

export type { DelegationCheck, DelegationRecords };

export interface DelegationVerification {
  /**
   * Authenticate and normalize a presented `_kyaos_delegation`, in either wire
   * form, into a single verified credential. A VC-JWT **string** is verified by
   * its compact-JWS ENVELOPE signature against the issuer's published key; an
   * **object** is verified by its embedded Data-Integrity proof. Both then run
   * the full chain / scope-superset / expiry / status / revocation walk. The
   * chain admits the root by the issuer it names before verifying any
   * signature, and the leaf is always authenticated in its own wire form.
   * Returns a {@link DelegationCheck}, never throws on normal or
   * structurally-malformed input. `entryNote` is the entry note the call carries beside the
   * credential, unread, which may admit its root under `delegation.trustedRootWallets`.
   */
  verifyDelegation(delegationArg: unknown, entryNote?: unknown): Promise<DelegationCheck>;
  /**
   * {@link verifyDelegation}, for a caller that hands the credential's values on, as the gate and
   * a session grant do: it also refuses a credential holding one that has no RFC 8785 encoding
   * (./with-kya-os.delegation-encoding.ts), with the records of what was presented.
   */
  verifyEncodableDelegation(delegationArg: unknown, entryNote?: unknown): Promise<DelegationCheck>;
  /** A structured `{ error, reason }` tool response with a sanitized reason, and `unchecked: true` for a refusal that says the check could not be made. */
  buildDelegationErrorResponse(
    error: string,
    reason: string,
    unchecked?: true,
  ): Awaited<ReturnType<KyaOsToolHandler>>;
  /** The resolver delegations are verified with, for the gate's other reads of a DID the operator names. */
  didResolver: DIDResolver;
  /** How long one resolution may take. */
  dependencyTimeoutMs: number;
  /** What `showing`, which came or was kept with `grant`, proves of `person`, the root of its chain, to a tool that asks `asks`. */
  checkShowing(asks: AttestationCheck, showing: unknown, grant: unknown, person: string): Promise<ShowingVerdict>;
}

export function createDelegationVerification(
  deps: MiddlewareDeps,
): DelegationVerification {
  const { identity, delegationConfig, development } = deps;

  // Whether a tool may be wrapped without the list is decided as it is wrapped (./with-kya-os.root-issuers.ts).
  const trustedRootIssuers = delegationConfig?.trustedRootIssuers;
  assertTrustedRootIssuers(trustedRootIssuers, "delegation.");
  const trustedRootWallets = delegationConfig?.trustedRootWallets;
  assertTrustedRootWallets(trustedRootWallets, "delegation.");
  const operatorList = delegationConfig?.operatorList;
  assertOperatorList(operatorList, "delegation.");
  // This server's trust, the same for every call: its check is that of any server, under it.
  const trust: CallTrust = {
    serverDid: identity.did,
    ...(trustedRootIssuers === undefined ? {} : { trustedRootIssuers }),
    ...(trustedRootWallets === undefined ? {} : { trustedRootWallets }),
    ...(operatorList === undefined ? {} : { operatorList }),
  };
  // Every grant a wallet's note admits names a status list, so a server that lists wallets can always
  // read one: through the host's resolver, or here, anew for each call.
  const presentation = createPresentationCheck(deps, trustedRootWallets === undefined ? {} : { statusLists: { cacheTtlMs: 0 } });
  // The refusal suite reaches this check, and this trust, by a private entry (./person-grant-probe-kit.ts).
  noteVerification(deps, { trust, presentation });

  const buildDelegationErrorResponse = (
    error: string,
    reason: string,
    unchecked?: true,
  ): Awaited<ReturnType<KyaOsToolHandler>> => ({
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({ error, reason: sanitizeForMessage(reason), ...(unchecked && { unchecked }) }),
      },
    ],
    isError: true,
  });

  return {
    verifyDelegation: (delegationArg, entryNote) => presentation.verifyDelegation(delegationArg, entryNote, trust),
    verifyEncodableDelegation: (delegationArg, entryNote) => presentation.verifyEncodableDelegation(delegationArg, entryNote, trust),
    buildDelegationErrorResponse,
    didResolver: presentation.didResolver,
    dependencyTimeoutMs: presentation.dependencyTimeoutMs,
    checkShowing: (asks, showing, grant, person) => asks.check(showing, { ...presentation, development, server: identity, grant, person }),
  };
}
