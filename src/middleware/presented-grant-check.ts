/**
 * The check of a presented grant, for a host that authorizes a call itself: a runtime or a gateway
 * that does not wrap its tools with `wrapWithDelegation`. {@link createPresentedGrantCheck} takes the
 * gate's own options and makes the gate's own check, by the same code: the grant as it was received,
 * its chain, its root, its status, the operator's list, and the proof that the caller holds the key
 * of the agent the grant was made to.
 *
 * The host passes in everything the check reads of a call. It never reads an MCP request, so a host
 * may carry the grant, its entry note and the proof where it likes, and may check a request that
 * calls no tool by giving it a name and its arguments.
 *
 * It does not decide the scope a tool needs. The host does, with `scopeSatisfies`, as the gate does.
 */

import type { CryptoProvider, NonceCacheProvider } from "../providers/base.js";
import type { DelegationCredential } from "../types/protocol.js";
import type { RefusalCode } from "../refusal-codes.js";
import type { KyaOsDelegationConfig } from "./with-kya-os.config-types.js";

/** What {@link createPresentedGrantCheck} is built from. */
export interface PresentedGrantCheckOptions {
  /** The DID of this server: a grant must name it as its audience, and a holder proof be addressed to it. */
  serverDid: string;
  cryptoProvider: CryptoProvider;
  /** The gate's own `delegation` options, read, and refused when they are wrong, as `withKyaOs` does. */
  delegation: KyaOsDelegationConfig;
  /**
   * Where used holder proofs are kept, so that each is taken once. Every instance of a server shares
   * one. With `delegation.trustedRootWallets` it must have an atomic `consume()`.
   */
  nonceCache: NonceCacheProvider;
  /** Refuse a `nonceCache` without an atomic `consume()`, whatever the roots. Default `false`. */
  requireAtomicNonce?: boolean;
  /** Read DID documents and status lists on private and local hosts. For local development only. */
  development?: boolean;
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
  /** The entry note a wallet gave for the grant, which may admit its root under `delegation.trustedRootWallets`. */
  entryNote?: unknown;
}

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
  /** Whether the same call may pass later, as when a DID document could not be read. */
  transient: boolean;
}

/** The answer of a {@link PresentedGrantCheck}. */
export type PresentedGrantVerdict =
  | {
      valid: true;
      grant: VerifiedGrant;
      /**
       * `bound` when the caller proved it holds the agent's key, which it always did for a grant
       * whose root a wallet admitted. `unproved` when `delegation.holderBinding` let it through
       * without: such a grant is good for whoever holds a copy of it.
       */
      holder: "bound" | "unproved";
    }
  /** The grant did not verify. */
  | (PresentedGrantRefusal & { stage: "grant"; claimed: ClaimedGrant })
  /**
   * The grant verified, and the caller did not prove it holds the agent's key. The call is not the
   * agent's nor the person's: record which grant was used, and not whose it is.
   */
  | (PresentedGrantRefusal & { stage: "holder-proof"; grant: VerifiedGrant });

/** A check built by {@link createPresentedGrantCheck}. */
export interface PresentedGrantCheck {
  /** Check one call. It never throws for anything a call holds. */
  check(call: PresentedGrantCall): Promise<PresentedGrantVerdict>;
}

/** Build the check of presented grants that `options` describe. */
export function createPresentedGrantCheck(_options: PresentedGrantCheckOptions): PresentedGrantCheck {
  return {
    check: async () => ({ valid: false, stage: "grant", reason: "not built", code: "runtime_error", transient: false, claimed: {} }),
  };
}
