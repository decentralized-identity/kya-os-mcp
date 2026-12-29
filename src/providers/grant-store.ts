/**
 * GrantStore — the provider seam for an approved authorization grant.
 *
 * Where {@link ResumeTokenStore} holds a *pending* authorization challenge
 * (token → {agentDid, scopes}, awaiting approval), a GrantStore holds the
 * *approved* result one lifecycle step later: a durable grant bound to the
 * agent DID, optionally bound to a session for a no-paste retry.
 *
 * Layering this seam makes explicit:
 *   - the durable authority is the grant, anchored to the **agent DID** (and,
 *     when known, the user DID) — portable across sessions and instances;
 *   - the **session** binding is a transport convenience for wallet-less
 *     clients, and is confused-deputy-safe: a grant bound to one session is
 *     never returned to another;
 *   - the store is pluggable. The in-memory implementation here is the
 *     dev/reference impl; production injects Redis, a Durable Object, or a
 *     database behind the same interface (mirroring {@link NonceCacheProvider}).
 *
 * A grant is the convenience cache of authority, not the authority's proof:
 * possession is still proven per request by the agent's detached-JWS signature
 * over the request (holder-of-key). Storing a grant never substitutes for that.
 */

import type { DelegationCredential } from '../types/protocol.js';

export interface Grant {
  /** Stable id for this grant (used for revocation). */
  id: string;
  /** The agent the grant authorizes — the durable binding key. */
  agentDid: string;
  /**
   * The Responsible Party of the delegation the grant was minted from: the root issuer of its
   * chain, as the delegation gate verified it (SPEC.md §2). The gate verifies the stored
   * delegation again on every reuse and honours the grant only while it verifies to this issuer.
   */
  responsibleParty?: string;
  /**
   * The user on whose behalf the agent acts, when known. The delegation gate no longer sets it:
   * it recorded the `controller` a credential's own issuer writes, which is not verified.
   */
  userDid?: string;
  /** The scopes granted. */
  scopes: string[];
  /**
   * The session that approved this grant, when known. Enables the no-paste
   * retry: a later call from the same session resolves the grant with no token.
   * A grant bound to one session is never returned to another.
   */
  sessionId?: string;
  /** The authorization method that produced the grant. */
  authorization?: { type: string; provider?: string };
  /** The delegation credential (VC-JWT), when one was minted. */
  credentialJwt?: string;
  /**
   * The entry note the call that bound the grant carried beside `credentialJwt`, a listed wallet's
   * word that admitted the credential's root (`delegation.trustedRootWallets`). Delegation gates
   * check it again, with `credentialJwt`, on every reuse. Durable providers must preserve it.
   */
  entryNote?: string;
  /**
   * What the person showed beside the grant, encrypted to this server as the call that bound the grant
   * carried it, for a tool that asks for a checked person. Delegation gates check it again, its
   * credential's status included, on every reuse for such a tool. Durable providers must preserve it.
   */
  showing?: string;
  /**
   * Original signed object credential. Delegation gates reverify this evidence
   * (or credentialJwt) on every reuse; opaque legacy grants re-challenge.
   * Durable providers must preserve the full credential, including its proof.
   */
  delegationCredential?: DelegationCredential;
  /** When the grant was issued (ms epoch). */
  issuedAt: number;
  /** When the grant expires (ms epoch); omitted means no expiry. */
  expiresAt?: number;
  /** Lifecycle status. Revocation is soft — the record is retained. */
  status: 'active' | 'expired' | 'revoked';
  /** Why the grant was revoked, when applicable. */
  revocationReason?: string;
}

/**
 * Store for approved authorization grants. Implementations bind a grant,
 * resolve active grants by agent DID or by session, and soft-revoke.
 */
export abstract class GrantStore {
  /** Persist (or replace) a grant. */
  abstract bind(grant: Grant): Promise<void>;
  /** Active grants for an agent DID, optionally narrowed to required scopes. */
  abstract getByAgent(agentDid: string, requiredScopes?: string[]): Promise<Grant[]>;
  /**
   * Active grants bound to a session, optionally narrowed to required scopes.
   *
   * SECURITY: this path resolves on possession of the `sessionId` ALONE — there
   * is no per-request proof here — so the session id is a bearer capability and
   * its confidentiality is load-bearing (treat it like a secret; never log or
   * expose it). For privileged scopes prefer holder-of-key (`holderBinding:
   * 'enforce'` + {@link GrantStore.getByAgent}), which re-proves possession of
   * the agent's key on every request and does not rely on session secrecy.
   */
  abstract getBySession(sessionId: string, requiredScopes?: string[]): Promise<Grant[]>;
  /** A grant by id regardless of status (returns revoked/expired records too). */
  abstract getById(id: string): Promise<Grant | undefined>;
  /** Soft-revoke a grant: mark revoked with a reason; do not delete. */
  abstract revoke(id: string, reason?: string): Promise<void>;
  /** Drop expired records. */
  abstract cleanup(): Promise<void>;
}

export interface MemoryGrantStoreOptions {
  /** Clock injection for tests; defaults to Date.now. */
  now?: () => number;
}

/**
 * In-memory {@link GrantStore} — the dev/reference implementation.
 *
 * NOT for production: grants are lost on restart and do not scale past a single
 * process. Inject a Redis / Durable Object / database-backed store instead. A
 * runtime warning is emitted when this is used as a session manager's store
 * (see SessionManager), matching the NonceCacheProvider precedent.
 */
export class MemoryGrantStore extends GrantStore {
  private readonly grants = new Map<string, Grant>();
  private readonly now: () => number;

  constructor(options: MemoryGrantStoreOptions = {}) {
    super();
    this.now = options.now ?? (() => Date.now());
  }

  async bind(grant: Grant): Promise<void> {
    this.grants.set(grant.id, structuredClone(grant));
  }

  async getByAgent(agentDid: string, requiredScopes?: string[]): Promise<Grant[]> {
    return this.activeGrants().filter(
      (g) => g.agentDid === agentDid && this.coversScopes(g, requiredScopes),
    );
  }

  async getBySession(sessionId: string, requiredScopes?: string[]): Promise<Grant[]> {
    return this.activeGrants().filter(
      (g) => g.sessionId === sessionId && this.coversScopes(g, requiredScopes),
    );
  }

  async getById(id: string): Promise<Grant | undefined> {
    const grant = this.grants.get(id);
    return grant ? structuredClone(grant) : undefined;
  }

  async revoke(id: string, reason?: string): Promise<void> {
    const grant = this.grants.get(id);
    if (!grant) return;
    grant.status = 'revoked';
    if (reason !== undefined) grant.revocationReason = reason;
  }

  async cleanup(): Promise<void> {
    const now = this.now();
    for (const [id, grant] of this.grants) {
      if (grant.expiresAt !== undefined && grant.expiresAt <= now) {
        this.grants.delete(id);
      }
    }
  }

  /** Active = explicitly active and not past expiry. */
  private activeGrants(): Grant[] {
    const now = this.now();
    const out: Grant[] = [];
    for (const grant of this.grants.values()) {
      if (grant.status !== 'active') continue;
      if (grant.expiresAt !== undefined && grant.expiresAt <= now) continue;
      out.push(structuredClone(grant));
    }
    return out;
  }

  private coversScopes(grant: Grant, requiredScopes?: string[]): boolean {
    if (!requiredScopes || requiredScopes.length === 0) return true;
    return requiredScopes.every((s) => grant.scopes.includes(s));
  }
}
