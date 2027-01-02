/**
 * Authorization Handshake — Platform-agnostic Protocol Reference
 *
 * Orchestrates the KYA-OS authorization flow:
 * 1. Check agent reputation (optional)
 * 2. Verify delegation exists
 * 3. Return needs_authorization error if missing
 *
 * Uses only the global fetch API — no Node-specific imports.
 * Safe to run on Node.js, Cloudflare Workers, and any fetch-capable runtime.
 */

import type {
  NeedsAuthorizationError,
  AuthorizationDisplay,
} from '../types/protocol.js';
import { createNeedsAuthorizationError } from '../types/protocol.js';
import { offerGrantRequest, type GrantRequestOffer } from '../delegation/grant-request-offer.js';
import { logger } from '../logging/index.js';
import { isTransientRefusal } from '../refusal-codes.js';
import { refusalCodeOf } from '../utils/refusal.js';
import { shownWords } from '../utils/thrown-words.js';
import { readDelegationVerdict, type DelegationVerdict } from './delegation-verdict.js';
import type { AgentReputation, DelegationVerifier, VerifyDelegationResult, VerifyOrHintsResult } from './types.js';

export type { AgentReputation, DelegationVerifier, VerifyDelegationResult, VerifyOrHintsResult };

/**
 * Policy for handling agents with no reputation history.
 *
 * - 'deny'            — reject unknown agents outright (strict environments)
 * - 'require-consent' — route to the consent/authorization flow (default)
 * - 'allow'           — let unknown agents through (reputation is advisory only)
 */
export type UnknownAgentPolicy = 'deny' | 'require-consent' | 'allow';

export interface AuthHandshakeConfig {
  delegationVerifier: DelegationVerifier;
  resumeTokenStore: ResumeTokenStore;
  reputationService?: {
    apiUrl: string;
    apiKey?: string;
    apiFormat?: 'v1' | 'v2';
  };
  authorization: {
    authorizationUrl: string;
    /**
     * Fallback lifetime in milliseconds for the challenge's advertised
     * `expiresAt`, used only when the token store cannot report the expiry of
     * the token it just created. The store's own expiry is advertised otherwise,
     * so the challenge never outlives its token.
     */
    resumeTokenTtl?: number;
    /**
     * How to handle agents with no reputation history (404 from reputation
     * service, network error, or first-time agent).
     *
     * - 'deny'            — reject outright
     * - 'require-consent' — route to consent flow (default)
     * - 'allow'           — skip reputation gate for unknowns
     */
    unknownAgentPolicy?: UnknownAgentPolicy;
    minReputationScore?: number;
  };
  /**
   * For a server that takes grants from people's wallets: the challenge then names the server and the
   * wallets, and holds the grant request the server signed for the agent, also in the fragment of its
   * `authorizationUrl`. Set it only where the host has checked the agent's own proof before it asks
   * {@link verifyOrHints} about the agent, and holds a person's grant to the rules the request states
   * (`PERSON_GRANT_RULES`). A scope a person cannot be asked for (`isGrantScope`) is not signed for.
   * It asks a person to show nothing, since {@link verifyOrHints} checks no showing: `wrapWithDelegation`
   * and `createPresentedGrantCheck` do.
   */
  grantRequest?: Omit<GrantRequestOffer, 'attestations'>;
  debug?: boolean;
}

export interface ResumeTokenStore {
  create(
    agentDid: string,
    scopes: string[],
    metadata?: Record<string, unknown>
  ): Promise<string>;

  get(token: string): Promise<{
    agentDid: string;
    scopes: string[];
    createdAt: number;
    expiresAt: number;
    metadata?: Record<string, unknown>;
  } | null>;

  fulfill(token: string): Promise<void>;
}

export class MemoryResumeTokenStore implements ResumeTokenStore {
  private tokens = new Map<
    string,
    {
      agentDid: string;
      scopes: string[];
      createdAt: number;
      expiresAt: number;
      metadata?: Record<string, unknown>;
    }
  >();
  private ttl: number;

  constructor(ttlMs = 600_000) {
    this.ttl = ttlMs;
  }

  async create(
    agentDid: string,
    scopes: string[],
    metadata?: Record<string, unknown>
  ): Promise<string> {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    const hex = Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
    const token = `rt_${hex}`;
    const now = Date.now();

    // A token is minted for every unauthorized call and most are never
    // redeemed, so expired ones are dropped here rather than only when read.
    this.sweepExpired(now);
    this.tokens.set(token, {
      agentDid,
      scopes,
      createdAt: now,
      expiresAt: now + this.ttl,
      metadata,
    });

    return token;
  }

  async get(token: string): Promise<{
    agentDid: string;
    scopes: string[];
    createdAt: number;
    expiresAt: number;
    metadata?: Record<string, unknown>;
  } | null> {
    const data = this.tokens.get(token);
    if (!data) return null;

    if (Date.now() > data.expiresAt) {
      this.tokens.delete(token);
      return null;
    }

    return {
      agentDid: data.agentDid,
      scopes: data.scopes,
      createdAt: data.createdAt,
      expiresAt: data.expiresAt,
      metadata: data.metadata,
    };
  }

  // A fulfilled token is never read again, so it is dropped rather than kept
  // until it expires.
  async fulfill(token: string): Promise<void> {
    this.tokens.delete(token);
  }

  clear(): void {
    this.tokens.clear();
  }

  /**
   * Every token gets the same TTL, so insertion order is expiry order: drop
   * from the front until the first live token. Each token is dropped once, so
   * the cost is amortized constant per create().
   */
  private sweepExpired(now: number): void {
    for (const [token, data] of this.tokens) {
      if (now <= data.expiresAt) return;
      this.tokens.delete(token);
    }
  }
}

/**
 * Verify agent delegation or return authorization hints.
 *
 * Orchestrates the authorization flow:
 * 1. Optionally check agent reputation against threshold
 * 2. Verify existing delegation via DelegationVerifier
 * 3. Return authorization hints if delegation is missing/invalid
 *
 * @param agentDid - The agent's DID to verify
 * @param scopes - Required scopes for the operation
 * @param config - Authorization configuration including verifier, token store, etc.
 * @returns Result indicating authorization status, delegation, or auth hints
 */
export async function verifyOrHints(
  agentDid: string,
  scopes: string[],
  config: AuthHandshakeConfig,
): Promise<VerifyOrHintsResult> {
  const startTime = Date.now();

  if (config.debug) {
    logger.debug(`[AuthHandshake] Verifying ${agentDid} for scopes: ${scopes.join(', ')}`);
  }

  let reputation: AgentReputation | undefined;
  if (config.reputationService && config.authorization.minReputationScore !== undefined) {
    const unknownPolicy = config.authorization.unknownAgentPolicy ?? 'require-consent';

    try {
      reputation = await fetchAgentReputation(agentDid, config.reputationService);
    } catch (error) {
      logger.error('[AuthHandshake] Reputation service unreachable, treating agent as unknown:', error);
      reputation = {
        agentDid,
        score: null,
        totalInteractions: 0,
        successRate: 0,
        riskLevel: 'unknown',
        updatedAt: Date.now(),
      };
    }

    if (config.debug) {
      logger.debug(`[AuthHandshake] Reputation score: ${reputation.score}`);
    }

    // Unknown agent (no reputation data)
    if (reputation.score === null) {
      if (unknownPolicy === 'deny') {
        const authError = await buildNeedsAuthorizationError(
          agentDid,
          scopes,
          config,
          'Unknown agent denied by policy'
        );
        return {
          authorized: false,
          authError,
          reputation,
          reason: 'Unknown agent — policy: deny',
        };
      }

      if (unknownPolicy === 'require-consent') {
        const authError = await buildNeedsAuthorizationError(
          agentDid,
          scopes,
          config,
          'Unknown agent requires consent'
        );
        return {
          authorized: false,
          authError,
          reputation,
          reason: 'Unknown agent — policy: require-consent',
        };
      }

      // unknownPolicy === 'allow' — skip reputation gate, continue to delegation check
      if (config.debug) {
        logger.debug('[AuthHandshake] Unknown agent allowed by policy, skipping reputation gate');
      }
    }

    // Known agent with score below threshold
    if (reputation.score !== null && reputation.score < config.authorization.minReputationScore) {
      if (config.debug) {
        logger.debug(
          `[AuthHandshake] Reputation ${reputation.score} < ${config.authorization.minReputationScore}, requiring authorization`
        );
      }

      const authError = await buildNeedsAuthorizationError(
        agentDid,
        scopes,
        config,
        'Agent reputation score below threshold'
      );

      return {
        authorized: false,
        authError,
        reputation,
        reason: 'Low reputation score',
      };
    }
  }

  let delegationResult: DelegationVerdict;

  try {
    delegationResult = readDelegationVerdict(await config.delegationVerifier.verify(agentDid, scopes));
  } catch (error) {
    // The verifier is the host's, so what it threw is the operator's to read: the challenge the
    // client receives gives only a RefusalError's words, or a deadline's.
    logger.error('[AuthHandshake] Delegation verification failed:', error);
    const errorMessage = `Delegation verification error: ${shownWords(error) ?? 'the delegation verifier failed'}`;

    const authError = await buildNeedsAuthorizationError(agentDid, scopes, config, errorMessage);
    const code = refusalCodeOf(error, 'runtime_error');

    return {
      authorized: false,
      authError,
      reason: errorMessage,
      code,
      transient: isTransientRefusal(code),
    };
  }

  if (delegationResult.valid && delegationResult.delegation) {
    if (config.debug) {
      logger.debug(
        `[AuthHandshake] Delegation valid, authorized (${Date.now() - startTime}ms)`
      );
    }

    return {
      authorized: true,
      delegation: delegationResult.delegation,
      credential: delegationResult.credential,
      reputation,
      reason: 'Valid delegation found',
    };
  }

  if (config.debug) {
    logger.debug(
      `[AuthHandshake] No delegation found, returning needs_authorization (${Date.now() - startTime}ms)`
    );
  }

  const authError = await buildNeedsAuthorizationError(
    agentDid,
    scopes,
    config,
    delegationResult.reason ?? 'No valid delegation found'
  );

  const { code, transient } = delegationResult;
  return {
    authorized: false,
    authError,
    reputation,
    reason: delegationResult.reason ?? 'No delegation',
    ...(code === undefined ? {} : { code, transient }),
  };
}

async function fetchAgentReputation(
  agentDid: string,
  reputationConfig: { apiUrl: string; apiKey?: string; apiFormat?: 'v1' | 'v2' }
): Promise<AgentReputation> {
  const apiUrl = reputationConfig.apiUrl.replace(/\/$/, '');
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
  };

  if (reputationConfig.apiKey) {
    headers['X-API-Key'] = reputationConfig.apiKey;
  }

  const isV2Format = reputationConfig.apiFormat === 'v2';
  let response: Response;

  if (isV2Format) {
    response = await fetch(
      `${apiUrl}/v1/reputation/${encodeURIComponent(agentDid)}`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ include_details: false }),
      }
    );
  } else {
    response = await fetch(
      `${apiUrl}/api/v1/reputation/${encodeURIComponent(agentDid)}`,
      { method: 'GET', headers }
    );
  }

  if (!response.ok) {
    if (response.status === 404) {
      return {
        agentDid,
        score: null,
        totalInteractions: 0,
        successRate: 0,
        riskLevel: 'unknown',
        updatedAt: Date.now(),
      };
    }
    throw new Error(`Reputation API error: ${response.status} ${response.statusText}`);
  }

  const data = (await response.json()) as Record<string, unknown>;

  const score = (data['score'] as number | undefined) ?? 0;
  const levelRaw = (
    (data['level'] as string | undefined) ??
    (data['riskLevel'] as string | undefined) ??
    'unknown'
  ).toLowerCase();
  const riskLevel: AgentReputation['riskLevel'] =
    levelRaw === 'low' || levelRaw === 'medium' || levelRaw === 'high' ? levelRaw : 'unknown';

  return {
    agentDid:
      (data['agent_did'] as string | undefined) ??
      (data['agentDid'] as string | undefined) ??
      agentDid,
    score,
    totalInteractions: (data['totalInteractions'] as number | undefined) ?? 0,
    successRate: (data['successRate'] as number | undefined) ?? 0,
    riskLevel,
    updatedAt: data['calculatedAt']
      ? new Date(data['calculatedAt'] as string).getTime()
      : ((data['updatedAt'] as number | undefined) ?? Date.now()),
  };
}

/**
 * The expiry, in milliseconds, a store reports for a token it just created, or
 * undefined when it cannot report one: a failed read, or a value that is not a
 * future instant in milliseconds. The caller then advertises the configured
 * `resumeTokenTtl`, as it always did.
 */
async function storedExpiry(
  store: ResumeTokenStore,
  token: string,
): Promise<number | undefined> {
  try {
    const expiresAt = (await store.get(token))?.expiresAt;
    return typeof expiresAt === 'number' && Number.isFinite(expiresAt) && expiresAt > Date.now()
      ? expiresAt
      : undefined;
  } catch (error) {
    logger.warn('[AuthHandshake] Resume token store could not report the token expiry:', error);
    return undefined;
  }
}

async function buildNeedsAuthorizationError(
  agentDid: string,
  scopes: string[],
  config: AuthHandshakeConfig,
  message: string
): Promise<NeedsAuthorizationError> {
  const resumeToken = await config.resumeTokenStore.create(agentDid, scopes, {
    requestedAt: Date.now(),
  });

  // Advertise the expiry the store enforces: a challenge that outlives its
  // token sends the user through consent only to fail the resume. Both are in
  // milliseconds; the wire field is Unix seconds.
  const expiresAt = Math.floor(
    ((await storedExpiry(config.resumeTokenStore, resumeToken)) ??
      Date.now() + (config.authorization.resumeTokenTtl ?? 600_000)) / 1000,
  );

  const authUrl = new URL(config.authorization.authorizationUrl);
  authUrl.searchParams.set('agent_did', agentDid);
  authUrl.searchParams.set('scopes', scopes.join(','));
  authUrl.searchParams.set('resume_token', resumeToken);

  // qrUrl is the URL to encode, rendered by the client. It carries the resume
  // token, so it is never handed to a third-party QR image service.
  const display: AuthorizationDisplay = {
    title: 'Authorization Required',
    hint: ['link', 'qr'],
    qrUrl: authUrl.toString(),
  };

  const authError = createNeedsAuthorizationError({
    message,
    authorizationUrl: authUrl.toString(),
    resumeToken,
    expiresAt,
    scopes,
    display,
  });
  return config.grantRequest === undefined ? authError : offerGrantRequest(authError, config.grantRequest, agentDid);
}

export function hasSensitiveScopes(scopes: string[]): boolean {
  const sensitivePatterns = [
    'write',
    'delete',
    'admin',
    'payment',
    'transfer',
    'execute',
    'modify',
  ];

  return scopes.some((scope) =>
    sensitivePatterns.some((pattern) => scope.toLowerCase().includes(pattern))
  );
}
