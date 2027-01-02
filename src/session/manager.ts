/**
 * Session Management — Platform-agnostic Protocol Reference
 *
 * Handles handshake enforcement, session management, and nonce validation
 * according to KYA-OS requirements 4.5–4.9 and 19.1–19.2.
 *
 * Platform adapters inject a CryptoProvider for all random byte generation.
 * The static generateNonce() uses globalThis.crypto (available Node 20+ and
 * Cloudflare Workers) to remain synchronous without platform-specific imports.
 */

import { KYA_OS_ERROR_CODES, type KyaOsErrorCode } from "../errors.js";
import type {
  HandshakeRequest,
  SessionContext,
  NonceCache,
  MetaPolicy,
} from '../types/protocol.js';
import {
  AUTH_NONCE_TTL_MS,
  ANON_NONCE_TTL_MS,
} from '../types/protocol.js';
import type { CryptoProvider } from '../providers/base.js';
import { MemoryNonceCacheProvider } from '../providers/memory.js';
import { ServerNonces, defaultNonceStore } from '../providers/server-nonces.js';
import { nonceRetentionSeconds } from '../providers/nonce-retention.js';
import { admitNonce, checkNonceStore } from '../providers/nonce-admission.js';
import { SessionStore, MemorySessionStore } from './session-store.js';
import { protocolVersionRefusal } from './protocol-version.js';
import { logger } from '../logging/index.js';
import { answerWithinDeadline, dependencyTimeout, describeTimeout, startDeadline, type Deadline } from '../utils/deadline.js';
import { loggedWords, WITHHELD_SUFFIX } from '../utils/thrown-words.js';

export interface SessionConfig {
  timestampSkewSeconds?: number;
  sessionTtlMinutes?: number;
  absoluteSessionLifetime?: number;
  /**
   * Where used nonces are kept. Default: the one in-memory store of the process, under `serverDid`,
   * so that managers made for several sessions of one server take each handshake once between them.
   */
  nonceCache?: NonceCache;
  /**
   * Refuse a nonce cache without an atomic `consume()` instead of falling back
   * to `has()` then `add()`. The constructor throws for such a cache.
   */
  requireAtomicNonce?: boolean;
  /**
   * How long, in milliseconds, a handshake waits for `nonceCache`, and for `sessionStore`, and
   * `getSession` for `sessionStore`: a number greater than 0 and at most 2,147,483,647. Default 5,000.
   * A handshake that either has not answered by then is refused, and `getSession` rejects. Any other
   * value throws a `TypeError` naming the option.
   */
  dependencyTimeoutMs?: number;
  serverDid?: string;
  /** Maximum number of concurrent sessions. Oldest sessions are evicted when exceeded. Default: 10000 */
  maxSessions?: number;
  /**
   * Optional pluggable session store. Defaults to an in-memory
   * {@link MemorySessionStore} that reproduces the prior single-process
   * behavior. Inject a durable {@link SessionStore} (Redis / Durable Object /
   * DB) to make sessions survive restarts and resolve across instances (enables
   * the wallet-less cross-instance retry + proof-nonce continuity).
   */
  sessionStore?: SessionStore;
  /**
   * Policy for non-KYA-OS `_meta` keys during proof verification (SEP-414).
   * Default 'strict' IGNORES foreign keys (never hashed, trusted, or rejected);
   * 'allow-extensions' surfaces them. Neither rejects coexisting reserved keys
   * such as `io.modelcontextprotocol/*` or `traceparent`. See {@link MetaPolicy}.
   */
  metaPolicy?: MetaPolicy;
}

export interface HandshakeResult {
  success: boolean;
  session?: SessionContext;
  error?: {
    code: KyaOsErrorCode;
    message: string;
    remediation?: string;
  };
}

export class SessionManager {
  private config: Required<Omit<SessionConfig, 'absoluteSessionLifetime' | 'serverDid' | 'maxSessions' | 'metaPolicy' | 'sessionStore'>> & {
    absoluteSessionLifetime?: number;
    serverDid?: string;
    metaPolicy: MetaPolicy;
  };
  private cryptoProvider: CryptoProvider;
  private sessionStore: SessionStore;
  /** Whether the host gave no `nonceCache`, so that this server's nonces are in the process's default store. */
  private readonly sharesNonceStore: boolean;

  constructor(cryptoProvider: CryptoProvider, config: SessionConfig = {}) {
    this.cryptoProvider = cryptoProvider;
    this.sessionStore =
      config.sessionStore ??
      new MemorySessionStore({ maxSessions: config.maxSessions ?? 10_000 });
    this.sharesNonceStore = !config.nonceCache;
    this.config = {
      timestampSkewSeconds: config.timestampSkewSeconds ?? 120,
      sessionTtlMinutes: config.sessionTtlMinutes ?? 30,
      nonceCache: config.nonceCache ?? defaultNonceStore(),
      requireAtomicNonce: config.requireAtomicNonce ?? false,
      dependencyTimeoutMs: dependencyTimeout(config.dependencyTimeoutMs),
      metaPolicy: config.metaPolicy ?? 'strict',
      ...(config.absoluteSessionLifetime !== undefined && {
        absoluteSessionLifetime: config.absoluteSessionLifetime,
      }),
      ...(config.serverDid !== undefined && { serverDid: config.serverDid }),
    };

    checkNonceStore(this.config.nonceCache, {
      requireAtomicNonce: this.config.requireAtomicNonce,
    });

    if (this.sharesNonceStore || this.config.nonceCache instanceof MemoryNonceCacheProvider) {
      logger.warn(
        '[SessionManager] Using MemoryNonceCacheProvider — not suitable for ' +
          'multi-instance deployments. Use a shared provider with an atomic ' +
          'consume operation for production.'
      );
    }
  }

  setServerDid(serverDid: string): void {
    this.config.serverDid = serverDid;
  }

  /**
   * Where this server's used nonces are: the store the host gave, as given, or the server's part of
   * the process's default one. Managers with no `serverDid` share one part.
   */
  private usedNonces(): NonceCache {
    const { nonceCache, serverDid } = this.config;
    return this.sharesNonceStore ? new ServerNonces(defaultNonceStore(), serverDid ?? '') : nonceCache;
  }

  /**
   * Validate a KYA-OS handshake request and create a session.
   *
   * Performs the following checks:
   * - Timestamp within acceptable skew window
   * - Audience matches server DID (if configured)
   * - Nonce not previously used (replay protection)
   *
   * It never throws. A store that fails or does not answer in time refuses the handshake, in words
   * that name no store: the log has why.
   *
   * @param request - The handshake request containing nonce, audience, timestamp, and optional agentDid
   * @returns Result object with success flag, session on success, or error details on failure
   */
  async validateHandshake(request: HandshakeRequest): Promise<HandshakeResult> {
    try {
      // The version first (SPEC.md §13): a server cannot read the rest of a request of another major
      // version, and a refused handshake spends no nonce.
      const versionRefusal = protocolVersionRefusal(request.clientProtocolVersion);
      if (versionRefusal !== undefined) return { success: false, error: versionRefusal };

      const now = Math.floor(Date.now() / 1000);
      const timeDiff = Math.abs(now - request.timestamp);

      if (timeDiff > this.config.timestampSkewSeconds) {
        return {
          success: false,
          error: {
            code: KYA_OS_ERROR_CODES.handshake_failed,
            message: `Timestamp outside acceptable range (±${this.config.timestampSkewSeconds}s)`,
            remediation: `Check NTP sync on client and server. Current server time: ${now}, received: ${request.timestamp}, diff: ${timeDiff}s. Adjust timestampSkewSeconds if needed.`,
          },
        };
      }

      // Validate audience matches this server's DID (SPEC.md §4 MUST)
      if (this.config.serverDid && request.audience !== this.config.serverDid) {
        return {
          success: false,
          error: {
            code: KYA_OS_ERROR_CODES.handshake_failed,
            message: `Audience mismatch: expected ${this.config.serverDid}, got ${request.audience}`,
          },
        };
      }

      // Retain the nonce until its timestamp leaves the acceptance window
      // (SPEC.md §5.5): a replay after that already fails the skew check above,
      // so a longer retention adds memory and no protection. Anonymous and
      // authenticated handshakes keep separate minimum TTLs (SPEC.md §5.2).
      const isAnonymous = !request.agentDid;
      const nonceTtlMs = isAnonymous ? ANON_NONCE_TTL_MS : AUTH_NONCE_TTL_MS;
      const nonceTtlSeconds = nonceRetentionSeconds(
        Math.ceil(nonceTtlMs / 1000),
        request.timestamp + this.config.timestampSkewSeconds,
        Date.now(),
      );
      const { requireAtomicNonce, dependencyTimeoutMs } = this.config;
      const consumed = await answerWithinDeadline(
        'the nonce cache',
        () => admitNonce(this.usedNonces(), request.nonce, nonceTtlSeconds, request.agentDid, { requireAtomicNonce }),
        dependencyTimeoutMs,
      );
      if (!consumed) {
        return {
          success: false,
          error: {
            code: KYA_OS_ERROR_CODES.nonce_replay,
            message: 'Nonce already used (replay attack prevention)',
            remediation: 'Generate a new unique nonce for each request',
          },
        };
      }

      const sessionId = await this.generateSessionId();
      const clientInfo = await this.buildClientInfo(request);

      const session: SessionContext = {
        sessionId,
        audience: request.audience,
        nonce: request.nonce,
        timestamp: request.timestamp,
        createdAt: now,
        lastActivity: now,
        ttlMinutes: this.config.sessionTtlMinutes,
        identityState: 'anonymous',
        metaPolicy: this.config.metaPolicy,
        agentDid: request.agentDid,
        ...(this.config.serverDid && { serverDid: this.config.serverDid }),
        ...(clientInfo && { clientInfo }),
      };

      await answerWithinDeadline('the session store', () => this.sessionStore.set(sessionId, session), dependencyTimeoutMs);

      return { success: true, session };
    } catch (error) {
      const refused = 'The handshake could not be checked';
      logger.warn(`[SessionManager] ${refused}: ${loggedWords(error)}`);
      return {
        success: false,
        error: {
          code: KYA_OS_ERROR_CODES.handshake_failed,
          message: `${refused}${WITHHELD_SUFFIX}`,
          remediation: 'Try again in a moment, with a new nonce',
        },
      };
    }
  }

  /**
   * Retrieve a session by ID, checking for expiration.
   *
   * Updates lastActivity timestamp on successful retrieval (sliding window expiry).
   * Returns null if session doesn't exist, has exceeded idle TTL, or has exceeded
   * absolute lifetime (if configured).
   *
   * Rejects as the session store does, and once `dependencyTimeoutMs` has passed for all it asks the
   * store: a store that answers later than that has nothing more asked of it.
   *
   * @param sessionId - The session ID (e.g., "kyaos_...")
   * @returns Session context if valid, null if expired or not found
   */
  async getSession(sessionId: string): Promise<SessionContext | null> {
    const { dependencyTimeoutMs } = this.config;
    const deadline = startDeadline(`the session store did not answer within ${describeTimeout(dependencyTimeoutMs)}`, dependencyTimeoutMs);
    try {
      return await this.liveSession(sessionId, deadline);
    } finally {
      deadline.clear();
    }
  }

  private async liveSession(sessionId: string, deadline: Deadline): Promise<SessionContext | null> {
    const session = await deadline.within(this.sessionStore.get(sessionId));
    if (!session) return null;

    const now = Math.floor(Date.now() / 1000);
    const idleTimeSeconds = now - session.lastActivity;
    const maxIdleSeconds = session.ttlMinutes * 60;

    if (idleTimeSeconds > maxIdleSeconds) {
      await deadline.within(this.sessionStore.delete(sessionId));
      return null;
    }

    if (this.config.absoluteSessionLifetime !== undefined) {
      const sessionAgeSeconds = now - session.createdAt;
      const maxAgeSeconds = this.config.absoluteSessionLifetime * 60;
      if (sessionAgeSeconds > maxAgeSeconds) {
        await deadline.within(this.sessionStore.delete(sessionId));
        return null;
      }
    }

    session.lastActivity = now;
    await deadline.within(this.sessionStore.set(sessionId, session));
    return session;
  }

  private async generateSessionId(): Promise<string> {
    const bytes = await this.cryptoProvider.randomBytes(16);
    bytes[6] = (bytes[6]! & 0x0f) | 0x40;
    bytes[8] = (bytes[8]! & 0x3f) | 0x80;
    const hex = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const uuid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
    return `kyaos_${uuid}`;
  }

  private async generateClientId(): Promise<string> {
    const bytes = await this.cryptoProvider.randomBytes(6);
    const hex = Array.from(bytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    return `client_${hex}`;
  }

  private normalizeClientInfoString(value: unknown): string | undefined {
    if (typeof value !== 'string') return undefined;
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }

  private async buildClientInfo(
    request: HandshakeRequest
  ): Promise<SessionContext['clientInfo'] | undefined> {
    const hasMetadata =
      !!request.clientInfo ||
      typeof request.clientProtocolVersion === 'string' ||
      request.clientCapabilities !== undefined;

    if (!hasMetadata) return undefined;

    const source = request.clientInfo;

    return {
      name: this.normalizeClientInfoString(source?.name) ?? 'unknown',
      title: this.normalizeClientInfoString(source?.title),
      version: this.normalizeClientInfoString(source?.version),
      platform: this.normalizeClientInfoString(source?.platform),
      vendor: this.normalizeClientInfoString(source?.vendor),
      persistentId: this.normalizeClientInfoString(source?.persistentId),
      clientId:
        this.normalizeClientInfoString(source?.clientId) ??
        (await this.generateClientId()),
      protocolVersion: this.normalizeClientInfoString(request.clientProtocolVersion),
      capabilities: request.clientCapabilities,
    };
  }

  static generateNonce(): string {
    const buffer = new Uint8Array(16);
    globalThis.crypto.getRandomValues(buffer);
    let binaryStr = '';
    for (let i = 0; i < buffer.length; i++) {
      binaryStr += String.fromCharCode(buffer[i]!);
    }
    return btoa(binaryStr)
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=/g, '');
  }

  /**
   * Sweep expired sessions from the session store, then run the store's and
   * the nonce cache's own `cleanup()`. Nothing in the library schedules this:
   * `getSession` already drops an expired session when it is read, and the
   * default session store is capped by `maxSessions`. Call it from your own
   * scheduler to reclaim records eagerly, or when a store relies on it to
   * expire entries.
   */
  async cleanup(): Promise<void> {
    const now = Math.floor(Date.now() / 1000);

    for (const [sessionId, session] of await this.sessionStore.entries()) {
      const idleTimeSeconds = now - session.lastActivity;
      const maxIdleSeconds = session.ttlMinutes * 60;
      let expired = idleTimeSeconds > maxIdleSeconds;

      if (!expired && this.config.absoluteSessionLifetime !== undefined) {
        const sessionAgeSeconds = now - session.createdAt;
        const maxAgeSeconds = this.config.absoluteSessionLifetime * 60;
        expired = sessionAgeSeconds > maxAgeSeconds;
      }

      if (expired) {
        await this.sessionStore.delete(sessionId);
      }
    }

    await this.sessionStore.cleanup();
    await this.config.nonceCache.cleanup();
  }

  getStats(): {
    activeSessions: number;
    config: {
      timestampSkewSeconds: number;
      sessionTtlMinutes: number;
      absoluteSessionLifetime?: number;
      cacheType: string;
    };
  } {
    return {
      activeSessions: this.sessionStore.size(),
      config: {
        timestampSkewSeconds: this.config.timestampSkewSeconds,
        sessionTtlMinutes: this.config.sessionTtlMinutes,
        absoluteSessionLifetime: this.config.absoluteSessionLifetime,
        cacheType: this.config.nonceCache.constructor.name,
      },
    };
  }

  async clearSessions(): Promise<void> {
    await this.sessionStore.clear();
  }
}

export function createHandshakeRequest(audience: string): HandshakeRequest {
  return {
    nonce: SessionManager.generateNonce(),
    audience,
    timestamp: Math.floor(Date.now() / 1000),
  };
}

export function validateHandshakeFormat(request: unknown): request is HandshakeRequest {
  return (
    typeof request === 'object' &&
    request !== null &&
    typeof (request as Record<string, unknown>)['nonce'] === 'string' &&
    ((request as Record<string, unknown>)['nonce'] as string).length > 0 &&
    typeof (request as Record<string, unknown>)['audience'] === 'string' &&
    ((request as Record<string, unknown>)['audience'] as string).length > 0 &&
    typeof (request as Record<string, unknown>)['timestamp'] === 'number' &&
    ((request as Record<string, unknown>)['timestamp'] as number) > 0 &&
    Number.isInteger((request as Record<string, unknown>)['timestamp'])
  );
}
