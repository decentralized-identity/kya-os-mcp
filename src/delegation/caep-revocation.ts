/**
 * OpenID SSF / CAEP push-revocation receiver implementing KYA-OS {@link OperatorList}.
 *
 * Complements pull-based Bitstring Status Lists with immediate push revocations delivered as
 * RFC 8417 Security Event Tokens (SETs) carrying OpenID CAEP 1.0 events (`token-revoked`,
 * `session-revoked`, `credential-change`). Plug the receiver directly into `operatorList` on
 * delegation/middleware verification so revoked grants or agent DIDs are denied immediately on
 * the next tool call.
 *
 * Security posture (fail-closed):
 *  - Compact JWS is parsed strictly via {@link readCompactToken} (rejects duplicate JSON keys at
 *    any depth and `__proto__` members).
 *  - Header MUST carry `typ: "secevent+jwt"` (or `"application/secevent+jwt"`, case-insensitive)
 *    to prevent access-token / SET confusion attacks, and an explicitly allowlisted asymmetric
 *    signature algorithm (never `none` or symmetric `HS*`).
 *  - `iss` MUST match `trustedIssuers`, `aud` MUST match `expectedAudience`, `jti` MUST be
 *    present (deduplicated via bounded replay cache), and `iat` / optional `exp` are checked
 *    against bounded clock skew.
 *  - Active revocation storage uses {@link BoundedCache} with `whenFull: 'refuse'` so active
 *    revocations are NEVER silently evicted under pressure; capacity overflow throws a
 *    `RefusalError('status_unavailable', ...)` so transmitters retry.
 *  - Optional `maxSilenceMs` heartbeat freshness check makes {@link isDenied} throw
 *    `RefusalError('status_unavailable', ...)` if the push stream goes silent beyond its SLA,
 *    failing closed inside {@link operatorListRefusal}.
 */

import { compactVerify, type CryptoKey, type JWSHeaderParameters, type KeyObject, type CompactVerifyGetKey } from 'jose';
import { clockToleranceOption } from '../utils/clock-tolerance.js';
import { readCompactToken } from '../utils/compact-token.js';
import { functionOption } from '../utils/function-option.js';
import { isRecord } from '../utils/guards.js';
import { readClock } from '../utils/instant.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { RefusalError } from '../utils/refusal.js';
import { BoundedCache } from '../utils/ttl-cache.js';
import { wholeNumberOption } from '../utils/whole-number-option.js';
import type { OperatorList, OperatorListEntry } from './operator-list.js';

/** Standard OpenID CAEP 1.0 revocation event URIs recognized by default. */
export const CAEP_EVENT_TYPES = {
  TOKEN_REVOKED: 'https://schemas.openid.net/secevent/caep/event-type/token-revoked',
  SESSION_REVOKED: 'https://schemas.openid.net/secevent/caep/event-type/session-revoked',
  CREDENTIAL_CHANGE: 'https://schemas.openid.net/secevent/caep/event-type/credential-change',
} as const;

const DEFAULT_ALLOWED_ALGORITHMS: readonly string[] = ['EdDSA', 'ES256', 'ES384', 'RS256', 'PS256'];
const DEFAULT_CLOCK_TOLERANCE_SECONDS = 30;
const DEFAULT_MAX_TOKEN_AGE_SECONDS = 86_400; // 24 hours
const DEFAULT_REVOCATION_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days
const DEFAULT_MAX_REVOCATIONS = 10_000;
const DEFAULT_MAX_SEEN_JTIS = 50_000;
const DEFAULT_JTI_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const MAX_SET_LENGTH_BYTES = 65_536;

/** Static key, key resolver, or custom signature verifier accepted by {@link CaepRevocationReceiver}. */
export type CaepSignatureKey = CryptoKey | KeyObject | Uint8Array | CompactVerifyGetKey;

/** Custom signature verification hook (returns `true` iff signature is valid). */
export type CaepSignatureVerifier = (
  token: string,
  header: Readonly<Record<string, unknown>>,
) => Promise<boolean>;

/** A recorded revocation entry indexed by grant ID or agent DID. */
export interface CaepRevocationRecord {
  readonly eventType: string;
  readonly issuer: string;
  readonly jti: string;
  readonly eventTimestampMs: number;
  readonly receivedAtMs: number;
  readonly reason?: string;
}

/** Summary returned by {@link CaepRevocationReceiver.ingestSet}. */
export interface CaepIngestResult {
  readonly accepted: true;
  readonly duplicate: boolean;
  readonly issuer: string;
  readonly jti: string;
  readonly revokedGrantIds: readonly string[];
  readonly revokedAgentDids: readonly string[];
  readonly ignoredEvents: readonly string[];
}

/** Configuration for {@link CaepRevocationReceiver}. */
export interface CaepRevocationReceiverOptions {
  /** Allowlisted SET `iss` values (at least one required). */
  readonly trustedIssuers: readonly string[];
  /** Expected SET `aud` value identifying this receiver / MCP server. */
  readonly expectedAudience: string;
  /** `jose` verification key or JWKS key resolver (`createRemoteJWKSet` / `createLocalJWKSet`). */
  readonly key?: CaepSignatureKey;
  /** Alternative custom signature verification callback. Exactly one of `key` or `verifySignature` must be set. */
  readonly verifySignature?: CaepSignatureVerifier;
  /** Allowed JWS `alg` header values (default asymmetric suite: EdDSA, ES256, ES384, RS256, PS256). */
  readonly allowedAlgorithms?: readonly string[];
  /** Additional custom CAEP/SSF event URIs treated as revocations beyond {@link CAEP_EVENT_TYPES}. */
  readonly extraRevocationEventTypes?: readonly string[];
  /** Clock skew allowance in seconds for `iat` and optional `exp` (default 30). */
  readonly clockToleranceSeconds?: number;
  /** Maximum accepted age of `iat` in seconds (default 86400 = 24h). */
  readonly maxTokenAgeSeconds?: number;
  /** How long each pushed revocation stays active in milliseconds (default 7 days). */
  readonly revocationTtlMs?: number;
  /** Maximum active revoked grant IDs and agent DIDs held per table (default 10000). */
  readonly maxEntries?: number;
  /** Maximum seen SET `jti` values retained for replay protection (default 50000). */
  readonly maxSeenJtis?: number;
  /** Replay-cache retention window for seen SET `jti` values in ms (default 24h). */
  readonly jtiTtlMs?: number;
  /**
   * Optional push-stream freshness SLA in milliseconds. When set, {@link isDenied} throws
   * `RefusalError('status_unavailable', ...)` whenever no valid SET or {@link recordHeartbeat}
   * has been observed within `maxSilenceMs`, failing closed inside {@link operatorListRefusal}.
   */
  readonly maxSilenceMs?: number;
  /** Clock function returning epoch milliseconds (default `Date.now`). */
  readonly now?: () => number;
}

interface ExtractedTargets {
  readonly grantIds: Set<string>;
  readonly agentDids: Set<string>;
}

function isSetMediaType(typ: unknown): boolean {
  if (typeof typ !== 'string') return false;
  const normalized = typ.trim().toLowerCase();
  return normalized === 'secevent+jwt' || normalized === 'application/secevent+jwt';
}

function audienceMatches(aud: unknown, expected: string): boolean {
  if (typeof aud === 'string') return aud === expected;
  if (Array.isArray(aud)) {
    return aud.some((entry) => typeof entry === 'string' && entry === expected);
  }
  return false;
}

function extractSubjectIdentifier(subject: unknown, out: ExtractedTargets): void {
  if (!isRecord(subject)) return;
  const format = typeof subject.format === 'string' ? subject.format : undefined;
  switch (format) {
    case 'did': {
      const did = typeof subject.url === 'string' ? subject.url : typeof subject.did === 'string' ? subject.did : undefined;
      if (did !== undefined && did.startsWith('did:')) out.agentDids.add(did);
      return;
    }
    case 'jwt_id': {
      if (typeof subject.jti === 'string' && subject.jti.length > 0) out.grantIds.add(subject.jti);
      return;
    }
    case 'uri': {
      if (typeof subject.uri === 'string' && subject.uri.length > 0) {
        if (subject.uri.startsWith('did:')) out.agentDids.add(subject.uri);
        else out.grantIds.add(subject.uri);
      }
      return;
    }
    case 'opaque': {
      if (typeof subject.id === 'string' && subject.id.length > 0) {
        if (subject.id.startsWith('did:')) out.agentDids.add(subject.id);
        else out.grantIds.add(subject.id);
      }
      return;
    }
    case 'complex': {
      for (const value of Object.values(subject)) {
        if (isRecord(value)) extractSubjectIdentifier(value, out);
      }
      return;
    }
    default: {
      // Fall back to explicit subject-like fields when format is omitted on nested CAEP objects.
      if (typeof subject.jti === 'string' && subject.jti.length > 0) out.grantIds.add(subject.jti);
      if (typeof subject.grant_id === 'string' && subject.grant_id.length > 0) out.grantIds.add(subject.grant_id);
      if (typeof subject.agent_did === 'string' && subject.agent_did.startsWith('did:')) out.agentDids.add(subject.agent_did);
    }
  }
}

function isRevokingCredentialChange(payload: Record<string, unknown>): boolean {
  const changeType = payload.change_type;
  return changeType === 'revoke' || changeType === 'delete';
}

function readEventReason(payload: Record<string, unknown>): string | undefined {
  if (typeof payload.reason_admin === 'string' && payload.reason_admin.trim().length > 0) {
    return sanitizeForMessage(payload.reason_admin, 256);
  }
  if (isRecord(payload.reason_admin)) {
    for (const val of Object.values(payload.reason_admin)) {
      if (typeof val === 'string' && val.trim().length > 0) return sanitizeForMessage(val, 256);
    }
  }
  if (typeof payload.reason_user === 'string' && payload.reason_user.trim().length > 0) {
    return sanitizeForMessage(payload.reason_user, 256);
  }
  return undefined;
}

/**
 * Receiver for RFC 8417 Security Event Tokens carrying OpenID CAEP revocation events.
 * Implements {@link OperatorList} so it can be passed directly as `operatorList`.
 */
export class CaepRevocationReceiver implements OperatorList {
  private readonly trustedIssuers: ReadonlySet<string>;
  private readonly expectedAudience: string;
  private readonly allowedAlgorithms: ReadonlySet<string>;
  private readonly key: CaepSignatureKey | undefined;
  private readonly verifySignature: CaepSignatureVerifier | undefined;
  private readonly extraRevocationEventTypes: ReadonlySet<string>;
  private readonly clockToleranceSeconds: number;
  private readonly maxTokenAgeSeconds: number;
  private readonly revocationTtlMs: number;
  private readonly jtiTtlMs: number;
  private readonly maxSilenceMs: number | undefined;
  private readonly now: () => number;

  private readonly deniedGrants: BoundedCache<CaepRevocationRecord>;
  private readonly deniedAgents: BoundedCache<CaepRevocationRecord>;
  private readonly seenJtis: BoundedCache<true>;
  private lastSignalAtMs: number;

  constructor(options: CaepRevocationReceiverOptions) {
    if (!Array.isArray(options.trustedIssuers) || options.trustedIssuers.length === 0) {
      throw new TypeError('[kya-os] CAEP receiver requires at least one trustedIssuer');
    }
    const issuers = new Set<string>();
    for (const iss of options.trustedIssuers) {
      if (typeof iss !== 'string' || iss.trim().length === 0) {
        throw new TypeError('[kya-os] CAEP trustedIssuers must contain non-empty strings');
      }
      issuers.add(iss);
    }
    if (typeof options.expectedAudience !== 'string' || options.expectedAudience.trim().length === 0) {
      throw new TypeError('[kya-os] CAEP receiver requires a non-empty expectedAudience');
    }
    if ((options.key === undefined) === (options.verifySignature === undefined)) {
      throw new TypeError('[kya-os] CAEP receiver requires exactly one of key or verifySignature');
    }

    const algs = options.allowedAlgorithms ?? DEFAULT_ALLOWED_ALGORITHMS;
    if (!Array.isArray(algs) || algs.length === 0) {
      throw new TypeError('[kya-os] CAEP allowedAlgorithms must be a non-empty list');
    }
    const allowedAlgSet = new Set<string>();
    for (const alg of algs) {
      if (typeof alg !== 'string' || alg.length === 0 || alg.toLowerCase() === 'none' || alg.startsWith('HS')) {
        throw new TypeError(`[kya-os] CAEP algorithm "${sanitizeForMessage(alg, 32)}" is not permitted`);
      }
      allowedAlgSet.add(alg);
    }

    functionOption('verifySignature', options.verifySignature, { optional: true });
    functionOption('now', options.now, { optional: true });

    this.trustedIssuers = issuers;
    this.expectedAudience = options.expectedAudience;
    this.allowedAlgorithms = allowedAlgSet;
    this.key = options.key;
    this.verifySignature = options.verifySignature;
    this.extraRevocationEventTypes = new Set(options.extraRevocationEventTypes ?? []);
    this.clockToleranceSeconds = clockToleranceOption(
      options.clockToleranceSeconds,
      DEFAULT_CLOCK_TOLERANCE_SECONDS,
      'clockToleranceSeconds',
    );
    this.maxTokenAgeSeconds = wholeNumberOption(options.maxTokenAgeSeconds, 'maxTokenAgeSeconds') ?? DEFAULT_MAX_TOKEN_AGE_SECONDS;
    this.revocationTtlMs = wholeNumberOption(options.revocationTtlMs, 'revocationTtlMs') ?? DEFAULT_REVOCATION_TTL_MS;
    const maxEntries = wholeNumberOption(options.maxEntries, 'maxEntries') ?? DEFAULT_MAX_REVOCATIONS;
    const maxSeenJtis = wholeNumberOption(options.maxSeenJtis, 'maxSeenJtis') ?? DEFAULT_MAX_SEEN_JTIS;
    this.jtiTtlMs = wholeNumberOption(options.jtiTtlMs, 'jtiTtlMs') ?? DEFAULT_JTI_TTL_MS;
    this.maxSilenceMs = wholeNumberOption(options.maxSilenceMs, 'maxSilenceMs');
    this.now = options.now ?? (() => Date.now());

    this.deniedGrants = new BoundedCache<CaepRevocationRecord>({
      maxEntries,
      whenFull: 'refuse',
      now: this.now,
    });
    this.deniedAgents = new BoundedCache<CaepRevocationRecord>({
      maxEntries,
      whenFull: 'refuse',
      now: this.now,
    });
    this.seenJtis = new BoundedCache<true>({
      maxEntries: maxSeenJtis,
      whenFull: 'drop-oldest',
      now: this.now,
    });

    const initialNow = readClock(this.now);
    this.lastSignalAtMs = initialNow ?? Number.NEGATIVE_INFINITY;
  }

  /**
   * Record a verified transmitter health check / SSF stream verification event, resetting the
   * {@link CaepRevocationReceiverOptions.maxSilenceMs} freshness timer.
   */
  recordHeartbeat(): void {
    const nowMs = readClock(this.now);
    if (nowMs === undefined) {
      throw new RefusalError('status_unavailable', 'CAEP receiver clock is unavailable');
    }
    this.lastSignalAtMs = nowMs;
  }

  /**
   * Verify and ingest a compact RFC 8417 Security Event Token (SET).
   *
   * Rejects invalid syntax, disallowed `typ`/`alg`, bad signatures, untrusted `iss`, mismatched
   * `aud`, stale/future `iat`, expired `exp`, or revocation-table saturation by throwing a
   * {@link RefusalError}. Duplicate `jti` values are idempotently accepted (`duplicate: true`).
   */
  async ingestSet(token: string): Promise<CaepIngestResult> {
    if (typeof token !== 'string' || token.length === 0 || token.length > MAX_SET_LENGTH_BYTES) {
      throw new RefusalError('delegation_malformed', 'CAEP SET must be a bounded non-empty compact JWS');
    }

    let header: Record<string, unknown>;
    let claims: Record<string, unknown>;
    try {
      ({ header, claims } = readCompactToken(token));
    } catch {
      throw new RefusalError('delegation_malformed', 'CAEP SET is not a valid strict compact JWS');
    }

    if (!isSetMediaType(header.typ)) {
      throw new RefusalError('delegation_malformed', 'CAEP SET header typ must be secevent+jwt');
    }
    if (typeof header.alg !== 'string' || !this.allowedAlgorithms.has(header.alg)) {
      throw new RefusalError('invalid_proof', 'CAEP SET header alg is not allowed');
    }

    const sigValid = await this.checkSignature(token, header);
    if (!sigValid) {
      throw new RefusalError('invalid_proof', 'CAEP SET signature verification failed');
    }

    const nowMs = readClock(this.now);
    if (nowMs === undefined) {
      throw new RefusalError('status_unavailable', 'CAEP receiver clock is unavailable');
    }
    const nowSec = nowMs / 1000;

    if (typeof claims.iss !== 'string' || !this.trustedIssuers.has(claims.iss)) {
      throw new RefusalError('untrusted_issuer', 'CAEP SET issuer is not trusted');
    }
    if (!audienceMatches(claims.aud, this.expectedAudience)) {
      throw new RefusalError('delegation_invalid', 'CAEP SET audience does not match this receiver');
    }
    if (typeof claims.jti !== 'string' || claims.jti.trim().length === 0) {
      throw new RefusalError('delegation_malformed', 'CAEP SET missing jti');
    }
    if (typeof claims.iat !== 'number' || !Number.isFinite(claims.iat)) {
      throw new RefusalError('delegation_malformed', 'CAEP SET missing finite iat');
    }
    if (claims.iat > nowSec + this.clockToleranceSeconds) {
      throw new RefusalError('delegation_not_yet_valid', 'CAEP SET iat is in the future');
    }
    if (nowSec - claims.iat > this.maxTokenAgeSeconds + this.clockToleranceSeconds) {
      throw new RefusalError('delegation_expired', 'CAEP SET iat exceeds maximum accepted age');
    }
    if (claims.exp !== undefined) {
      if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
        throw new RefusalError('delegation_malformed', 'CAEP SET exp must be a finite NumericDate');
      }
      if (nowSec >= claims.exp + this.clockToleranceSeconds) {
        throw new RefusalError('delegation_expired', 'CAEP SET has expired');
      }
    }

    if (!isRecord(claims.events) || Object.keys(claims.events).length === 0) {
      throw new RefusalError('delegation_malformed', 'CAEP SET missing non-empty events object');
    }

    this.lastSignalAtMs = nowMs;

    const replayKey = `${claims.iss}\0${claims.jti}`;
    if (this.seenJtis.get(replayKey) === true) {
      return {
        accepted: true,
        duplicate: true,
        issuer: claims.iss,
        jti: claims.jti,
        revokedGrantIds: [],
        revokedAgentDids: [],
        ignoredEvents: [],
      };
    }

    const revokedGrantIds: string[] = [];
    const revokedAgentDids: string[] = [];
    const ignoredEvents: string[] = [];
    const expiresAtMs = nowMs + this.revocationTtlMs;

    for (const [eventType, eventPayload] of Object.entries(claims.events)) {
      if (!isRecord(eventPayload)) {
        throw new RefusalError('delegation_malformed', `CAEP SET event "${sanitizeForMessage(eventType, 96)}" must be an object`);
      }

      const isRevocationEvent =
        eventType === CAEP_EVENT_TYPES.TOKEN_REVOKED ||
        eventType === CAEP_EVENT_TYPES.SESSION_REVOKED ||
        (eventType === CAEP_EVENT_TYPES.CREDENTIAL_CHANGE && isRevokingCredentialChange(eventPayload)) ||
        this.extraRevocationEventTypes.has(eventType);

      if (!isRevocationEvent) {
        ignoredEvents.push(eventType);
        continue;
      }

      const targets: ExtractedTargets = { grantIds: new Set(), agentDids: new Set() };
      extractSubjectIdentifier(eventPayload.subject, targets);
      extractSubjectIdentifier(claims.sub_id, targets);
      if (typeof claims.sub === 'string' && claims.sub.length > 0) {
        if (claims.sub.startsWith('did:')) targets.agentDids.add(claims.sub);
        else targets.grantIds.add(claims.sub);
      }

      const eventTimestampMs =
        typeof eventPayload.event_timestamp === 'number' && Number.isFinite(eventPayload.event_timestamp)
          ? eventPayload.event_timestamp * 1000
          : claims.iat * 1000;
      const reason = readEventReason(eventPayload);
      const record: CaepRevocationRecord =
        reason !== undefined
          ? { eventType, issuer: claims.iss, jti: claims.jti, eventTimestampMs, receivedAtMs: nowMs, reason }
          : { eventType, issuer: claims.iss, jti: claims.jti, eventTimestampMs, receivedAtMs: nowMs };

      for (const grantId of targets.grantIds) {
        if (!this.deniedGrants.set(grantId, record, expiresAtMs)) {
          throw new RefusalError('status_unavailable', 'CAEP revocation store capacity reached for grant denials');
        }
        revokedGrantIds.push(grantId);
      }
      for (const agentDid of targets.agentDids) {
        if (!this.deniedAgents.set(agentDid, record, expiresAtMs)) {
          throw new RefusalError('status_unavailable', 'CAEP revocation store capacity reached for agent denials');
        }
        revokedAgentDids.push(agentDid);
      }
    }

    this.seenJtis.set(replayKey, true, nowMs + this.jtiTtlMs);

    return {
      accepted: true,
      duplicate: false,
      issuer: claims.iss,
      jti: claims.jti,
      revokedGrantIds,
      revokedAgentDids,
      ignoredEvents,
    };
  }

  /**
   * {@link OperatorList} check: returns `true` when either `entry.grantId` or `entry.agentDid`
   * has an active pushed CAEP revocation; throws `RefusalError('status_unavailable', ...)` if
   * `maxSilenceMs` is configured and the push stream has gone stale.
   */
  async isDenied(entry: OperatorListEntry): Promise<boolean> {
    if (this.maxSilenceMs !== undefined) {
      const nowMs = readClock(this.now);
      if (nowMs === undefined || nowMs - this.lastSignalAtMs > this.maxSilenceMs) {
        throw new RefusalError('status_unavailable', 'CAEP push-revocation stream is stale');
      }
    }
    return this.deniedGrants.get(entry.grantId) !== undefined || this.deniedAgents.get(entry.agentDid) !== undefined;
  }

  /** Look up the active revocation record for a grant ID or agent DID, if any. */
  getRevocationRecord(entry: OperatorListEntry): CaepRevocationRecord | undefined {
    return this.deniedGrants.get(entry.grantId) ?? this.deniedAgents.get(entry.agentDid);
  }

  private async checkSignature(token: string, header: Record<string, unknown>): Promise<boolean> {
    if (this.verifySignature !== undefined) {
      try {
        return (await this.verifySignature(token, header)) === true;
      } catch {
        return false;
      }
    }
    try {
      const algorithms = [...this.allowedAlgorithms];
      if (typeof this.key === 'function') {
        await compactVerify(token, this.key as CompactVerifyGetKey, { algorithms });
      } else {
        await compactVerify(token, this.key as CryptoKey | KeyObject | Uint8Array, { algorithms });
      }
      return true;
    } catch {
      return false;
    }
  }
}

/** Convenience helper returning a configured {@link CaepRevocationReceiver} (`OperatorList`). */
export function createCaepRevocationReceiver(options: CaepRevocationReceiverOptions): CaepRevocationReceiver {
  return new CaepRevocationReceiver(options);
}

export type { JWSHeaderParameters };
