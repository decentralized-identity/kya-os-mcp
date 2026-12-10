/**
 * OpenID AuthZEN Authorization API 1.0 PDP adapter for the KYA-OS PolicyEngine seam.
 *
 * Translates a KYA-OS {@link PolicyRequest} into an AuthZEN 1.0 Access Evaluation Request
 * (`{ subject, resource, action, context }`), posts it to the configured Policy Decision Point
 * (PDP), and interprets the Access Evaluation Response (`{ decision: boolean, context? }`)
 * fail-closed.
 *
 * Security posture (fail-closed):
 *  - Only a literal JSON boolean `decision: true` from an HTTP 2xx response yields `'allow'`.
 *  - Non-2xx statuses, timeouts, transport errors, oversized bodies, duplicate JSON keys,
 *    `__proto__` members, or malformed payloads all yield `{ decision: 'deny', reason }`.
 *  - Unless `requireScopeMatch: false` is explicitly set, requests where `scopeMatched` is
 *    `false` are denied locally before contacting the PDP, matching {@link DefaultPolicyEngine}.
 *  - Endpoints MUST be `https:` without embedded credentials unless `allowInsecureHttp: true`
 *    is set for local sidecar PDPs (e.g. OPA / Cedar / Topaz on loopback).
 */

import { booleanOption } from '../utils/boolean-option.js';
import { functionOption } from '../utils/function-option.js';
import { holdsProtoMember, isRecord } from '../utils/guards.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { parseStrictJson } from '../utils/strict-json.js';
import { includesCredentials } from '../utils/url.js';
import { wholeNumberOption } from '../utils/whole-number-option.js';
import type { PolicyEngine } from './engine.js';
import type { PolicyDecision, PolicyRequest } from './types.js';

const DEFAULT_TIMEOUT_MS = 5_000;
const DEFAULT_MAX_RESPONSE_BYTES = 65_536;
const DEFAULT_SUBJECT_TYPE = 'agent';
const DEFAULT_RESOURCE_TYPE = 'mcp_namespace';
const UTF8_ENCODER = new TextEncoder();

/** AuthZEN 1.0 Access Evaluation Request payload (Section 5.1). */
export interface AuthZenEvaluationRequest {
  readonly subject: {
    readonly type: string;
    readonly id: string;
    readonly properties?: Readonly<Record<string, unknown>>;
  };
  readonly resource: {
    readonly type: string;
    readonly id: string;
    readonly properties?: Readonly<Record<string, unknown>>;
  };
  readonly action: {
    readonly name: string;
    readonly properties?: Readonly<Record<string, unknown>>;
  };
  readonly context?: Readonly<Record<string, unknown>>;
}

/** Minimal HTTP response interface accepted by {@link AuthZenFetch}. */
export interface AuthZenHttpResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly text: () => Promise<string>;
}

/** Pluggable fetch function compatible with global `fetch` and custom HTTP clients. */
export type AuthZenFetch = (
  url: string,
  init: {
    readonly method: 'POST';
    readonly headers: Readonly<Record<string, string>>;
    readonly body: string;
    readonly signal: AbortSignal;
  },
) => Promise<AuthZenHttpResponse>;

/** Configuration for {@link AuthZenPolicyEngine}. */
export interface AuthZenPolicyConfig {
  /** Full AuthZEN 1.0 access evaluation endpoint URL (e.g. `https://pdp.example/access/v1/evaluation`). */
  readonly endpoint: string;
  /** Optional custom fetch implementation (defaults to `globalThis.fetch`). */
  readonly fetch?: AuthZenFetch;
  /** Optional extra HTTP headers (e.g. `Authorization`). Must not contain CR/LF characters. */
  readonly headers?: Readonly<Record<string, string>>;
  /** Request timeout in milliseconds (default 5000). */
  readonly timeoutMs?: number;
  /** Maximum accepted PDP response body size in UTF-8 bytes (default 65536). */
  readonly maxResponseBytes?: number;
  /** Allow plain `http:` endpoints for local sidecar PDPs (default `false`). */
  readonly allowInsecureHttp?: boolean;
  /** Deny locally without calling the PDP when `req.context.scopeMatched` is `false` (default `true`). */
  readonly requireScopeMatch?: boolean;
  /** AuthZEN `subject.type` value (default `'agent'`). */
  readonly subjectType?: string;
  /** AuthZEN `resource.type` value (default `'mcp_namespace'`). */
  readonly resourceType?: string;
  /** Optional hook to customize the AuthZEN request payload before serialization. */
  readonly mapRequest?: (req: PolicyRequest, base: AuthZenEvaluationRequest) => AuthZenEvaluationRequest;
}

/**
 * Project a KYA-OS {@link PolicyRequest} into a standard OpenID AuthZEN 1.0 Access Evaluation
 * Request object.
 */
export function buildAuthZenEvaluationRequest(
  req: PolicyRequest,
  options?: { readonly subjectType?: string; readonly resourceType?: string },
): AuthZenEvaluationRequest {
  const subjectType = options?.subjectType ?? DEFAULT_SUBJECT_TYPE;
  const resourceType = options?.resourceType ?? DEFAULT_RESOURCE_TYPE;

  const subjectProperties: Record<string, unknown> = {};
  if (req.principal.responsibleParty !== undefined) {
    subjectProperties.responsibleParty = req.principal.responsibleParty;
  }

  const context: Record<string, unknown> = {
    delegatedScopes: [...req.context.delegatedScopes],
    scopeMatched: req.context.scopeMatched,
    humanApprovals: [...req.context.humanApprovals],
    reversibility: req.context.reversibility,
    blastRadius: req.context.blastRadius,
    severity: req.context.severity,
  };
  if (req.context.budgetRemaining !== undefined) {
    context.budgetRemaining = req.context.budgetRemaining;
  }

  return {
    subject:
      Object.keys(subjectProperties).length > 0
        ? { type: subjectType, id: req.principal.agentDid, properties: subjectProperties }
        : { type: subjectType, id: req.principal.agentDid },
    resource: {
      type: resourceType,
      id: req.resource.namespace,
    },
    action: {
      name: req.action.toolName,
    },
    context,
  };
}

function validateEndpoint(endpoint: string, allowInsecureHttp: boolean): string {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new TypeError('[kya-os] AuthZEN endpoint must be a valid URL');
  }
  const allowedProtocol = parsed.protocol === 'https:' || (allowInsecureHttp && parsed.protocol === 'http:');
  if (!allowedProtocol) {
    throw new TypeError(`[kya-os] AuthZEN endpoint must use https (got "${parsed.protocol}")`);
  }
  if (includesCredentials(parsed)) {
    throw new TypeError('[kya-os] AuthZEN endpoint must not include URL credentials');
  }
  return parsed.href;
}

function validateHeaders(headers: Readonly<Record<string, string>> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (headers === undefined) return out;
  for (const [key, value] of Object.entries(headers)) {
    if (key.length === 0 || /[\r\n:]/.test(key) || /[\r\n]/.test(value)) {
      throw new TypeError(`[kya-os] AuthZEN header "${sanitizeForMessage(key, 64)}" contains invalid characters`);
    }
    const lower = key.toLowerCase();
    if (lower === 'content-type' || lower === 'accept') continue;
    out[key] = value;
  }
  return out;
}

function parseStepUp(context: Record<string, unknown>): PolicyDecision | undefined {
  const stepUp = context.step_up;
  if (!isRecord(stepUp)) return undefined;
  const quorum = stepUp.quorum;
  if (!isRecord(quorum)) return undefined;
  const n = quorum.n;
  const approvers = quorum.approvers;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1) return undefined;
  if (!Array.isArray(approvers) || !approvers.every((item): item is string => typeof item === 'string' && item.length > 0)) {
    return undefined;
  }
  const rawReason = typeof stepUp.reason === 'string' && stepUp.reason.trim().length > 0
    ? stepUp.reason
    : typeof context.reason === 'string' && context.reason.trim().length > 0
      ? context.reason
      : 'authzen_pdp_step_up_required';
  return {
    decision: 'step_up',
    quorum: { n, approvers: [...approvers] },
    reason: sanitizeForMessage(rawReason, 256),
  };
}

function interpretAuthZenBody(bodyText: string): PolicyDecision {
  let parsed: unknown;
  try {
    parsed = parseStrictJson(bodyText);
  } catch {
    return { decision: 'deny', reason: 'authzen_pdp_invalid_response' };
  }
  if (!isRecord(parsed) || holdsProtoMember(parsed) || typeof parsed.decision !== 'boolean') {
    return { decision: 'deny', reason: 'authzen_pdp_invalid_response' };
  }
  if (parsed.decision === true) {
    return { decision: 'allow' };
  }
  const context = isRecord(parsed.context) ? parsed.context : undefined;
  if (context !== undefined) {
    const stepUp = parseStepUp(context);
    if (stepUp !== undefined) return stepUp;
    if (typeof context.reason === 'string' && context.reason.trim().length > 0) {
      return { decision: 'deny', reason: sanitizeForMessage(context.reason, 256) };
    }
    if (typeof context.id === 'string' && context.id.trim().length > 0) {
      return { decision: 'deny', reason: sanitizeForMessage(context.id, 256) };
    }
  }
  return { decision: 'deny', reason: 'authzen_pdp_denied' };
}

/**
 * PolicyEngine implementation backed by an OpenID AuthZEN 1.0 Access Evaluation PDP.
 */
export class AuthZenPolicyEngine implements PolicyEngine {
  private readonly endpoint: string;
  private readonly fetchImpl: AuthZenFetch;
  private readonly extraHeaders: Readonly<Record<string, string>>;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly requireScopeMatch: boolean;
  private readonly subjectType: string;
  private readonly resourceType: string;
  private readonly mapRequest: ((req: PolicyRequest, base: AuthZenEvaluationRequest) => AuthZenEvaluationRequest) | undefined;

  constructor(config: AuthZenPolicyConfig) {
    const allowInsecureHttp = booleanOption('allowInsecureHttp', config.allowInsecureHttp, false);
    this.endpoint = validateEndpoint(config.endpoint, allowInsecureHttp);
    this.timeoutMs = wholeNumberOption(config.timeoutMs, 'timeoutMs') ?? DEFAULT_TIMEOUT_MS;
    this.maxResponseBytes = wholeNumberOption(config.maxResponseBytes, 'maxResponseBytes') ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.extraHeaders = validateHeaders(config.headers);
    this.requireScopeMatch = booleanOption('requireScopeMatch', config.requireScopeMatch, true);
    this.subjectType = config.subjectType ?? DEFAULT_SUBJECT_TYPE;
    this.resourceType = config.resourceType ?? DEFAULT_RESOURCE_TYPE;
    functionOption('mapRequest', config.mapRequest, { optional: true });
    this.mapRequest = config.mapRequest;
    functionOption('fetch', config.fetch, { optional: true });
    if (config.fetch !== undefined) {
      this.fetchImpl = config.fetch;
    } else if (typeof globalThis.fetch === 'function') {
      this.fetchImpl = (url, init) => globalThis.fetch(url, init);
    } else {
      throw new TypeError('[kya-os] AuthZEN adapter requires a fetch implementation');
    }
  }

  async evaluate(req: PolicyRequest): Promise<PolicyDecision> {
    if (this.requireScopeMatch && !req.context.scopeMatched) {
      return { decision: 'deny', reason: 'scope_not_matched' };
    }

    const basePayload = buildAuthZenEvaluationRequest(req, {
      subjectType: this.subjectType,
      resourceType: this.resourceType,
    });
    const payload = this.mapRequest !== undefined ? this.mapRequest(req, basePayload) : basePayload;

    const controller = new AbortController();
    const timer = setTimeout(() => {
      controller.abort();
    }, this.timeoutMs);

    try {
      const response = await this.fetchImpl(this.endpoint, {
        method: 'POST',
        headers: {
          ...this.extraHeaders,
          'content-type': 'application/json',
          accept: 'application/json',
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });

      if (!response.ok) {
        return { decision: 'deny', reason: `authzen_pdp_http_error:${response.status}` };
      }

      const bodyText = await response.text();
      if (UTF8_ENCODER.encode(bodyText).byteLength > this.maxResponseBytes) {
        return { decision: 'deny', reason: 'authzen_pdp_response_too_large' };
      }

      return interpretAuthZenBody(bodyText);
    } catch {
      return { decision: 'deny', reason: 'authzen_pdp_unavailable' };
    } finally {
      clearTimeout(timer);
    }
  }
}

/** Factory helper for {@link AuthZenPolicyEngine}. */
export function createAuthZenPolicyEngine(config: AuthZenPolicyConfig): AuthZenPolicyEngine {
  return new AuthZenPolicyEngine(config);
}
