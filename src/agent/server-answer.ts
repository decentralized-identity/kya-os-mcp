/**
 * What a server answers an agent that calls it: whether it needs a grant, and whether it refuses the
 * grant the call carried. An answer is the result the host's `send` gave, or what it threw, since a
 * server may refuse the call itself, as a gateway does with HTTP 401 and a JSON-RPC error.
 */

import type { KyaOsErrorCode } from '../errors.js';
import { given, isRecord, isStringList } from '../utils/guards.js';

/** What came of one request. */
export type Answer<Result> = { readonly result: Result } | { readonly thrown: unknown };

/** What a `needs_authorization` answer says. All of it but the signed request is unsigned. */
export interface NeedsGrant {
  readonly audience?: string;
  readonly wallets: readonly string[];
  /** The scopes this call needs, which may be fewer than the signed request asks. */
  readonly scopes: readonly string[];
  readonly signedRequest?: unknown;
  /** The server's own page for that request, where it has one. */
  readonly approvalUrl?: unknown;
}

/** A server's refusal of the grant a call carried, in the server's words. */
export interface GrantRefusal {
  readonly error: string;
  readonly reason?: string;
  /** The server says that it could not check the grant, and not that the grant is no good. */
  readonly unchecked?: true;
}

// Check the agent's subset at compile time without bundling the full error catalog.
const NEEDS_AUTHORIZATION = 'needs_authorization' satisfies KyaOsErrorCode;
export const INSUFFICIENT_SCOPE = 'insufficient_scope' satisfies KyaOsErrorCode;

/** The refusals the delegation gate gives of a grant or of the proof beside it. Any other error is the tool's own. */
const GRANT_REFUSALS: ReadonlySet<unknown> = new Set<KyaOsErrorCode>([
  'delegation_invalid',
  'delegation_expired',
  'delegation_not_yet_valid',
  'delegation_revoked',
  'holder_binding_failed',
  INSUFFICIENT_SCOPE,
]);

/** The JSON object that is the one text of a tool's result, and all of it. */
function soleJson(result: unknown): Record<string, unknown> | undefined {
  const content = given(result, 'content');
  const text = Array.isArray(content) && content.length === 1 ? given(content[0], 'text') : undefined;
  if (typeof text !== 'string') return undefined;
  try {
    const value: unknown = JSON.parse(text);
    return isRecord(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** The `needs_authorization` object of an answer: in a JSON-RPC error known by its place, and in a result by its `error`. */
function needsObjectIn(answer: Answer<unknown>): unknown {
  if ('thrown' in answer) return given(given(answer.thrown, 'data'), 'needs_authorization');
  const places = [given(answer.result, 'structuredContent'), soleJson(answer.result)];
  return places.find((place) => given(place, 'error') === NEEDS_AUTHORIZATION);
}

/**
 * What the server says it needs, or `undefined` where the answer is not `needs_authorization`: the
 * one text of a result, its `structuredContent`, or `data.needs_authorization` of a JSON-RPC error.
 * A tool's own answer can read like one, so nothing in it is taken but by the checks of `./server-word.ts`.
 */
export function needsGrantIn(answer: Answer<unknown>): NeedsGrant | undefined {
  const said = needsObjectIn(answer);
  if (!isRecord(said)) return undefined;
  const { audience, wallets, scopes, signedRequest, approvalUrl } = said;
  return {
    ...(typeof audience === 'string' ? { audience } : {}),
    wallets: isStringList(wallets) ? wallets : [],
    scopes: isStringList(scopes) ? scopes : [],
    ...(signedRequest === undefined ? {} : { signedRequest }),
    ...(approvalUrl === undefined ? {} : { approvalUrl }),
  };
}

/** The server's refusal of the grant the call carried, or `undefined` where the answer is the call's. */
export function grantRefusalIn(answer: Answer<unknown>): GrantRefusal | undefined {
  if (needsGrantIn(answer) !== undefined) {
    return { error: NEEDS_AUTHORIZATION, ...why('thrown' in answer ? given(answer.thrown, 'data') : undefined) };
  }
  if ('thrown' in answer || given(answer.result, 'isError') !== true) return undefined;
  const said = soleJson(answer.result);
  if (said === undefined || !GRANT_REFUSALS.has(said.error)) return undefined;
  return { error: said.error as string, ...why(said) };
}

/** What `said`, a refusal, gives beside its error: its reason, and whether the server could not check the grant. */
function why(said: unknown): Omit<GrantRefusal, 'error'> {
  const reason = given(said, 'reason');
  return { ...(typeof reason === 'string' ? { reason } : {}), ...(given(said, 'unchecked') === true ? { unchecked: true } : {}) };
}
