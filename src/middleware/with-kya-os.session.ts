/**
 * KYA-OS Middleware — session establishment + proof attachment.
 *
 * Owns the single-process `activeSessionId` fallback (all its readers/writers
 * live here, so the borrowing semantics are preserved exactly) and the two proof
 * paths: `wrapWithProof` (success responses) and `attachOutcomeProof` (denied /
 * step-up / needs-authorization outcomes). Extracted from `./with-kya-os.ts`.
 *
 * Neither path signs in the handler. The MCP SDK changes a result after the
 * handler returns: SDK 2 adds `resultType` on the 2026-07-28 revision, which
 * the envelope profile covers; both SDKs fill in a missing `content`, and SDK
 * 2 appends a text item to `content` when `structuredContent` is not an
 * object, which the body profile covers. Both paths therefore leave the proof
 * to the outer layer, the withKyaOs transport, which makes it over the result
 * it sends, under either profile.
 */

import {
  KYA_OS_PROOF_META_KEY,
  LEGACY_NAMESPACED_PROOF_META_KEY,
  LEGACY_PROOF_META_KEY,
  PRECOMPUTED_REQUEST_HASH,
  RESPONSE_PROOF_PROFILE_ENVELOPE,
  type InternalProofOptions,
  type ToolRequest,
  type ToolResponse,
} from "../proof/generator.js";
import {
  validateHandshakeFormat,
  type HandshakeResult,
} from "../session/manager.js";
import { base64urlEncodeFromBytes } from "../utils/base64.js";
import { isRecord } from "../utils/guards.js";
import { logger } from "../logging/index.js";
import { KYA_OS_ERROR_CODES } from "../errors.js";
import type { DetachedProof, SessionContext } from "../types/protocol.js";
import type {
  KyaOsCallContext,
  KyaOsToolHandler,
  KyaOsToolResult,
} from "./with-kya-os.types.js";
import type { MiddlewareDeps, AttachOutcomeProof, RequireProofLayer } from "./with-kya-os.deps.js";
import { allowedCallClaims, outcomeClaims, type CallBindingClaims } from "./with-kya-os.call-binding.js";
import { sanitizeForMessage, withoutControlArgs } from "./with-kya-os.helpers.js";
import { KYA_OS_PROTOCOL_VERSION, protocolVersionRefusal } from "../session/protocol-version.js";
import { sessionNamedIn } from "./request-meta.js";
import {
  createPendingProofs,
  type PendingAllowedProof,
  type PendingOutcomeProof,
  type PendingProof,
} from "./with-kya-os.pending-proofs.js";
import type { McpAuditContext } from "../audit/adapters/mcp.js";

/** The `_meta` member carrying this middleware's audit-lifecycle marker. */
const auditMetaKey = 'org.kya-os/audit';

/**
 * The private `_meta` member a middleware's wrappers stamp their results with
 * while an outer layer (the withKyaOs transport) reads them. It holds a random
 * per-middleware token, and the transport strips it before a message leaves,
 * so it never reaches the wire. It lives in `_meta` because the MCP SDK
 * re-creates the result object when it validates it, and `_meta` survives
 * that.
 */
export const LIFECYCLE_STAMP_META_KEY = 'org.kya-os/lifecycle-stamp';

/**
 * The private `_meta` member that names the proof a wrapper left for the
 * transport to make: a one-time id. What the proof
 * claims stays in the middleware, keyed by that id, so code that can write a
 * result cannot choose the claims. The transport redeems the id only on a
 * result that also carries the middleware's stamp, and strips it as it strips
 * the stamp. A string, so a copy of the result carries it too.
 */
export const PENDING_PROOF_META_KEY = 'org.kya-os/pending-proof';

/** The members only the middleware sets on a result for itself, never sent. */
const privateMetaKeys: readonly string[] = [LIFECYCLE_STAMP_META_KEY, PENDING_PROOF_META_KEY];

/** The `_meta` members a response proof is placed under. */
const proofMetaKeys: readonly string[] = [
  KYA_OS_PROOF_META_KEY,
  LEGACY_NAMESPACED_PROOF_META_KEY,
  LEGACY_PROOF_META_KEY,
];

/**
 * `_meta` members only the middleware itself may set: proofs, a proof error,
 * the audit marker and its private members. A tool result carrying them that
 * the middleware did not produce (content relayed from an upstream server, or
 * set by the handler) cannot be told apart from a forgery.
 */
const outcomeMetaKeys: readonly string[] = [
  ...proofMetaKeys,
  'proofError',
  auditMetaKey,
  ...privateMetaKeys,
];

type ToolResult = KyaOsToolResult;

/** `proofError` on a result whose proof was left to the transport and could not be made. */
const UNPROVEN_PROOF_ERROR = "Proof generation failed — response is unproven";

/**
 * A copy of `value` that later changes to the original cannot reach; the
 * value itself if it cannot be copied (audit context is plain data).
 */
function snapshotOf<T>(value: T): T {
  try {
    return structuredClone(value);
  } catch {
    return value;
  }
}

/** Options that sign over `requestHash` instead of a request the caller still holds. */
function signedOver(requestHash: string, options: InternalProofOptions): InternalProofOptions {
  return { ...options, [PRECOMPUTED_REQUEST_HASH]: requestHash };
}

/**
 * The claims a waiting proof names of its call beyond the request hash (SPEC §7.8): the request
 * proof the call carried and the delegation it presented, each where the delegation gate found one.
 */
function boundClaims(pending: CallBindingClaims): CallBindingClaims {
  return {
    ...(pending.requestProofDigest === undefined ? {} : { requestProofDigest: pending.requestProofDigest }),
    ...(pending.delegationRef === undefined ? {} : { delegationRef: pending.delegationRef }),
    ...(pending.delegationChainDigest === undefined ? {} : { delegationChainDigest: pending.delegationChainDigest }),
  };
}

/** The request a proof names when its hash was computed earlier: the hash is what is signed. */
const hashedRequest = (toolName: string): ToolRequest => ({ method: toolName });

/**
 * Thrown by a wrapper, on entry, while no KYA-OS transport is open for this
 * middleware.
 */
const PROOF_NEEDS_TRANSPORT =
  '[kya-os] A response proof is made where the KYA-OS transport sends the result, ' +
  'after the MCP SDK has finished it, and no KYA-OS transport is open. Connect the ' +
  'server with withKyaOs() (with proofAllTools left on; excludeTools leaves an ' +
  'unwrapped tool unproven), or wrap the transport you connect with ' +
  'createKyaOsTransport().';

/**
 * `result` without the `_meta` members in `keys`, dropping `_meta` if nothing
 * else is left, unless `keepEmptyMeta`: then an empty `_meta` stays where it
 * was among the result's members, for members about to be added to it.
 */
function withoutMetaKeys<T extends ToolResult>(result: T, keys: readonly string[], keepEmptyMeta = false): T {
  const metadata = result._meta as Record<string, unknown> | undefined;
  if (metadata === undefined || !keys.some((key) => Object.hasOwn(metadata, key))) {
    return result;
  }
  const kept = Object.fromEntries(
    Object.entries(metadata).filter(([key]) => !keys.includes(key)),
  );
  const copy: Record<string, unknown> = { ...result };
  if (keepEmptyMeta || Object.keys(kept).length > 0) copy._meta = kept;
  else delete copy._meta;
  return copy as T;
}

/**
 * Remove the `_meta` members only the middleware may set (proofs, proof error,
 * audit marker, lifecycle stamp) from a result it did not produce, keeping
 * every other member (traceparent and the like). Returns a copy when anything
 * is removed.
 */
export function withoutOutcomeMeta<T extends ToolResult>(result: T): T {
  return withoutMetaKeys(result, outcomeMetaKeys);
}

/** What {@link scrubPrivateMeta} found and made of a value. */
interface Scrubbed<T> {
  /** The value without private `_meta` members at any depth; the value itself when there were none. */
  value: T;
  /** Strings inside the value, outside a `_meta`'s private members, that contain the stamp sought. */
  leaked: string[];
  /** Pending-proof ids found in a `_meta` that carries the stamp sought, at any depth, the root's included. */
  ids: string[];
}

/**
 * The fast path of {@link scrubPrivateMeta}: when nothing below the root's
 * own `_meta` names a private member or holds the stamp, which one native
 * serialization shows, only the root's private members need removing. Returns
 * undefined when the full walk is needed, or the value cannot be serialized.
 */
function scrubShallow<T>(root: T, stamp: string | undefined, keepEmptyRootMeta: boolean): Scrubbed<T> | undefined {
  if (!isRecord(root)) return undefined;
  let rest: string | undefined;
  try {
    // The root's own private members are the only ones expected; they are
    // left out of the check, and removed below. No replacer, so the whole
    // check runs at native speed.
    const rootMeta = root._meta;
    const shallow = isRecord(rootMeta)
      ? {
          ...root,
          _meta: Object.fromEntries(Object.entries(rootMeta).filter(([name]) => !privateMetaKeys.includes(name))),
        }
      : root;
    rest = JSON.stringify(shallow);
  } catch {
    return undefined;
  }
  if (
    rest === undefined ||
    rest.includes(LIFECYCLE_STAMP_META_KEY) ||
    rest.includes(PENDING_PROOF_META_KEY) ||
    (stamp !== undefined && rest.includes(stamp))
  ) {
    return undefined;
  }
  const rootMeta = root._meta;
  const ids =
    stamp !== undefined && isRecord(rootMeta) && rootMeta[LIFECYCLE_STAMP_META_KEY] === stamp &&
    typeof rootMeta[PENDING_PROOF_META_KEY] === 'string'
      ? [rootMeta[PENDING_PROOF_META_KEY] as string]
      : [];
  return {
    value: withoutMetaKeys(root as unknown as ToolResult, privateMetaKeys, keepEmptyRootMeta) as unknown as T,
    leaked: [],
    ids,
  };
}

/**
 * Remove the middleware's private `_meta` members from `root` and everything
 * nested in it, at any depth, such as a wrapped result a handler placed in
 * its own result. The walk is iterative, so depth costs no stack. Shared
 * objects are rewritten once; a cyclic one is left as it is where the cycle
 * closes. Only what changes is copied. A `_meta` left empty is dropped,
 * except the root's when `keepEmptyRootMeta`, which keeps its place among
 * the result's members for the proof members about to go into it. With a
 * `stamp`, every string holding it, a wrapped result serialized into a text
 * item for example, is reported.
 */
function scrubPrivateMeta<T>(root: T, stamp: string | undefined, keepEmptyRootMeta: boolean): Scrubbed<T> {
  const fast = scrubShallow(root, stamp, keepEmptyRootMeta);
  if (fast !== undefined) return fast;
  const leaked: string[] = [];
  const ids: string[] = [];
  const checkString = (value: unknown): void => {
    if (stamp !== undefined && typeof value === 'string' && value.includes(stamp)) leaked.push(value);
  };
  checkString(root);
  if (root === null || typeof root !== 'object') return { value: root, leaked, ids };
  // The members to walk of a node: a `_meta`'s private members are skipped,
  // since they are removed, and the stamp there is the stamp itself.
  const membersOf = (node: object, key: string | undefined): Array<[string, unknown]> =>
    key === '_meta' && isRecord(node)
      ? Object.entries(node).filter(([name]) => !privateMetaKeys.includes(name))
      : Object.entries(node);
  const done = new Map<object, unknown>();
  const inProgress = new Set<object>();
  const stack: Array<{ node: object; key: string | undefined; expanded: boolean }> = [
    { node: root, key: undefined, expanded: false },
  ];
  while (stack.length > 0) {
    const top = stack[stack.length - 1]!;
    if (!top.expanded) {
      if (done.has(top.node) || inProgress.has(top.node)) {
        stack.pop();
        continue;
      }
      top.expanded = true;
      inProgress.add(top.node);
      if (
        stamp !== undefined && top.key === '_meta' && isRecord(top.node) &&
        top.node[LIFECYCLE_STAMP_META_KEY] === stamp && typeof top.node[PENDING_PROOF_META_KEY] === 'string'
      ) {
        ids.push(top.node[PENDING_PROOF_META_KEY] as string);
      }
      for (const [name, member] of membersOf(top.node, top.key)) {
        checkString(member);
        if (member !== null && typeof member === 'object' && !done.has(member) && !inProgress.has(member)) {
          stack.push({ node: member, key: name, expanded: false });
        }
      }
      continue;
    }
    stack.pop();
    inProgress.delete(top.node);
    const node = top.node;
    const scrubbedOf = (member: unknown): unknown =>
      member !== null && typeof member === 'object' ? done.get(member) ?? member : member;
    if (Array.isArray(node)) {
      let items: unknown[] | undefined;
      node.forEach((item, index) => {
        const scrubbed = scrubbedOf(item);
        if (scrubbed !== item) (items ??= [...node])[index] = scrubbed;
      });
      done.set(node, items ?? node);
      continue;
    }
    const record = node as Record<string, unknown>;
    let members: Record<string, unknown> | undefined;
    for (const [name, member] of Object.entries(record)) {
      let scrubbed = scrubbedOf(member);
      if (name === '_meta' && isRecord(scrubbed) && privateMetaKeys.some((key) => Object.hasOwn(scrubbed as object, key))) {
        scrubbed = Object.fromEntries(Object.entries(scrubbed).filter(([key]) => !privateMetaKeys.includes(key)));
        if (Object.keys(scrubbed as object).length === 0 && !(keepEmptyRootMeta && node === root)) {
          delete (members ??= { ...record })[name];
          continue;
        }
      }
      if (scrubbed !== member) (members ??= { ...record })[name] = scrubbed;
    }
    done.set(node, members ?? node);
  }
  // The root is the walk's first node and is always finished, as a copy or
  // as itself.
  return { value: done.get(root as object) as T, leaked, ids };
}

/**
 * Remove the middleware's private members, which must never leave the
 * process, from `result` and from everything nested in it, at any depth.
 */
export function withoutPrivateMeta<T extends ToolResult>(result: T): T {
  return scrubPrivateMeta(result, undefined, false).value;
}

/** Any value without the middleware's private `_meta` members, at any depth. */
export function withoutPrivateMembers(value: unknown): unknown {
  return scrubPrivateMeta(value, undefined, false).value;
}

/** What the outer layer (the withKyaOs transport) does with a middleware's results. */
export interface OuterProofLayer {
  /**
   * Count one more open transport, until the returned function is called.
   * The wrappers refuse to run while none is open.
   * Calling the returned function again does nothing.
   */
  open(): () => void;
  /** Whether the middleware's wrappers returned `result`: it carries their stamp. */
  owns(result: ToolResult): boolean;
  /**
   * `result` as it may leave the process: without the private members, and,
   * when a wrapper left its proof to the transport, carrying that proof, made
   * over `result` as it is now. Never throws: a proof that cannot be made is
   * reported on the result, as one that fails in a wrapper is. A pending
   * proof is redeemed once, and, when the result answers a `tools/call` the
   * transport tracked, only by a proof left for that tool (`answering`).
   */
  send(result: ToolResult, answering?: { toolName: string }): Promise<ToolResult>;
  /**
   * Any other part of an outgoing message (a notification's or request's
   * `params`, an error's `data`) as it may leave the process: without the
   * private members at any depth. A waiting proof whose id is found there
   * is closed, so nothing can redeem it. Never throws.
   */
  scrub(value: unknown): unknown;
}

/**
 * Each middleware's hook for an outer auto-proof layer, keyed by its
 * `wrapWithProof` so the transport can reach it from whatever
 * `KyaOsMiddleware` it is handed without widening the public interface; a
 * custom implementation simply has no entry.
 */
const outerProofLayerHooks = new WeakMap<object, () => OuterProofLayer>();

/**
 * Tell the middleware behind `wrapWithProof` that an outer layer (the withKyaOs
 * transport) reads its results. From then on its wrappers stamp what they
 * return with the middleware's token and leave their proofs to the layer.
 * Returns the layer's view of those results, or
 * undefined for a middleware this module did not create, whose results are
 * then never treated as its own.
 */
export function attachOuterProofLayer(wrapWithProof: object): OuterProofLayer | undefined {
  return outerProofLayerHooks.get(wrapWithProof)?.();
}

/**
 * The fallback session for a call that threaded none, or why there is none:
 * `ambiguous` when several sessions are live and the middleware refuses to
 * pick one, which might be another client's.
 */
export type FallbackSession =
  | { sessionId: string }
  | { sessionId: undefined; ambiguous: boolean };

/** `proofError` on an allow result the fallback could not attribute. */
const AMBIGUOUS_SESSION_PROOF_ERROR =
  "Proof session is ambiguous (several live sessions, none threaded) — response is unproven";

export interface SessionProof {
  /** Establish a session from a handshake and cache it as the fallback. */
  handleHandshake(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }>;
  /**
   * Resolve the single-process fallback session for a call that threaded none —
   * or auto-create one when `config.autoSession` is set. Returns no session
   * (skip the proof) when there is none, or, marked `ambiguous`, when
   * attribution would be ambiguous (multiple live sessions).
   */
  ensureSession(): Promise<FallbackSession>;
  /** Wrap a tool handler to attach a holder-of-key proof to success responses. */
  wrapWithProof<T extends Record<string, unknown> = Record<string, unknown>>(
    toolName: string,
    handler: KyaOsToolHandler<T>,
  ): KyaOsToolHandler;
  /** Attach a signed proof recording an authorization outcome to a response. */
  attachOutcomeProof: AttachOutcomeProof;
  /** Refuse a wrapped call whose proof could not be made where it is sent. */
  requireProofLayer: RequireProofLayer;
}

export function createSessionProof(deps: MiddlewareDeps): SessionProof {
  const {
    identity,
    config,
    cryptoProvider,
    sessionManager,
    proofGenerator,
    auditLog,
    audit,
    emitLegacyProofKey,
    responseProofProfile,
  } = deps;
  const bindsEnvelope = responseProofProfile === RESPONSE_PROOF_PROFILE_ENVELOPE;
  const auditedTerminalResponses = new WeakSet<object>();
  // This middleware's lifecycle token, minted once an outer layer reads its
  // results. Only wrappers holding it can stamp a result as their own.
  let lifecycleStamp: string | undefined;
  // KYA-OS transports open for this middleware. The wrappers refuse to run
  // while there are none.
  let openTransports = 0;
  // Proofs left for the transport, by one-time id, each closed as not sent
  // once its window passes. The claims never leave the middleware.
  const pendingProofs = createPendingProofs(config.pendingProofTtlMs, (pending) => closeTaken(pending));
  const { take: takePendingProof, closeUnsent: closeUnsentProof } = pendingProofs;

  const hasOwnStamp = (response: ToolResult): boolean =>
    lifecycleStamp !== undefined &&
    (response._meta as Record<string, unknown> | undefined)?.[LIFECYCLE_STAMP_META_KEY] === lifecycleStamp;

  /**
   * A copy of `response` with `members` set. Every member the middleware
   * attaches goes on a copy: a handler may return one object from every call
   * (a module-level constant, a cached result) or freeze it, and a member set
   * on that object would reach the next call. Each `_meta` passed here is a
   * new object, so the handler's `_meta` is never changed either. A copy of
   * an outcome this middleware audited counts as that outcome.
   */
  const withMembers = (
    response: ToolResult,
    members: { _meta: Record<string, unknown>; isError?: true },
  ): ToolResult => {
    const copy: ToolResult = { ...response, ...members };
    if (auditedTerminalResponses.has(response)) auditedTerminalResponses.add(copy);
    return copy;
  };

  const emitAudit = async (
    label: string,
    operation: () => Promise<void> | undefined,
    toolName?: string,
  ): Promise<boolean> => {
    try {
      await operation();
      return true;
    } catch (error) {
      logger.error(`[kya-os] ${label}`, {
        ...(toolName === undefined ? {} : { tool: toolName }),
        error: error instanceof Error ? error.message : String(error),
      });
      return false;
    }
  };

  /** A copy of `response` marked as an error whose audit delivery failed. */
  const markAuditDegraded = (
    response: ToolResult,
    reason: string,
    stripSuccessProof: boolean,
  ): ToolResult => {
    const metadata = {
      ...((response._meta as Record<string, unknown> | undefined) ?? {}),
    };
    if (stripSuccessProof) {
      delete metadata[KYA_OS_PROOF_META_KEY];
      delete metadata[LEGACY_PROOF_META_KEY];
    }
    metadata[auditMetaKey] = {
      ...(typeof metadata[auditMetaKey] === 'object' && metadata[auditMetaKey] !== null
        ? metadata[auditMetaKey] as Record<string, unknown>
        : {}),
      status: 'degraded',
      reason,
    };
    return withMembers(response, { _meta: metadata, isError: true });
  };

  const auditUnavailableResponse = (reason: string): ToolResult => ({
    content: [{
      type: 'text',
      text: JSON.stringify({
        success: false,
        error: { code: 'audit_delivery_failed', message: reason },
      }),
    }],
    isError: true,
    _meta: { [auditMetaKey]: { status: 'degraded', reason } },
  });

  // In-process trust boundary: handlers run inside the same process as this
  // middleware, so a handler can set the terminal marker on its own error
  // responses to take over terminal-outcome auditing. The marker is not a
  // defense against untrusted handler code; it only prevents double-auditing
  // by cooperating code paths.
  const hasTerminalAuditMarker = (response: ToolResult): boolean => {
    if (auditedTerminalResponses.has(response)) return true;
    const metadata = response._meta as Record<string, unknown> | undefined;
    const auditMetadata = metadata?.[auditMetaKey];
    return typeof auditMetadata === 'object' && auditMetadata !== null &&
      (auditMetadata as Record<string, unknown>).terminal === true;
  };

  /**
   * The handler's `_meta` members a proof or proof error is merged into: every
   * member except the proofs, proof error, audit marker and stamp, which only
   * the middleware sets. A handler relaying an upstream result could
   * otherwise ship them next to this middleware's proof.
   */
  const handlerMeta = (response: ToolResult): Record<string, unknown> =>
    (withoutOutcomeMeta(response)._meta as Record<string, unknown> | undefined) ?? {};

  /**
   * A copy of a result whose lifecycle a wrapper has run, stamped so the
   * outer layer neither re-proves nor re-audits it. A wrapper runs only while a KYA-OS
   * transport is open (see `requireProofLayer`), and a transport makes the
   * token when it attaches, so there always is one here.
   */
  const stampLifecycle = (response: ToolResult): ToolResult =>
    withMembers(response, {
      _meta: {
        ...((response._meta as Record<string, unknown> | undefined) ?? {}),
        [LIFECYCLE_STAMP_META_KEY]: lifecycleStamp,
      },
    });

  const auditContext = (
    context: KyaOsCallContext | undefined,
  ): McpAuditContext | undefined => context === undefined
    ? undefined
    : {
        ...(context.actor === undefined ? {} : { actor: context.actor }),
        ...(context.responsibleParty === undefined
          ? {}
          : { responsibleParty: context.responsibleParty }),
        ...(context.authorization === undefined
          ? {}
          : { authorization: context.authorization }),
        ...(context.correlationId === undefined
          ? {}
          : { correlationId: context.correlationId }),
        ...(context.causationId === undefined ? {} : { causationId: context.causationId }),
      };

  /**
   * Place a detached proof into a `_meta` object: always under the namespaced
   * key, and (when {@link emitLegacyProofKey}) mirrored under the legacy bare
   * key. The single place both emit paths build `_meta`, so they cannot drift.
   */
  const withProofMeta = (
    base: Record<string, unknown>,
    proof: DetachedProof,
  ): Record<string, unknown> => ({
    ...base,
    [KYA_OS_PROOF_META_KEY]: proof,
    ...(emitLegacyProofKey ? { [LEGACY_PROOF_META_KEY]: proof } : {}),
  });

  /**
   * A proof can only be made where the result is sent, so a wrapper with no
   * open KYA-OS transport to send it refuses before it does anything, rather
   * than send a result it cannot prove.
   */
  const requireProofLayer: RequireProofLayer = (): void => {
    if (openTransports === 0) {
      throw new Error(PROOF_NEEDS_TRANSPORT);
    }
  };

  /**
   * Close, in the audit trail, a proof that was never sent: the SDK dropped
   * its result (a cancelled call, or one the SDK replaced), or no transport
   * is left to send it. Both record the proof rejected with `PROOF_NOT_SENT`.
   * An allowed call, whose result the client never saw, then records the
   * call failed with `RESULT_NOT_SENT`, never completed. An outcome's terminal
   * events were recorded in the handler.
   */
  async function closeTaken(
    pending: PendingProof,
    verificationCode: 'PROOF_NOT_SENT' | 'PROOF_TOOL_MISMATCH' = 'PROOF_NOT_SENT',
  ): Promise<void> {
    if (pending.kind === 'outcome') {
      if (pending.terminalAuditDelivered) {
        await emitAudit(
          'Failed to record unsent outcome proof',
          () => audit?.proof('rejected', { outcome: 'failed', verificationCode }),
          pending.toolName,
        );
      }
      return;
    }
    const { toolName, context } = pending;
    const proofAuditDelivered = await emitAudit(
      'Failed to record unsent proof',
      () => audit?.proof('rejected', { outcome: 'failed', verificationCode, context }),
      toolName,
    );
    if (proofAuditDelivered) {
      await emitAudit(
        'Failed to record unsent tool outcome',
        () => audit?.tool('failed', { toolName, outcome: 'failed', reasonCode: 'RESULT_NOT_SENT', context }),
        toolName,
      );
    }
  }

  /** Close every waiting proof as not sent: no KYA-OS transport is left to send it. */
  const closeAllUnsentProofs = (): void => {
    for (const id of [...pendingProofs.keys()]) void closeUnsentProof(id);
  };

  /**
   * Leave `pending` for the outer layer to prove over the result it sends:
   * the MCP SDK changes members after the handler returns, so a proof made
   * here would not cover what the client receives.
   * The copy returned carries only a one-time id; the claims stay here, by
   * request hash.
   */
  const leaveToOuterLayer = (response: ToolResult, pending: PendingProof): ToolResult =>
    withMembers(response, {
      _meta: {
        ...((response._meta as Record<string, unknown> | undefined) ?? {}),
        [PENDING_PROOF_META_KEY]: pendingProofs.leave(pending),
      },
    });

  // Single-process fallback for the established (handshake or auto) session, used
  // ONLY when no sessionId was threaded into the wrapper — e.g. non-KYA-OS clients
  // (MCP Inspector) and the transport auto-proof path, which never thread one. The
  // PRIMARY resolver is the explicit `sessionId` parameter, so a KYA-OS-aware call
  // never depends on this fallback.
  let activeSessionId: string | undefined;

  async function handleHandshake(args: Record<string, unknown>): Promise<{
    content: Array<{ type: string; text: string }>;
    isError?: boolean;
  }> {
    // The version before the format (SPEC.md §13): a request of another major
    // version may be shaped otherwise, and is refused for its version.
    const versionRefusal = protocolVersionRefusal(args.clientProtocolVersion);
    if (versionRefusal !== undefined) {
      await emitAudit(
        'Failed to record rejected session audit event',
        () => audit?.session('rejected', { succeeded: false, reasonCode: versionRefusal.code }),
      );
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({ success: false, protocolVersion: KYA_OS_PROTOCOL_VERSION, error: versionRefusal }),
          },
        ],
        isError: true,
      };
    }
    if (!validateHandshakeFormat(args)) {
      await emitAudit(
        'Failed to record rejected session audit event',
        () => audit?.session('rejected', {
          succeeded: false,
          reasonCode: KYA_OS_ERROR_CODES.handshake_failed,
        }),
      );
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              success: false,
              protocolVersion: KYA_OS_PROTOCOL_VERSION,
              error: {
                code: KYA_OS_ERROR_CODES.handshake_failed,
                message:
                  "Invalid handshake format: requires nonce (string), audience (string), and timestamp (positive integer)",
              },
            }),
          },
        ],
        isError: true,
      };
    }

    const result: HandshakeResult = await sessionManager.validateHandshake(args);

    const auditPhase = result.success
      ? 'established'
      : result.error?.code === KYA_OS_ERROR_CODES.nonce_replay
        ? 'replay_rejected'
        : 'rejected';
    const sessionAuditDelivered = await emitAudit(
      `Failed to record ${auditPhase} session audit event`,
      () => audit?.session(auditPhase, {
        succeeded: result.success,
        ...(result.error === undefined ? {} : { reasonCode: result.error.code }),
      }),
    );

    if (result.success && !sessionAuditDelivered) {
      const failed = auditUnavailableResponse(
        'Required session audit delivery failed after handshake validation',
      );
      return { content: failed.content, isError: true };
    }

    // Cache the established session as the single-process fallback for callers
    // that do not thread a sessionId (e.g. the transport auto-proof path).
    if (result.success && result.session) {
      activeSessionId = result.session.sessionId;
    }

    return {
      content: [
        {
          type: "text",
          // The response of SPEC.md §5.3: a refusal states the version too,
          // so a client of another major version learns the one spoken here.
          text: JSON.stringify({
            success: result.success,
            ...(result.session && {
              sessionId: result.session.sessionId,
              serverDid: identity.did,
              serverKid: identity.kid,
            }),
            protocolVersion: KYA_OS_PROTOCOL_VERSION,
            ...(result.session && { sessionTtl: result.session.ttlMinutes * 60 }),
            ...(result.error && { error: result.error }),
          }),
        },
      ],
      ...(result.error && { isError: true }),
    };
  }

  // The store keeps an expired session until something deletes it, so its raw
  // size overcounts live sessions: one stale session would leave the fallback
  // ambiguous for good. A count above one triggers a sweep first, at most once
  // per interval so a genuinely multi-client deployment does not scan the
  // whole store on every unthreaded call.
  const sessionSweepIntervalMs = 60_000;
  let lastSessionSweepAt: number | undefined;

  async function liveSessionCount(): Promise<number> {
    const count = sessionManager.getStats().activeSessions;
    const now = Date.now();
    if (
      count <= 1 ||
      (lastSessionSweepAt !== undefined && now - lastSessionSweepAt < sessionSweepIntervalMs)
    ) {
      return count;
    }
    lastSessionSweepAt = now;
    try {
      await sessionManager.cleanup();
    } catch (error) {
      logger.error("[kya-os] Session sweep failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      return count;
    }
    return sessionManager.getStats().activeSessions;
  }

  // Concurrent first calls share one in-flight auto session: one per caller
  // would leave several live sessions, and every later call ambiguous.
  let autoSessionInFlight: Promise<string | undefined> | undefined;

  async function ensureSession(): Promise<FallbackSession> {
    if (activeSessionId) {
      const existing = await sessionManager.getSession(activeSessionId);
      if (existing) {
        if ((await liveSessionCount()) <= 1) {
          return { sessionId: activeSessionId };
        }
        // Ambiguous: more than one session and none threaded — do NOT borrow.
        logger.warn(
          "[kya-os] Multiple sessions active and no sessionId threaded; skipping " +
            "proof attribution to avoid signing with another client's session. " +
            "Thread the sessionId (the auto-proof path is single-session only).",
        );
        return { sessionId: undefined, ambiguous: true };
      }
    }

    if (!config.autoSession) return { sessionId: undefined, ambiguous: false };

    autoSessionInFlight ??= createAutoSession().finally(() => {
      autoSessionInFlight = undefined;
    });
    const sessionId = await autoSessionInFlight;
    return sessionId === undefined
      ? { sessionId: undefined, ambiguous: false }
      : { sessionId };
  }

  /**
   * The session a call's result is proved under when no host threads one
   * (SPEC.md §14). The session a call names in its params._meta is the
   * caller's claim, and every proof carries session ids, so the call is
   * proved as one that names no session is, but never under a session other
   * than the one it names: the session it names is taken only when it is the
   * session a call naming none is proved under, this server's latest and only
   * live session. That is chosen by the server's own record of its latest
   * handshake, which no caller sets, and not by the store's count alone, which
   * a durable store gives only roughly (SessionStore.size). The sessions are
   * counted before the named one is read, so a caller renews no session but
   * one the server would have proved its call under anyway.
   */
  async function unthreadedProofSession(context?: KyaOsCallContext): Promise<FallbackSession> {
    const named = sessionNamedIn(context?.requestMeta);
    if (named === undefined) return ensureSession();
    if (named !== activeSessionId) return { sessionId: undefined, ambiguous: false };
    if ((await liveSessionCount()) > 1) return { sessionId: undefined, ambiguous: true };
    const fallback = await ensureSession();
    return fallback.sessionId === named ? fallback : { sessionId: undefined, ambiguous: false };
  }

  async function createAutoSession(): Promise<string | undefined> {
    // Generate a server-side session with cryptographically random nonce (SPEC.md §4)
    const nonceBytes = await cryptoProvider.randomBytes(16);
    const nonce = base64urlEncodeFromBytes(nonceBytes);
    const timestamp = Math.floor(Date.now() / 1000);

    const result = await sessionManager.validateHandshake({
      nonce,
      audience: identity.did,
      timestamp,
    });

    if (result.success && result.session) {
      activeSessionId = result.session.sessionId;
      return activeSessionId;
    }

    return undefined;
  }

  function wrapWithProof<T extends Record<string, unknown> = Record<string, unknown>>(
    toolName: string,
    handler: KyaOsToolHandler<T>,
  ): KyaOsToolHandler {
    const run = async (
      args: Record<string, unknown>,
      sessionId?: string,
      context?: KyaOsCallContext,
    ): Promise<ToolResult> => {
      // What the proof and the audit trail record of the call is read before
      // the handler runs: the handler is handed the same context object and
      // could change it, choosing the scope the proof would claim.
      const callAudit = snapshotOf(auditContext(context));
      const scopeId = context?.scopeId;
      // What the proof names of the call beyond its hash, read now for the same reason.
      const claims = allowedCallClaims(context);
      const intentDelivered = await emitAudit(
        'Required tool intent audit delivery failed',
        () => audit?.tool('started', {
          toolName,
          outcome: 'unknown',
          context: callAudit,
        }),
        toolName,
      );
      if (!intentDelivered) {
        return auditUnavailableResponse(
          'Required intent audit delivery failed before tool execution',
        );
      }
      let result: ToolResult;
      try {
        result = await handler(args as T, sessionId, context);
      } catch (error) {
        await emitAudit(
          'Failed to record thrown tool outcome; preserving original handler error',
          () => audit?.tool('failed', {
            toolName,
            outcome: 'failed',
            reasonCode: 'HANDLER_THROWN',
            context: callAudit,
          }),
          toolName,
        );
        throw error;
      }

      // An outcome the gates or proveOutcome already proved and audited (a
      // challenge need not be an error result): signing it again would replace
      // its outcome proof with one that records the call as allowed. Matched by
      // identity, so a relayed result's own markers never qualify.
      if (auditedTerminalResponses.has(result)) return result;

      if (result.isError) {
        if (!hasTerminalAuditMarker(result)) {
          const delivered = await emitAudit(
            'Failed to record error tool outcome',
            () => audit?.tool('failed', {
              toolName,
              outcome: 'failed',
              reasonCode: 'HANDLER_ERROR_RESULT',
              context: callAudit,
            }),
            toolName,
          );
          if (!delivered) {
            return markAuditDegraded(
              result,
              'Required terminal audit delivery failed for an error response',
              false,
            );
          }
        }
        return result;
      }

      // Resolve session: explicit param → the session the call names in its
      // params._meta, when a call naming none would be proved under it (SPEC.md §14) → active
      // session → auto-create. `== null`, as `??` below: a plain-JS caller may
      // thread null.
      const fallback = sessionId == null ? await unthreadedProofSession(context) : undefined;
      const resolvedSessionId = sessionId ?? fallback?.sessionId;
      if (!resolvedSessionId) {
        // Refusing to borrow another client's session must not look like a
        // server that never proves: the result says it is unproven, as it
        // does when proof generation fails.
        if (fallback !== undefined && fallback.sessionId === undefined && fallback.ambiguous) {
          result = withMembers(result, {
            _meta: { ...handlerMeta(result), proofError: AMBIGUOUS_SESSION_PROOF_ERROR },
          });
        }
        const proofAuditDelivered = await emitAudit(
          'Failed to record unavailable proof session',
          () => audit?.proof('rejected', {
            outcome: 'failed',
            verificationCode: 'PROOF_SESSION_UNAVAILABLE',
            context: callAudit,
          }),
          toolName,
        );
        const terminalAuditDelivered = proofAuditDelivered && await emitAudit(
          'Failed to record completed tool outcome',
          () => audit?.tool('completed', {
            toolName,
            outcome: 'succeeded',
            context: callAudit,
          }),
          toolName,
        );
        if (!terminalAuditDelivered) {
          return markAuditDegraded(
            result,
            'Required terminal audit delivery failed after tool completion',
            true,
          );
        }
        return result;
      }

      const session = await sessionManager.getSession(resolvedSessionId);
      if (!session) {
        const proofAuditDelivered = await emitAudit(
          'Failed to record missing proof session',
          () => audit?.proof('rejected', {
            outcome: 'failed',
            verificationCode: 'PROOF_SESSION_NOT_FOUND',
            context: callAudit,
          }),
          toolName,
        );
        const terminalAuditDelivered = proofAuditDelivered && await emitAudit(
          'Failed to record completed tool outcome',
          () => audit?.tool('completed', {
            toolName,
            outcome: 'succeeded',
            context: callAudit,
          }),
          toolName,
        );
        if (!terminalAuditDelivered) {
          return markAuditDegraded(
            result,
            'Required terminal audit delivery failed after tool completion',
            true,
          );
        }
        return result;
      }

      // The request is hashed now, as the wrapper saw it; the arguments are
      // not kept. Arguments that cannot be hashed fail the proof here.
      let requestHash: string;
      try {
        requestHash = await proofGenerator.hashRequest({ method: toolName, params: args });
      } catch (error) {
        return allowedProofFailed(result, toolName, callAudit, error);
      }
      const pending: PendingAllowedProof = {
        kind: 'allowed',
        toolName,
        requestHash,
        sessionId: session.sessionId,
        ...(scopeId === undefined ? {} : { scopeId }),
        ...claims,
        ...(callAudit === undefined ? {} : { context: callAudit }),
      };
      return leaveToOuterLayer(result, pending);
    };
    return async (
      args: Record<string, unknown>,
      sessionId?: string,
      context?: KyaOsCallContext,
    ) => {
      requireProofLayer();
      return stampLifecycle(await run(args, sessionId, context));
    };
  }

  /**
   * Sign an allowed call's result, record the proof and the call's
   * completion, and hand the call to the audit sink. Run by the outer layer,
   * over the result it sends.
   */
  async function proveAllowedCall(
    result: ToolResult,
    pending: PendingAllowedProof,
    session: SessionContext,
  ): Promise<ToolResult> {
    const { toolName, requestHash, scopeId, context } = pending;
    let proved: ToolResult;
    try {
      // The envelope profile binds the FULL result envelope (hashing strips the top-level
      // `_meta`, where the proof itself is attached below); the body profile binds the
      // content array only — the original wire contract.
      const response: ToolResponse = {
        data: bindsEnvelope ? result : result.content,
      };

      const proof = await proofGenerator.generateProof(
        hashedRequest(toolName),
        response,
        session,
        signedOver(requestHash, { scopeId, ...boundClaims(pending), profile: responseProofProfile }),
      );

      // Attach proof under the namespaced _meta key (rendered by MCP
      // Inspector, invisible to LLMs), plus the legacy bare key when enabled.
      // Keys the handler set (traceparent, related-task, ...) are kept: the
      // middleware does not own `_meta` (SPEC §7.6).
      proved = withMembers(result, { _meta: withProofMeta(handlerMeta(result), proof) });

      const proofAuditDelivered = await emitAudit(
        'Required generated-proof audit delivery failed',
        () => audit?.proof('generated', {
          outcome: 'succeeded',
          context,
        }),
        toolName,
      );
      const terminalAuditDelivered = proofAuditDelivered && await emitAudit(
        'Required completed-tool audit delivery failed',
        () => audit?.tool('completed', {
          toolName,
          outcome: 'succeeded',
          context,
        }),
        toolName,
      );
      if (!terminalAuditDelivered) {
        return markAuditDegraded(
          proved,
          'Required terminal audit delivery failed after tool completion',
          true,
        );
      }

      // Hand the verified call to the audit sink. A sink failure MUST NOT
      // break the tool response, so it is logged and swallowed.
      try {
        await auditLog.logAuditRecord({
          identity: { did: identity.did, kid: identity.kid },
          session: { sessionId: session.sessionId, audience: session.audience },
          requestHash: proof.meta.requestHash,
          responseHash: proof.meta.responseHash,
          verified: "yes",
          scopeId: proof.meta.scopeId,
        });
      } catch (auditError) {
        logger.error("[kya-os] Audit log failed", {
          tool: toolName,
          error:
            auditError instanceof Error
              ? auditError.message
              : String(auditError),
        });
      }
    } catch (error) {
      return allowedProofFailed(result, toolName, context, error);
    }

    return proved;
  }

  /**
   * An allowed call whose proof could not be made: the result goes out with
   * `proofError`, and the audit trail records the rejection.
   */
  async function allowedProofFailed(
    result: ToolResult,
    toolName: string,
    context: McpAuditContext | undefined,
    error: unknown,
  ): Promise<ToolResult> {
    logger.error("[kya-os] Proof generation failed", {
      tool: toolName,
      error: error instanceof Error ? error.message : String(error),
    });
    const unproven = withMembers(result, {
      _meta: { ...handlerMeta(result), proofError: UNPROVEN_PROOF_ERROR },
    });
    const rejectionAuditDelivered = await emitAudit(
      'Failed to record proof-generation rejection',
      () => audit?.proof('rejected', {
        outcome: 'failed',
        verificationCode: 'PROOF_GENERATION_FAILED',
        context,
      }),
      toolName,
    );
    if (!rejectionAuditDelivered) {
      return markAuditDegraded(
        unproven,
        'Required proof-failure audit delivery failed after tool completion',
        true,
      );
    }
    return unproven;
  }

  const outcomeProof: AttachOutcomeProof = async (
    response,
    toolName,
    args,
    sessionId,
    reason,
    outcome = "denied",
    context,
  ) => {
    const phase = outcome === 'denied' ? 'denied' : 'step_up_required';
    const reasonCode = outcome === 'needs_authorization'
      ? 'NEEDS_AUTHORIZATION'
      : outcome === 'step_up_required' ? 'STEP_UP_REQUIRED' : 'AUTHORIZATION_DENIED';
    const authorizationAuditDelivered = await emitAudit(
      'Failed to record authorization outcome',
      () => audit?.authorization(phase, {
        outcome: outcome === 'denied' ? 'denied' : 'challenged',
        reasonCode,
      }),
      toolName,
    );
    const terminalAuditDelivered = authorizationAuditDelivered && await emitAudit(
      'Failed to record terminal authorization tool outcome',
      () => audit?.tool(outcome === 'denied' ? 'denied' : 'challenged', {
        toolName,
        outcome: outcome === 'denied' ? 'denied' : 'challenged',
        reasonCode,
      }),
      toolName,
    );
    // The copy is the outcome, not the response it was made from: a gate or
    // a caller may hand in one object for many calls.
    const audited = withMembers(response, {
      _meta: {
        ...((response._meta as Record<string, unknown> | undefined) ?? {}),
        [auditMetaKey]: {
          terminal: true,
          outcome,
          ...(!terminalAuditDelivered
            ? {
                status: 'degraded',
                reason: 'Required terminal audit delivery failed for authorization outcome',
              }
            : {}),
        },
      },
    });
    auditedTerminalResponses.add(audited);
    let session: SessionContext | null | undefined;
    try {
      const resolvedSessionId = sessionId ?? (await unthreadedProofSession(context)).sessionId;
      session = resolvedSessionId ? await sessionManager.getSession(resolvedSessionId) : undefined;
    } catch (error) {
      await outcomeProofFailed(toolName, error, terminalAuditDelivered);
      return audited;
    }
    if (!session) return audited;

    // Hashed now, as with an allowed call; the arguments are not kept. The
    // request is SPEC §7.3's legacy shape, every control argument removed, so
    // a client or auditor recomputes it from the call as sent.
    let requestHash: string;
    try {
      requestHash = await proofGenerator.hashRequest({ method: toolName, params: withoutControlArgs(args) });
    } catch (error) {
      await outcomeProofFailed(toolName, error, terminalAuditDelivered);
      return markUnproven(audited);
    }
    const pending: PendingOutcomeProof = {
      kind: 'outcome',
      toolName,
      requestHash,
      sessionId: session.sessionId,
      outcome,
      reason: sanitizeForMessage(reason),
      terminalAuditDelivered,
      ...outcomeClaims(context),
    };
    return leaveToOuterLayer(audited, pending);
  };

  /**
   * Sign an authorization outcome and record the proof. Run by the outer
   * layer, over the result it sends; a proof that fails is reported on the
   * result, as an allowed call's is.
   */
  async function proveAuthorizationOutcome(
    response: ToolResult,
    pending: PendingOutcomeProof,
    session: SessionContext,
  ): Promise<ToolResult> {
    const { toolName, requestHash, outcome, reason, terminalAuditDelivered } = pending;
    let proved = response;
    try {
      // A needs_authorization challenge has a body to bind; denial / step-up
      // proofs stay body-free under every profile (SPEC §7.4). WHAT gets bound
      // is profile-selected: the envelope profile binds the full response
      // envelope the client receives (hashing strips `_meta`, where the proof
      // lands below), the body profile the bare challenge content — the
      // original wire contract.
      const proofResponse: ToolResponse | undefined =
        outcome === "needs_authorization"
          ? { data: bindsEnvelope ? response : response.content }
          : undefined;
      const proof = await proofGenerator.generateProof(hashedRequest(toolName), proofResponse, session, signedOver(requestHash, {
        outcome,
        reason,
        ...boundClaims(pending),
        profile: responseProofProfile,
      }));
      proved = withMembers(response, {
        _meta: withProofMeta((response._meta as Record<string, unknown> | undefined) ?? {}, proof),
      });
      if (terminalAuditDelivered) {
        const proofAuditDelivered = await emitAudit(
          'Failed to record generated outcome proof',
          () => audit?.proof('generated', { outcome: 'succeeded' }),
          toolName,
        );
        if (!proofAuditDelivered) {
          // markAuditDegraded sets isError on the copy it returns. Under the body profile that
          // member is outside proof coverage, so the already-attached
          // challenge proof stays verifiable and is kept. Under the envelope profile the
          // envelope binding COVERS isError — keeping the proof would ship a
          // binding the client must reject as tampering — so the degraded
          // path strips it (mirroring wrapWithProof's degraded semantics):
          // a degraded envelope-profile challenge ships unproven, never falsely "MITM'd".
          proved = markAuditDegraded(
            proved,
            'Required proof audit delivery failed for authorization outcome',
            bindsEnvelope,
          );
        }
      }
    } catch (error) {
      await outcomeProofFailed(toolName, error, terminalAuditDelivered);
      return markUnproven(proved);
    }
    return proved;
  }

  async function outcomeProofFailed(
    toolName: string,
    error: unknown,
    terminalAuditDelivered: boolean,
  ): Promise<void> {
    logger.error("[kya-os] Outcome proof generation failed", {
      tool: toolName,
      error: error instanceof Error ? error.message : String(error),
    });
    if (terminalAuditDelivered) {
      await emitAudit(
        'Failed to record outcome-proof rejection',
        () => audit?.proof('rejected', {
          outcome: 'failed',
          verificationCode: 'OUTCOME_PROOF_GENERATION_FAILED',
        }),
        toolName,
      );
    }
  }

  // Outcome results are stamped like wrapper results, so the outer layer
  // passes a signed denial or challenge through instead of re-proving it.
  const attachOutcomeProof: AttachOutcomeProof = async (...outcome) =>
    stampLifecycle(await outcomeProof(...outcome));

  /** A copy of `response` that says it goes out without the proof it was meant to carry. */
  const markUnproven = (response: ToolResult): ToolResult =>
    withMembers(response, {
      _meta: {
        ...((withoutMetaKeys(response, proofMetaKeys)._meta as Record<string, unknown> | undefined) ?? {}),
        proofError: UNPROVEN_PROOF_ERROR,
      },
    });

  /**
   * A result sent without the proof left for it: its session is gone
   * (`PROOF_SESSION_NOT_FOUND`), or it carries the middleware's private
   * members where they cannot be removed (`PRIVATE_MEMBER_IN_RESULT`). The
   * result goes out unproven and says so, and the audit trail records why,
   * closing an allowed call as a wrapper does when its session is missing.
   */
  async function unprovenAtSend(
    response: ToolResult,
    pending: PendingProof,
    verificationCode: 'PROOF_SESSION_NOT_FOUND' | 'PRIVATE_MEMBER_IN_RESULT',
  ): Promise<ToolResult> {
    const unproven = markUnproven(response);
    const { toolName } = pending;
    const context = pending.kind === 'allowed' ? pending.context : undefined;
    if (pending.kind === 'outcome' && !pending.terminalAuditDelivered) return unproven;
    const proofAuditDelivered = await emitAudit(
      'Failed to record unproven result',
      () => audit?.proof('rejected', { outcome: 'failed', verificationCode, context }),
      toolName,
    );
    if (pending.kind === 'allowed' && proofAuditDelivered) {
      await emitAudit(
        'Failed to record completed tool outcome',
        () => audit?.tool('completed', { toolName, outcome: 'succeeded', context }),
        toolName,
      );
    }
    return unproven;
  }

  /**
   * The outer layer's last step before a result leaves the process: a result
   * whose wrapper left its proof here gets it now, over the members the MCP
   * SDK has set since the handler returned, and every result loses the
   * private members. Only a result with this middleware's stamp redeems a
   * pending id, each id once; the claims and the session are the
   * middleware's own, never the result's. A stamped result naming no waiting
   * proof goes out unproven and says so.
   */
  /**
   * Close every waiting proof other than `except` that `found` names: ids
   * found in a nested stamped `_meta`, or inside strings that hold the stamp.
   * Such a proof's result was not sent as itself, so nothing may redeem it.
   */
  const closeFoundProofs = (found: Scrubbed<unknown>, except?: unknown): void => {
    for (const waiting of found.ids) if (waiting !== except) void closeUnsentProof(waiting);
    if (found.leaked.length === 0) return;
    for (const waiting of [...pendingProofs.keys()]) {
      if (waiting !== except && found.leaked.some((text) => text.includes(waiting))) void closeUnsentProof(waiting);
    }
  };

  function scrubOutgoing(value: unknown): unknown {
    const found = scrubPrivateMeta(value, lifecycleStamp, false);
    closeFoundProofs(found);
    if (found.leaked.length > 0) {
      logger.error("[kya-os] An outgoing message carries the middleware's private members inside a string");
    }
    return found.value;
  }

  async function sendResult(result: ToolResult, answering?: { toolName: string }): Promise<ToolResult> {
    const id = hasOwnStamp(result)
      ? (result._meta as Record<string, unknown>)[PENDING_PROOF_META_KEY]
      : undefined;
    // The result gets its proof members (or a proofError) in the `_meta` its
    // private members leave, at the same place among its members.
    const found = scrubPrivateMeta(result, lifecycleStamp, id !== undefined);
    const { value: sent, leaked } = found;
    // A wrapped result nested in this one was not sent as itself.
    closeFoundProofs(found, id);
    if (leaked.length > 0) {
      // The stamp is inside a string, a wrapped result serialized into a
      // text item say, where it cannot be removed. Every waiting proof whose
      // id is there with it is closed above, so nothing can redeem it, and
      // this result is not signed.
      logger.error("[kya-os] A result carries the middleware's private members inside a string; it is sent unproven");
      const own = typeof id === 'string' ? takePendingProof(id) : undefined;
      if (own !== undefined) return unprovenAtSend(sent, own, 'PRIVATE_MEMBER_IN_RESULT');
      return id === undefined ? sent : markUnproven(sent);
    }
    if (id === undefined) return sent;
    const pending = typeof id === 'string' ? takePendingProof(id) : undefined;
    if (pending !== undefined && answering !== undefined && pending.toolName !== answering.toolName) {
      // A proof left for one tool, named by the answer to a call of another:
      // a copied stamp and id. The proof is closed unmade, and the answer is
      // sent unproven.
      logger.error("[kya-os] A result names a proof left for another tool; it is sent unproven", {
        tool: answering.toolName,
      });
      await closeTaken(pending, 'PROOF_TOOL_MISMATCH');
      return markUnproven(sent);
    }
    if (pending === undefined) {
      // The proof this result named is no longer waiting: its window passed,
      // it was evicted, or it was already sent (a task result fetched again).
      const closed = typeof id === 'string' ? pendingProofs.closed(id) : undefined;
      await emitAudit(
        'Failed to record expired proof',
        () => audit?.proof('rejected', {
          outcome: 'failed',
          verificationCode: 'PROOF_EXPIRED',
          ...(closed?.context === undefined ? {} : { context: closed.context }),
        }),
        closed?.toolName,
      );
      return markUnproven(sent);
    }
    let session: SessionContext | null;
    try {
      session = await sessionManager.getSession(pending.sessionId);
    } catch (error) {
      logger.error("[kya-os] Proof session lookup failed", {
        tool: pending.toolName,
        error: error instanceof Error ? error.message : String(error),
      });
      session = null;
    }
    if (!session) return unprovenAtSend(sent, pending, 'PROOF_SESSION_NOT_FOUND');
    return pending.kind === 'allowed'
      ? proveAllowedCall(sent, pending, session)
      : proveAuthorizationOutcome(sent, pending, session);
  }

  outerProofLayerHooks.set(wrapWithProof, () => {
    lifecycleStamp ??= base64urlEncodeFromBytes(
      globalThis.crypto.getRandomValues(new Uint8Array(16)),
    );
    const open = (): (() => void) => {
      openTransports += 1;
      let released = false;
      return () => {
        if (released) return;
        released = true;
        openTransports -= 1;
        // No transport is left to send what is waiting.
        if (openTransports === 0) closeAllUnsentProofs();
      };
    };
    return { open, owns: hasOwnStamp, send: sendResult, scrub: scrubOutgoing };
  });

  return { handleHandshake, ensureSession, wrapWithProof, attachOutcomeProof, requireProofLayer };
}
