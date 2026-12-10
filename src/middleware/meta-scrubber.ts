/**
 * KYA-OS Middleware — `_meta` isolation and private lifecycle-stamp scrubbing.
 *
 * Strips middleware-only `_meta` members (proofs, proof errors, audit markers,
 * per-middleware lifecycle stamps, and pending-proof IDs) so relayed upstream
 * results cannot spoof middleware markers and private process tokens never
 * leave the process at any nesting depth.
 */

import {
  KYA_OS_PROOF_META_KEY,
  LEGACY_NAMESPACED_PROOF_META_KEY,
  LEGACY_PROOF_META_KEY,
} from "../proof/generator.js";
import { isRecord } from "../utils/guards.js";
import type { KyaOsToolResult } from "./with-kya-os.types.js";

/** The `_meta` member carrying this middleware's audit-lifecycle marker. */
export const AUDIT_META_KEY = 'org.kya-os/audit';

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
export const PRIVATE_META_KEYS: readonly string[] = [LIFECYCLE_STAMP_META_KEY, PENDING_PROOF_META_KEY];

/** The `_meta` members a response proof is placed under. */
export const PROOF_META_KEYS: readonly string[] = [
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
export const OUTCOME_META_KEYS: readonly string[] = [
  ...PROOF_META_KEYS,
  'proofError',
  AUDIT_META_KEY,
  ...PRIVATE_META_KEYS,
];

type ToolResult = KyaOsToolResult;

/**
 * `result` without the `_meta` members in `keys`, dropping `_meta` if nothing
 * else is left, unless `keepEmptyMeta`: then an empty `_meta` stays where it
 * was among the result's members, for members about to be added to it.
 */
export function withoutMetaKeys<T extends ToolResult>(
  result: T,
  keys: readonly string[],
  keepEmptyMeta = false,
): T {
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
  return withoutMetaKeys(result, OUTCOME_META_KEYS);
}

/** What {@link scrubPrivateMeta} found and made of a value. */
export interface Scrubbed<T> {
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
          _meta: Object.fromEntries(Object.entries(rootMeta).filter(([name]) => !PRIVATE_META_KEYS.includes(name))),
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
    value: withoutMetaKeys(root as unknown as ToolResult, PRIVATE_META_KEYS, keepEmptyRootMeta) as unknown as T,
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
export function scrubPrivateMeta<T>(root: T, stamp: string | undefined, keepEmptyRootMeta: boolean): Scrubbed<T> {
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
      ? Object.entries(node).filter(([name]) => !PRIVATE_META_KEYS.includes(name))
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
      if (name === '_meta' && isRecord(scrubbed) && PRIVATE_META_KEYS.some((key) => Object.hasOwn(scrubbed as object, key))) {
        scrubbed = Object.fromEntries(Object.entries(scrubbed).filter(([key]) => !PRIVATE_META_KEYS.includes(key)));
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
