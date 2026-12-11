/**
 * The target a workload proof token names (draft-ietf-wimse-wpt-02 §2: its `aud` is "the target
 * URI", without query or fragment, "or an acceptable alias or normalization thereof"), and what an
 * operator configures a verifier to be addressed by. What is acceptable is the operator's to say,
 * and never the request's: an origin comes from configuration, not from `Host` or a forwarding
 * header, which an intermediary may rewrite (workload-creds-03 §5.2).
 */

import { isListOf, isStringList } from '../../utils/guards.js';

/** A dot segment of a path, `.` or `..` (RFC 3986 §3.3), each dot written out or percent-encoded. */
const DOT_SEGMENT = /^(?:\.|%2e){1,2}$/i;
/** A target URI with no query or fragment, split as it is written: its scheme and authority, and its path. */
const TARGET_URI = /^(https:\/\/[^/?#]+)(\/[^?#]*)?$/i;

/** The path of a request target as it arrived, without the query or fragment after it. */
const pathOf = (requestTarget: string): string => requestTarget.split(/[?#]/, 1)[0] ?? '';

/** What a verifier of proofs is addressed by, as its operator configured it. */
export interface ProofTargets {
  /** The origins it is addressed at, each as `URL.origin` gives it. */
  origins: readonly string[];
  /** The exact target URIs it is addressed by besides, each as the operator wrote it. */
  aliases: readonly string[];
}

/**
 * What `options` say a verifier is addressed by, each entry checked: `targets`, its origins, and
 * `aliases`, the exact URIs that stand for it. It is addressed by one of them at least.
 *
 * @throws {TypeError} naming `${path}.targets` when it is no list of `https` origins, or lists none
 *   where `aliases` lists none either, or `${path}.aliases` when it is no list of `https` URIs with
 *   no query, fragment or user.
 */
export function proofTargetsOption(path: string, options: { targets?: unknown; aliases?: unknown }): ProofTargets {
  const aliases = aliasesOption(`${path}.aliases`, options.aliases);
  return { origins: originsOption(`${path}.targets`, options.targets, aliases.length > 0), aliases };
}

/** The origin of each target, checked: an `https` URI with nothing after its authority but `/`. None are needed where aliases are listed. */
function originsOption(name: string, targets: unknown, hasAliases: boolean): string[] {
  const refusal = `${name} must list the https origins this verifier is addressed at, each with no path, query or fragment: one or more, unless aliases are listed`;
  if (targets === undefined && hasAliases) return [];
  if (!isStringList(targets) || (targets.length === 0 && !hasAliases)) throw new TypeError(refusal);
  return targets.map((target) => {
    let url: URL;
    try {
      url = new URL(target);
    } catch {
      throw new TypeError(`${refusal}: got ${JSON.stringify(target)}`);
    }
    if (url.protocol !== 'https:' || url.href !== `${url.origin}/` || target.includes('?') || target.includes('#')) {
      throw new TypeError(`${refusal}: got ${JSON.stringify(target)}`);
    }
    return url.origin;
  });
}

/** Each alias, checked and kept as it is written: an `https` URI with no query, fragment or user. */
function aliasesOption(name: string, aliases: unknown): string[] {
  const refusal = `${name} must list the exact https URIs callers address this verifier by, each with no query, fragment or user`;
  if (aliases === undefined) return [];
  if (!isStringList(aliases)) throw new TypeError(refusal);
  return aliases.map((alias) => {
    if (readTarget(alias) === undefined) throw new TypeError(`${refusal}: got ${JSON.stringify(alias)}`);
    return alias;
  });
}

/**
 * Whether the path of a request target has a dot segment, `.` or `..`, written out or
 * percent-encoded. What such a path names depends on who reads it: a router that removes dot
 * segments serves one resource, and one that does not serves another.
 */
export function hasDotSegment(requestTarget: string): boolean {
  return pathOf(requestTarget)
    .split('/')
    .some((segment) => DOT_SEGMENT.test(segment));
}

/**
 * Whether `uri` holds what a URL parser drops, trims or rewrites before it reads a URI: a C0
 * control, a space, DEL or a backslash. No target a workload addressed is written with one.
 */
function isRewrittenByParsers(uri: string): boolean {
  for (let index = 0; index < uri.length; index += 1) {
    const code = uri.charCodeAt(index);
    if (code <= 0x20 || code === 0x7f || code === 0x5c) return true;
  }
  return false;
}

/**
 * Whether `aud` names this request's target. A list of targets names it when one of them does, and
 * a target names it in one of two ways.
 *
 * At an origin of `origins`: an `https` URI with no query, fragment or user, whose path is the
 * request's. The two paths are compared as they were written, character for character, and neither
 * is normalized: a URL parser removes dot segments, drops tabs and reads a backslash as a slash, so
 * a proof made for `/x/../mcp` would otherwise be taken for a request to `/mcp`, and a server that
 * routes on the path as it arrived may serve another resource than the proof names. A target with
 * no path names `/` (RFC 3986 §6.2.3). Only the scheme and the authority are read by the parser,
 * in which case and a default port make no difference.
 *
 * As an alias of `aliases`: the same characters as one the operator listed, with nothing folded and
 * no prefix taken. An alias stands for the verifier whatever path the request arrived on, since it
 * is for a request an ingress rewrote on its way, so the request's path is not compared.
 */
export function namesTarget(aud: unknown, { origins, aliases }: ProofTargets, path: string): boolean {
  const named = typeof aud === 'string' ? [aud] : isListOf(aud, (value): value is string => typeof value === 'string') ? aud : [];
  const requested = pathOf(path);
  return named.some((target) => {
    if (aliases.includes(target)) return true;
    const read = readTarget(target);
    return read !== undefined && origins.includes(read.origin) && read.path === requested;
  });
}

/**
 * A target URI read as it is written: its origin, as a URL parser reads its scheme and authority,
 * and its path, untouched. `undefined` when it is no `https` URI with no query, fragment or user,
 * or holds what a parser would rewrite.
 */
function readTarget(target: string): { origin: string; path: string } | undefined {
  if (isRewrittenByParsers(target)) return undefined;
  const [, authority, path = '/'] = TARGET_URI.exec(target) ?? [];
  if (authority === undefined) return undefined;
  let url: URL;
  try {
    url = new URL(authority);
  } catch {
    return undefined;
  }
  return url.username === '' && url.password === '' ? { origin: url.origin, path } : undefined;
}
