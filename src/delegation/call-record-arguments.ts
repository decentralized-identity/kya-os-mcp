/**
 * The arguments of a call as a call record keys them: their RFC 8785 (JCS) bytes. A module of its own,
 * so that a server that records calls takes them without the rest of the keys.
 */

import { canonicalizeJsonBytes } from '../utils/canonical-json.js';

/**
 * The RFC 8785 (JCS) bytes of a call's arguments, `{}` where it had none, or `undefined` for arguments
 * that cannot be canonicalized, such as a cycle or a BigInt. A server takes them before the tool runs,
 * since a tool may change the object it was given. Never throws.
 */
export function canonicalArgumentsOf(args: unknown): Uint8Array | undefined {
  try {
    return canonicalizeJsonBytes(args ?? {});
  } catch {
    return undefined;
  }
}
