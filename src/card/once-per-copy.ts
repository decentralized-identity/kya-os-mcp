/**
 * How a check of one Card asks once about each credential however many times the Card carries
 * it (SPEC-ENTITY-CARD §12.12), so copies of one credential cost what one does. Internal to the
 * card module, and not exported from the package.
 */

import { canonicalizeJson } from '../utils/canonical-json.js';

/**
 * What `ask` answers for `key`, asked once for every key that is the same JSON, member order aside
 * (RFC 8785, any finite number written as it writes one), within the life of `asked`, a map one
 * check of one Card makes and drops; a key that is not JSON is asked on its own. `ask` returns a
 * promise and never throws.
 */
export function askOncePerCopy<T>(asked: Map<string, Promise<T>>, key: unknown, ask: () => Promise<T>): Promise<T> {
  let canonical: string;
  try {
    canonical = canonicalizeJson(key, { unsafeIntegers: true });
  } catch {
    return ask();
  }
  const earlier = asked.get(canonical);
  if (earlier !== undefined) return earlier;
  const answer = ask();
  asked.set(canonical, answer);
  return answer;
}

/**
 * Whether `key` may be checked within a bound of `bound` distinct keys of one group, in the life of
 * `admitted`, a set one check of one Card makes for the group and drops (SPEC-ENTITY-CARD §12.12).
 * A key the same JSON as one admitted already may, since a copy is asked once and costs nothing
 * more, and a new one may while fewer than `bound` have been admitted; a key that is not JSON is new
 * each time, as `askOncePerCopy` asks it on its own.
 */
export function admitWithinBound(admitted: Set<string>, key: unknown, bound: number): boolean {
  let canonical: string | undefined;
  try {
    canonical = canonicalizeJson(key, { unsafeIntegers: true });
  } catch {
    canonical = undefined;
  }
  if (canonical !== undefined && admitted.has(canonical)) return true;
  if (admitted.size >= bound) return false;
  // No RFC 8785 text starts with a NUL, so a key that is not JSON takes a name no JSON key has.
  admitted.add(canonical ?? `\u0000${admitted.size}`);
  return true;
}
