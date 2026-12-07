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
