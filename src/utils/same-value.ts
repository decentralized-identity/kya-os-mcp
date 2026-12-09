import { isRecord } from './guards.js';

/**
 * Whether two values parsed from JSON say the same, a member that is `undefined` being one that is
 * not there. JSON leaves such a member out, so a value written with one and read back through JSON
 * says the same as before. Lists are read index by index, a hole among them as `undefined`.
 *
 * The walk keeps its own list of what is left to compare, so no nesting runs the stack out, and
 * compares two objects with each other once: a part held in many places costs what it costs once,
 * and a value that holds itself comes to an answer. Two such values say the same when nothing read
 * from them, however far it is followed, tells them apart.
 */
export function sameValue(a: unknown, b: unknown): boolean {
  const pending: Array<[unknown, unknown]> = [[a, b]];
  /** The objects each object has been compared with, or is being compared with. */
  const compared = new Map<object, Set<object>>();
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [left, right] = next;
    const lists = Array.isArray(left) || Array.isArray(right);
    if (lists) {
      if (!Array.isArray(left) || !Array.isArray(right) || left.length !== right.length) return false;
    } else if (!isRecord(left) || !isRecord(right)) {
      if (left !== right) return false;
      continue;
    }
    const seen = compared.get(left as object) ?? new Set<object>();
    if (seen.has(right as object)) continue;
    compared.set(left as object, seen.add(right as object));
    if (Array.isArray(left) && Array.isArray(right)) {
      for (let index = 0; index < left.length; index += 1) pending.push([left[index], right[index]]);
    } else {
      const one = left as Record<string, unknown>;
      const other = right as Record<string, unknown>;
      for (const name of new Set([...Object.keys(one), ...Object.keys(other)])) pending.push([one[name], other[name]]);
    }
  }
  return true;
}
