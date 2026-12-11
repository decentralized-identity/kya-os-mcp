/**
 * Whether a document is small and shallow enough to be worth reading: it weighs no more than
 * `maxWeight`, the characters of its names and its text and one for every other value, and nests
 * no more than `maxDepth` levels of objects and arrays, the document itself being the first.
 *
 * A verifier asks this of what it was handed before anything walks it: a schema, a canonicaliser
 * or a digest, and whatever the verified document is handed to next, each of which may walk it on
 * the stack. What becomes of the document afterwards then never depends on how deep a stack the
 * runtime has. The walk keeps its own list of what is left to read, and stops the moment a bound is
 * passed, a document that contains itself included. It reads no more values than the bounds allow,
 * but the runtime lists every name of an object it begins to read before the first is weighed: an
 * object of millions of members costs that listing, which a body read to a bound in bytes keeps to
 * what those bytes can hold. A bound that is no number holds nothing.
 *
 * An array weighs every index from the first to the last, a hole among them, as a member named by
 * its index: a schema, a canonicaliser and a digest each read an array by its length, so an array
 * of holes is as heavy as one of values.
 */
export function isBoundedDocument(document: unknown, maxWeight: number, maxDepth: number): boolean {
  let weight = 0;
  const pending: Array<[value: unknown, depth: number]> = [[document, 1]];
  /** Weigh a member by its name and, while the bound holds, leave its value to be read: whether it holds. */
  const weighed = (members: Record<string, unknown>, name: string, depth: number): boolean => {
    weight += name.length + 1;
    if (!(weight <= maxWeight)) return false;
    pending.push([members[name], depth + 1]);
    return true;
  };
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [value, depth] = next;
    if (typeof value === 'string') weight += value.length;
    else if (typeof value !== 'object' || value === null) weight += 1;
    else {
      if (!(depth <= maxDepth)) return false;
      const members = value as Record<string, unknown>;
      if (Array.isArray(value)) {
        for (let index = 0; index < value.length; index += 1) if (!weighed(members, String(index), depth)) return false;
      } else {
        for (const name in value) if (!weighed(members, name, depth)) return false;
      }
    }
    if (!(weight <= maxWeight)) return false;
  }
  return true;
}
