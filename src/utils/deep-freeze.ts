/**
 * Freezing a value all the way down: what is handed across a seam that must not change it, or
 * kept as it was checked.
 */

/** Whether an object holds bytes: a typed array, a data view, or the buffer under either. */
const holdsBytes = (value: object): boolean =>
  ArrayBuffer.isView(value) || value instanceof ArrayBuffer || (typeof SharedArrayBuffer === 'function' && value instanceof SharedArrayBuffer);

/**
 * Methods that answer only for a date, a map, a set, a weak map or a weak set, of any realm, and
 * throw for anything else, whatever it says it is.
 */
const SLOTTED: ReadonlyArray<(value: object) => unknown> = [
  (value) => Date.prototype.getTime.call(value),
  (value) => Map.prototype.has.call(value, undefined),
  (value) => Set.prototype.has.call(value, undefined),
  (value) => WeakMap.prototype.has.call(value, SLOTTED),
  (value) => WeakSet.prototype.has.call(value, SLOTTED),
];

/** The prototypes of what literals and JSON make here, none of which keeps anything a freeze misses. */
const PLAIN = new Set<object | null>([Object.prototype, Array.prototype, null]);

/**
 * Whether an object keeps what it holds where a freeze does not reach: a date's time, a map's or a
 * set's entries. An object made by a literal or by JSON is answered at once, and any other is asked.
 * A date or a collection whose prototype was set to one of the plain ones is answered at once too,
 * and frozen with what it holds still writable: only code running in this process makes one.
 */
const holdsSlots = (value: object): boolean =>
  !PLAIN.has(Object.getPrototypeOf(value)) &&
  SLOTTED.some((probe) => {
    try {
      probe(value);
      return true;
    } catch {
      return false;
    }
  });

/**
 * The objects a part holds in its own members, every one of them: named by a symbol or by text,
 * enumerable or not. Each is read from its descriptor, so no getter is called.
 *
 * @throws {TypeError} when a member is read through a getter or written through a setter.
 */
function heldBy(part: object): object[] {
  const held: object[] = [];
  for (const name of Reflect.ownKeys(part)) {
    const member = Reflect.getOwnPropertyDescriptor(part, name) as PropertyDescriptor;
    if (!('value' in member)) {
      throw new TypeError('A value with a member read through a getter or written through a setter cannot be frozen: what it answers is made when it is read');
    }
    if (typeof member.value === 'object' && member.value !== null) held.push(member.value as object);
  }
  return held;
}

/**
 * Freeze `value` and every object and array inside it, in place, and answer it: every object held
 * in an own member of any part, named by a symbol or not enumerable among them. A class instance's
 * private fields are no members, and are out of any walk's reach. The walk keeps its
 * own list of what is left to freeze, so no nesting runs the stack out, and walks each part once. A
 * part that was frozen before it was handed over is walked all the same: freezing it held only its
 * own members still, and what they hold may not be.
 *
 * @throws {TypeError} when it holds bytes, a typed array, a data view or a buffer, or a date, a map,
 *   a set, a weak map or a weak set, or a member read through a getter or written through a setter,
 *   before anything is frozen: a freeze leaves bytes, a date's time and a collection's entries
 *   writable, and a getter answers whatever it makes when it is read, so such a value cannot be
 *   held still, and is not handed on as if it were. No getter is called.
 */
export function deepFreeze<T>(value: T): T {
  if (typeof value !== 'object' || value === null) return value;
  const found: object[] = [];
  const seen = new Set<object>();
  const pending: object[] = [value];
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    if (seen.has(next)) continue;
    if (holdsBytes(next)) throw new TypeError('A value that holds bytes cannot be frozen: its bytes stay writable');
    if (holdsSlots(next)) throw new TypeError('A value that holds a date, a map or a set cannot be frozen: what it holds stays writable');
    seen.add(next);
    found.push(next);
    for (const held of heldBy(next)) pending.push(held);
  }
  for (const part of found) Object.freeze(part);
  return value;
}
