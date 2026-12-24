export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Whether `value` is an object literal, an `Object.create(null)` or a frozen one: an object, not an
 * array, whose prototype is this realm's `Object.prototype` or `null`. A class instance, a `Map`, a
 * `Date` and an object made in another realm are not. It is the stricter of the package's two
 * plain-object rules: it holds values this process built, such as configuration and what it is
 * about to serialize, where `isPlainObjectOfAnyRealm` (`delegation/did-document-walk.ts`) also
 * admits another realm's plain object, since a resolver may have parsed a DID document elsewhere.
 */
export function isPlainObjectOfThisRealm(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const prototype: unknown = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * The issuer an `issuer` member names, as VC Data Model 2.0 §4.7 writes one: the string itself, or
 * the `id` of an object when that is a string; otherwise `undefined`. Nothing is converted.
 */
export function issuerOf(value: unknown): string | undefined {
  if (typeof value === 'string') return value;
  return isRecord(value) && typeof value.id === 'string' ? value.id : undefined;
}

/**
 * Whether a value parsed from JSON holds, at any depth, an own member named `__proto__`. `JSON.parse`
 * makes such a member an own one, and a schema that copies members by assignment drops it without a
 * word, so a verifier would read less than was signed: a reader of signed JSON refuses it instead.
 * The walk keeps its own stack, and puts members on it one at a time, so no depth of nesting and
 * no length of a list overflows the call stack. It visits each object once, so an object that
 * holds itself, which no JSON parses to, is walked to an end all the same.
 */
export function holdsProtoMember(value: unknown): boolean {
  const pending: unknown[] = [value];
  const seen = new Set<object>();
  while (pending.length > 0) {
    const next = pending.pop();
    if (typeof next !== 'object' || next === null || seen.has(next)) continue;
    seen.add(next);
    if (Object.hasOwn(next, '__proto__')) return true;
    for (const member of Object.values(next)) pending.push(member);
  }
  return false;
}

/** One member of a record, or `undefined`: reading it never throws, whatever the value is. */
export function given(from: unknown, key: string): unknown {
  try {
    return isRecord(from) ? from[key] : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The longest name read, in characters: an issuer, a subject, a DID, a URI, an `id`. It is the
 * longest a SPIFFE ID may be (SPIFFE-ID §2.3), so every name of a workload fits.
 */
export const MAX_NAME_LENGTH = 2048;

/** What {@link isName} takes, as an error states it. */
export const A_NAME = `a name: text of 1 to ${MAX_NAME_LENGTH} characters`;

/** Whether a value is a name: text with something in it, no longer than {@link MAX_NAME_LENGTH} characters. */
export function isName(value: unknown): value is string {
  return typeof value === 'string' && value !== '' && value.length <= MAX_NAME_LENGTH;
}

/**
 * Whether a value is a list whose every element, from the first index to the last, is its own and
 * is what `item` takes. A hole in a list is an element that is not there: `every` and its kin pass
 * over it, where whatever reads the list by its length reads `undefined`, or what its prototype
 * holds at that index, so a list with one is not a list of anything. Members that are not indices,
 * an own `__proto__` among them, are not read.
 */
export function isListOf<T>(value: unknown, item: (element: unknown) => element is T): value is T[] {
  if (!Array.isArray(value)) return false;
  for (let index = 0; index < value.length; index += 1) if (!Object.hasOwn(value, index) || !item(value[index])) return false;
  return true;
}

/** Whether a value is a list of text, and nothing else: a name given as text instead is not one. */
export function isStringList(value: unknown): value is string[] {
  return isListOf(value, (item): item is string => typeof item === 'string');
}

/** Whether a value is a whole number of `least` or more, and one that a number holds exactly. */
export function isWholeFrom(least: number, value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= least;
}

/** Whether a value is text no longer than `most` characters: a bound read before anything parses it. */
export function isTextWithin(value: unknown, most: number): value is string {
  return typeof value === 'string' && value.length <= most;
}

/**
 * Whether a value is one of `members`. A list of literals answers `includes` only for its own
 * type, so a value of any other has to be asked this way, and is then known to be a member.
 */
export function isOneOf<T>(members: readonly T[], value: unknown): value is T {
  return (members as readonly unknown[]).includes(value);
}
