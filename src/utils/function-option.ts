/**
 * Functions an option gives: a seam, a lookup, a clock, or the methods of a port such as a store.
 *
 * An option that should be a function and is not throws only when it is first called, in the
 * middle of a request, and a seam called only on a rare path can go a long time before it is. It
 * is a mistake in the configuration, so it is thrown as one when the configuration is read.
 */

/** How a function option is held. */
export interface FunctionOptionRules {
  /** Whether it may be left out (default `false`). */
  optional?: boolean;
}

/**
 * Check that an option gives a function, or gives nothing when it may be left out.
 *
 * @throws {TypeError} when it gives anything else.
 */
export function functionOption(name: string, value: unknown, rules: FunctionOptionRules = {}): void {
  if (value === undefined && rules.optional === true) return;
  if (typeof value !== 'function') throw new TypeError(`${name} must be a function`);
}

/** The kinds of function whose call answers a promise or an iterator, never a list. */
const ANSWERING_LATE = new Set(['[object AsyncFunction]', '[object AsyncGeneratorFunction]', '[object GeneratorFunction]']);

/**
 * Check that a lookup option, one that answers a list or nothing, answers at once. An async or
 * generator function answers a promise or an iterator in its place, and each call that asks it
 * fails far from the configuration that gave it, as `consequence` says. A plain function that
 * returns a promise cannot be told from one that does not until it is called, and is not caught.
 *
 * @throws {TypeError} when it is an async or generator function.
 */
export function atOnceOption(name: string, value: unknown, consequence: string): void {
  if (ANSWERING_LATE.has(Object.prototype.toString.call(value))) {
    throw new TypeError(`${name} must answer at once, with a list or nothing: an async or generator function answers something else, and ${consequence}`);
  }
}

/**
 * Check that an option gives an object with a function under each of `methods`, or gives nothing
 * when it may be left out. Each method is named by the option's name and its own, as `store.find`.
 * A function with the methods on it is such an object too: a status reader that can be told to
 * forget is one.
 *
 * @throws {TypeError} when it gives anything else, or one of the methods is not a function.
 */
export function methodsOption(name: string, value: unknown, methods: readonly string[], rules: FunctionOptionRules = {}): void {
  if (value === undefined && rules.optional === true) return;
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) {
    throw new TypeError(`${name} must be an object with ${methods.join(', ')}`);
  }
  for (const method of methods) functionOption(`${name}.${method}`, (value as Record<string, unknown>)[method]);
}
