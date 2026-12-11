/** A value, or a promise of one. */
export type MaybePromise<T> = T | Promise<T>;

/**
 * Let go of what a hook answered where it was to answer at once: a promise, or anything with a
 * `then`, is given a handler, so one that fails later fails with nothing waiting on it and is no
 * rejection left unhandled. Never throws.
 */
export function letGoOf(answer: unknown): void {
  try {
    Promise.resolve(answer).catch(() => undefined);
  } catch {
    // An answer that cannot even be waited on is let go as it is.
  }
}
