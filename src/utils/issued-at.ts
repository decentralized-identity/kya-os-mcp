/**
 * The rules a token's `iat` is held to by the verifiers of contracts and JWT-SVIDs: a token issued
 * later than now, by more than the clock skew allowed, is not valid yet, and one valid for longer
 * than a verifier accepts, from when it says it was issued, is not accepted at all. The Security
 * Event Token verifier holds an `iat` to neither: an event is never refused for its date, and the
 * trust signals put a change dated further ahead than their clock tolerance in order as of when
 * they took it in, and say so (`change.ahead`).
 *
 * A NumericDate counts seconds and may carry a fraction (RFC 7519 §2). Now is counted in whole
 * seconds, as `jose` counts it when it holds `exp` and `nbf` to the same clock, so every claim of
 * a token is read against one now.
 */

/**
 * Whether a token says it was issued more than `toleranceSec` seconds after `nowMs`. Any of them
 * that is no number makes it ahead: nothing is held to a rule that cannot be read.
 */
export function issuedAhead(iat: number, nowMs: number, toleranceSec: number): boolean {
  return !(iat <= Math.floor(nowMs / 1000) + toleranceSec);
}

/**
 * Whether a token is valid for longer than `maxLifetimeSec`: from the instant it says it was issued
 * to its `exp`, or from now, in whole seconds, when it states no `iat`. A token issued ahead of now
 * is held to how long it says it lasts, and {@link issuedAhead} to how far ahead it may be issued,
 * so it is valid here for no longer than the lifetime and the clock skew allowed together. Any of
 * them that is no number makes it outlive the lifetime.
 */
export function outlives(exp: number, iat: number | undefined, nowMs: number, maxLifetimeSec: number): boolean {
  return !(exp - (iat ?? Math.floor(nowMs / 1000)) <= maxLifetimeSec);
}

/**
 * Whether a token's `exp` has passed at `nowMs` by more than `toleranceSec`, as `jose` holds an
 * `exp`: once now, in whole seconds, less the tolerance, reaches it. One that is no number has
 * passed: nothing is held to a rule that cannot be read.
 */
export function hasExpired(exp: number, nowMs: number, toleranceSec: number): boolean {
  return !(exp > Math.floor(nowMs / 1000) - toleranceSec);
}
