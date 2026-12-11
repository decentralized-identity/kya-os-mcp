/**
 * The mark `createAttestationVerifier` and `createCapabilityVerifier` set on the verifier they
 * build: the `dependencyTimeoutMs` that verifier holds each credential's check to, every wait on a
 * resolver or status checker included, so that it answers within it of its own accord. `verifyCard`
 * reads it and puts no deadline of its own on a verifier whose deadline is no longer than its own:
 * the two would end at about the same moment, and `verifyCard`'s, started first, would end the
 * check before the verifier could say why it could not decide (SPEC-ENTITY-CARD.md §4.1.2 rule 7).
 * Registered with `Symbol.for`, so a second copy of this package reads the same mark. Not exported
 * from the package.
 */
const OWN_DEADLINE = Symbol.for('@kya-os/mcp/credential-verifier-deadline');

/** Mark `verifier` as one that answers within `timeoutMs` of its own accord. */
export function markOwnDeadline(verifier: object, timeoutMs: number): void {
  Object.defineProperty(verifier, OWN_DEADLINE, { value: timeoutMs });
}

/**
 * The deadline `verifier` answers within of its own accord, when it is one the library built, or
 * `undefined` for any other.
 */
export function ownDeadlineOf(verifier: unknown): number | undefined {
  if (typeof verifier !== 'function') return undefined;
  const timeoutMs = (verifier as unknown as Record<symbol, unknown>)[OWN_DEADLINE];
  return typeof timeoutMs === 'number' ? timeoutMs : undefined;
}
