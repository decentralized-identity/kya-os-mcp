/**
 * The mark `createRevocationChecker` sets on a checker it builds with no `verifyStatusList`, which
 * reads a status list whoever serves it at the entry's URL and authenticates nothing of it. The
 * attestation and capability verifiers refuse such a checker, since SPEC.md §6.6 has a credential
 * rejected unless its list's `issuer` is the list's keeper. Registered with `Symbol.for`, so a
 * second copy of this package reads the same mark. Not exported from the package.
 */
const UNAUTHENTICATED_STATUS_LISTS = Symbol.for('@kya-os/mcp/unauthenticated-status-lists');

/** Mark `checker` as one that authenticates no status list it reads. */
export function markUnauthenticated(checker: object): void {
  Object.defineProperty(checker, UNAUTHENTICATED_STATUS_LISTS, { value: true });
}

/** Whether `checker` is one `createRevocationChecker` built with no `verifyStatusList`. */
export function readsUnauthenticatedStatusLists(checker: unknown): boolean {
  return typeof checker === 'function' && (checker as unknown as Record<symbol, unknown>)[UNAUTHENTICATED_STATUS_LISTS] === true;
}
