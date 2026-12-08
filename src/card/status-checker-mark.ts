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

/**
 * The mark `createRevocationChecker` sets on every checker it builds: the `statusPurpose` it reads,
 * which refuses an entry of any other purpose as malformed. The attestation and capability
 * verifiers ask their `statusListChecker` about revocation entries alone and their
 * `suspensionChecker` about suspension ones, so one built for the other purpose would refuse every
 * credential's well-formed entry, and they refuse it where they are built. Registered with
 * `Symbol.for`, as the mark above is.
 */
const STATUS_PURPOSE_READ = Symbol.for('@kya-os/mcp/status-purpose-read');

/** Mark `checker` as one that reads entries of `purpose` alone. */
export function markStatusPurpose(checker: object, purpose: string): void {
  Object.defineProperty(checker, STATUS_PURPOSE_READ, { value: purpose });
}

/** The purpose `checker` reads, when `createRevocationChecker` built it, or `undefined`. */
export function statusPurposeRead(checker: unknown): string | undefined {
  if (typeof checker !== 'function') return undefined;
  const purpose = (checker as unknown as Record<symbol, unknown>)[STATUS_PURPOSE_READ];
  return typeof purpose === 'string' ? purpose : undefined;
}
