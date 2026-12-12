/**
 * Which refusal codes are transient, apart from the catalog (`../refusal-codes.ts`, which exports
 * {@link isTransientRefusal} again): a module that builds a refusal needs this and not every code, so
 * a page that checks a delegation it makes does not carry the catalog.
 */
import type { RefusalCode } from '../refusal-codes.js';

/** The codes that say the verifier could not decide, rather than refused. */
const TRANSIENT: ReadonlySet<string> = new Set<RefusalCode>([
  'did_unavailable',
  'bundle_unavailable',
  'status_unavailable',
  'deadline_exceeded',
  'runtime_error',
]);

/**
 * Whether `code` is a transient refusal code: the verifier could not decide because something it
 * depends on failed, and the same request may succeed later. `false` for every other code, and for
 * a value that is not a refusal code.
 */
export function isTransientRefusal(code: unknown): boolean {
  return typeof code === 'string' && TRANSIENT.has(code);
}
