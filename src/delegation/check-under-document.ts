/**
 * The one way a proof is checked under a DID document a resolver gives. A resolver may keep a
 * document for minutes, and a DID may change its key in that time: a proof by the new key then
 * fails under the document kept, though it is good. So a check that fails is made once more, under
 * a document read anew, where the resolver can read one ({@link DIDResolver.resolveAnew}). A
 * resolver that cannot leaves the first answer standing, and so does a read that finds nothing or
 * has no time left. The library's own resolvers bound how often a failed proof has them read a DID.
 *
 * It mends a proof refused too soon, and never one taken too long: a proof by the key a DID has
 * changed from verifies under the document kept, so it is taken until that document is read again.
 */

import { logger } from '../logging/index.js';
import type { RefusalCode } from '../refusal-codes.js';
import { describeValue } from '../utils/describe-value.js';
import type { MaybeUnchecked } from '../utils/refusal.js';
import { loggedWords } from '../utils/thrown-words.js';
import { resolveExplained, type ExplainedResolution } from './did-resolution-failure.js';
import { DID_RESOLUTION_TIMEOUT_MS, resolutionDeadline, resolveWithinLimits, type ResolutionDeadline } from './did-resource-limits.js';
import type { DIDDocument, DIDResolver } from './vc-verifier.types.js';

/** What {@link checkUnderDocument} came to. */
export type UnderDocument<T> =
  /** What the check found, under the last document it was made under. */
  | { readonly checked: T }
  /** No document was found, with the code of a refusal, what its reason ends with, and whether that says only that it could not be read. */
  | ({ readonly code: RefusalCode; readonly why: string } & MaybeUnchecked)
  /** The resolver threw, or did not answer in time: what it threw, for the caller to word. */
  | { readonly threw: unknown };

/**
 * Resolve `did` through `resolver` for its key `key`, as `resolveExplained` does, and make `check`
 * under the document found; when that is not `valid`, make it once more under a document read anew.
 * The two resolutions share one deadline of `timeoutMs`. What `check` throws is thrown.
 */
export async function checkUnderDocument<T extends { readonly valid: boolean }>(
  resolver: DIDResolver,
  did: string,
  key: unknown,
  timeoutMs: number = DID_RESOLUTION_TIMEOUT_MS,
  check: (document: DIDDocument) => Promise<T> | T,
): Promise<UnderDocument<T>> {
  const deadline = resolutionDeadline(timeoutMs);
  try {
    let resolved: ExplainedResolution;
    try {
      resolved = await resolveExplained(resolver, did, key, deadline);
    } catch (threw) {
      return { threw };
    }
    if (resolved.document === null) {
      const { code, why, unchecked } = resolved;
      return { code, why, ...(unchecked && { unchecked }) };
    }
    const checked = await check(resolved.document);
    if (checked.valid) return { checked };
    const anew = await documentAnew(resolver, did, key, deadline);
    return { checked: anew === undefined || anew === resolved.document ? checked : await check(anew) };
  } finally {
    deadline.clear();
  }
}

/** `did`'s document read anew, or `undefined` where `resolver` cannot read one, finds none, throws, or has no time left. */
async function documentAnew(resolver: DIDResolver, did: string, key: unknown, within: ResolutionDeadline): Promise<DIDDocument | undefined> {
  const { resolveAnew } = resolver;
  if (typeof resolveAnew !== 'function') return undefined;
  try {
    const anew = await resolveWithinLimits({ resolve: (asked) => resolveAnew.call(resolver, asked) }, did, key, within);
    return anew.status === 'found' ? anew.document : undefined;
  } catch (error) {
    logger.debug(`[kya-os] Reading the document of ${describeValue(did)} anew failed: ${loggedWords(error)}`);
    return undefined;
  }
}
