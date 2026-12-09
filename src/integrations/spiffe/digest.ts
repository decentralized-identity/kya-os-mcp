/**
 * The digest of a signed document, written as every digest in this package is
 * ({@link Sha256Digest}): SHA-256 over the document's RFC 8785 form.
 */

import { canonicalizeJsonBytes } from '../../utils/canonical-json.js';
import { sha256Digest, type Sha256Digest } from '../../utils/digest.js';

/**
 * The digest of a signed document: SHA-256 over its RFC 8785 form, proof included. Two parties
 * holding the same document name it by the same digest whatever order its members arrived in.
 *
 * It rejects, and never throws, when the document has no canonical JSON form.
 */
export async function documentDigest(document: Record<string, unknown>): Promise<Sha256Digest> {
  return sha256Digest(canonicalizeJsonBytes(document));
}
