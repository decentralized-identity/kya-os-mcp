/**
 * The trust bundle of one trust domain, read from its SPIFFE bundle document (SPIFFE Trust Domain
 * and Bundle §4): the JWK set `{ keys }` a bundle endpoint serves and
 * `spire-server bundle show -format spiffe` prints, which holds the authorities of every kind of
 * SVID the trust domain issues.
 */

import type { JWK } from 'jose';
import { functionOption } from '../../utils/function-option.js';
import { isRecord } from '../../utils/guards.js';
import { parseSpiffeId } from '../../utils/spiffe-id.js';
import type { TrustBundleSource } from '../../utils/trust-bundle.js';

/** Options for {@link bundleDocumentSource}. */
export interface BundleDocumentSourceOptions {
  /** The trust domain the document is the bundle of, e.g. `lab.example`. */
  trustDomain: string;
  /**
   * Reads the document, parsed: a file, a URL or a command's output. It is called again on every
   * question about the trust domain, so a rotation of its authorities is seen at once.
   */
  read: () => unknown | Promise<unknown>;
}

/**
 * The {@link TrustBundleSource} of one trust domain, over its bundle document. Asked about that
 * trust domain, it reads the document again and answers its `keys` as they are, since each
 * verifier reads only the entries of its own `use`; asked about any other, it answers `undefined`
 * and reads nothing.
 *
 * A document that is not one, with no list of `keys`, rejects, as a read that fails does: the
 * source has not said the trust domain is unknown, and a verifier refuses as `unavailable`.
 *
 * @throws {TypeError} when `trustDomain` is not a trust domain name, or `read` is not a function.
 */
export function bundleDocumentSource(options: BundleDocumentSourceOptions): TrustBundleSource {
  if (!isRecord(options)) throw new TypeError('bundleDocumentSource takes the trust domain a bundle document is of, and how to read it: { trustDomain, read }');
  const { trustDomain, read } = options;
  if (typeof trustDomain !== 'string' || parseSpiffeId(`spiffe://${trustDomain}`)?.trustDomain !== trustDomain) {
    throw new TypeError('bundleDocumentSource: trustDomain must be a trust domain name, e.g. lab.example');
  }
  functionOption('read', read);
  return async (asked) => {
    if (asked !== trustDomain) return undefined;
    const document: unknown = await read();
    if (!isRecord(document) || !Array.isArray(document.keys)) {
      throw new TypeError(`The bundle document read for ${trustDomain} is not a SPIFFE bundle document: it holds no list of keys`);
    }
    return document.keys as JWK[];
  };
}
