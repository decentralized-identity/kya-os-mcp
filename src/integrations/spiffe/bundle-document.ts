/**
 * The trust bundle of one trust domain, read from its SPIFFE bundle document (SPIFFE Trust Domain
 * and Bundle §4): the JWK set `{ keys }` a bundle endpoint serves and
 * `spire-server bundle show -format spiffe` prints, which holds the authorities of every kind of
 * SVID the trust domain issues.
 */

import type { JWK } from 'jose';
import { deadlineOption } from '../../utils/bounded-wait.js';
import { functionOption } from '../../utils/function-option.js';
import { isRecord } from '../../utils/guards.js';
import { parseSpiffeId } from '../../utils/spiffe-id.js';
import type { TrustBundleSource } from '../../utils/trust-bundle.js';

/** Options for {@link bundleDocumentSource}. */
export interface BundleDocumentSourceOptions {
  /** The trust domain the document is the bundle of, e.g. `lab.example`. */
  trustDomain: string;
  /**
   * Reads the document, parsed: a file, a URL or a command's output. Every question about the trust
   * domain asked while it reads is answered from that one read, so tokens that arrive together cost
   * one read, whatever they are. A question asked once it has settled reads again, unless the read
   * is younger than `maxAgeMs`, so a rotation of its authorities is seen at the next read.
   */
  read: () => unknown | Promise<unknown>;
  /**
   * How long a read that gave a bundle document answers later questions too, in milliseconds,
   * counted from when it began: a length of time a timer can keep, 0 or more (default 0, which
   * reuses a read only for the questions asked while it is under way). A read that fails, or gives
   * no bundle document, is never reused. A copy is reused whatever `kid` a token names, so an
   * authority published after the copy was read is not seen until the copy is `maxAgeMs` old: SPIRE
   * publishes an authority in the bundle before it signs with it, so a few seconds lose nothing and
   * keep a stream of tokens from costing one read each.
   */
  maxAgeMs?: number;
}

/**
 * The {@link TrustBundleSource} of one trust domain, over its bundle document. Asked about that
 * trust domain, it answers the document's `keys` as they are, since each verifier reads only the
 * entries of its own `use`, from a read made for the question or shared with it ({@link
 * BundleDocumentSourceOptions.read}); asked about any other, it answers `undefined` and reads
 * nothing.
 *
 * A document that is not one, with no list of `keys`, rejects, as a read that fails does: the
 * source has not said the trust domain is unknown, and a verifier refuses as `unavailable`.
 *
 * @throws {TypeError} when `trustDomain` is not a trust domain name, or `read` is not a function.
 * @throws {RangeError} when `maxAgeMs` is given and is not a length of time a timer can keep, 0 or more.
 */
export function bundleDocumentSource(options: BundleDocumentSourceOptions): TrustBundleSource {
  if (!isRecord(options)) throw new TypeError('bundleDocumentSource takes the trust domain a bundle document is of, and how to read it: { trustDomain, read }');
  const { trustDomain, read } = options;
  if (typeof trustDomain !== 'string' || parseSpiffeId(`spiffe://${trustDomain}`)?.trustDomain !== trustDomain) {
    throw new TypeError('bundleDocumentSource: trustDomain must be a trust domain name, e.g. lab.example');
  }
  functionOption('read', read);
  const maxAgeMs = deadlineOption('maxAgeMs', options.maxAgeMs, 0);

  const readKeys = async (): Promise<JWK[]> => {
    const document: unknown = await read();
    if (!isRecord(document) || !Array.isArray(document.keys)) {
      throw new TypeError(`The bundle document read for ${trustDomain} is not a SPIFFE bundle document: it holds no list of keys`);
    }
    return document.keys as JWK[];
  };
  // The read under way, or the last that gave a bundle document, with when it began on the
  // monotonic clock. A read that fails is let go as it fails, so no question after it is answered from it.
  let held: { keys: Promise<JWK[]>; began: number; settled: boolean } | undefined;
  return (asked) => {
    if (asked !== trustDomain) return Promise.resolve(undefined);
    const now = performance.now();
    if (held !== undefined && (!held.settled || now - held.began < maxAgeMs)) return held.keys;
    const reading = { keys: readKeys(), began: now, settled: false };
    held = reading;
    reading.keys.then(
      () => {
        reading.settled = true;
      },
      () => {
        if (held === reading) held = undefined;
      },
    );
    return reading.keys;
  };
}
