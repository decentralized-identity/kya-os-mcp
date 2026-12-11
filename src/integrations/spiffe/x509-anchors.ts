/**
 * The trust anchors of a trust domain, read from its bundle (SPIFFE Trust Domain and Bundle
 * §4.2.1): the certificate in the first `x5c` value of each entry whose `use` is `x509-svid`, when
 * it is standard base64 of a certificate in DER that is a CA and may sign.
 *
 * An entry that is not is passed over, and the operator is told why, once: a bundle source answers
 * on every request, and an entry it holds that this verifier cannot read would otherwise be told of
 * on each. What is told of a bundle is one line for each cause, from a closed set, with how many
 * entries it passed over for it. A bundle is remembered as one entry of a memory, by its trust
 * domain and the causes with their counts, which is all its lines say but for the words of a rule:
 * so a bundle of any size is told of once, and again only once what its lines would say changes.
 * The memory holds {@link TOLD_BUNDLES} bundles, and forgets the one told of longest ago first, so
 * what it takes is bounded whatever the sources serve; and every line goes through the pace of the
 * path (`../../utils/log-pace.ts`), by the trust domain the source answered for and the cause, so
 * that sources whose bundles outnumber the memory, or change on every answer, cannot fill the log.
 */

import { base64ToBytes } from '../../utils/base64.js';
import type { KeyLookup, LookupWait } from '../../utils/key-lookup.js';
import { tellPaced } from '../../utils/log-pace.js';
import { sanitizeForMessage } from '../../utils/message-text.js';
import { entriesOf, lookUpBundle, type TrustBundleSource } from '../../utils/trust-bundle.js';
import { BoundedCache } from '../../utils/ttl-cache.js';
import { DerError, MAX_DER_BYTES, type DerRule } from './der.js';
import { parseCertificate, type ParsedCertificate } from './x509-certificate.js';
import { KeptReadings } from './x509-parses.js';
import { isSigning } from './x509-path.js';

/** The longest `x5c` value read: standard base64 of a certificate of {@link MAX_DER_BYTES}. */
const MAX_X5C_LENGTH = Math.ceil(MAX_DER_BYTES / 3) * 4;
const STANDARD_BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
/** How many bundles, each by its trust domain and what of it was passed over, the log remembers having told of. */
export const TOLD_BUNDLES = 256;

/** What of a bundle the log is told of: the anchors it reads, and each entry it passes over. */
export interface X509Anchors {
  readonly anchors: ParsedCertificate[];
  readonly passedOver: readonly PassedOver[];
}

/**
 * Why an entry was passed over, from a closed set: no certificate in its `x5c`, one longer than a
 * certificate is read to, one not in standard base64, one that breaks a rule DER or RFC 5280 sets,
 * one not read as DER at all, or one that is no CA that may sign.
 */
export type PassedOverCause = 'no-certificate' | 'too-long' | 'not-base64' | `not-der ${DerRule}` | 'unread' | 'not-a-signing-ca';

/** An entry of a bundle that is no trust anchor this verifier reads, and why. */
export interface PassedOver {
  readonly cause: PassedOverCause;
  /** Why, in the log's words, which may name what was read, such as an OID. */
  readonly why: string;
}

/**
 * The trust anchors of `trustDomain`, as every bundle lookup answers ({@link lookUpBundle}). What
 * each entry's certificate reads as is kept by a digest of its `x5c` value (`./x509-parses.ts`), so
 * a bundle a source answers with again costs a digest of each entry, whatever its owner wrote.
 */
export async function x509Authorities(bundles: TrustBundleSource, trustDomain: string, wait: LookupWait): Promise<KeyLookup<X509Anchors>> {
  const looked = await lookUpBundle(bundles, trustDomain, undefined, 'x509-svid', wait, (bundle) =>
    entriesOf(bundle, 'x509-svid').map((jwk): unknown => jwk.x5c?.[0]),
  );
  if (!looked.ok) return looked;
  const anchors: ParsedCertificate[] = [];
  const passedOver: PassedOver[] = [];
  for (const encoded of looked.key) {
    const read = await anchorOf(encoded);
    if ('cause' in read) passedOver.push(read);
    else anchors.push(read);
  }
  return { ok: true, key: { anchors, passedOver } };
}

/** The bundles told of, by their trust domain and what their lines say, the one told of longest ago first. */
const toldBundles = new BoundedCache<true>({ maxEntries: TOLD_BUNDLES });

/**
 * Tell the operator of the entries of `trustDomain`'s bundle passed over, one line for each cause,
 * unless the bundle was told of with as many passed over for each cause, in whatever order, and is
 * still remembered. A bundle that passes over none takes no room in the memory.
 *
 * The memory knows a bundle by what its lines say: two bundles whose entries passed over differ
 * only in what no line says, which entries they are, or the value a rule's words name, are one to
 * it, and the second is not told of again while the first is remembered. That costs a line that
 * would say no more, or a value in its words; a bundle the memory forgets is told of again, as
 * every one is once the memory is full, at the pace of the path.
 */
export function tellPassedOver(tag: string, trustDomain: string, passedOver: readonly PassedOver[]): void {
  if (passedOver.length === 0) return;
  const byCause = new Map<PassedOverCause, { count: number; why: string }>();
  for (const { cause, why } of passedOver) {
    const seen = byCause.get(cause);
    if (seen === undefined) byCause.set(cause, { count: 1, why });
    else seen.count += 1;
  }
  const key = [trustDomain, ...[...byCause].map(([cause, { count }]) => `${cause} ${count}`).sort()].join('\n');
  if (toldBundles.peek(key) !== undefined) return;
  toldBundles.set(key, true, Number.POSITIVE_INFINITY);
  const named = sanitizeForMessage(trustDomain, 255);
  for (const [cause, { count, why }] of byCause) {
    const said = sanitizeForMessage(why, 255);
    tellPaced({
      key: `${tag} passed over\n${trustDomain}\n${cause}`,
      tag,
      line: `${tag} passed over ${count === 1 ? 'an entry' : `${count} entries`} of the bundle of ${named}: ${said}`,
      counted: `lines of entries of the bundle of ${named} passed over: ${said}`,
    });
  }
}

/** What each `x5c` value read as, by its digest. */
const readAnchors = new KeptReadings<ParsedCertificate | PassedOver>();
const utf8 = new TextEncoder();

/** The trust anchor in an entry's first `x5c` value, or why there is none, read once while it is kept. */
function anchorOf(encoded: unknown): Promise<ParsedCertificate | PassedOver> | PassedOver {
  if (typeof encoded !== 'string') return { cause: 'no-certificate', why: 'it holds no certificate in its x5c' };
  if (encoded.length > MAX_X5C_LENGTH) return { cause: 'too-long', why: `its certificate is longer than ${MAX_DER_BYTES} bytes` };
  return readAnchors.of(utf8.encode(encoded), () => readAnchor(encoded));
}

/** The trust anchor in an `x5c` value no longer than a certificate is read to, or why there is none. */
function readAnchor(encoded: string): ParsedCertificate | PassedOver {
  if (!STANDARD_BASE64.test(encoded)) return { cause: 'not-base64', why: 'its certificate is not standard base64' };
  let certificate: ParsedCertificate;
  try {
    certificate = parseCertificate(base64ToBytes(encoded));
  } catch (error) {
    return { cause: error instanceof DerError ? `not-der ${error.rule}` : 'unread', why: `its certificate is ${derRuleBroken(error)}` };
  }
  return isSigning(certificate, true) ? certificate : { cause: 'not-a-signing-ca', why: 'its certificate is no CA that may sign' };
}

/** What the operator is told of a certificate the reader refused: the DER rule it broke. */
export function derRuleBroken(error: unknown): string {
  return error instanceof DerError ? `not DER as RFC 5280 has one written: ${error.message}` : 'not a certificate it can read';
}
