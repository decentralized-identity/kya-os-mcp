/**
 * What the operator is told of a peer chain the X.509-SVID verifier refuses, at the pace of the
 * verification path (`../../utils/log-pace.ts`), each line by a key no presenter chose.
 *
 * Each connection is told of once by its own memory (`firstAskOf` of `./x509-peer.ts`), but a peer
 * can open connections faster than any memory of them forgets, so it is the pace that keeps a peer
 * that cycles connections from filling the log.
 */

import { tellPaced } from '../../utils/log-pace.js';
import { sanitizeForMessage } from '../../utils/message-text.js';
import type { DerRule } from './der.js';

/** What the X.509-SVID verifier's lines open with. */
export const X509_LOG_TAG = '[x509-svid]';

/**
 * Tell of a leaf of `trustDomain` refused on a resumed session: paced by the trust domain, which
 * the bundle source has answered for by then, so no peer can make another key of it.
 */
export function tellResumed(trustDomain: string, line: string): void {
  tellPaced({
    key: `x509-svid resumed\n${trustDomain}`,
    tag: X509_LOG_TAG,
    line,
    counted: `X.509-SVIDs of ${sanitizeForMessage(trustDomain, 255)} refused on a resumed session`,
  });
}

/**
 * Tell of a peer chain refused as malformed, paced by the rule it broke, from a closed set, or none
 * for a certificate not read as DER, and by whether its leaf broke it. Nothing of a chain that does
 * not parse was checked, so nothing it names is a key: not the trust domain its leaf names, and not
 * an OID the rule's words name, which stands in `line` alone.
 */
export function tellMalformed(rule: DerRule | undefined, leaf: boolean, line: string): void {
  const certificate = leaf ? 'leaf' : 'certificate past the leaf';
  tellPaced({
    key: `x509-svid malformed\n${rule ?? 'unread'}\n${leaf ? 'leaf' : 'past the leaf'}`,
    tag: X509_LOG_TAG,
    line,
    counted: `malformed chains of this kind, whose ${certificate} ${rule === undefined ? 'is not a certificate it can read' : `broke the rule ${rule}`}`,
  });
}
