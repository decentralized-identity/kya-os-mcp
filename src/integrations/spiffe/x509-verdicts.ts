/**
 * The verdict a path search reached on a peer chain, kept by what decides it.
 *
 * A kept-alive connection carries many requests, each of which asks the verifier again. A peer
 * that sends a chain made to cost the path search would have it searched on every one of them. So
 * the verdict of a search is kept, and given again while everything it was reached from holds.
 *
 * It is kept by what decides it, not by the connection: a SHA-256 digest of the chain, each
 * certificate's DER in order, of the trust anchors, in the order they are tried, and of the clock
 * skew allowed. So a rotation of the bundle, an anchor taken out of it, a renegotiation that
 * changes the peer's chain, or another skew, is searched again. And a request on an HTTP/2 stream,
 * whose socket Node's compatibility layer hands over as an object of the stream's own, finds the
 * verdict as a request on the same HTTP/1.1 connection does, as does the same chain on another
 * connection of a pool. No host has to hand over anything but the request's socket.
 *
 * On each hit the clock is held against every certificate's window, the chain's and the anchors',
 * by the reading of a window the search makes itself ({@link windowBreach}). A verdict is given
 * again only while the clock stands as it did against each bound, so none has expired or come into
 * its window since. The search reads nothing else, so a verdict given again is the one a search
 * would reach.
 *
 * At most {@link MAX_KEPT_VERDICTS} are kept, and the one least recently given is dropped first. A
 * peer that cycles chains can push out another peer's verdict, which costs that peer one search
 * again, never another verdict. Nothing of a connection is kept here: whether its session was
 * resumed is asked on every request, before a verdict is looked for.
 */

import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { sha256 } from '../../utils/digest.js';
import type { ParsedCertificate } from './x509-certificate.js';
import { windowBreach } from './x509-path.js';

/** The most verdicts kept at once. */
export const MAX_KEPT_VERDICTS = 1024;

/** What a path search's verdict rests on. */
export interface VerdictGrounds {
  /** The peer chain, leaf first. */
  readonly chain: readonly ParsedCertificate[];
  /** The trust anchors, in the order they are tried. */
  readonly anchors: readonly ParsedCertificate[];
  /** The clock, in epoch milliseconds. */
  readonly nowMs: number;
  /** The clock skew allowed, in milliseconds. */
  readonly toleranceMs: number;
}

interface Kept {
  readonly standing: string;
  readonly verdict: unknown;
}

/** Each verdict kept, by the key of its grounds, the least recently given first. */
const kept = new Map<string, Kept>();

/** The key a verdict on `grounds` is kept by: a digest of everything on them but the clock. */
export async function verdictKey({ chain, anchors, toleranceMs }: VerdictGrounds): Promise<string> {
  const parts: Uint8Array[] = [];
  for (const certificates of [chain, anchors]) {
    parts.push(lengthOf(certificates.length));
    for (const { der } of certificates) parts.push(lengthOf(der.length), der);
  }
  const skew = new TextEncoder().encode(String(toleranceMs));
  parts.push(lengthOf(skew.length), skew);
  const bytes = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    bytes.set(part, offset);
    offset += part.length;
  }
  return base64urlEncodeFromBytes(await sha256(bytes));
}

/** The verdict kept by `key`, as a copy, when the clock stands as it did against every window on `grounds`; `undefined` otherwise. */
export function keptVerdict<V>(key: string, grounds: VerdictGrounds): V | undefined {
  const found = kept.get(key);
  if (found === undefined || found.standing !== standingOf(grounds)) return undefined;
  kept.delete(key);
  kept.set(key, found);
  return structuredClone(found.verdict) as V;
}

/** Keep `verdict` by `key`, in place of any kept by it before, dropping the least recently given past {@link MAX_KEPT_VERDICTS}. */
export function keepVerdict(key: string, grounds: VerdictGrounds, verdict: unknown): void {
  kept.delete(key);
  while (kept.size >= MAX_KEPT_VERDICTS) {
    const [oldest] = kept.keys();
    if (oldest === undefined) break;
    kept.delete(oldest);
  }
  kept.set(key, { standing: standingOf(grounds), verdict: structuredClone(verdict) });
}

/** How many verdicts are kept now. */
export function keptVerdictCount(): number {
  return kept.size;
}

/** Where the clock stands against the window of every certificate, the chain's then the anchors', as the search reads each. */
function standingOf({ chain, anchors, nowMs, toleranceMs }: VerdictGrounds): string {
  return [...chain, ...anchors].map((certificate) => windowBreach(certificate, { nowMs, toleranceMs }) ?? 'within').join(' ');
}

/** `length` as four octets, big-endian: what keeps two lists of certificates from reading as one. */
function lengthOf(length: number): Uint8Array {
  const octets = new Uint8Array(4);
  new DataView(octets.buffer).setUint32(0, length);
  return octets;
}
