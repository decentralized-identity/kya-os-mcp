/**
 * Where the chain of an X.509-SVID comes from: the TLS connection its caller is on.
 *
 * A certificate chain is public. Every peer its workload has connected to has seen it, and so has
 * every proxy and log on the way, and anyone who has seen one can send it. What makes a chain name
 * the one who sent it is the TLS handshake, in which the sender signed with the leaf's private
 * key. So a verifier is handed the connection's own socket, and reads the peer chain from it
 * itself: what it reads is what the handshake proved, and no step of the host's stands between.
 *
 * A chain handed over as bytes carries no such proof, and the natural place a host finds one is
 * the wrong one: a forwarded client certificate header (`X-Forwarded-Client-Cert`,
 * `X-SSL-Client-Cert`), which any caller can write unless a proxy in front strips and sets it on
 * every request. Bytes are therefore refused, as `unauthenticated`, unless the host sets
 * `trustCallerSuppliedChain`: its own statement that a TLS handshake it trusts authenticated those
 * bytes, as a proxy that terminates mutual TLS and overwrites the header does, or a runtime whose
 * TLS layer hands the chain over as bytes. The option's name is what a reviewer greps for.
 */

import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { isListOf } from '../../utils/guards.js';
import { BoundedCache } from '../../utils/ttl-cache.js';
import { MAX_DER_BYTES, sameBytes } from './der.js';

/** The most certificates a chain may hold, leaf first, root included or not. */
export const MAX_X509_CHAIN_LENGTH = 8;

/**
 * The socket of a TLS connection, as far as its peer's chain is read from it: Node's
 * `tls.TLSSocket`, which the `socket` of a request to an HTTPS server is. The `socket` of a request
 * to an HTTP/2 server is an object of each stream's own that Node's compatibility layer makes, and
 * it answers both methods from the session's socket, so it is taken as it is: the verdict on a
 * chain is kept by the chain, not by the object it was read from. The server asks for a client
 * certificate (`requestCert: true`); whether it also checks one against a CA store of its own
 * (`rejectUnauthorized`) makes no difference here, since the chain is checked against the trust
 * domain's bundle.
 *
 * Node keeps a peer's intermediates only so far, as Node 20 and 22 behave:
 *
 * - `socket.getPeerX509Certificate()` takes them: after it is called once, the socket answers the
 *   leaf alone, to that method and to `getPeerCertificate(true)` alike. A host that wants the
 *   chain for itself reads it with `getPeerCertificate(true)`, which may be asked any number of
 *   times, and the verifier asks nothing else.
 * - A resumed session, of TLS 1.2 or 1.3, carries the leaf alone: the client sends no chain again.
 *   Node's HTTPS and TLS servers resume sessions by default, by TLS 1.3 tickets and TLS 1.2 ones,
 *   and an agent at its defaults resumes them, so a client's second connection is resumed.
 *
 * In either case a leaf an authority of the bundle signed itself still verifies. One that needs an
 * intermediate is refused: as `resumed` on a session the socket says it resumed, and the
 * operator's log names the fix once for the connection, and as `chain` otherwise. A server for workloads whose SVIDs come
 * through an intermediate, as under a SPIRE upstream authority, resumes no session: it is created
 * with `secureOptions: crypto.constants.SSL_OP_NO_TICKET`, which ends both kinds of ticket, and
 * keeps no session store, since a TLS 1.2 server that handles `newSession` and `resumeSession`, as
 * Node documents for sharing sessions across a cluster, still resumes a session by its ID with
 * that set. Its `sessionTimeout: 0` does not end resumption, since a TLS 1.3 ticket is resumed
 * whatever it says.
 */
export interface TlsPeer {
  /**
   * The certificate the peer presented in the handshake, with `detailed` each linked to its issuer
   * by `issuerCertificate`; an empty object when it presented none.
   */
  getPeerCertificate(detailed: true): unknown;
  /** Whether the connection resumed an earlier TLS session, whose peer chain is its leaf alone. */
  isSessionReused?(): boolean;
  /**
   * The Finished message this end sent in the connection's handshake, which tells one connection
   * from another, and which every stream of an HTTP/2 connection answers alike. It is asked only to
   * tell the operator of a connection once ({@link firstAskOf}).
   */
  getFinished?(): unknown;
}

/**
 * What a refusal says of a chain handed over as bytes to a verifier not told to take them, in the
 * verifier's words and none of the chain's.
 */
export const UNAUTHENTICATED_CHAIN_DETAIL =
  'a certificate chain was handed over as bytes, which say nothing of who sent them: pass the socket of the TLS connection the call arrived on, ' +
  'or set trustCallerSuppliedChain where a TLS handshake this host trusts authenticated those bytes';

/**
 * The certificate chain a TLS peer presented, leaf first, from what Node's `tls` hands over:
 * `socket.getPeerCertificate(true)`, or an `X509Certificate`. Either is read the same way, as an
 * object with `raw` DER bytes and an `issuerCertificate` that links to the next. Prefer the
 * first: asking a socket for an `X509Certificate` takes its peer's intermediates ({@link TlsPeer}). The
 * walk stops at a link back to an object already read or to bytes already read, as at a root
 * that links to itself, and after one more certificate than {@link MAX_X509_CHAIN_LENGTH}, which
 * the verifier then refuses. Each certificate's bytes are copied. It never throws: what was read
 * before a getter threw is the chain, and a peer with no certificate gives `[]`.
 *
 * A verifier reads a socket by this itself. The bytes it gives are for a host's own use, its
 * record or a token it binds to the leaf: handed back to a verifier they are bytes like any other.
 */
export function peerCertificateChain(peer: unknown): Uint8Array[] {
  const chain: Uint8Array[] = [];
  const seen = new Set<unknown>();
  try {
    for (let current: unknown = peer; chain.length <= MAX_X509_CHAIN_LENGTH && typeof current === 'object' && current !== null && !seen.has(current); ) {
      seen.add(current);
      const raw: unknown = (current as { raw?: unknown }).raw;
      if (!(raw instanceof Uint8Array) || raw.length === 0) break;
      const bytes = new Uint8Array(raw);
      if (chain.some((earlier) => sameBytes(earlier, bytes))) break;
      chain.push(bytes);
      current = (current as { issuerCertificate?: unknown }).issuerCertificate;
    }
  } catch {
    // A getter that threw ends the walk; what it read before stands.
  }
  return chain;
}

/**
 * The chain a verifier was handed, as copies of its certificates, or why there is none to verify:
 * `unauthenticated` for bytes it was not told to take, and `malformed` for what is no chain of
 * one to eight certificates, each of no more than {@link MAX_DER_BYTES}.
 */
export type PresentedChain = Uint8Array[] | 'malformed' | 'unauthenticated';

/**
 * Read the chain `peer` stands for: the peer chain of a TLS connection, read from its socket, or
 * a list of certificates, taken only when the verifier `takesBytes`. Whether a list is one to
 * take is decided before any of it is read. It never throws: a socket that throws when it is
 * asked, or is no socket, has no chain.
 */
export function presentedChain(peer: unknown, takesBytes: boolean): PresentedChain {
  try {
    if (Array.isArray(peer)) return takesBytes ? chainOf(peer) : 'unauthenticated';
    const socket = peer as Partial<TlsPeer> | null | undefined;
    if (typeof socket?.getPeerCertificate !== 'function') return 'malformed';
    return chainOf(peerCertificateChain(socket.getPeerCertificate(true)));
  } catch {
    return 'malformed';
  }
}

/**
 * Whether `peer` is the socket of a connection that resumed an earlier TLS session: one that says
 * so, `true`, when it is asked. It never throws: a list of certificates, a socket that does not
 * say, and one that throws when it is asked, resumed none it can be told of.
 */
export function resumedSession(peer: unknown): boolean {
  try {
    if (Array.isArray(peer)) return false;
    const socket = peer as Partial<TlsPeer> | null | undefined;
    return typeof socket?.isSessionReused === 'function' && socket.isSessionReused() === true;
  } catch {
    return false;
  }
}

/** How many connections, by their handshakes, {@link firstAskOf} remembers having been asked of. */
export const REMEMBERED_HANDSHAKES = 1024;
/** The handshakes asked of, the one asked of longest ago first. */
const handshakesAsked = new BoundedCache<true>({ maxEntries: REMEMBERED_HANDSHAKES });
const socketsAsked = new WeakSet<object>();

/**
 * Whether `peer`'s connection is asked of here for the first time: what the operator is told once
 * for a connection is told when this answers `true`. A connection is told apart by the Finished
 * message of its handshake, when its socket answers one, which the sockets of every stream of an
 * HTTP/2 connection do alike, and by the object handed over otherwise. At most
 * {@link REMEMBERED_HANDSHAKES} handshakes are remembered, the one asked of longest ago forgotten
 * first, and a socket object while it lives. A peer that cycles more connections than that is told
 * of again on each, so what the log is told is paced too (`./x509-told.ts`). It
 * never throws.
 */
export function firstAskOf(peer: TlsPeer): boolean {
  let finished: unknown;
  try {
    finished = typeof peer.getFinished === 'function' ? peer.getFinished() : undefined;
  } catch {
    finished = undefined;
  }
  if (!(finished instanceof Uint8Array) || finished.length === 0) {
    if (socketsAsked.has(peer)) return false;
    socketsAsked.add(peer);
    return true;
  }
  const handshake = base64urlEncodeFromBytes(finished);
  if (handshakesAsked.peek(handshake) !== undefined) return false;
  handshakesAsked.set(handshake, true, Number.POSITIVE_INFINITY);
  return true;
}

/** `certificates` as a chain of copies, when it is one to eight of them, each of a size a certificate may be. */
function chainOf(certificates: readonly unknown[]): PresentedChain {
  const isCertificate = (entry: unknown): entry is Uint8Array => entry instanceof Uint8Array && entry.length > 0 && entry.length <= MAX_DER_BYTES;
  if (certificates.length === 0 || certificates.length > MAX_X509_CHAIN_LENGTH || !isListOf(certificates, isCertificate)) return 'malformed';
  return certificates.map((entry) => new Uint8Array(entry));
}
