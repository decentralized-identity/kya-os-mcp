/**
 * A stand-in for the socket of a TLS connection, as an X.509-SVID verifier reads its peer from one.
 * `./testing-x509.ts` re-exports it. Nothing here is for production.
 */

import type { TlsPeer } from './x509-peer.js';

/** How a {@link testTlsPeer} connection was made. */
export interface TestTlsPeerOptions {
  /** It resumed an earlier session, as Node's `isSessionReused()` answers (default `false`). */
  resumed?: boolean;
}

/**
 * A stand-in for the socket of a TLS connection whose peer presented `chain`, leaf first: it
 * answers the peer's certificate as Node's `tls.TLSSocket` does, each linked to the next and the
 * last to itself, and whether it resumed a session. For tests alone: no handshake proved the key
 * of a chain it is made from.
 */
export function testTlsPeer(chain: readonly Uint8Array[], options: TestTlsPeerOptions = {}): TlsPeer {
  type Linked = { raw: Uint8Array; issuerCertificate?: Linked };
  let peer: Linked | undefined;
  for (const raw of [...chain].reverse()) {
    const certificate: Linked = { raw: new Uint8Array(raw) };
    certificate.issuerCertificate = peer ?? certificate;
    peer = certificate;
  }
  const resumed = options.resumed === true;
  return { getPeerCertificate: () => peer ?? {}, isSessionReused: () => resumed };
}
