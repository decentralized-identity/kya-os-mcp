/**
 * The path rules of an X.509-SVID are tested on a chain's bytes, which is all they read. A
 * verifier takes bytes only from a host that vouches for where they came from, so these tests
 * say they do.
 */
import { verifyX509Svid, type X509SvidResult, type X509SvidVerifyOptions } from '../../x509-svid.js';

/** Verify `chain`, handed over as bytes, as a host that says a TLS handshake authenticated it has it verified. */
export function verifyChain(chain: unknown, options: X509SvidVerifyOptions): Promise<X509SvidResult> {
  return verifyX509Svid(chain as readonly Uint8Array[], { ...options, trustCallerSuppliedChain: true });
}
