/**
 * OpenSSL's verdict on a TLS client's certificate chain, by the one way Node offers its path
 * validation: a TLS handshake in this process. A server that trusts a set of anchors requires a
 * certificate of its client, the client presents the chain, and the server either takes the
 * connection or refuses it with the error OpenSSL's `X509_verify_cert` gave the chain for the
 * purpose of a TLS client, at OpenSSL's defaults and the machine's clock.
 *
 * This is the OpenSSL Node is built with, so it is another implementation of RFC 5280 §6 than the
 * verifier's own, sharing no code with it: `../x509-openssl-differential.test.ts` holds the
 * verifier's verdicts to it.
 *
 * Neither side turns certificate validation off. The server refuses a client whose chain does not
 * verify, which is the verdict read here, and the client verifies the server, whose one certificate
 * it trusts by name.
 */
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { connect, createServer, type Server, type TLSSocket } from 'node:tls';
import { buildTestCertificate, generateTestKey, testExtension, testName } from '../../testing-x509.js';
import { pem, pemKey } from './tls.js';

/** What OpenSSL made of a chain: accepted, or refused with its error's name, as Node gives it. */
export type OpenSslVerdict = { readonly accepted: true } | { readonly accepted: false; readonly error: string };

/** A client's chain and what it is checked against. */
export interface OpenSslQuestion {
  /** The chain the client presents, DER, leaf first. */
  readonly chain: readonly Uint8Array[];
  /** The leaf's private key: the handshake proves it. */
  readonly privateKey: CryptoKey;
  /** The trust anchors, DER. */
  readonly anchors: readonly Uint8Array[];
}

/** OpenSSL, asked about one chain at a time. */
export interface OpenSslOracle {
  /**
   * What OpenSSL makes of a chain. One question is answered at a time. A refusal that is not
   * OpenSSL's verdict on the chain, a handshake that failed for another reason, carries an `error`
   * that begins `HANDSHAKE:` or `CLIENT:`.
   */
  verdict(question: OpenSslQuestion): Promise<OpenSslVerdict>;
  close(): Promise<void>;
}

/** The name the oracle's server certificate carries, and its client asks for. */
const ORACLE_NAME = 'x509-openssl.test';

type Coded = Error & { code?: string };

/** Listen on a free port of the loopback, ready to be asked. */
export async function openSslOracle(): Promise<OpenSslOracle> {
  const key = await generateTestKey('P-256');
  const name = testName(ORACLE_NAME);
  const at = Date.now();
  const certificate = await buildTestCertificate(
    { issuer: name, subject: name, notBefore: at - 86_400_000, notAfter: at + 86_400_000, spki: key.spki, extensions: [testExtension.keyUsage(['digitalSignature'])] },
    key,
  );
  const identity = { key: await pemKey(key.privateKey), cert: pem(certificate) };
  // No session is kept or resumed: a resumed session checks no chain.
  const server: Server = createServer({ ...identity, requestCert: true, rejectUnauthorized: true, sessionTimeout: 0 });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;

  const verdict = async ({ chain, privateKey, anchors }: OpenSslQuestion): Promise<OpenSslVerdict> => {
    server.setSecureContext({ ...identity, ca: anchors.map(pem) });
    const clientKey = await pemKey(privateKey);
    return new Promise<OpenSslVerdict>((resolve) => {
      let client: TLSSocket | undefined;
      let unanswered: ReturnType<typeof setTimeout> | undefined;
      let done = false;
      const answer = (answered: OpenSslVerdict): void => {
        if (done) return;
        done = true;
        clearTimeout(unanswered);
        server.removeAllListeners('secureConnection');
        server.removeAllListeners('tlsClientError');
        client?.destroy();
        resolve(answered);
      };
      server.once('secureConnection', (socket) => {
        socket.destroy();
        answer({ accepted: true });
      });
      // The server names the chain's verification error on the socket before it refuses the
      // connection for it. A handshake that failed with none named failed for another reason.
      server.once('tlsClientError', (error: Coded, socket: TLSSocket) => {
        const refused = socket.authorizationError as unknown;
        answer({ accepted: false, error: typeof refused === 'string' ? refused : `HANDSHAKE:${error.code ?? error.message}` });
      });
      try {
        // The oracle's certificate is the client's one trust anchor, and names the server asked for.
        client = connect({ host: '127.0.0.1', port, servername: ORACLE_NAME, ca: identity.cert, key: clientKey, cert: chain.map(pem).join('') });
        // The server's side decides; a client torn down by the server's answer is no news.
        let failure: Coded | undefined;
        client.on('error', (error: Coded) => void (failure = error));
        // A guard against a hang, not a wait: a connection that closed with no word from the server is named, not left to the test's timeout.
        client.on('close', () => {
          if (done) return;
          unanswered = setTimeout(() => answer({ accepted: false, error: `CLIENT:${failure?.code ?? failure?.message ?? 'closed before the server answered'}` }), 5_000);
        });
      } catch (error) {
        answer({ accepted: false, error: `CLIENT:${(error as Coded).code ?? (error as Error).message}` });
      }
    });
  };

  return {
    verdict,
    close: async () => {
      server.close();
      await once(server, 'close');
    },
  };
}
