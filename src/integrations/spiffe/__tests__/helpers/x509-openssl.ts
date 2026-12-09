/**
 * OpenSSL's verdict on a TLS client's certificate chain, by the one way Node offers its path
 * validation: a TLS handshake in this process. A server that trusts a set of anchors asks its
 * client for a certificate and refuses none, the client presents the chain, and the server reports
 * what OpenSSL's `X509_verify_cert` made of it for the purpose of a TLS client, at OpenSSL's
 * defaults and the machine's clock.
 *
 * This is the OpenSSL Node is built with, so it is another implementation of RFC 5280 §6 than the
 * verifier's own, sharing no code with it: `../x509-openssl-differential.test.ts` holds the
 * verifier's verdicts to it.
 */
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { connect, createServer, type Server } from 'node:tls';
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
  /** What OpenSSL makes of a chain. One question is answered at a time. */
  verdict(question: OpenSslQuestion): Promise<OpenSslVerdict>;
  close(): Promise<void>;
}

/** Listen on a free port of the loopback, ready to be asked. */
export async function openSslOracle(): Promise<OpenSslOracle> {
  const key = await generateTestKey('P-256');
  const name = testName('x509-openssl oracle');
  const at = Date.now();
  const certificate = await buildTestCertificate(
    { issuer: name, subject: name, notBefore: at - 86_400_000, notAfter: at + 86_400_000, spki: key.spki, extensions: [testExtension.keyUsage(['digitalSignature'])] },
    key,
  );
  const identity = { key: await pemKey(key.privateKey), cert: pem(certificate) };
  // No session is kept or resumed: a resumed session checks no chain.
  const server: Server = createServer({ ...identity, requestCert: true, rejectUnauthorized: false, sessionTimeout: 0 });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address() as AddressInfo;

  const verdict = async ({ chain, privateKey, anchors }: OpenSslQuestion): Promise<OpenSslVerdict> => {
    server.setSecureContext({ ...identity, ca: anchors.map(pem) });
    const clientKey = await pemKey(privateKey);
    return new Promise<OpenSslVerdict>((resolve) => {
      let client: ReturnType<typeof connect> | undefined;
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
        const presented = socket.getPeerCertificate().raw !== undefined;
        const error = socket.authorizationError as unknown;
        socket.destroy();
        if (!presented) answer({ accepted: false, error: 'NO_CERTIFICATE_PRESENTED' });
        else answer(socket.authorized ? { accepted: true } : { accepted: false, error: typeof error === 'string' ? error : String((error as Error | undefined)?.message ?? error) });
      });
      server.once('tlsClientError', (error: Error & { code?: string }) => answer({ accepted: false, error: `HANDSHAKE:${error.code ?? error.message}` }));
      try {
        client = connect({ host: '127.0.0.1', port, key: clientKey, cert: chain.map(pem).join(''), rejectUnauthorized: false });
        // The server's side decides; a client torn down by the server's answer is no news.
        let failure: (Error & { code?: string }) | undefined;
        client.on('error', (error: Error & { code?: string }) => void (failure = error));
        // A guard against a hang, not a wait: a connection that closed with no word from the server is named, not left to the test's timeout.
        client.on('close', () => {
          if (done) return;
          unanswered = setTimeout(() => answer({ accepted: false, error: `CLIENT:${failure?.code ?? failure?.message ?? 'closed before the server answered'}` }), 5_000);
        });
      } catch (error) {
        answer({ accepted: false, error: `CLIENT:${(error as Error & { code?: string }).code ?? (error as Error).message}` });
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
