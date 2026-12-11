/**
 * The peer chain of a mutual TLS connection, read by the verifier from the connection's own socket
 * and verified as an X.509-SVID: the way a chain proves who called, by a handshake that proved the
 * leaf's key. The same chain handed over as bytes proves nothing of who sent it, and is taken only
 * from a host that says it vouches for them.
 */
import { X509Certificate, createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import tls from 'node:tls';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { coded } from '../../../utils/refusal.js';
import {
  TEST_OID,
  buildTestCertificate,
  createTestX509Authority,
  generateTestKey,
  testDer,
  testExtension,
  testName,
  testTlsPeer,
  testX509Bundles,
  type TestX509Authority,
  type TestX509Svid,
} from '../testing-x509.js';
import { MAX_DER_BYTES } from '../der.js';
import { MAX_X509_CHAIN_LENGTH, peerCertificateChain, presentedChain, type TlsPeer } from '../x509-peer.js';
import { verifyX509Svid, type X509SvidResult } from '../x509-svid.js';
import { verifyChain } from './helpers/x509.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const pem = (der: Uint8Array): string => new X509Certificate(der).toString();

async function pemKey(privateKey: CryptoKey): Promise<string> {
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', privateKey));
  return createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' }).export({ format: 'pem', type: 'pkcs8' }).toString();
}

/** What the server side of one mutual TLS handshake reads of its client, and what `ask` answers of the connection's socket while it is open. */
async function serverSees<T = undefined>(
  authority: TestX509Authority,
  client: Partial<TestX509Svid>,
  withRoot: boolean,
  ask?: (socket: tls.TLSSocket) => Promise<T>,
): Promise<{ detailed: tls.DetailedPeerCertificate; x509: X509Certificate | undefined; asked: T | undefined }> {
  const server = await authority.issueX509Svid({ path: '/server', viaIntermediate: true });
  const listener = tls.createServer({
    key: await pemKey(server.privateKey),
    cert: server.chain.map(pem).join(''),
    requestCert: true,
    rejectUnauthorized: false,
    ...(withRoot ? { ca: [pem(authority.root)] } : {}),
  });
  const seen = new Promise<{ detailed: tls.DetailedPeerCertificate; x509: X509Certificate | undefined; asked: T | undefined }>((resolve, reject) =>
    listener.once('secureConnection', (socket) => {
      // The client hangs up once it has connected, which a server socket may read as a reset.
      socket.on('error', () => undefined);
      // `ask` reads the socket before an X509Certificate is asked of it: Node hands the issuers of a peer's chain over once, to that.
      const asking = ask?.(socket) ?? Promise.resolve(undefined);
      const read = { detailed: socket.getPeerCertificate(true), x509: socket.getPeerX509Certificate() };
      void asking.then((asked) => resolve({ ...read, asked }), reject).finally(() => socket.end());
    }),
  );
  listener.listen(0, '127.0.0.1');
  await once(listener, 'listening');
  const { port } = listener.address() as AddressInfo;
  const identity = client.privateKey !== undefined && client.chain !== undefined ? { key: await pemKey(client.privateKey), cert: client.chain.map(pem).join('') } : {};
  const socket = tls.connect({ port, host: '127.0.0.1', ...identity, rejectUnauthorized: false });
  socket.on('error', () => undefined);
  try {
    await once(socket, 'secureConnect');
    return await seen;
  } finally {
    socket.destroy();
    listener.close();
  }
}

describe('the peer chain of a mutual TLS connection', () => {
  it.each([true, false])('is read from Node and verifies as the client, the root in the server store: %s', async (withRoot) => {
    const authority = await createTestX509Authority('prod.example');
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const { detailed, x509 } = await serverSees(authority, client, withRoot);
    const hex = (chain: readonly Uint8Array[]): string[] => chain.map((der) => Buffer.from(der).toString('hex'));
    // The detailed certificate links on to the root the server's store holds; an X509Certificate links
    // only through what the client sent. Either chain verifies.
    const detailedChain = peerCertificateChain(detailed);
    const x509Chain = peerCertificateChain(x509);
    expect(hex(detailedChain)).toEqual(hex([...client.chain, ...(withRoot ? [authority.root] : [])]));
    expect(hex(x509Chain)).toEqual(hex(client.chain));
    for (const chain of [detailedChain, x509Chain]) {
      const result = await verifyChain(chain, { bundles: testX509Bundles(authority) });
      expect(result.ok && result.svid.spiffeId.id).toBe('spiffe://prod.example/ns/agents/sa/planner');
      expect(result.ok && result.svid.thumbprint).toBe(Buffer.from(x509?.fingerprint256.replace(/:/g, '') ?? '', 'hex').toString('base64url'));
    }
  });

  it.each([true, false])('verifies as the client from the socket itself, with nothing said of trust, the root in the server store: %s', async (withRoot) => {
    const authority = await createTestX509Authority('prod.example');
    const client = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const { asked, x509 } = await serverSees(authority, client, withRoot, (socket) => verifyX509Svid(socket, { bundles: testX509Bundles(authority) }));
    expect(asked?.ok && asked.svid.spiffeId.id).toBe('spiffe://prod.example/ns/agents/sa/planner');
    expect(asked?.ok && asked.svid.thumbprint).toBe(Buffer.from(x509?.fingerprint256.replace(/:/g, '') ?? '', 'hex').toString('base64url'));
  });

  it('is refused as no chain when the client presented no certificate, or one of another trust domain as its own says', async () => {
    const authority = await createTestX509Authority('prod.example');
    const bundles = testX509Bundles(authority);
    const none = await serverSees(authority, {}, false, (socket) => verifyX509Svid(socket, { bundles }));
    expect(none.asked).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    const elsewhere = await createTestX509Authority('elsewhere.example');
    const stranger = await serverSees(authority, await elsewhere.issueX509Svid({ path: '/w' }), false, (socket) => verifyX509Svid(socket, { bundles }));
    expect(stranger.asked).toMatchObject({ ok: false, reason: 'trust-domain' });
  });
});

describe('a chain handed over as bytes', () => {
  const unauthenticated = {
    ok: false,
    reason: 'unauthenticated',
    ...coded('configuration_error'),
    detail:
      'a certificate chain was handed over as bytes, which say nothing of who sent them: pass the socket of the TLS connection the call arrived on, ' +
      'or set trustCallerSuppliedChain where a TLS handshake this host trusts authenticated those bytes',
  };

  it('is refused by a verifier not told to trust its caller for it, however valid: anyone who has seen a chain can send it', async () => {
    const authority = await createTestX509Authority('prod.example');
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const bundles = vi.fn(testX509Bundles(authority));
    // As a host would wire a forwarded client certificate header: the bytes, and nothing that says a handshake proved their key.
    expect(await verifyX509Svid(chain, { bundles })).toEqual(unauthenticated);
    expect(await verifyX509Svid(chain, { bundles, trustCallerSuppliedChain: false })).toEqual(unauthenticated);
    expect(await verifyX509Svid([], { bundles })).toEqual(unauthenticated);
    expect(bundles).not.toHaveBeenCalled();
  });

  it('is verified for a host that says it vouches for where the bytes came from', async () => {
    const authority = await createTestX509Authority('prod.example');
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const result = await verifyX509Svid(chain, { bundles: testX509Bundles(authority), trustCallerSuppliedChain: true });
    expect(result.ok && result.svid.spiffeId.id).toBe('spiffe://prod.example/ns/agents/sa/planner');
  });

  it(`is read as a chain of one to ${MAX_X509_CHAIN_LENGTH} certificates, each of one to ${MAX_DER_BYTES} bytes, and copied`, () => {
    const most = new Uint8Array(MAX_DER_BYTES);
    const read = presentedChain([Uint8Array.of(0x30), most], true);
    expect(read).toEqual([Uint8Array.of(0x30), most]);
    expect((read as Uint8Array[])[1]).not.toBe(most);
    expect(presentedChain(new Array<Uint8Array>(MAX_X509_CHAIN_LENGTH).fill(Uint8Array.of(0x30)), true)).toHaveLength(MAX_X509_CHAIN_LENGTH);
  });

  it.each<[string, unknown[]]>([
    ['no certificate', []],
    ['an empty certificate', [Uint8Array.of(0x30), new Uint8Array(0)]],
    [`a certificate of ${MAX_DER_BYTES + 1} bytes`, [new Uint8Array(MAX_DER_BYTES + 1)]],
    ['text for a certificate', [Uint8Array.of(0x30), 'MIIB']],
    ['an array of numbers for a certificate', [[0x30, 0x00]]],
    [`${MAX_X509_CHAIN_LENGTH + 1} certificates`, new Array<Uint8Array>(MAX_X509_CHAIN_LENGTH + 1).fill(Uint8Array.of(0x30))],
  ])('is malformed with %s, before any of it is parsed', (_name, chain) => {
    expect(presentedChain(chain, true)).toBe('malformed');
  });

  it.each(['yes', 1, null])('is not taken on %s for an answer: the option is true or false', async (told) => {
    const authority = await createTestX509Authority('prod.example');
    const { chain } = await authority.issueX509Svid({ path: '/w' });
    await expect(verifyX509Svid(chain, { bundles: testX509Bundles(authority), trustCallerSuppliedChain: told as never })).rejects.toThrow(
      /^trustCallerSuppliedChain must be true or false/,
    );
  });
});

describe('what is no TLS connection', () => {
  const malformed = { ok: false, reason: 'malformed', ...coded('delegation_malformed') };

  it.each<[string, unknown]>([
    ['nothing', undefined],
    ['text', 'a chain'],
    ['an object with no peer certificate to give', {}],
    ['a socket with no TLS on it', { remoteAddress: '127.0.0.1' }],
    ['a socket that throws when it is asked', { getPeerCertificate: () => { throw new Error('closed'); } }],
    ['a socket whose peer presented nothing', { getPeerCertificate: () => ({}) }],
    ['a socket that is gone', { getPeerCertificate: () => null }],
  ])('is refused as no chain, and nothing is thrown: %s', async (_name, peer) => {
    const authority = await createTestX509Authority('prod.example');
    for (const trustCallerSuppliedChain of [false, true]) {
      const result: X509SvidResult = await verifyX509Svid(peer as TlsPeer, { bundles: testX509Bundles(authority), trustCallerSuppliedChain });
      expect(result).toEqual(malformed);
    }
  });

  it('is stood in for by a test peer, which answers its chain as a socket does and is asked for the detailed certificate', async () => {
    const authority = await createTestX509Authority('prod.example');
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner', viaIntermediate: true });
    const peer = testTlsPeer(chain);
    const asked = vi.spyOn(peer, 'getPeerCertificate');
    const result = await verifyX509Svid(peer, { bundles: testX509Bundles(authority) });
    expect(result.ok && result.svid.spiffeId.id).toBe('spiffe://prod.example/ns/agents/sa/planner');
    expect(asked.mock.calls).toEqual([[true]]);
    expect(peerCertificateChain(peer.getPeerCertificate(true))).toEqual(chain);
    expect(peerCertificateChain(testTlsPeer([]).getPeerCertificate(true))).toEqual([]);
  });
});

describe('a peer chain made to cost the verifier', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('of seven CAs of two alternating names, all with an RSA key of a five-octet exponent, is refused with no signature checked', async () => {
    const authority = await createTestX509Authority('prod.example');
    const now = Date.now();
    // A real modulus and an exponent no CA writes: no one need hold its private half, as no signature under it is checked.
    const modulus = new Uint8Array(Buffer.from(generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ format: 'jwk' }).n ?? '', 'base64url'));
    const rsaKey = testDer.sequence(testDer.integer(modulus), testDer.element(0x02, Uint8Array.of(0x01, 0x00, 0x00, 0x00, 0x01)));
    const spki = testDer.sequence(testDer.sequence(testDer.oid('1.2.840.113549.1.1.1'), testDer.null()), testDer.bitString(rsaKey));
    const rsa = testDer.sequence(testDer.oid('1.2.840.113549.1.1.11'), testDer.null());
    const signer = await generateTestKey('P-256');
    const [a, b] = [testName('peer CA A'), testName('peer CA B')];
    const validity = { notBefore: now - 86_400_000, notAfter: now + 86_400_000, tbsSignatureAlgorithm: rsa, signatureAlgorithm: rsa };
    const cas = await Promise.all(
      Array.from({ length: 7 }, (_, index) =>
        buildTestCertificate(
          { issuer: index % 2 === 0 ? b : a, subject: index % 2 === 0 ? a : b, spki, extensions: [testExtension.basicConstraints(true), testExtension.keyUsage(['keyCertSign'])], ...validity },
          signer,
        ),
      ),
    );
    const leafKey = await generateTestKey('P-256');
    const leaf = await buildTestCertificate(
      {
        issuer: a,
        subject: testName('planner'),
        spki: leafKey.spki,
        extensions: [
          testExtension.basicConstraints(false),
          testExtension.keyUsage(['digitalSignature']),
          testExtension.extKeyUsage([TEST_OID.serverAuth, TEST_OID.clientAuth]),
          testExtension.subjectAltName(['spiffe://prod.example/ns/agents/sa/planner']),
        ],
        ...validity,
      },
      signer,
    );
    const { detailed } = await serverSees(authority, { chain: [leaf, ...cas], privateKey: leafKey.privateKey }, false);
    const chain = peerCertificateChain(detailed);
    expect(chain).toHaveLength(MAX_X509_CHAIN_LENGTH);
    const verified = vi.spyOn(crypto.subtle, 'verify');
    expect(await verifyChain(chain, { bundles: testX509Bundles(authority) })).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('a signature of its chain is by an algorithm or a key the verifier does not take');
    expect(verified).not.toHaveBeenCalled();
  });
});

describe('peerCertificateChain', () => {
  const der = (byte: number): Buffer => Buffer.from([0x30, 0x01, byte]);

  it('gives nothing for a peer with no certificate', () => {
    for (const peer of [undefined, null, 7, 'cert', {}, { raw: 'not bytes' }, { raw: new Uint8Array(0) }]) expect(peerCertificateChain(peer)).toEqual([]);
  });

  it('stops at a root that links to itself, and at a cycle or a repeat of bytes', () => {
    const root: Record<string, unknown> = { raw: der(3) };
    root.issuerCertificate = root;
    expect(peerCertificateChain({ raw: der(1), issuerCertificate: { raw: der(2), issuerCertificate: root } })).toEqual([der(1), der(2), der(3)].map((b) => new Uint8Array(b)));
    const a: Record<string, unknown> = { raw: der(1) };
    a.issuerCertificate = { raw: der(2), issuerCertificate: a };
    expect(peerCertificateChain(a)).toHaveLength(2);
    expect(peerCertificateChain({ raw: der(1), issuerCertificate: { raw: der(1), issuerCertificate: { raw: der(2) } } })).toHaveLength(1);
  });

  it(`reads no more than ${MAX_X509_CHAIN_LENGTH + 1} certificates, so a longer chain is refused`, () => {
    let peer: Record<string, unknown> | undefined;
    for (let index = 0; index < 20; index += 1) peer = { raw: der(index), issuerCertificate: peer };
    expect(peerCertificateChain(peer)).toHaveLength(MAX_X509_CHAIN_LENGTH + 1);
  });

  it('keeps what it read before a getter threw, and copies every certificate', () => {
    const source = der(1);
    const peer = { raw: source, get issuerCertificate(): unknown { throw new Error('gone'); } };
    const chain = peerCertificateChain(peer);
    source[2] = 9;
    expect(chain).toEqual([new Uint8Array([0x30, 0x01, 1])]);
    expect(Buffer.isBuffer(chain[0])).toBe(false);
    expect(peerCertificateChain({ get raw(): unknown { throw new Error('gone'); } })).toEqual([]);
  });
});
