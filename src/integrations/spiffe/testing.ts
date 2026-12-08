/**
 * `@kya-os/mcp/spiffe/testing`: stand-ins for the parties around a deployed agent.
 *
 * A {@link TestTrustDomain} issues JWT-SVIDs, X.509-SVIDs and WIT-SVIDs the way a SPIRE server
 * does and publishes the bundle that verifies them. A {@link TestIdentity} is a DID with its Ed25519 signer, and
 * {@link testDidResolver} resolves the ones a test made. They exist so a test, an example or a
 * demo can run a whole call in one process, against the real verifiers.
 *
 * The keys are generated in memory and never leave it. Nothing here is for production.
 */

import { SignJWT, exportJWK, generateKeyPair, type JWK } from 'jose';
import { ed25519SignerFromJwk, type ProofSigner } from '../../card/index.js';
import { createDidKeyResolver, type DIDDocument, type DIDResolver } from '../../delegation/index.js';
import { base64urlDecodeToBytes } from '../../utils/base64.js';
import { didKeyFragment, generateDidKeyFromBytes } from '../../utils/did-helpers.js';
import { functionOption } from '../../utils/function-option.js';
import { datingInstant, readClock } from '../../utils/instant.js';
import type { TrustBundleSource } from './jwt-svid.js';
import {
  issueWitForKey,
  issueX509SvidForKey,
  type TestTrustDomainWriters,
  type TestWitForKey,
  type TestWitForKeyInput,
  type TestX509SvidForKey,
  type TestX509SvidForKeyInput,
} from './testing-for-key.js';
import { createX509AuthorityForTestTrustDomain, type TestX509Svid, type TestX509SvidInput } from './testing-x509.js';
export { WIT_RSA_MIN_BITS, type TestWitForKey, type TestWitForKeyInput, type TestX509SvidForKey, type TestX509SvidForKeyInput } from './testing-for-key.js';
export { createTestWorkloadApi, type TestSvidIssuer, type TestWorkload, type TestWorkloadApi, type TestWorkloadApiOptions } from './testing-workload-api.js';

export {
  createTestX509Authority,
  testTlsPeer,
  testX509Bundles,
  type TestIntermediateOverrides,
  type TestLeafOverrides,
  type TestTlsPeerOptions,
  type TestX509Authority,
  type TestX509AuthorityOptions,
  type TestX509KeyAlgorithm,
  type TestX509Svid,
  type TestX509SvidInput,
} from './testing-x509.js';

/** A trust domain that issues JWT-SVIDs, X.509-SVIDs and WIT-SVIDs in process. */
export interface TestTrustDomain {
  /** The trust domain name, e.g. `prod.example`. */
  readonly name: string;
  /**
   * The bundle, as a federation endpoint would publish it: its JWT authority (`use` `jwt-svid`), its
   * WIT authority (`use` `wit-svid`) and its root CA (`use` `x509-svid`, the certificate in `x5c`).
   */
  bundle(): JWK[];
  /**
   * Issue an X.509-SVID for the workload at `path`, as SPIRE does: its chain, leaf first, and the
   * leaf's private key.
   *
   * @throws {RangeError} when the clock throws or gives no instant, or gave none when the trust
   *   domain was made: the SVID and its root CA are dated by it.
   */
  issueX509Svid(input: TestX509SvidInput): Promise<TestX509Svid>;
  /**
   * Issue a JWT-SVID for the workload at `path` (leading slash included).
   *
   * @throws {RangeError} when the clock throws or gives no instant: the SVID is dated by it.
   */
  issueJwtSvid(input: TestSvidInput): Promise<string>;
  /**
   * Issue a WIT-SVID for the workload at `path`, confirming a fresh key of the workload's own, as
   * SPIRE does with `enable_wit_svids` set.
   *
   * @throws {RangeError} when the clock throws or gives no instant: the WIT is dated by it.
   */
  issueWit(input: TestWitInput): Promise<TestWit>;
  /**
   * Issue an X.509-SVID for the workload at `path` whose leaf is over `publicJwk`, a key the
   * workload made and keeps, as a stand-in issuer does for a workload that sends it the public
   * half alone: its chain, leaf first, and no private key.
   *
   * @throws {TypeError} when `publicJwk` is a private key, a key of a type this trust domain issues
   *   no X.509-SVID over, or not a key the X.509-SVID verifier takes for a leaf: each says what to pass.
   * @throws {RangeError} as {@link TestTrustDomain.issueX509Svid} does.
   */
  issueX509SvidForKey(input: TestX509SvidForKeyInput): Promise<TestX509SvidForKey>;
  /**
   * Issue a WIT-SVID for the workload at `path` whose `cnf.jwk` is `publicJwk`, a key the workload
   * made and keeps, as a stand-in issuer does for a workload that sends it the public half alone:
   * the WIT and the key it confirms, and no private key.
   *
   * @throws {TypeError} when `publicJwk` is a private key, a key of a type or an algorithm this
   *   trust domain issues no WIT for, or not a key the WIT verifier takes: each says what to pass.
   *   An RSA key under `WIT_RSA_MIN_BITS`, 2048, is one it does not take: that is jose's floor for
   *   verifying an RSA signature, which the WIT verifier holds each proof to.
   * @throws {RangeError} as {@link TestTrustDomain.issueWit} does.
   */
  issueWitForKey(input: TestWitForKeyInput): Promise<TestWitForKey>;
}

/** What a workload asks its trust domain for, to be issued a WIT-SVID. */
export interface TestWitInput {
  /** The path of the SPIFFE ID, e.g. `/ns/agents/sa/planner`. */
  path: string;
  /** Lifetime in seconds (default 3600, SPIRE's `default_wit_svid_ttl`). */
  ttlSec?: number;
  /** The algorithm of the workload's own key, the WIT's `cnf.jwk.alg` (default `ES256`). */
  alg?: 'ES256' | 'ES384' | 'RS256' | 'PS256';
  /**
   * Claims set over those issued, for a test of a WIT the trust domain should not have issued: one
   * set to `undefined` is left out.
   */
  claims?: Record<string, unknown>;
  /** Header parameters set over those issued, for the same. */
  header?: Record<string, unknown>;
}

/** A WIT-SVID, and the workload's key it confirms. */
export interface TestWit {
  /** The compact WIT. */
  readonly token: string;
  /** The SPIFFE ID it names. */
  readonly spiffeId: string;
  /** The algorithm the workload signs its proofs with: the WIT's `cnf.jwk.alg`. */
  readonly alg: string;
  /** The public key the WIT confirms, as its `cnf.jwk` states it. */
  readonly publicJwk: JWK;
  /** The workload's private key, which signs its proofs. */
  readonly privateKey: CryptoKey;
}

/** What a workload asks its trust domain for. */
export interface TestSvidInput {
  /** The path of the SPIFFE ID, e.g. `/ns/agents/sa/planner`. */
  path: string;
  /** The audience the SVID is for. */
  audience: string | string[];
  /** Lifetime in seconds (default 300, SPIRE's default for JWT-SVIDs). */
  ttlSec?: number;
}

/** Options for {@link createTestTrustDomain}. */
export interface TestTrustDomainOptions {
  /** The signature algorithm of the JWT authority (default `ES256`). */
  alg?: 'ES256' | 'RS256';
  /** Clock in epoch milliseconds (default `Date.now`). */
  now?: () => number;
}

/**
 * Create a trust domain with one JWT authority, one WIT authority and one root CA.
 *
 * @throws {TypeError} when `now` is given and is not a function.
 */
export async function createTestTrustDomain(
  name: string,
  options: TestTrustDomainOptions = {},
): Promise<TestTrustDomain> {
  functionOption('now', options.now, { optional: true });
  const alg = options.alg ?? 'ES256';
  const now = options.now ?? Date.now;
  const { publicKey, privateKey } = await generateKeyPair(alg);
  const kid = `${name}-jwt-1`;
  const authority: JWK = { ...(await exportJWK(publicKey)), kid, use: 'jwt-svid' };
  const witSigner = await generateKeyPair(alg);
  const witKid = `${name}-wit-1`;
  const witAuthority: JWK = { ...(await exportJWK(witSigner.publicKey)), kid: witKid, use: 'wit-svid' };
  // The root CA is dated by the clock: one that gives no instant makes none, and issues no X.509-SVID.
  const x509 = readClock(now) === undefined ? undefined : await createX509AuthorityForTestTrustDomain(name, { now });
  const rootCa = (): NonNullable<typeof x509> => {
    if (x509 === undefined) throw new RangeError('The clock this test trust domain was made by gave no instant, so it has no root CA to issue an X.509-SVID with');
    return x509;
  };
  /** A WIT for the workload at `path` confirming `jwk`, as SPIRE writes one but for the claims and header parameters set over it. */
  const writeWit = async (
    { path, ttlSec = 3600 }: { path: string; ttlSec?: number },
    jwk: JWK,
    claims: Record<string, unknown> = {},
    header: Record<string, unknown> = {},
  ): Promise<{ token: string; spiffeId: string }> => {
    const issuedAt = Math.floor(datingInstant(now, 'a test WIT') / 1000);
    const spiffeId = `spiffe://${name}${path}`;
    // A claim or header parameter set to `undefined` is left out of what is signed.
    const token = await new SignJWT({ sub: spiffeId, iat: issuedAt, nbf: issuedAt, exp: issuedAt + ttlSec, cnf: { jwk }, ...claims })
      .setProtectedHeader({ alg, kid: witKid, typ: 'wit+jwt', ...header })
      .sign(witSigner.privateKey);
    return { token, spiffeId };
  };
  const writers: TestTrustDomainWriters = { x509Chain: async (input, spki) => rootCa().writeChain(input, spki), wit: writeWit };
  return {
    name,
    bundle: () => [{ ...authority }, { ...witAuthority }, ...(x509 !== undefined ? [x509.authority.bundleEntry()] : [])],
    issueX509Svid: async (input) => rootCa().authority.issueX509Svid(input),
    issueWit: async ({ path, ttlSec, alg: keyAlg = 'ES256', claims, header }) => {
      const workload = await generateKeyPair(keyAlg, { extractable: true });
      const publicJwk: JWK = { ...(await exportJWK(workload.publicKey)), alg: keyAlg };
      return { ...(await writeWit({ path, ttlSec }, publicJwk, claims, header)), alg: keyAlg, publicJwk, privateKey: workload.privateKey };
    },
    issueJwtSvid: async ({ path, audience, ttlSec = 300 }) => {
      const issuedAt = Math.floor(datingInstant(now, 'a test JWT-SVID') / 1000);
      return new SignJWT({})
        .setProtectedHeader({ alg, kid, typ: 'JWT' })
        .setSubject(`spiffe://${name}${path}`)
        .setAudience(audience)
        .setIssuedAt(issuedAt)
        .setExpirationTime(issuedAt + ttlSec)
        .sign(privateKey);
    },
    issueX509SvidForKey: (input) => issueX509SvidForKey(writers, input),
    issueWitForKey: (input) => issueWitForKey(writers, input),
  };
}

/** A {@link TrustBundleSource} over test trust domains: any other trust domain is unknown to it. */
export function testTrustBundles(...domains: TestTrustDomain[]): TrustBundleSource {
  return (trustDomain) => domains.find((domain) => domain.name === trustDomain)?.bundle();
}

/** A DID with its signer, and the DID document a `did:web` resolver would serve for it. */
export interface TestIdentity {
  readonly did: string;
  readonly signer: ProofSigner;
  readonly document: DIDDocument;
}

/**
 * Create an identity with a fresh Ed25519 key: a `did:key` by default, or the `did:web` given, as
 * an accountable entity would hold. Its document lists the key under `assertionMethod`, the
 * relationship a key that signs credentials and their proofs is published under.
 */
export async function createTestIdentity(didWeb?: `did:web:${string}`): Promise<TestIdentity> {
  const { privateKey } = await generateKeyPair('EdDSA', { extractable: true });
  const { x = '', d = '' } = await exportJWK(privateKey);
  const did = didWeb ?? generateDidKeyFromBytes(base64urlDecodeToBytes(x));
  const kid = `${did}#${didWeb === undefined ? didKeyFragment(did) : 'key-1'}`;
  const signer = await ed25519SignerFromJwk({ did, kid, privateJwk: { kty: 'OKP', crv: 'Ed25519', x, d } });
  const document: DIDDocument = {
    id: did,
    verificationMethod: [
      { id: kid, type: 'JsonWebKey2020', controller: did, publicKeyJwk: { kty: 'OKP', crv: 'Ed25519', x } },
    ],
    assertionMethod: [kid],
  };
  return { did, signer, document };
}

/**
 * A {@link DIDResolver} for tests: every `did:key`, and the `did:web` identities given. Any other
 * DID does not resolve.
 */
export function testDidResolver(...identities: TestIdentity[]): DIDResolver {
  const didKey = createDidKeyResolver();
  const documents = new Map(identities.map((identity) => [identity.did, identity.document]));
  return {
    resolve: async (did) => documents.get(did) ?? (did.startsWith('did:key:') ? didKey.resolve(did) : null),
  };
}
