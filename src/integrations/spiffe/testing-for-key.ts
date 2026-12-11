/**
 * Issuance for a key its holder made: the test trust domain's X.509-SVIDs and WIT-SVIDs over a
 * public key handed to it, as a stand-in issuer is asked for them by a workload that keeps its
 * private key. What is issued carries no private key, and a private key handed in is refused.
 * Whether the workload proved it holds the key is for whoever asks, not for this module.
 *
 * A key is handed in as a JWK, and only its public members are read: `kty`, `crv`, `x` and `y`,
 * or `n` and `e`, and for a WIT its `alg`. It is taken only of a type the trust domain already
 * issues for, and only when the verifier of its form would take it: what is written with it is
 * written by the trust domain's own writers, as SPIRE writes it, and no override reaches it.
 *
 * Nothing here is for production.
 */

import type { JWK } from 'jose';
import { isRecord } from '../../utils/guards.js';
import { verificationKey } from '../../utils/verification-key.js';
import { parseCertificate } from './x509-certificate.js';
import { isAcceptedKey } from './x509-signature.js';

/** What a workload asks its trust domain for, to be issued an X.509-SVID over a key of its own. */
export interface TestX509SvidForKeyInput {
  /** The path of the SPIFFE ID, e.g. `/ns/agents/sa/planner`. */
  path: string;
  /** The public half of the workload's key, as a JWK: the leaf is written over it. */
  publicJwk: JWK;
  /** Lifetime in seconds (default 3600, SPIRE's default for X.509-SVIDs). */
  ttlSec?: number;
  /** Sign through the authority's intermediate CA, as a SPIRE server with an upstream does. */
  viaIntermediate?: boolean;
}

/** An X.509-SVID issued over a key its holder made. Its private key is the holder's, and is not here. */
export interface TestX509SvidForKey {
  /** Its chain, leaf first. */
  readonly chain: Uint8Array[];
}

/** What a workload asks its trust domain for, to be issued a WIT-SVID confirming a key of its own. */
export interface TestWitForKeyInput {
  /** The path of the SPIFFE ID, e.g. `/ns/agents/sa/planner`. */
  path: string;
  /**
   * The public half of the workload's key, as a JWK: the WIT's `cnf.jwk`. An RSA key names in its
   * `alg` which of RS256 and PS256 the workload signs its proofs with, and has
   * {@link WIT_RSA_MIN_BITS} bits at least.
   */
  publicJwk: JWK;
  /** Lifetime in seconds (default 3600, SPIRE's `default_wit_svid_ttl`). */
  ttlSec?: number;
}

/** A WIT-SVID issued confirming a key its holder made. Its private key is the holder's, and is not here. */
export interface TestWitForKey {
  /** The compact WIT. */
  readonly token: string;
  /** The SPIFFE ID it names. */
  readonly spiffeId: string;
  /** The algorithm the workload signs its proofs with: the WIT's `cnf.jwk.alg`. */
  readonly alg: string;
  /** The public key the WIT confirms, as its `cnf.jwk` states it. */
  readonly publicJwk: JWK;
}

/** The test trust domain's own writers, which issuance for a key writes with. */
export interface TestTrustDomainWriters {
  /**
   * An X.509-SVID's chain, leaf first, over a SubjectPublicKeyInfo, as SPIRE writes one.
   *
   * @throws {RangeError} when the trust domain has no root CA, or its clock gives no instant.
   */
  x509Chain(input: Omit<TestX509SvidForKeyInput, 'publicJwk'>, spki: Uint8Array): Promise<Uint8Array[]>;
  /**
   * A WIT confirming `jwk`, as SPIRE writes one.
   *
   * @throws {RangeError} when the clock gives no instant.
   */
  wit(input: Omit<TestWitForKeyInput, 'publicJwk'>, jwk: JWK): Promise<{ token: string; spiffeId: string }>;
}

/**
 * The fewest bits of an RSA key a WIT is issued confirming: jose's floor for verifying an RSA
 * signature, which the WIT verifier applies to each proof under the key a WIT confirms, so a WIT
 * confirming a shorter key is one whose every proof is refused. A case holds it to jose itself.
 */
export const WIT_RSA_MIN_BITS = 2048;

const NOT_A_KEY = 'publicJwk is not a key: pass the public half of the key the workload made, as exportJWK gives it';

/** The members of a public key of each `kty`: all of a key handed in that is read, and all that is written of it. */
const PUBLIC_MEMBERS: Readonly<Record<string, readonly string[]>> = { EC: ['kty', 'crv', 'x', 'y'], RSA: ['kty', 'n', 'e'], OKP: ['kty', 'crv', 'x'] };

/**
 * The types of key a leaf is written over, as the trust domain's authority writes leaves of them
 * (`TestX509KeyAlgorithm`), and how WebCrypto imports each.
 */
const LEAF_KEYS: Readonly<Record<string, Parameters<typeof crypto.subtle.importKey>[2]>> = {
  'EC on P-256': { name: 'ECDSA', namedCurve: 'P-256' },
  'EC on P-384': { name: 'ECDSA', namedCurve: 'P-384' },
  'EC on P-521': { name: 'ECDSA', namedCurve: 'P-521' },
  RSA: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  'OKP on Ed25519': { name: 'Ed25519' },
};

/** The types of key a WIT confirms, and the algorithms each may sign proofs with, as `TestWitInput`'s `alg` makes them. */
const WIT_KEYS: Readonly<Record<string, readonly string[]>> = { 'EC on P-256': ['ES256'], 'EC on P-384': ['ES384'], RSA: ['RS256', 'PS256'] };

/** A key handed in, read once: its type, as `EC on P-256` or `RSA`, its public members, and the `alg` it names. */
interface HandedKey {
  type: string;
  members: JWK;
  alg: unknown;
}

/**
 * Read `publicJwk` once.
 *
 * @throws {TypeError} when it is no JWK of a `kty`, and a curve where its type has one, or when it
 *   is a private key.
 */
function handedKey(publicJwk: unknown): HandedKey {
  if (!isRecord(publicJwk)) throw new TypeError(NOT_A_KEY);
  const read: Record<string, unknown> = { ...publicJwk };
  const { kty, crv } = read;
  if (typeof kty !== 'string') throw new TypeError(NOT_A_KEY);
  if (read.d !== undefined) throw new TypeError('publicJwk holds a private key: pass its public half alone, with no d');
  const curved = kty === 'EC' || kty === 'OKP';
  if (curved && typeof crv !== 'string') throw new TypeError(NOT_A_KEY);
  const members = Object.fromEntries((PUBLIC_MEMBERS[kty] ?? []).map((member) => [member, read[member]])) as JWK;
  return { type: curved ? `${kty} on ${String(crv)}` : kty, members, alg: read.alg };
}

/**
 * Issue the X.509-SVID of `input` with `writers`, as {@link TestX509SvidForKey} says.
 *
 * @throws {TypeError} as `TestTrustDomain.issueX509SvidForKey` says.
 * @throws {RangeError} as `writers.x509Chain` does.
 */
export async function issueX509SvidForKey(writers: TestTrustDomainWriters, input: TestX509SvidForKeyInput): Promise<TestX509SvidForKey> {
  const key = handedKey(input.publicJwk);
  const imports = LEAF_KEYS[key.type];
  if (imports === undefined) {
    throw new TypeError(
      `publicJwk is a key of type ${key.type}, which this test trust domain issues no X.509-SVID over: pass a key of type EC on P-256, P-384 or P-521, RSA, or OKP on Ed25519`,
    );
  }
  let spki: Uint8Array;
  try {
    const imported = await crypto.subtle.importKey('jwk', key.members, imports, true, ['verify']);
    spki = new Uint8Array(await crypto.subtle.exportKey('spki', imported));
  } catch {
    throw new TypeError(NOT_A_KEY);
  }
  const chain = await writers.x509Chain({ path: input.path, ttlSec: input.ttlSec, viaIntermediate: input.viaIntermediate }, spki);
  // The leaf is held to the X.509-SVID verifier's own check of a leaf's key, so nothing is issued that it refuses for its key.
  // It is checked after the chain is written and signed, on purpose: that check reads a certificate, and the library reads
  // no bare SubjectPublicKeyInfo, so a key refused costs one signature, and through the intermediate makes that CA early.
  const [leaf] = chain;
  if (leaf === undefined || !(await isAcceptedKey(parseCertificate(leaf)))) {
    const taken = key.type === 'RSA' ? 'of 2048 to 8192 bits, with an odd public exponent from 3 to 65537' : 'that is not of small order';
    throw new TypeError(`publicJwk is a key of type ${key.type} that the X.509-SVID verifier does not take for a leaf: pass one ${taken}`);
  }
  return { chain };
}

/**
 * Issue the WIT of `input` with `writers`, as {@link TestWitForKey} says.
 *
 * @throws {TypeError} as `TestTrustDomain.issueWitForKey` says.
 * @throws {RangeError} as `writers.wit` does.
 */
export async function issueWitForKey(writers: TestTrustDomainWriters, input: TestWitForKeyInput): Promise<TestWitForKey> {
  const key = handedKey(input.publicJwk);
  const algorithms = WIT_KEYS[key.type] ?? [];
  // An EC key's algorithm is its curve's; an RSA key's is one of two, which it names.
  const alg = key.alg ?? (algorithms.length === 1 ? algorithms[0] : undefined);
  if (typeof alg !== 'string' || !algorithms.includes(alg)) {
    const named = key.alg !== undefined ? ` with alg ${String(key.alg)}` : key.type === 'RSA' ? ' with no alg' : '';
    throw new TypeError(
      `publicJwk is a key of type ${key.type}${named}, which this test trust domain issues no WIT for: pass a key of type EC on P-256 or P-384, or RSA with alg RS256 or PS256`,
    );
  }
  const confirmed: JWK = { ...key.members, alg };
  // The key is held to the WIT verifier's own check of the key a WIT confirms, and an RSA key to the floor jose holds each proof to.
  const verifying = await verificationKey(confirmed, alg, 'sig');
  if (typeof verifying === 'string') throw new TypeError(NOT_A_KEY);
  const { modulusLength } = verifying.algorithm as { modulusLength?: number };
  if (modulusLength !== undefined && modulusLength < WIT_RSA_MIN_BITS) {
    throw new TypeError(`publicJwk is a key of type RSA of ${modulusLength} bits, which the WIT verifier does not take: pass one of ${WIT_RSA_MIN_BITS} bits or more`);
  }
  const { token, spiffeId } = await writers.wit({ path: input.path, ttlSec: input.ttlSec }, confirmed);
  return { token, spiffeId, alg, publicJwk: confirmed };
}
