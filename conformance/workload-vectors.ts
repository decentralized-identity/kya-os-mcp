#!/usr/bin/env node
/**
 * Deterministic generator for the vectors of the workload identity profile, SPEC-WORKLOAD.md 1.0.0
 * (suite 1.18.0): `conformance/vectors/agent-deployment.json`, an agent deployment credential
 * verified as §5.2 and §6 say, and `conformance/vectors/workload-identity.json`, a workload's proof
 * of its SPIFFE ID verified as §3 says, in each form a chain or a token given as data can exercise.
 * It writes the reference suite's overlay of each beside it, under `conformance/reference/`, which
 * is not normative: the code the reference gives where a vector's input breaks more than one rule,
 * the DID resolutions it makes, and the vectors that test only what the reference chooses where
 * the profile leaves the choice to an implementation.
 *
 * Every credential and token here is signed by this file, with `node:crypto` and `json-canonicalize`,
 * never by the package's signers, under TEST-ONLY keys derived from fixed labels: Ed25519 keys whose
 * seeds are the SHA-256 of a label, and RSA keys whose primes are found by a search seeded the same
 * way. Each certificate is written by the package's test-only builder, `testing-x509.ts`, which
 * shares the extension OIDs and key usage bits with the X.509 verifier and nothing else, and signed
 * with WebCrypto under such an Ed25519 key. Ed25519 and RSASSA-PKCS1-v1_5 sign deterministically, and
 * every time is fixed around {@link T0_MS}, so re-running writes the same bytes. No DID is resolved
 * over a network: each did:web document a vector needs, the vector serves.
 *
 *   run:  tsx conformance/workload-vectors.ts   (pnpm run conformance:generate:workload)
 */

import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { canonicalize } from 'json-canonicalize';
import { base58Encode } from '../src/utils/base58.js';
import { buildTestCertificate, TEST_OID, testDer, testExtension, testName, type TestExtension, type TestKey } from '../src/integrations/spiffe/testing-x509.js';
import { fixedParty, type KeyedParty } from './crypto-kit.js';
import { WORKLOAD_TRANSIENT_CODES } from './runner.js';
import type {
  AgentDeploymentInput,
  ConformanceVector,
  DeploymentReport,
  ReferenceFile,
  VectorCategory,
  VectorFile,
  WorkloadExpectation,
  WorkloadIdentityInput,
  WorkloadIdentityReport,
} from './types.js';
import { SUITE_VERSION, writeReferenceFile, writeVectorFile } from './vector-files.js';

// ── Time: the verifier's clock is T0_MS, 2026-12-02T00:00:00Z ──────────────────────────────────────
export const T0_MS = Date.parse('2026-12-02T00:00:00Z');
const T0_S = T0_MS / 1000;
/** The most clock tolerance SPEC-WORKLOAD.md §3.2 rule 6 and §6.1 rule 4 let a verifier hold a bound with. */
const MAX_TOLERANCE_S = 600;
/** Just past every tolerance a verifier may hold: a bound this far from T0 decides alike for each. */
const PAST_TOLERANCE_S = MAX_TOLERANCE_S + 1;
/** The instant `seconds` from T0_MS, as an RFC 3339 date-time in whole seconds. */
const fromT0 = (seconds: number): string => new Date(T0_MS + seconds * 1000).toISOString().replace('.000Z', 'Z');
/** A start half a millisecond more than the most clock tolerance after T0_MS, a fraction finer than a millisecond. */
const STARTS_PAST_TOLERANCE_FRACTION = new Date(T0_MS + MAX_TOLERANCE_S * 1000).toISOString().replace('Z', '5Z');
/** An end half a millisecond more than the most clock tolerance before T0_MS. */
const ENDS_PAST_TOLERANCE_FRACTION = new Date(T0_MS - MAX_TOLERANCE_S * 1000 - 1).toISOString().replace('Z', '5Z');

// ── Keys ──────────────────────────────────────────────────────────────────────────────────────────
/** The label every TEST-ONLY key of this file is derived from. */
const label = (name: string): string => `org.kya-os/conformance/workload/${name}`;
const b64url = (bytes: Uint8Array | Buffer): string => Buffer.from(bytes).toString('base64url');
const sha256 = (data: Uint8Array | string): Buffer => createHash('sha256').update(data).digest();

/** An Ed25519 key whose seed is the SHA-256 of `name`'s label: its party, and its key to sign with. */
interface Ed25519Signer {
  party: KeyedParty;
  key: KeyObject;
  publicKey: Buffer;
}

function ed25519Signer(name: string): Ed25519Signer {
  const party = fixedParty(label(name));
  const publicKey = Buffer.from(party.publicKey, 'base64');
  const key = createPrivateKey({ key: { kty: 'OKP', crv: 'Ed25519', x: b64url(publicKey), d: b64url(Buffer.from(party.privateKey, 'base64')) }, format: 'jwk' });
  return { party, key, publicKey };
}

/** An RSA key of 2,048 bits: its private key to sign with, and its public JWK. */
interface RsaSigner {
  key: KeyObject;
  jwk: { kty: 'RSA'; n: string; e: string };
}

/** `count` bytes of the stream SHA-256 gives of `seed` and a counter, the same on every run. */
function seededBytes(seed: string): (count: number) => Buffer {
  let counter = 0;
  return (count) => {
    const blocks: Buffer[] = [];
    for (let length = 0; length < count; length += 32) blocks.push(sha256(`${seed}#${counter++}`));
    return Buffer.concat(blocks).subarray(0, count);
  };
}

const toBigInt = (bytes: Buffer): bigint => BigInt(`0x${bytes.toString('hex') || '0'}`);

function fromBigInt(value: bigint): Buffer {
  const hex = value.toString(16);
  return Buffer.from(hex.length % 2 === 0 ? hex : `0${hex}`, 'hex');
}

function modPow(base: bigint, exponent: bigint, modulus: bigint): bigint {
  let result = 1n;
  let square = base % modulus;
  for (let rest = exponent; rest > 0n; rest >>= 1n) {
    if ((rest & 1n) === 1n) result = (result * square) % modulus;
    square = (square * square) % modulus;
  }
  return result;
}

function modInverse(value: bigint, modulus: bigint): bigint {
  let [oldR, r] = [((value % modulus) + modulus) % modulus, modulus];
  let [oldS, s] = [1n, 0n];
  while (r !== 0n) {
    const quotient = oldR / r;
    [oldR, r] = [r, oldR - quotient * r];
    [oldS, s] = [s, oldS - quotient * s];
  }
  if (oldR !== 1n) throw new Error('no inverse');
  return ((oldS % modulus) + modulus) % modulus;
}

/** The odd primes below 2,000, by trial division: candidates they divide are passed over before a Miller-Rabin test. */
const SMALL_PRIMES: readonly bigint[] = (() => {
  const primes: bigint[] = [];
  for (let candidate = 3; candidate < 2000; candidate += 2) {
    if (primes.every((prime) => candidate % Number(prime) !== 0)) primes.push(BigInt(candidate));
  }
  return primes;
})();
/** The bases of the Miller-Rabin test: the first twenty primes, the same on every run. */
const WITNESSES: readonly bigint[] = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n, 41n, 43n, 47n, 53n, 59n, 61n, 67n, 71n];
const PUBLIC_EXPONENT = 65537n;

function isProbablePrime(candidate: bigint): boolean {
  if (SMALL_PRIMES.some((prime) => candidate % prime === 0n)) return false;
  let odd = candidate - 1n;
  let twos = 0;
  while ((odd & 1n) === 0n) {
    odd >>= 1n;
    twos += 1;
  }
  return WITNESSES.every((witness) => {
    let x = modPow(witness, odd, candidate);
    if (x === 1n || x === candidate - 1n) return true;
    for (let round = 1; round < twos; round += 1) {
      x = (x * x) % candidate;
      if (x === candidate - 1n) return true;
    }
    return false;
  });
}

/** The first prime of 1,024 bits, its top two bits set, at or after a candidate the stream gives, whose less one 65537 does not divide. */
function seededPrime(next: (count: number) => Buffer): bigint {
  const bytes = next(128);
  bytes[0] = (bytes[0] ?? 0) | 0xc0;
  bytes[127] = (bytes[127] ?? 0) | 0x01;
  let candidate = toBigInt(bytes);
  while (!((candidate - 1n) % PUBLIC_EXPONENT !== 0n && isProbablePrime(candidate))) candidate += 2n;
  return candidate;
}

/** An RSA key whose primes are the first the stream seeded by `name`'s label gives, the same on every run. */
function rsaSigner(name: string): RsaSigner {
  const next = seededBytes(label(name));
  const p = seededPrime(next);
  let q = seededPrime(next);
  while (q === p) q = seededPrime(next);
  const n = p * q;
  const d = modInverse(PUBLIC_EXPONENT, (p - 1n) * (q - 1n));
  const part = (value: bigint): string => b64url(fromBigInt(value));
  const jwk = { kty: 'RSA' as const, n: part(n), e: part(PUBLIC_EXPONENT) };
  const key = createPrivateKey({
    key: { ...jwk, d: part(d), p: part(p), q: part(q), dp: part(d % (p - 1n)), dq: part(d % (q - 1n)), qi: part(modInverse(q, p)) },
    format: 'jwk',
  });
  return { key, jwk };
}

/** The RFC 7638 SHA-256 thumbprint of an RSA public key. */
const rsaThumbprint = (jwk: { n: string; e: string }): string => b64url(sha256(`{"e":"${jwk.e}","kty":"RSA","n":"${jwk.n}"}`));

// ── JWTs ──────────────────────────────────────────────────────────────────────────────────────────
type JwsAlgorithm = 'RS256' | 'RS384' | 'EdDSA';
const HASH_OF: Record<JwsAlgorithm, string | null> = { RS256: 'sha256', RS384: 'sha384', EdDSA: null };

/** A compact JWS of `payload` under `header`, signed with `key` by the `alg` the header names. */
function compactJws(header: Record<string, unknown> & { alg: JwsAlgorithm }, payload: Record<string, unknown>, key: KeyObject): string {
  const input = `${b64url(Buffer.from(JSON.stringify(header), 'utf8'))}.${b64url(Buffer.from(JSON.stringify(payload), 'utf8'))}`;
  return `${input}.${b64url(sign(HASH_OF[header.alg], Buffer.from(input, 'ascii'), key))}`;
}

/** The hash a WPT binds a token by (draft-ietf-wimse-wpt §2): the base64url SHA-256 of its ASCII text. */
const tokenHash = (token: string): string => b64url(sha256(Buffer.from(token, 'ascii')));

// ── Vectors ───────────────────────────────────────────────────────────────────────────────────────
/** How a vector is split between the normative suite and the reference suite. */
interface Split {
  /** The codes the normative suite allows, where the input breaks more than one rule: the reference's among them. */
  allowed?: readonly string[];
  /** Why only the reference suite holds the vector, where it tests only what the reference chooses. */
  referenceOnly?: string;
  /** Whether the reference refuses the credential before it would resolve its issuer's DID (SPEC-WORKLOAD.md §6.1 rule 2 SHOULD). */
  onItsFace?: boolean;
}

const SPLITS = new WeakMap<ConformanceVector, Split>();
const transient = (code: string): boolean => WORKLOAD_TRANSIENT_CODES.has(code);

/** What the reference reports: a code with whether it is transient, or what a verified credential states. */
type Exact = { code: string } | { deployment: DeploymentReport } | { identity: WorkloadIdentityReport };

function made(category: VectorCategory, id: string, description: string, reason: string, input: Record<string, unknown>, exact: Exact, split: Split): ConformanceVector {
  const report: WorkloadExpectation = 'code' in exact ? { code: exact.code, transient: transient(exact.code) } : exact;
  const vector: ConformanceVector = {
    id: `${category}/${id}`,
    category,
    description,
    expected: 'code' in exact ? 'fail' : 'pass',
    reason,
    input: { ...input, nowMs: T0_MS },
    expectedReport: report,
  };
  SPLITS.set(vector, split);
  return vector;
}

const deploymentVector = (id: string, description: string, reason: string, input: Omit<AgentDeploymentInput, 'nowMs'>, exact: Exact, split: Split = {}): ConformanceVector =>
  made('agent-deployment', id, description, reason, input as Record<string, unknown>, exact, split);

const workloadVector = (id: string, description: string, reason: string, input: Omit<WorkloadIdentityInput, 'nowMs'>, exact: Exact, split: Split = {}): ConformanceVector =>
  made('workload-identity', id, description, reason, input as Record<string, unknown>, exact, split);

// ── Agent deployment credentials (SPEC-WORKLOAD.md §4 to §6) ─────────────────────────────────────
const TRUST_DOMAIN = 'prod.example';
const OTHER_TRUST_DOMAIN = 'staging.example';
const WORKLOAD = `spiffe://${TRUST_DOMAIN}/ns/agents/sa/planner`;
const OTHER_WORKLOAD = `spiffe://${TRUST_DOMAIN}/ns/agents/sa/reviewer`;

/** A did:web party whose DID document the vectors serve, and its Ed25519 key, listed as `#key-1`. */
interface WebParty {
  did: string;
  kid: string;
  signer: Ed25519Signer;
}

function webParty(host: string): WebParty {
  const did = `did:web:${host}`;
  return { did, kid: `${did}#key-1`, signer: ed25519Signer(`did-web/${host}`) };
}

/** The agent's Responsible Party. */
const RESPONSIBLE_PARTY = webParty('rp.example');
/** A deployment issuer: the platform the agent runs on. */
const PLATFORM = webParty('platform.example');
/** Another Responsible Party of the same trust domain. */
const OTHER_PARTY = webParty('other-rp.example');
/** A did:web DID whose document no vector serves. */
const UNSERVED = webParty('unserved.example');
const AGENT = ed25519Signer('agent').party;
const OTHER_AGENT = ed25519Signer('other-agent').party;

const multikey = (publicKey: Uint8Array): string => `z${base58Encode(new Uint8Array([0xed, 0x01, ...publicKey]))}`;

/** `party`'s DID document: its key under `relationship`, `assertionMethod` unless a vector says otherwise. */
function didDocument(party: WebParty, { id = party.did, relationship = 'assertionMethod', publicKeyMultibase = multikey(party.signer.publicKey) } = {}): Record<string, unknown> {
  return {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
    id,
    verificationMethod: [{ id: party.kid, type: 'Multikey', controller: party.did, publicKeyMultibase }],
    [relationship]: [party.kid],
  };
}

/** Every did:web document a deployment vector serves, unless it says otherwise. */
const SERVED: Record<string, unknown> = Object.fromEntries([RESPONSIBLE_PARTY, PLATFORM, OTHER_PARTY].map((party) => [party.did, didDocument(party)]));

const statusEntry = (list: string, index: string): Record<string, unknown> => ({
  id: `${list}#${index}`,
  type: 'BitstringStatusListEntry',
  statusPurpose: 'revocation',
  statusListCredential: list,
  statusListIndex: index,
});
const DEPLOYMENT_STATUS = statusEntry('https://platform.example/status/deployments', '94567');
const REGISTRATION_STATUS = statusEntry('https://rp.example/status/agents', '1207');

const WORKLOAD_CONTEXT = ['https://www.w3.org/ns/credentials/v2', 'https://kya-os.org/ns/workload/v1'];
const VALID_FROM = '2026-11-01T00:00:00Z';
const VALID_UNTIL = '2027-02-01T00:00:00Z';
/** When each deployment credential's proof was made. */
const SIGNED_AT = '2026-11-01T00:00:00Z';

/** A deployment credential's members before it is signed, as `change` leaves them. */
function unsignedDeployment(issuer: string, change: (credential: Record<string, unknown>) => void = () => {}): Record<string, unknown> {
  const credential: Record<string, unknown> = {
    '@context': [...WORKLOAD_CONTEXT],
    id: 'urn:uuid:5d0c3a52-8f6e-4f0a-9d2b-6c1e7a4b9f10',
    type: ['VerifiableCredential', 'AgentDeploymentCredential'],
    issuer,
    validFrom: VALID_FROM,
    validUntil: VALID_UNTIL,
    credentialSubject: { id: AGENT.did, workload: { spiffeId: WORKLOAD }, registration: { status: [REGISTRATION_STATUS] } },
    credentialStatus: [DEPLOYMENT_STATUS],
  };
  change(credential);
  return credential;
}

/**
 * `document` with a `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite made for
 * `assertionMethod` by `signer`, under `verificationMethod`: the signature over the SHA-256 of the
 * proof's configuration, its `@context` the document's, followed by the SHA-256 of the document,
 * each in its RFC 8785 form (VC-DI-EDDSA §3.3.1). `configure` changes the configuration before it
 * is signed, so that what it changes is signed too.
 */
function signed(
  document: Record<string, unknown>,
  signer: Ed25519Signer,
  verificationMethod: string,
  configure: (proof: Record<string, unknown>) => Record<string, unknown> = (proof) => proof,
): Record<string, unknown> {
  const proof = configure({
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    created: SIGNED_AT,
    verificationMethod,
    proofPurpose: 'assertionMethod',
    ...(document['@context'] !== undefined ? { '@context': document['@context'] } : {}),
  });
  const signature = sign(null, Buffer.concat([sha256(canonicalize(proof)), sha256(canonicalize(document))]), signer.key);
  return { ...document, proof: { ...proof, proofValue: `z${base58Encode(new Uint8Array(signature))}` } };
}

/** A deployment credential `party` issued and signed, as `change` leaves its members. */
const issuedBy = (party: WebParty, change?: (credential: Record<string, unknown>) => void): Record<string, unknown> =>
  signed(unsignedDeployment(party.did, change), party.signer, party.kid);

/** `credential` as `change` leaves it after it was signed. */
function changedAfterSigning(credential: Record<string, unknown>, change: (credential: Record<string, unknown>) => void): Record<string, unknown> {
  const copy = structuredClone(credential);
  change(copy);
  return copy;
}

/** What a relying party names for the agent's trust domain: its Responsible Party accepted. */
const ACCEPTS_PARTY = { [TRUST_DOMAIN]: [RESPONSIBLE_PARTY.did] };
/** The relying party's expectation of the agent, its workload and its Responsible Party. */
const EXPECTS_ALL = { agent: AGENT.did, workload: WORKLOAD, responsibleParty: RESPONSIBLE_PARTY.did };

/** The deployment a verified credential of `issuer` states, with what `extra` adds. */
const verifiedDeployment = (issuer: string, extra: Partial<DeploymentReport> = {}): DeploymentReport => ({
  id: 'urn:uuid:5d0c3a52-8f6e-4f0a-9d2b-6c1e7a4b9f10',
  issuer,
  agent: AGENT.did,
  workload: WORKLOAD,
  trustDomain: TRUST_DOMAIN,
  validUntil: Date.parse(VALID_UNTIL),
  status: [DEPLOYMENT_STATUS],
  registration: [],
  ...extra,
});

function deploymentVectors(): ConformanceVector[] {
  const fromParty = issuedBy(RESPONSIBLE_PARTY);
  const fromPlatform = issuedBy(PLATFORM);
  const base = { accepted: ACCEPTS_PARTY, didDocuments: SERVED };
  const platformBelieved = { ...base, deploymentIssuers: { [TRUST_DOMAIN]: [PLATFORM.did] } };
  const onItsFace = { onItsFace: true };
  const vectors: ConformanceVector[] = [
    // ── Verified deployments (§5.2, §6.3) ──
    deploymentVector(
      'from-responsible-party',
      'A deployment credential its Responsible Party issued, which the relying party names and accepts for the trust domain',
      '§5.2 case 1: the issuer is the Responsible Party named, accepted for the trust domain; §6.3: the verified deployment names that party and reports the registration entries, which are its own to state',
      { ...base, credential: fromParty, expect: EXPECTS_ALL },
      { deployment: verifiedDeployment(RESPONSIBLE_PARTY.did, { responsibleParty: RESPONSIBLE_PARTY.did, registration: [REGISTRATION_STATUS] }) },
    ),
    deploymentVector(
      'from-deployment-issuer',
      'A deployment credential a deployment issuer issued for the trust domain, for an agent of the Responsible Party named, which states registration entries',
      '§5.2 case 2: the issuer is a deployment issuer for the trust domain and the Responsible Party named is accepted for it; §6.3: the deployment names that party, and reports no registration entries, which only the Responsible Party states',
      { ...platformBelieved, credential: fromPlatform, expect: EXPECTS_ALL },
      { deployment: verifiedDeployment(PLATFORM.did, { responsibleParty: RESPONSIBLE_PARTY.did }) },
    ),
    deploymentVector(
      'no-party-named-accepted-issuer',
      'A deployment credential from an issuer accepted for the trust domain, where the relying party names no Responsible Party',
      '§5.2 with no Responsible Party named: an issuer accepted for the trust domain is believed; §6.3: the deployment names no Responsible Party and reports no registration entries',
      { ...base, credential: fromParty },
      { deployment: verifiedDeployment(RESPONSIBLE_PARTY.did) },
    ),
    deploymentVector(
      'no-party-named-deployment-issuer',
      'A deployment credential from a deployment issuer for the trust domain, where the relying party names no Responsible Party',
      '§5.2 with no Responsible Party named: a deployment issuer for the trust domain is believed about any agent of it; §6.3: no Responsible Party and no registration entries are reported',
      { ...platformBelieved, credential: fromPlatform },
      { deployment: verifiedDeployment(PLATFORM.did) },
    ),
    deploymentVector(
      'member-not-named',
      'A deployment credential that states, and signs, members the schema does not name, at its top level and in its subject',
      '§6.1 rule 1: a verifier MUST NOT refuse a credential for a member the schema does not name; rule 3: the proof covers those members, as received',
      {
        ...base,
        credential: issuedBy(RESPONSIBLE_PARTY, (credential) => {
          credential['note'] = 'not read';
          (credential['credentialSubject'] as Record<string, unknown>)['note'] = 'not read either';
        }),
        expect: EXPECTS_ALL,
      },
      { deployment: verifiedDeployment(RESPONSIBLE_PARTY.did, { responsibleParty: RESPONSIBLE_PARTY.did, registration: [REGISTRATION_STATUS] }) },
    ),
    deploymentVector(
      'starts-now',
      'A deployment credential whose validFrom is the verifier\'s clock',
      '§6.1 rule 4: the bounds are inclusive, so a credential that starts at the instant the clock reads is inside its window, whatever tolerance the verifier holds',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validFrom'] = fromT0(0))) },
      { deployment: verifiedDeployment(RESPONSIBLE_PARTY.did) },
    ),
    deploymentVector(
      'ends-now',
      'A deployment credential whose validUntil is the verifier\'s clock',
      '§6.1 rule 4: the bounds are inclusive, so a credential that ends at the instant the clock reads is inside its window; §6.3: the deployment ends then',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validUntil'] = fromT0(0))) },
      { deployment: verifiedDeployment(RESPONSIBLE_PARTY.did, { validUntil: T0_MS }) },
    ),
    deploymentVector(
      'ends-at-proof-expires',
      'A deployment credential whose proof.expires is before its validUntil, and after the verifier\'s clock',
      '§6.1 rule 4 and §6.3: the window ends at the earliest end the credential states, of its validUntil and its proof.expires',
      { ...base, credential: signed(unsignedDeployment(RESPONSIBLE_PARTY.did), RESPONSIBLE_PARTY.signer, RESPONSIBLE_PARTY.kid, (proof) => ({ ...proof, expires: fromT0(3600) })) },
      { deployment: verifiedDeployment(RESPONSIBLE_PARTY.did, { validUntil: T0_MS + 3_600_000 }) },
    ),

    // ── §6.1 rule 1: form ──
    ...(
      [
        ['missing-id', 'its id', (credential: Record<string, unknown>) => delete credential['id']],
        ['missing-type', 'its type', (credential: Record<string, unknown>) => delete credential['type']],
        ['missing-context', 'its @context', (credential: Record<string, unknown>) => delete credential['@context']],
        ['missing-valid-from', 'its validFrom', (credential: Record<string, unknown>) => delete credential['validFrom']],
        ['missing-subject-id', 'its credentialSubject.id', (credential: Record<string, unknown>) => delete (credential['credentialSubject'] as Record<string, unknown>)['id']],
      ] as const
    ).map(([id, member, change]) =>
      deploymentVector(
        id,
        `A deployment credential, signed, with no ${member}`,
        `§4.1 and §6.1 rule 1: ${member} is required, so the credential is not one the schema accepts`,
        { ...base, credential: issuedBy(RESPONSIBLE_PARTY, change) },
        { code: 'deployment_malformed' },
        onItsFace,
      ),
    ),
    deploymentVector(
      'type-not-deployment',
      'A deployment credential, signed, whose type is VerifiableCredential alone',
      '§4.1 and §6.1 rule 1: type is VerifiableCredential and AgentDeploymentCredential, in this order, and no other',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['type'] = ['VerifiableCredential'])) },
      { code: 'deployment_malformed' },
      onItsFace,
    ),
    deploymentVector(
      'context-in-another-order',
      'A deployment credential, signed, whose @context lists the workload context before the VC 2.0 one',
      '§4.1 and §6.1 rule 1: @context is the two contexts in this order, and no other',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['@context'] = [...WORKLOAD_CONTEXT].reverse())) },
      { code: 'deployment_malformed' },
      onItsFace,
    ),
    deploymentVector(
      'workload-names-trust-domain',
      'A deployment credential, signed, whose workload SPIFFE ID has no path, and so names its trust domain',
      '§4.1, §3.2 rule 2 and §6.1 rule 1: a SPIFFE ID with no path names a trust domain, not a workload',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['credentialSubject'] = { id: AGENT.did, workload: { spiffeId: `spiffe://${TRUST_DOMAIN}` } })) },
      { code: 'deployment_malformed' },
      onItsFace,
    ),
    deploymentVector(
      'proof-expires-not-a-date',
      'A deployment credential whose proof states, and signs, an expires that is no date-time',
      '§4.1 and §6.1 rule 1: proof.expires, where it is stated, is an RFC 3339 date-time with its offset',
      { ...base, credential: signed(unsignedDeployment(RESPONSIBLE_PARTY.did), RESPONSIBLE_PARTY.signer, RESPONSIBLE_PARTY.kid, (proof) => ({ ...proof, expires: '2027-02-01' })) },
      { code: 'deployment_malformed' },
      onItsFace,
    ),
    deploymentVector(
      'status-message-count',
      'A deployment credential, signed, whose status entry of 3 bits gives 4 messages, where its bits hold 8 statuses',
      '§4.2 and §6.1 rule 1: an entry of 2 bits or more gives exactly 2 to the power of its statusSize messages, which the schema does not check beyond 4',
      {
        ...base,
        credential: issuedBy(RESPONSIBLE_PARTY, (credential) => {
          credential['credentialStatus'] = [
            { ...DEPLOYMENT_STATUS, statusSize: 3, statusMessage: ['0x0', '0x1', '0x2', '0x3'].map((status) => ({ status, message: `state ${status}` })) },
          ];
        }),
      },
      { code: 'deployment_malformed' },
      onItsFace,
    ),

    // ── §5.2 and §6.1 rule 2: whose word ──
    deploymentVector(
      'party-not-accepted',
      'A deployment credential its Responsible Party issued, where the relying party names that party but accepts another for the trust domain',
      '§5.2 case 1 needs the Responsible Party named accepted for the trust domain; nothing else lets the verifier believe it',
      { ...base, accepted: { [TRUST_DOMAIN]: [OTHER_PARTY.did] }, credential: fromParty, expect: EXPECTS_ALL },
      { code: 'untrusted_issuer' },
      onItsFace,
    ),
    deploymentVector(
      'deployment-issuer-party-not-accepted',
      'A deployment credential from a deployment issuer for the trust domain, where the Responsible Party named is not accepted for it',
      '§5.2 case 2 needs the Responsible Party named accepted for the trust domain, as well as the issuer a deployment issuer for it',
      { ...platformBelieved, accepted: { [TRUST_DOMAIN]: [OTHER_PARTY.did] }, credential: fromPlatform, expect: EXPECTS_ALL },
      { code: 'untrusted_issuer' },
      onItsFace,
    ),
    deploymentVector(
      'accepted-issuer-not-the-party',
      'A deployment credential from another Responsible Party accepted for the trust domain, where the relying party names the agent\'s and believes no deployment issuer',
      '§5.2: with the Responsible Party named, an issuer that is not that party is believed only as a deployment issuer; one accepted as a Responsible Party is not believed about another\'s agent',
      { ...base, accepted: { [TRUST_DOMAIN]: [RESPONSIBLE_PARTY.did, OTHER_PARTY.did] }, credential: issuedBy(OTHER_PARTY), expect: EXPECTS_ALL },
      { code: 'untrusted_issuer' },
      onItsFace,
    ),
    deploymentVector(
      'deployment-issuer-of-another-trust-domain',
      'A deployment credential from a party the relying party believes as a deployment issuer for another trust domain only',
      '§5.2: a deployment issuer is believed only for the trust domain it is named for, the trust domain of the credential\'s SPIFFE ID',
      { ...base, deploymentIssuers: { [OTHER_TRUST_DOMAIN]: [PLATFORM.did] }, credential: fromPlatform, expect: EXPECTS_ALL },
      { code: 'untrusted_issuer' },
      onItsFace,
    ),
    deploymentVector(
      'no-party-named-issuer-not-believed',
      'A deployment credential from an issuer neither accepted nor a deployment issuer for the trust domain, where the relying party names no Responsible Party',
      '§5.2 with no Responsible Party named: only an issuer accepted for the trust domain, or a deployment issuer for it, is believed',
      { ...platformBelieved, credential: issuedBy(OTHER_PARTY) },
      { code: 'untrusted_issuer' },
      onItsFace,
    ),
    deploymentVector(
      'issuer-accepted-for-another-trust-domain',
      'A deployment credential from an issuer the relying party accepts for another trust domain only, where it names no Responsible Party',
      '§5.2: an issuer is accepted for a trust domain, and the credential\'s is the trust domain of its SPIFFE ID',
      { ...base, accepted: { [OTHER_TRUST_DOMAIN]: [RESPONSIBLE_PARTY.did] }, credential: fromParty },
      { code: 'untrusted_issuer' },
      onItsFace,
    ),
    deploymentVector(
      'issuers-unanswered',
      'A deployment credential its accepted Responsible Party issued, where the configuration that names the issuers fails to answer',
      '§5.2 and §6.1 rule 2: a verifier that could not learn whom its relying party names refuses the credential as runtime_error, which is transient',
      { ...base, issuersUnanswered: true, credential: fromParty, expect: EXPECTS_ALL },
      { code: 'runtime_error' },
      onItsFace,
    ),

    // ── §6.1 rule 3: proof ──
    deploymentVector(
      'signature-does-not-verify',
      'A deployment credential whose id was changed after it was signed',
      '§6.1 rule 3: the signature verifies over the credential as received, or the credential is refused as invalid_proof',
      { ...base, credential: changedAfterSigning(fromParty, (credential) => (credential['id'] = 'urn:uuid:00000000-0000-4000-8000-000000000000')) },
      { code: 'invalid_proof' },
    ),
    deploymentVector(
      'proof-value-not-a-signature',
      'A deployment credential whose proofValue is the multibase base58btc of 32 bytes, no Ed25519 signature',
      '§6.1 rule 3: a proofValue that is no signature is refused as invalid_proof',
      { ...base, credential: changedAfterSigning(fromParty, (credential) => ((credential['proof'] as Record<string, unknown>)['proofValue'] = `z${base58Encode(new Uint8Array(sha256('not a signature')))}`)) },
      { code: 'invalid_proof' },
      onItsFace,
    ),
    deploymentVector(
      'proof-context-not-stated',
      'A deployment credential whose proof was made over a configuration that held the credential\'s @context, which the proof does not state',
      '§6.1 rule 3: the 1.x allowance of SPEC.md §6.10 for such a proof is not for a deployment credential, whose proof is checked with no @context, and so does not verify',
      { ...base, credential: changedAfterSigning(fromParty, (credential) => delete (credential['proof'] as Record<string, unknown>)['@context']) },
      { code: 'invalid_proof' },
    ),
    deploymentVector(
      'proof-for-authentication',
      'A deployment credential whose proof was made, and signed, for the proofPurpose authentication',
      '§6.1 rule 3: a proof made for another purpose than assertionMethod is refused as key_not_authorized',
      { ...base, credential: signed(unsignedDeployment(RESPONSIBLE_PARTY.did), RESPONSIBLE_PARTY.signer, RESPONSIBLE_PARTY.kid, (proof) => ({ ...proof, proofPurpose: 'authentication' })) },
      { code: 'key_not_authorized' },
      onItsFace,
    ),
    deploymentVector(
      'key-of-another-did',
      'A deployment credential of the Responsible Party signed by another party, under that party\'s key',
      '§6.1 rule 3: a proof that names a key of another DID than the issuer\'s is refused as key_not_authorized',
      { ...base, credential: signed(unsignedDeployment(RESPONSIBLE_PARTY.did), OTHER_PARTY.signer, OTHER_PARTY.kid) },
      { code: 'key_not_authorized' },
      onItsFace,
    ),
    deploymentVector(
      'key-listed-for-authentication-only',
      'A deployment credential whose issuer\'s DID document lists the key that signed it under authentication only',
      '§6.1 rule 3: the key is one the issuer\'s DID document lists under assertionMethod, or the credential is refused as key_not_authorized',
      { ...base, didDocuments: { ...SERVED, [RESPONSIBLE_PARTY.did]: didDocument(RESPONSIBLE_PARTY, { relationship: 'authentication' }) }, credential: fromParty },
      { code: 'key_not_authorized' },
    ),
    deploymentVector(
      'document-of-another-did',
      'A deployment credential whose issuer\'s DID resolves to a document whose id is another DID',
      '§6.1 rule 3 and SPEC-ENTITY-CARD.md Appendix D.6: what was read that is not a DID document of the issuer is refused as did_invalid',
      { ...base, didDocuments: { ...SERVED, [RESPONSIBLE_PARTY.did]: didDocument(RESPONSIBLE_PARTY, { id: OTHER_PARTY.did }) }, credential: fromParty },
      { code: 'did_invalid' },
    ),
    deploymentVector(
      'listed-key-not-usable',
      'A deployment credential whose issuer\'s DID document lists, under assertionMethod, a Multikey of 31 bytes',
      '§6.1 rule 3: a listed key that is not a usable Ed25519 key, as SPEC-ENTITY-CARD.md §4.1.2 rule 5(l) reads one, is refused as did_invalid',
      {
        ...base,
        didDocuments: { ...SERVED, [RESPONSIBLE_PARTY.did]: didDocument(RESPONSIBLE_PARTY, { publicKeyMultibase: multikey(RESPONSIBLE_PARTY.signer.publicKey.subarray(0, 31)) }) },
        credential: fromParty,
      },
      { code: 'did_invalid' },
    ),
    deploymentVector(
      'did-key-not-ed25519',
      'A deployment credential from a did:key accepted for the trust domain, which decodes to a P-256 key',
      '§6.1 rule 3: a did:key that does not decode to an Ed25519 public key is refused as did_invalid',
      (() => {
        const p256 = `did:key:z${base58Encode(new Uint8Array([0x80, 0x24, 0x02, ...sha256('a P-256 x coordinate')]))}`;
        const credential = signed(unsignedDeployment(p256), RESPONSIBLE_PARTY.signer, `${p256}#key-1`);
        return { accepted: { [TRUST_DOMAIN]: [p256] }, didDocuments: SERVED, credential };
      })(),
      { code: 'did_invalid' },
    ),
    deploymentVector(
      'did-not-served',
      'A deployment credential from a did:web issuer accepted for the trust domain, whose DID document is not served',
      '§6.1 rule 3: an issuer\'s DID document that could not be read is refused as did_unavailable, which is transient',
      { accepted: { [TRUST_DOMAIN]: [UNSERVED.did] }, didDocuments: SERVED, credential: issuedBy(UNSERVED) },
      { code: 'did_unavailable' },
    ),

    // ── §6.1 rule 4: window ──
    deploymentVector(
      'not-yet-valid',
      'A deployment credential whose validFrom is 601 seconds after the verifier\'s clock',
      '§6.1 rule 4: a credential the clock reads before its validFrom, past any tolerance a verifier may hold, is refused as deployment_not_yet_valid',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validFrom'] = fromT0(PAST_TOLERANCE_S))) },
      { code: 'deployment_not_yet_valid' },
      onItsFace,
    ),
    deploymentVector(
      'expired',
      'A deployment credential whose validUntil is 601 seconds before the verifier\'s clock',
      '§6.1 rule 4: a credential the clock reads past its validUntil, past any tolerance a verifier may hold, is refused as deployment_expired',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validUntil'] = fromT0(-PAST_TOLERANCE_S))) },
      { code: 'deployment_expired' },
      onItsFace,
    ),
    deploymentVector(
      'proof-expired',
      'A deployment credential whose proof.expires is 601 seconds before the verifier\'s clock, and whose validUntil is later',
      '§6.1 rule 4: the window ends at the earliest end the credential states, its proof.expires included',
      { ...base, credential: signed(unsignedDeployment(RESPONSIBLE_PARTY.did), RESPONSIBLE_PARTY.signer, RESPONSIBLE_PARTY.kid, (proof) => ({ ...proof, expires: fromT0(-PAST_TOLERANCE_S) })) },
      { code: 'deployment_expired' },
      onItsFace,
    ),
    deploymentVector(
      'starts-past-tolerance-by-a-fraction',
      'A deployment credential whose validFrom is half a millisecond more than 600 seconds after the verifier\'s clock',
      '§6.1 rule 4: a verifier that holds instants to the millisecond reads a start as the first millisecond at or after it, so no verifier reads the clock inside the window',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validFrom'] = STARTS_PAST_TOLERANCE_FRACTION)) },
      { code: 'deployment_not_yet_valid' },
      onItsFace,
    ),
    deploymentVector(
      'ends-past-tolerance-by-a-fraction',
      'A deployment credential whose validUntil is half a millisecond more than 600 seconds before the verifier\'s clock',
      '§6.1 rule 4: a verifier that holds instants to the millisecond reads an end as the last millisecond at or before it, so no verifier reads the clock inside the window',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validUntil'] = ENDS_PAST_TOLERANCE_FRACTION)) },
      { code: 'deployment_expired' },
      onItsFace,
    ),
    deploymentVector(
      'clock-fails',
      'A deployment credential its accepted Responsible Party issued, where the verifier\'s clock gives no time',
      '§6.1 rule 4: a clock that gives no time refuses the credential as runtime_error, which is transient and says nothing against it',
      { ...base, clockFails: true, credential: fromParty },
      { code: 'runtime_error' },
    ),

    // ── §6.1 rule 5: agent and workload ──
    deploymentVector(
      'other-agent',
      'A deployment credential for an agent other than the one the relying party expects',
      '§6.1 rule 5: a credential that names another agent than the one expected is bound to someone else',
      { ...base, credential: fromParty, expect: { ...EXPECTS_ALL, agent: OTHER_AGENT.did } },
      { code: 'deployment_mismatch' },
      onItsFace,
    ),
    deploymentVector(
      'other-workload',
      'A deployment credential for a workload other than the one the relying party expects',
      '§6.1 rule 5: a credential that names another workload than the one expected is bound to someone else, compared as a string',
      { ...base, credential: fromParty, expect: { ...EXPECTS_ALL, workload: OTHER_WORKLOAD } },
      { code: 'deployment_mismatch' },
      onItsFace,
    ),

    // ── More than one rule (§6.2) ──
    deploymentVector(
      'no-proof',
      'A deployment credential with no proof',
      '§4.1 makes proof required (rule 1), and rule 3 needs one eddsa-jcs-2022 proof: a verifier refuses it with the code of either rule',
      { ...base, credential: unsignedDeployment(RESPONSIBLE_PARTY.did) },
      { code: 'deployment_malformed' },
      { allowed: ['deployment_malformed', 'invalid_proof'], onItsFace: true },
    ),
    deploymentVector(
      'no-issuer',
      'A deployment credential, signed by the Responsible Party, with no issuer',
      'Rule 1 needs an issuer; rule 2 believes no credential without one; rule 3 needs the proof\'s key to be one of the issuer\'s, and this proof names the Responsible Party\'s',
      { ...base, credential: signed(unsignedDeployment(RESPONSIBLE_PARTY.did, (credential) => delete credential['issuer']), RESPONSIBLE_PARTY.signer, RESPONSIBLE_PARTY.kid) },
      { code: 'deployment_malformed' },
      { allowed: ['deployment_malformed', 'key_not_authorized', 'untrusted_issuer'], onItsFace: true },
    ),
    deploymentVector(
      'no-subject',
      'A deployment credential, signed, with no credentialSubject',
      'Rule 1 needs a credentialSubject; with no workload there is no trust domain any issuer is believed for (rule 2)',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => delete credential['credentialSubject']) },
      { code: 'deployment_malformed' },
      { allowed: ['deployment_malformed', 'untrusted_issuer'], onItsFace: true },
    ),
    deploymentVector(
      'untrusted-and-expired',
      'A deployment credential past its validUntil, from an issuer the relying party does not believe for the trust domain',
      'It breaks rule 2 and rule 4, and a verifier refuses it with the code of either',
      { ...base, accepted: { [TRUST_DOMAIN]: [OTHER_PARTY.did] }, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validUntil'] = fromT0(-PAST_TOLERANCE_S))) },
      { code: 'untrusted_issuer' },
      { allowed: ['deployment_expired', 'untrusted_issuer'], onItsFace: true },
    ),
    deploymentVector(
      'expired-and-other-agent',
      'A deployment credential past its validUntil, for an agent other than the one expected',
      'It breaks rule 4 and rule 5, and a verifier refuses it with the code of either',
      { ...base, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validUntil'] = fromT0(-PAST_TOLERANCE_S))), expect: { agent: OTHER_AGENT.did } },
      { code: 'deployment_expired' },
      { allowed: ['deployment_expired', 'deployment_mismatch'], onItsFace: true },
    ),
    deploymentVector(
      'untrusted-and-signature-does-not-verify',
      'A deployment credential changed after it was signed, from an issuer the relying party does not believe for the trust domain',
      'It breaks rule 2 and rule 3, and a verifier refuses it with the code of either; §6.1 rule 2 has a verifier decide whose word it is before it resolves the issuer',
      { ...base, accepted: { [TRUST_DOMAIN]: [OTHER_PARTY.did] }, credential: changedAfterSigning(fromParty, (credential) => (credential['id'] = 'urn:uuid:00000000-0000-4000-8000-000000000000')) },
      { code: 'untrusted_issuer' },
      { allowed: ['invalid_proof', 'untrusted_issuer'], onItsFace: true },
    ),
    deploymentVector(
      'issuers-unanswered-and-expired',
      'A deployment credential past its validUntil, where the configuration that names the issuers fails to answer',
      'A verifier that finds rule 4 broken MUST NOT report the transient runtime_error of rule 2 (§6.2), and one that stops at the configuration may; so each code goes with its own transient',
      { ...base, issuersUnanswered: true, credential: issuedBy(RESPONSIBLE_PARTY, (credential) => (credential['validUntil'] = fromT0(-PAST_TOLERANCE_S))) },
      { code: 'deployment_expired' },
      { allowed: ['deployment_expired', 'runtime_error'], onItsFace: true },
    ),
    deploymentVector(
      'clock-fails-and-signature-does-not-verify',
      'A deployment credential changed after it was signed, where the verifier\'s clock gives no time',
      'A verifier that finds rule 3 broken MUST NOT report the transient runtime_error of rule 4 (§6.2), and one that stops at the clock may; so each code goes with its own transient',
      { ...base, clockFails: true, credential: changedAfterSigning(fromParty, (credential) => (credential['id'] = 'urn:uuid:00000000-0000-4000-8000-000000000000')) },
      { code: 'invalid_proof' },
      { allowed: ['invalid_proof', 'runtime_error'] },
    ),
  ];
  return vectors;
}

// ── Workload identity (SPEC-WORKLOAD.md §3) ──────────────────────────────────────────────────────
const AUDIENCE = 'https://mcp.example';
const TARGET_ORIGIN = 'https://mcp.example';
const PATH = '/mcp';
const TARGET = `${TARGET_ORIGIN}${PATH}`;
const ALIAS = 'https://api.example/agents/planner/mcp';
const UNKNOWN_TRUST_DOMAIN = 'unknown.example';

interface WorkloadKeys {
  jwtAuthority: RsaSigner;
  witAuthority: RsaSigner;
  workloadKey: RsaSigner;
  forger: RsaSigner;
  edAuthority: Ed25519Signer;
  x509: X509Material;
}

/** A trust bundle entry: a JWT authority of `use`, under `kid`. */
const authorityEntry = (signer: RsaSigner, kid: string, use: 'jwt-svid' | 'wit-svid'): Record<string, unknown> => ({ ...signer.jwk, kid, use });
const edAuthorityEntry = (signer: Ed25519Signer, kid: string, use: 'jwt-svid' | 'wit-svid'): Record<string, unknown> => ({ kty: 'OKP', crv: 'Ed25519', x: b64url(signer.publicKey), kid, use });

// ── X.509-SVIDs, as data (§3.3) ──
interface X509Material {
  root: TestKey;
  otherCa: TestKey;
  leaf: TestKey;
  rootCertificate: Uint8Array;
}

const ROOT_NAME = testName(TRUST_DOMAIN);
const ROOT_NOT_BEFORE = T0_MS - 30 * 86_400_000;
const ROOT_NOT_AFTER = T0_MS + 335 * 86_400_000;
const LEAF_NOT_BEFORE = T0_MS - 1_800_000;
const LEAF_NOT_AFTER = T0_MS + 1_800_000;
const PKCS8_ED25519_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/** An Ed25519 key of the certificate writer, its seed the SHA-256 of `name`'s label. */
async function ed25519TestKey(name: string): Promise<TestKey> {
  const pkcs8 = Buffer.concat([PKCS8_ED25519_PREFIX, sha256(label(name))]);
  const privateKey = await crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
  const spki = new Uint8Array(createPublicKey(createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })).export({ format: 'der', type: 'spki' }));
  const publicKey = await crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, true, ['verify']);
  return { algorithm: 'Ed25519', privateKey, publicKey, spki };
}

/** The trust domain's root CA certificate, valid from `notBefore` to `notAfter`. */
async function rootCertificate(root: TestKey, notBefore = ROOT_NOT_BEFORE, notAfter = ROOT_NOT_AFTER): Promise<Uint8Array> {
  return buildTestCertificate(
    {
      issuer: ROOT_NAME,
      subject: ROOT_NAME,
      notBefore,
      notAfter,
      spki: root.spki,
      serial: Uint8Array.of(0x01),
      extensions: [
        testExtension.basicConstraints(true),
        testExtension.keyUsage(['keyCertSign', 'cRLSign']),
        testExtension.subjectAltName([`spiffe://${TRUST_DOMAIN}`]),
        ...(await testExtension.keyIdentifiers(root.spki, root.spki)),
      ],
    },
    root,
  );
}

/** What a leaf no SPIRE server would issue has in place of what one writes. */
interface LeafChanges {
  uris?: readonly string[];
  dnsNames?: readonly string[];
  ca?: boolean;
  keyUsage?: Parameters<typeof testExtension.keyUsage>[0];
  unknownCriticalExtension?: boolean;
  notAfter?: number;
  signer?: TestKey;
}

/** An X.509-SVID leaf for the workload, signed by the root, as SPIRE writes one but for `changes`. */
async function leafCertificate(material: X509Material, changes: LeafChanges = {}): Promise<string> {
  const signer = changes.signer ?? material.root;
  const extensions: (TestExtension | Uint8Array)[] = [
    testExtension.basicConstraints(changes.ca === true),
    testExtension.keyUsage(changes.keyUsage ?? ['digitalSignature']),
    testExtension.extKeyUsage([TEST_OID.serverAuth, TEST_OID.clientAuth]),
    testExtension.subjectAltName(changes.uris ?? [WORKLOAD], changes.dnsNames),
    ...(changes.unknownCriticalExtension === true ? [{ oid: '1.3.6.1.4.1.55555.1.1', critical: true, value: testDer.null() }] : []),
    ...(await testExtension.keyIdentifiers(material.leaf.spki, material.root.spki)),
  ];
  const certificate = await buildTestCertificate(
    {
      issuer: ROOT_NAME,
      subject: testName(`${TRUST_DOMAIN}/ns/agents/sa/planner`),
      notBefore: LEAF_NOT_BEFORE,
      notAfter: changes.notAfter ?? LEAF_NOT_AFTER,
      spki: material.leaf.spki,
      serial: Uint8Array.of(0x02),
      extensions,
    },
    signer,
  );
  return Buffer.from(certificate).toString('base64');
}

/** The trust bundle entry of a root certificate: its key, `use`, and `x5c` holding the certificate alone. */
const x509Entry = (root: TestKey, certificate: Uint8Array, use = 'x509-svid'): Record<string, unknown> => ({
  kty: 'OKP',
  crv: 'Ed25519',
  x: b64url(Buffer.from(root.spki).subarray(-32)),
  use,
  x5c: [Buffer.from(certificate).toString('base64')],
});

async function workloadKeys(): Promise<WorkloadKeys> {
  const root = await ed25519TestKey('x509/root');
  return {
    jwtAuthority: rsaSigner('rsa/jwt-svid-authority'),
    witAuthority: rsaSigner('rsa/wit-svid-authority'),
    workloadKey: rsaSigner('rsa/workload-key'),
    forger: rsaSigner('rsa/forger'),
    edAuthority: ed25519Signer('ed25519/authority'),
    x509: { root, otherCa: await ed25519TestKey('x509/other-ca'), leaf: await ed25519TestKey('x509/leaf'), rootCertificate: await rootCertificate(root) },
  };
}

async function workloadVectors(): Promise<ConformanceVector[]> {
  const keys = await workloadKeys();
  const { jwtAuthority, witAuthority, workloadKey, forger, edAuthority, x509 } = keys;
  const bundleEntries = [authorityEntry(jwtAuthority, 'jwt-1', 'jwt-svid'), authorityEntry(witAuthority, 'wit-1', 'wit-svid'), x509Entry(x509.root, x509.rootCertificate)];
  const bundles = { [TRUST_DOMAIN]: bundleEntries };
  const withBundle = (...more: Record<string, unknown>[]): Record<string, unknown[]> => ({ [TRUST_DOMAIN]: [...bundleEntries, ...more] });
  const setUp = { bundles, audience: AUDIENCE };
  const proofsAccepted = { ...setUp, workloadProofs: { targets: [TARGET_ORIGIN], aliases: [ALIAS] } };

  // ── JWT-SVIDs (§3.4) ──
  const JWT_LIFETIME_S = 300;
  const jwtClaims = (change: Record<string, unknown> = {}): Record<string, unknown> => {
    const claims: Record<string, unknown> = { sub: WORKLOAD, aud: AUDIENCE, iat: T0_S - 60, exp: T0_S - 60 + JWT_LIFETIME_S, ...change };
    for (const [name, value] of Object.entries(claims)) if (value === undefined) delete claims[name];
    return claims;
  };
  const jwtSvid = (change: Record<string, unknown> = {}, header: Record<string, unknown> = {}, signer: KeyObject = jwtAuthority.key): string =>
    compactJws({ alg: 'RS256', kid: 'jwt-1', typ: 'JWT', ...header } as Record<string, unknown> & { alg: JwsAlgorithm }, jwtClaims(change), signer);
  const svidOf = (subject: string): string => jwtSvid({ sub: subject });

  // ── WITs and their WPTs (§3.5) ──
  const WIT_LIFETIME_S = 3600;
  const WPT_LIFETIME_S = 60;
  const confirmed = { ...workloadKey.jwk, alg: 'RS256' };
  const jkt = rsaThumbprint(workloadKey.jwk);
  const witOf = (change: Record<string, unknown> = {}, header: Record<string, unknown> = {}, signer: KeyObject = witAuthority.key): string => {
    const claims: Record<string, unknown> = { sub: WORKLOAD, iat: T0_S - 60, exp: T0_S - 60 + WIT_LIFETIME_S, jti: 'wit-6f1d2c', cnf: { jwk: confirmed }, ...change };
    for (const [name, value] of Object.entries(claims)) if (value === undefined) delete claims[name];
    return compactJws({ alg: 'RS256', kid: 'wit-1', typ: 'wit+jwt', ...header } as Record<string, unknown> & { alg: JwsAlgorithm }, claims, signer);
  };
  const WIT = witOf();
  const wptOf = (wit: string, change: Record<string, unknown> = {}, header: Record<string, unknown> = {}, signer: KeyObject = workloadKey.key): string => {
    const claims: Record<string, unknown> = { aud: TARGET, exp: T0_S + WPT_LIFETIME_S, jti: 'wpt-3a9e7b', wth: tokenHash(wit), ...change };
    for (const [name, value] of Object.entries(claims)) if (value === undefined) delete claims[name];
    return compactJws({ alg: 'RS256', typ: 'wpt+jwt', ...header } as Record<string, unknown> & { alg: JwsAlgorithm }, claims, signer);
  };
  const REQUEST = { method: 'POST', path: PATH };
  const TRANSACTION_TOKEN = 'eyJhbGciOiJub25lIn0.eyJ0eG4iOiJ0eG4tNDQyIn0.';
  const presentedWit = (proof: string, request: Record<string, unknown> = REQUEST, wit = WIT): Record<string, unknown> => ({ wit, proof, request });
  const WPT = wptOf(WIT);

  const jwtIdentity: WorkloadIdentityReport = { spiffeId: WORKLOAD, expiresAt: (T0_S - 60 + JWT_LIFETIME_S) * 1000, form: 'jwt-svid' };
  const witIdentity: WorkloadIdentityReport = { spiffeId: WORKLOAD, expiresAt: (T0_S - 60 + WIT_LIFETIME_S) * 1000, form: 'wit', confirmation: { jkt } };

  // ── X.509-SVIDs ──
  const leaf = await leafCertificate(x509);
  const x509Identity: WorkloadIdentityReport = {
    spiffeId: WORKLOAD,
    expiresAt: LEAF_NOT_AFTER,
    form: 'x509-svid',
    confirmation: { 'x5t#S256': b64url(sha256(Buffer.from(leaf, 'base64'))) },
  };
  const expiredRoot = await rootCertificate(x509.root, ROOT_NOT_BEFORE, T0_MS - PAST_TOLERANCE_S * 1000);

  const spelling: [string, string, string][] = [
    ['subject-names-trust-domain', `spiffe://${TRUST_DOMAIN}`, 'has no path, and so names its trust domain, not a workload'],
    ['subject-trailing-slash', `${WORKLOAD}/`, 'ends in a trailing /'],
    ['subject-dot-segment', `spiffe://${TRUST_DOMAIN}/ns/./agents/sa/planner`, 'holds a . segment'],
    ['subject-percent-encoded', `spiffe://${TRUST_DOMAIN}/ns/agents/sa/%70lanner`, 'percent-encodes a character of its path'],
    ['subject-scheme-upper-case', `SPIFFE://${TRUST_DOMAIN}/ns/agents/sa/planner`, 'writes its scheme in upper case'],
    ['subject-query', `${WORKLOAD}?ns=agents`, 'has a query'],
    ['subject-other-scheme', `wimse://${TRUST_DOMAIN}/ns/agents/sa/planner`, 'is a WIMSE identifier of another scheme than spiffe'],
  ];

  return [
    // ── §3.2 rule 1: one form ──
    workloadVector(
      'no-form',
      'A presentation that holds none of the forms',
      '§3.2 rule 1: a presentation that holds none of the forms is refused as workload_malformed',
      { ...setUp, presented: {} },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'two-forms',
      'A presentation that holds a valid JWT-SVID and a valid X.509-SVID',
      '§3.2 rule 1: a relying party reads exactly one form from one presentation, and refuses one that holds more than one as workload_malformed',
      { ...setUp, presented: { svid: jwtSvid(), x509Svid: [leaf] } },
      { code: 'workload_malformed' },
    ),

    // ── JWT-SVID ──
    workloadVector(
      'jwt-svid/valid',
      'A JWT-SVID for the relying party\'s audience, signed by a JWT authority of its trust domain\'s bundle, valid for 5 minutes',
      '§3.4: a JWT-SVID verified as JWT-SVID §2 to §4 say; §3.6: the identity states its SPIFFE ID, its end and its form, and no confirmation, as it proves no key',
      { ...setUp, presented: { svid: jwtSvid() } },
      { identity: jwtIdentity },
    ),
    ...spelling.map(([id, subject, what]) =>
      workloadVector(
        `jwt-svid/${id}`,
        `A JWT-SVID, signed by a JWT authority of the trust domain, whose sub ${what}`,
        '§3.2 rule 2: a credential whose SPIFFE ID is not that of a workload in its one spelling is refused as workload_malformed, and a relying party MUST NOT rewrite it',
        { ...setUp, presented: { svid: svidOf(subject) } },
        { code: 'workload_malformed' },
      ),
    ),
    workloadVector(
      'jwt-svid/trust-domain-unknown',
      'A JWT-SVID of a trust domain the relying party has no bundle for, signed by the JWT authority of another\'s',
      '§3.2 rules 3 and 4: a credential is checked only against its own trust domain\'s bundle, and one no authority of it vouches for is refused as key_not_authorized',
      { ...setUp, presented: { svid: svidOf(`spiffe://${UNKNOWN_TRUST_DOMAIN}/ns/agents/sa/planner`) } },
      { code: 'key_not_authorized' },
    ),
    workloadVector(
      'jwt-svid/authority-of-another-kind',
      'A JWT-SVID signed by the WIT authority of its trust domain\'s bundle, under that authority\'s kid',
      '§3.2 rule 3: an authority published for one kind of SVID never vouches for a credential of another, so no JWT authority vouches for it (rule 4)',
      { ...setUp, presented: { svid: jwtSvid({}, { kid: 'wit-1' }, witAuthority.key) } },
      { code: 'key_not_authorized' },
    ),
    workloadVector(
      'jwt-svid/signature-forged',
      'A JWT-SVID that names the JWT authority\'s kid and is signed by another RSA key',
      '§3.2 rule 4: a credential whose signature by no authority of its kind holds is refused as key_not_authorized',
      { ...setUp, presented: { svid: jwtSvid({}, {}, forger.key) } },
      { code: 'key_not_authorized' },
    ),
    workloadVector(
      'jwt-svid/no-kid-authority-unusable',
      'A JWT-SVID that names no kid, checked against a bundle whose one JWT authority is an RSA key that does not import',
      '§3.2 rule 5: a JWT-SVID that names no kid, which no authority it was checked against verified, where one of them can verify no signature, is refused as bundle_unavailable: the bundle chose that authority',
      { ...setUp, bundles: { [TRUST_DOMAIN]: [{ kty: 'RSA', n: '', e: 'AQAB', use: 'jwt-svid' }] }, presented: { svid: jwtSvid({}, { kid: undefined }) } },
      { code: 'bundle_unavailable' },
    ),
    workloadVector(
      'jwt-svid/bundle-unreadable',
      'A valid JWT-SVID of a trust domain whose bundle could not be read',
      '§3.2 rule 5: a credential whose trust domain\'s bundle could not be read is refused as bundle_unavailable, which is transient',
      { ...setUp, unreadableBundles: [TRUST_DOMAIN], presented: { svid: jwtSvid() } },
      { code: 'bundle_unavailable' },
    ),
    workloadVector(
      'jwt-svid/bundle-unanswered',
      'A valid JWT-SVID of a trust domain whose bundle is not read in time',
      '§3.2 rule 5: a credential whose trust domain\'s bundle was not read in time is refused as deadline_exceeded, which is transient',
      { ...setUp, unansweredBundles: [TRUST_DOMAIN], presented: { svid: jwtSvid() } },
      { code: 'deadline_exceeded' },
    ),
    workloadVector(
      'jwt-svid/algorithm-not-listed',
      'A JWT-SVID signed with EdDSA by an Ed25519 JWT authority its trust domain\'s bundle holds',
      '§3.2 rule 8: a JWT-SVID whose alg is not one JWT-SVID §2.1 lists is refused as invalid_proof',
      { ...setUp, bundles: withBundle(edAuthorityEntry(edAuthority, 'jwt-ed', 'jwt-svid')), presented: { svid: jwtSvid({}, { alg: 'EdDSA', kid: 'jwt-ed' }, edAuthority.key) } },
      { code: 'invalid_proof' },
    ),
    workloadVector(
      'jwt-svid/audience-other',
      'A JWT-SVID whose aud names another relying party',
      '§3.4: a JWT-SVID whose aud does not name the relying party is refused as audience_mismatch',
      { ...setUp, presented: { svid: jwtSvid({ aud: 'https://other.example' }) } },
      { code: 'audience_mismatch' },
    ),
    workloadVector(
      'jwt-svid/expired',
      'A JWT-SVID whose exp is 601 seconds before the verifier\'s clock',
      '§3.2 rule 6: a credential the clock reads past its end, past any tolerance a verifier may hold, is refused as workload_expired',
      { ...setUp, presented: { svid: jwtSvid({ iat: T0_S - PAST_TOLERANCE_S - JWT_LIFETIME_S, exp: T0_S - PAST_TOLERANCE_S }) } },
      { code: 'workload_expired' },
    ),
    workloadVector(
      'jwt-svid/not-before-ahead',
      'A JWT-SVID with no iat whose nbf is 601 seconds after the verifier\'s clock',
      '§3.2 rule 6: a JWT-SVID\'s validity runs from its nbf, and one the clock reads before it is refused as workload_not_yet_valid',
      { ...setUp, presented: { svid: jwtSvid({ iat: undefined, nbf: T0_S + PAST_TOLERANCE_S, exp: T0_S + PAST_TOLERANCE_S + JWT_LIFETIME_S }) } },
      { code: 'workload_not_yet_valid' },
    ),
    workloadVector(
      'jwt-svid/issued-ahead',
      'A JWT-SVID whose iat is 601 seconds after the verifier\'s clock',
      '§3.2 rule 6: a JWT-SVID whose iat is ahead of the clock is not yet valid',
      { ...setUp, presented: { svid: jwtSvid({ iat: T0_S + PAST_TOLERANCE_S, exp: T0_S + PAST_TOLERANCE_S + JWT_LIFETIME_S }) } },
      { code: 'workload_not_yet_valid' },
    ),
    workloadVector(
      'jwt-svid/not-a-jws',
      'A JWT-SVID that is no compact JWS',
      '§3.4: a JWT-SVID that is not a compact JWS is refused as workload_malformed',
      { ...setUp, presented: { svid: 'not-a-compact-jws' } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'jwt-svid/no-exp',
      'A JWT-SVID, signed, with no exp',
      '§3.4: a JWT-SVID that lacks a claim JWT-SVID §3 requires is refused as workload_malformed',
      { ...setUp, presented: { svid: jwtSvid({ exp: undefined }) } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'jwt-svid/clock-fails',
      'A valid JWT-SVID, where the verifier\'s clock gives no time',
      '§3.2 rule 6: a clock that gives no time refuses the credential as runtime_error, which is transient',
      { ...setUp, clockFails: true, presented: { svid: jwtSvid() } },
      { code: 'runtime_error' },
    ),

    // ── WIT with its WPT ──
    workloadVector(
      'wit/valid',
      'A WIT signed by a WIT authority of its trust domain\'s bundle, with a WPT that its confirmed key signed for the request',
      '§3.5: a WIT verified with its WPT; §3.6: the identity states its SPIFFE ID, its end, its form, and the jkt of the key the WIT confirms',
      { ...proofsAccepted, presented: presentedWit(WPT) },
      { identity: witIdentity },
    ),
    workloadVector(
      'wit/valid-under-transaction-token',
      'A WIT with a WPT whose tth is the hash of the transaction token the request carries',
      '§3.5 rule 5: a WPT binds the request\'s transaction token by its hash',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { tth: tokenHash(TRANSACTION_TOKEN) }), { ...REQUEST, transactionToken: TRANSACTION_TOKEN }) },
      { identity: witIdentity },
    ),
    workloadVector(
      'wit/valid-by-alias',
      'A WIT with a WPT whose aud is an alias the relying party\'s configuration names, on a request whose path the alias does not end in',
      '§3.5 rule 3: an alias is a configured URI matched whole, and the request\'s path is not compared with it',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: ALIAS })) },
      { identity: witIdentity },
    ),
    workloadVector(
      'wit/issued-ahead',
      'A WIT whose iat is an hour after the verifier\'s clock, with a valid WPT',
      '§3.2 rule 6: a WIT\'s validity runs from its nbf to its exp, and its iat limits nothing (WIT-SVID §3.6)',
      { ...proofsAccepted, presented: (() => { const wit = witOf({ iat: T0_S + 3600 }); return presentedWit(wptOf(wit), REQUEST, wit); })() },
      { identity: witIdentity },
    ),
    workloadVector(
      'wit/no-proof',
      'A valid WIT that arrives with no WPT',
      '§3.5 rule 1: a WIT is accepted only with a WPT, and one that arrives with none is refused as workload_malformed',
      { ...proofsAccepted, presented: { wit: WIT, request: REQUEST } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'wit/not-accepted',
      'A WIT with a valid WPT, presented to a relying party not set up to accept WITs',
      '§3.5 rule 1: a relying party that is not set up to accept WITs refuses one as configuration_error',
      { ...setUp, presented: presentedWit(WPT) },
      { code: 'configuration_error' },
    ),
    workloadVector(
      'wit/subject-names-trust-domain',
      'A WIT, signed by a WIT authority of the trust domain, whose sub has no path',
      '§3.2 rule 2: a WIT names a workload by its sub, and a SPIFFE ID with no path names a trust domain',
      { ...proofsAccepted, presented: (() => { const wit = witOf({ sub: `spiffe://${TRUST_DOMAIN}` }); return presentedWit(wptOf(wit), REQUEST, wit); })() },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'wit/authority-of-another-kind',
      'A WIT signed by the JWT authority of its trust domain\'s bundle, under that authority\'s kid',
      '§3.2 rules 3 and 4: only the authorities whose use is wit-svid vouch for a WIT',
      { ...proofsAccepted, presented: (() => { const wit = witOf({}, { kid: 'jwt-1' }, jwtAuthority.key); return presentedWit(wptOf(wit), REQUEST, wit); })() },
      { code: 'key_not_authorized' },
    ),
    workloadVector(
      'wit/algorithm-not-listed',
      'A WIT signed with EdDSA by an Ed25519 WIT authority its trust domain\'s bundle holds',
      '§3.2 rule 8: a WIT whose alg is not one WIT-SVID §2.3 lists is refused as invalid_proof',
      {
        ...proofsAccepted,
        bundles: withBundle(edAuthorityEntry(edAuthority, 'wit-ed', 'wit-svid')),
        presented: (() => { const wit = witOf({}, { alg: 'EdDSA', kid: 'wit-ed' }, edAuthority.key); return presentedWit(wptOf(wit), REQUEST, wit); })(),
      },
      { code: 'invalid_proof' },
    ),
    workloadVector(
      'wit/expired',
      'A WIT whose exp is 601 seconds before the verifier\'s clock, with a valid WPT',
      '§3.2 rule 6: a WIT the clock reads past its exp is refused as workload_expired',
      { ...proofsAccepted, presented: (() => { const wit = witOf({ iat: T0_S - PAST_TOLERANCE_S - WIT_LIFETIME_S, exp: T0_S - PAST_TOLERANCE_S }); return presentedWit(wptOf(wit), REQUEST, wit); })() },
      { code: 'workload_expired' },
    ),
    workloadVector(
      'wit/not-before-ahead',
      'A WIT whose nbf is 601 seconds after the verifier\'s clock, with a valid WPT',
      '§3.2 rule 6: a WIT\'s validity runs from its nbf, and one the clock reads before it is refused as workload_not_yet_valid',
      {
        ...proofsAccepted,
        presented: (() => { const wit = witOf({ iat: T0_S, nbf: T0_S + PAST_TOLERANCE_S, exp: T0_S + PAST_TOLERANCE_S + WIT_LIFETIME_S }); return presentedWit(wptOf(wit), REQUEST, wit); })(),
      },
      { code: 'workload_not_yet_valid' },
    ),
    workloadVector(
      'wpt/algorithm-not-the-keys',
      'A WPT signed with RS384 by the key the WIT confirms for RS256',
      '§3.5 rule 2: a WPT whose alg is not the alg of the key the WIT confirms is refused as invalid_proof',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, {}, { alg: 'RS384' })) },
      { code: 'invalid_proof' },
    ),
    workloadVector(
      'wpt/signed-by-another-key',
      'A WPT signed with RS256 by another key than the one the WIT confirms',
      '§3.5 rule 2: a WPT whose signature does not verify under the key the WIT confirms is refused as invalid_proof',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, {}, {}, forger.key)) },
      { code: 'invalid_proof' },
    ),
    workloadVector(
      'wpt/audience-other-origin',
      'A WPT whose aud is the request\'s path at an origin the relying party is not configured with',
      '§3.5 rule 3: a WPT that names no target URI and no alias of the relying party is refused as audience_mismatch',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `https://other.example${PATH}` })) },
      { code: 'audience_mismatch' },
    ),
    workloadVector(
      'wpt/audience-host-case',
      'A WIT with a WPT whose aud is the request\'s path at the configured origin with its host in capitals',
      '§3.5 rule 3: the scheme and authority of a target URI are compared with a configured origin as origins, so the case of the host makes no difference',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `https://MCP.example${PATH}` })) },
      { identity: witIdentity },
    ),
    workloadVector(
      'wpt/audience-default-port',
      'A WIT with a WPT whose aud is the request\'s path at the configured origin with its default port, 443, stated',
      '§3.5 rule 3: the scheme and authority of a target URI are compared with a configured origin as origins, so a stated default port makes no difference',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `${TARGET_ORIGIN}:443${PATH}` })) },
      { identity: witIdentity },
    ),
    workloadVector(
      'wpt/audience-other-port',
      'A WPT whose aud is the request\'s path at the configured host on another port, 8443',
      '§3.5 rule 3: an origin on another port is another origin, so the WPT names no target URI and no alias of the relying party, and is refused as audience_mismatch',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `${TARGET_ORIGIN}:8443${PATH}` })) },
      { code: 'audience_mismatch' },
    ),
    workloadVector(
      'wpt/audience-path-encoded',
      'A WPT whose aud is the configured origin and the request\'s path with a character of it percent-encoded',
      '§3.5 rule 3: the path of a target URI is compared with the path as the request wrote it, character for character, with no normalisation',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `${TARGET_ORIGIN}/%6Dcp` })) },
      { code: 'audience_mismatch' },
    ),
    workloadVector(
      'wpt/request-dot-segment',
      'A WIT with a WPT for a request whose path holds a .. segment, which its aud names as written',
      '§3.5 rule 3: a request whose path holds a . or .. segment is one no WPT can be checked against, and is refused as workload_malformed',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `${TARGET_ORIGIN}/x/..${PATH}` }), { method: 'POST', path: `/x/..${PATH}` }) },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'wpt/replayed',
      'A WIT and WPT the relying party accepted before, presented again',
      '§3.5 rule 4: a relying party MUST accept a WPT\'s jti at most once from one sending workload, and refuses one accepted before as workload_replayed',
      { ...proofsAccepted, earlier: [presentedWit(WPT)], presented: presentedWit(WPT) },
      { code: 'workload_replayed' },
    ),
    workloadVector(
      'wpt/replay-record-fails',
      'A valid WIT and WPT, where the record of the jtis accepted could not be written',
      '§3.5 rule 4: a record that could not be written refuses the proof as runtime_error, which is transient',
      { ...proofsAccepted, replayRecord: 'fails', presented: presentedWit(WPT) },
      { code: 'runtime_error' },
    ),
    workloadVector(
      'wpt/replay-record-unanswered',
      'A valid WIT and WPT, where the record of the jtis accepted is not written in time',
      '§3.5 rule 4: a record not written in time refuses the proof as deadline_exceeded, which is transient',
      { ...proofsAccepted, replayRecord: 'unanswered', presented: presentedWit(WPT) },
      { code: 'deadline_exceeded' },
    ),
    workloadVector(
      'wpt/identity-token-hash-other',
      'A WPT whose wth is the hash of another WIT than the one presented with it',
      '§3.5 rule 5: a WPT whose wth is not the hash of the WIT presented with it is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { wth: tokenHash(witOf({ jti: 'wit-another' })) })) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/transaction-token-other',
      'A WPT whose tth is the hash of another transaction token than the request carries',
      '§3.5 rule 5: a WPT whose tth is not the hash of the request\'s transaction token is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { tth: tokenHash('another transaction token') }), { ...REQUEST, transactionToken: TRANSACTION_TOKEN }) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/transaction-token-not-bound',
      'A WPT that states no tth, for a request that carries a transaction token',
      '§3.5 rule 5: a WPT whose tth is not the hash of the request\'s transaction token, as one that states none is not, is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(WPT, { ...REQUEST, transactionToken: TRANSACTION_TOKEN }) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/transaction-token-absent',
      'A WPT that states a tth, for a request that carries no transaction token',
      '§3.5 rule 5: a WPT that states a tth for a request that carries none is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { tth: tokenHash(TRANSACTION_TOKEN) })) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/other-token-absent',
      'A WPT whose oth names a token the request does not carry',
      '§3.5 rule 5: a WPT whose oth names a token the request does not carry is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { oth: { 'x-session-token': tokenHash('session-6c2') } })) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/other-token-left-out',
      'A WPT that states no oth, for a request that carries another token the relying party reads to decide it',
      '§3.5 rule 5: a WPT that leaves out a token the relying party reads from the request to decide it is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(WPT, { ...REQUEST, otherTokens: { 'x-session-token': 'session-6c2' } }) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/method-other',
      'A WPT whose htm is GET, for a POST request',
      '§3.5 rule 5: a WPT that states an htm that is not the request\'s method is refused as workload_proof_unbound',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { htm: 'GET' })) },
      { code: 'workload_proof_unbound' },
    ),
    workloadVector(
      'wpt/expired',
      'A valid WIT with a WPT whose exp is 601 seconds before the verifier\'s clock',
      '§3.2 rule 6: a WPT the clock reads past its exp is refused as workload_expired',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { exp: T0_S - PAST_TOLERANCE_S })) },
      { code: 'workload_expired' },
    ),

    // ── X.509-SVID, its chain as data (§3.3) ──
    workloadVector(
      'x509-svid/valid',
      'An X.509-SVID leaf signed by the X.509 authority of its trust domain\'s bundle, as the handshake\'s chain',
      '§3.3: a path to an X.509 authority of the bundle, and a leaf that is no CA and may not sign certificates; §3.6: the identity states the x5t#S256 of the leaf',
      { ...setUp, presented: { x509Svid: [leaf] } },
      { identity: x509Identity },
    ),
    workloadVector(
      'x509-svid/two-uri-sans',
      'An X.509-SVID leaf, signed by the authority, that holds two URI SANs',
      '§3.3 rule 3: a leaf that does not hold exactly one URI SAN is refused as workload_malformed',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { uris: [WORKLOAD, OTHER_WORKLOAD] })] } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'x509-svid/no-uri-san',
      'An X.509-SVID leaf, signed by the authority, whose SAN holds a DNS name and no URI',
      '§3.3 rule 3: a leaf that does not hold exactly one URI SAN is refused as workload_malformed',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { uris: [], dnsNames: ['planner.prod.example'] })] } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'x509-svid/uri-names-trust-domain',
      'An X.509-SVID leaf, signed by the authority, whose URI SAN has no path',
      '§3.3 rule 3 and §3.2 rule 2: a leaf whose SPIFFE ID names a trust domain, not a workload, is refused as workload_malformed',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { uris: [`spiffe://${TRUST_DOMAIN}`] })] } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'x509-svid/leaf-is-a-ca',
      'An X.509-SVID leaf, signed by the authority, whose basic constraints say it is a CA',
      '§3.3 rule 3: a leaf that breaks X509-SVID §5.2, as a CA does, is refused as workload_malformed',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { ca: true })] } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'x509-svid/leaf-signs-certificates',
      'An X.509-SVID leaf, signed by the authority, whose key usage has keyCertSign',
      '§3.3 rule 3: a leaf that may sign certificates breaks X509-SVID §5.2, and is refused as workload_malformed',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { keyUsage: ['digitalSignature', 'keyCertSign'] })] } },
      { code: 'workload_malformed' },
    ),
    workloadVector(
      'x509-svid/authority-of-another-kind',
      'An X.509-SVID leaf signed by a key its trust domain\'s bundle holds only as a JWT authority',
      '§3.2 rules 3 and 4: only the authorities whose use is x509-svid vouch for an X.509-SVID, so no path reaches one',
      { ...setUp, bundles: { [TRUST_DOMAIN]: [authorityEntry(jwtAuthority, 'jwt-1', 'jwt-svid'), x509Entry(x509.root, x509.rootCertificate, 'jwt-svid')] }, presented: { x509Svid: [leaf] } },
      { code: 'key_not_authorized' },
    ),
    workloadVector(
      'x509-svid/signature-does-not-verify',
      'An X.509-SVID leaf that names the authority as its issuer and is signed by another key',
      '§3.3 rule 3: a path that reaches no X.509 authority of the bundle, as one whose signature does not verify does not, is refused as key_not_authorized',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { signer: x509.otherCa })] } },
      { code: 'key_not_authorized' },
    ),
    workloadVector(
      'x509-svid/unknown-critical-extension',
      'An X.509-SVID leaf, signed by the authority, that holds a critical extension no verifier processes',
      '§3.3 rule 3: a path that reaches an authority, each signature verified, but holds a critical extension the relying party does not process, is refused as workload_chain_invalid',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { unknownCriticalExtension: true })] } },
      { code: 'workload_chain_invalid' },
    ),
    workloadVector(
      'x509-svid/leaf-expired',
      'An X.509-SVID leaf, signed by the authority, whose notAfter is 601 seconds before the verifier\'s clock',
      '§3.2 rule 6: a credential the clock reads past its end is refused as workload_expired',
      { ...setUp, presented: { x509Svid: [await leafCertificate(x509, { notAfter: T0_MS - PAST_TOLERANCE_S * 1000 })] } },
      { code: 'workload_expired' },
    ),
    workloadVector(
      'x509-svid/anchor-expired',
      'A valid X.509-SVID leaf whose trust anchor\'s certificate in the bundle ended 601 seconds before the verifier\'s clock',
      '§3.2 rule 6: the validity of an X.509-SVID is that of every certificate on its path, the trust anchor included',
      { ...setUp, bundles: { [TRUST_DOMAIN]: [x509Entry(x509.root, expiredRoot)] }, presented: { x509Svid: [leaf] } },
      { code: 'workload_expired' },
    ),

    // ── More than one rule ──
    workloadVector(
      'jwt-svid/expired-and-audience-other',
      'A JWT-SVID past its exp whose aud names another relying party',
      'It breaks §3.2 rule 6 and §3.4, and a verifier refuses it with the code of either',
      { ...setUp, presented: { svid: jwtSvid({ aud: 'https://other.example', iat: T0_S - PAST_TOLERANCE_S - JWT_LIFETIME_S, exp: T0_S - PAST_TOLERANCE_S }) } },
      { code: 'audience_mismatch' },
      { allowed: ['audience_mismatch', 'workload_expired'] },
    ),
    workloadVector(
      'jwt-svid/no-audience',
      'A JWT-SVID, signed, with no aud',
      'JWT-SVID §3 requires aud, so it lacks a required claim (workload_malformed), and it names no audience that is the relying party (audience_mismatch)',
      { ...setUp, presented: { svid: jwtSvid({ aud: undefined }) } },
      { code: 'workload_malformed' },
      { allowed: ['audience_mismatch', 'workload_malformed'] },
    ),
    workloadVector(
      'jwt-svid/trust-domain-upper-case',
      'A JWT-SVID, signed by the JWT authority of prod.example, whose sub writes that trust domain in upper case',
      'Its SPIFFE ID breaks §3.2 rule 2, which forbids rewriting it, and the trust domain it names as written has no bundle (rule 4)',
      { ...setUp, presented: { svid: svidOf(`spiffe://PROD.example/ns/agents/sa/planner`) } },
      { code: 'workload_malformed' },
      { allowed: ['key_not_authorized', 'workload_malformed'] },
    ),
    workloadVector(
      'jwt-svid/algorithm-not-listed-trust-domain-unknown',
      'A JWT-SVID signed with EdDSA, of a trust domain the relying party has no bundle for',
      'It breaks §3.2 rule 8 and rule 4, and a verifier refuses it with the code of either',
      { ...setUp, presented: { svid: jwtSvid({ sub: `spiffe://${UNKNOWN_TRUST_DOMAIN}/ns/agents/sa/planner` }, { alg: 'EdDSA', kid: 'jwt-ed' }, edAuthority.key) } },
      { code: 'invalid_proof' },
      { allowed: ['invalid_proof', 'key_not_authorized'] },
    ),
    workloadVector(
      'jwt-svid/bundle-unreadable-and-expired',
      'A JWT-SVID past its exp, of a trust domain whose bundle could not be read',
      'A verifier that finds the JWT-SVID past its end MUST NOT report the transient bundle_unavailable, and one that stops at the bundle may; so each code goes with its own transient',
      { ...setUp, unreadableBundles: [TRUST_DOMAIN], presented: { svid: jwtSvid({ iat: T0_S - PAST_TOLERANCE_S - JWT_LIFETIME_S, exp: T0_S - PAST_TOLERANCE_S }) } },
      { code: 'bundle_unavailable' },
      { allowed: ['bundle_unavailable', 'workload_expired'] },
    ),
    workloadVector(
      'wpt/audience-other-and-method-other',
      'A WPT whose aud names another origin and whose htm is GET, for a POST request',
      'It breaks §3.5 rule 3 and rule 5, and a verifier refuses it with the code of either',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { aud: `https://other.example${PATH}`, htm: 'GET' })) },
      { code: 'audience_mismatch' },
      { allowed: ['audience_mismatch', 'workload_proof_unbound'] },
    ),

    // ── The reference's choices, which the normative suite does not hold ──
    workloadVector(
      'wpt/jti-recorded-once-accepted',
      'A WIT and WPT refused for another request\'s method, then presented with the request the WPT binds',
      '§3.5 rule 4 SHOULD: a relying party records a jti only once every other check has held, so a proof refused for another reason is not used up',
      { ...proofsAccepted, earlier: [presentedWit(wptOf(WIT, { htm: 'POST' }), { method: 'PUT', path: PATH })], presented: presentedWit(wptOf(WIT, { htm: 'POST' })) },
      { identity: witIdentity },
      { referenceOnly: 'recording a jti only once every other check held is a SHOULD (SPEC-WORKLOAD.md §3.5 rule 4)' },
    ),
    workloadVector(
      'jwt-svid/lifetime-two-hours',
      'A JWT-SVID valid for two hours from its iat',
      '§3.2 rule 7 MAY: the reference accepts a JWT-SVID valid for an hour at most, unless its operator sets another, and refuses a longer one as workload_malformed',
      { ...setUp, presented: { svid: jwtSvid({ iat: T0_S - 60, exp: T0_S - 60 + 7200 }) } },
      { code: 'workload_malformed' },
      { referenceOnly: 'refusing a lifetime longer than the verifier accepts is a MAY (SPEC-WORKLOAD.md §3.2 rule 7)' },
    ),
    workloadVector(
      'wit/lifetime-two-days',
      'A WIT valid for two days, with a valid WPT',
      '§3.2 rule 7 MAY: the reference accepts a WIT valid for a day at most, from its nbf or from now, unless its operator sets another',
      { ...proofsAccepted, presented: (() => { const wit = witOf({ iat: T0_S - 60, exp: T0_S + 2 * 86_400 }); return presentedWit(wptOf(wit), REQUEST, wit); })() },
      { code: 'workload_malformed' },
      { referenceOnly: 'refusing a lifetime longer than the verifier accepts is a MAY (SPEC-WORKLOAD.md §3.2 rule 7)' },
    ),
    workloadVector(
      'wpt/lifetime-ten-minutes',
      'A WPT valid for ten minutes from the verifier\'s clock',
      '§3.2 rule 7 MAY: the reference accepts a WPT valid for five minutes at most from now, unless its operator sets another (WIMSE-WPT §2)',
      { ...proofsAccepted, presented: presentedWit(wptOf(WIT, { exp: T0_S + 600 })) },
      { code: 'workload_malformed' },
      { referenceOnly: 'refusing a lifetime longer than the verifier accepts is a MAY (SPEC-WORKLOAD.md §3.2 rule 7)' },
    ),
  ];
}

// ── The two suites ────────────────────────────────────────────────────────────────────────────────
/** `vector` as the normative suite holds it: the codes its split allows, with `transient` where they agree in it. */
function normative(vector: ConformanceVector): ConformanceVector {
  const { allowed } = SPLITS.get(vector) ?? {};
  const exact = vector.expectedReport as WorkloadExpectation;
  if (allowed === undefined) return vector;
  const codes = [...new Set(allowed)].sort();
  if (typeof exact.code !== 'string' || !codes.includes(exact.code)) throw new Error(`${vector.id}: the codes the normative suite allows leave out the reference's, ${String(exact.code)}`);
  if (codes.length < 2) throw new Error(`${vector.id}: a vector that breaks one rule pins its code`);
  const kinds = new Set(codes.map(transient));
  return { ...vector, expectedReport: kinds.size === 1 ? { code: codes, transient: transient(exact.code) } : { code: codes } };
}

/** The reference's report of `vector`, where it says more than the normative suite: its exact code, and the DID resolutions it makes. */
function referenceReport(vector: ConformanceVector): WorkloadExpectation | undefined {
  const { allowed, onItsFace } = SPLITS.get(vector) ?? {};
  if (allowed === undefined && onItsFace !== true) return undefined;
  const exact = vector.expectedReport as WorkloadExpectation;
  return { ...exact, ...(onItsFace === true ? { didResolutions: 0 } : {}) };
}

/** The vector file of `vectors` and the reference suite's overlay of it. */
function suiteFiles(category: VectorCategory, name: string, vectors: ConformanceVector[]): { file: VectorFile; reference: ReferenceFile } {
  const ids = new Set<string>();
  for (const vector of vectors) {
    if (ids.has(vector.id)) throw new Error(`${vector.id} is made twice`);
    ids.add(vector.id);
  }
  const held = vectors.filter((vector) => SPLITS.get(vector)?.referenceOnly === undefined);
  const referenceOnly = vectors.filter((vector) => SPLITS.get(vector)?.referenceOnly !== undefined);
  return {
    file: { version: SUITE_VERSION, category, vectors: held.map(normative) },
    reference: {
      version: SUITE_VERSION,
      category,
      overlays: name,
      reports: held.flatMap((vector) => {
        const report = referenceReport(vector);
        return report === undefined ? [] : [{ id: vector.id, referenceReport: report }];
      }),
      vectors: referenceOnly,
    },
  };
}

/** Both files of each category, and their reference overlays, as the generator writes them. */
export async function workloadProfileFiles(): Promise<{ name: string; file: VectorFile; reference: ReferenceFile }[]> {
  return [
    { name: 'agent-deployment.json', ...suiteFiles('agent-deployment', 'agent-deployment.json', deploymentVectors()) },
    { name: 'workload-identity.json', ...suiteFiles('workload-identity', 'workload-identity.json', await workloadVectors()) },
  ];
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  for (const { name, file, reference } of await workloadProfileFiles()) {
    writeVectorFile(file, name);
    writeReferenceFile(reference, name);
  }
}
