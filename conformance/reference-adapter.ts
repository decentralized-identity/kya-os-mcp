/**
 * Reference {@link ConformanceAdapter} for `@kya-os/mcp`: every method delegates
 * to the package's PUBLIC verify primitives (signed proofs, delegation chains,
 * status lists, did:key/did:web resolution, and the Entity Card layer) and
 * re-implements no verification logic — passing the suite here proves the
 * reference implementation is conformant against the same vectors any other
 * implementation would run. The workload identity profile's verifiers (an agent
 * deployment credential, and a workload's proof of its identity) come from the
 * package's `spiffe` and `wimse` integrations. Standalone helpers live in
 * `./adapter-helpers.ts`.
 *
 * All methods are fail-closed: any thrown error or unmet property becomes
 * `{ outcome: 'fail' }`.
 */

import {
  ProofVerifier,
  DelegationCredentialVerifier,
  createDidKeyResolver,
  createDidWebResolver,
  DidWebvhResolver,
  WebvhVersionsSeen,
  generateDidKeyFromBase64,
  MemoryNonceCacheProvider,
  parseExtensionSettings,
  parseVCJWT,
  requireExtension,
  type DIDDocument,
  type DIDResolver,
  type CredentialStatus,
  acceptEntrySize,
  acceptStatusList,
  RefusalError,
  statusListExpectationFor,
  verifyDelegatedCallProof,
  type DelegationCredential,
  type DetachedProof,
  type ReceivedCredential,
  type StatusCheckContext,
  type StatusList2021Credential,
} from '../src/index.js';
import type { Ed25519JWK } from '../src/utils/crypto-service.js';
import { NodeCryptoProvider } from '../src/providers/node-crypto.js';
import {
  validateDelegationChain,
  type DelegationCredentialVerifierPort,
} from '../src/delegation/chain-enforcement.js';
import { BitstringManager } from '../src/delegation/bitstring.js';
import { assertStatusListValidity } from '../src/utils/statuslist-validity.js';
import { verifySignature } from '../src/delegation/vc-verification-checks.js';
import { ClockProvider, FetchProvider } from '../src/providers/base.js';
// The Entity Card layer (`org.kya-os/proof.v1` + the typed card) lives on the
// `@kya-os/mcp/card` subpath, NOT the package root — wire its PUBLIC verify
// primitives here exactly as the legacy ones above (no forked logic).
import {
  verifyCardProof as verifyCardProofPrimitive,
  verifyCard,
  parseCard,
  createAttestationVerifier,
  createCapabilityVerifier,
  InMemoryNonceCache,
  type AttestationRequirement,
  type CardProofVerifier,
  type VerifyCardDeps,
  type VerifyCardResult,
} from '../src/card/index.js';
import type { ToolRequest } from '../src/proof/generator.js';
import {
  MAX_CLOCK_TOLERANCE_SEC,
  verifyAgentDeployment as verifyAgentDeploymentPrimitive,
  type DeploymentTrust,
  type TrustBundleSource,
} from '../src/integrations/spiffe/index.js';
import { createWorkloadIdentityVerifier, type WorkloadProofReplayStore } from '../src/integrations/wimse/index.js';
import type {
  AdapterResult,
  AgentDeploymentInput,
  AuditIntegrityInput,
  CardProofInput,
  ConformanceAdapter,
  DelegationChainInput,
  DidResolutionInput,
  DidWebvhResolutionInput,
  EntityCardInput,
  NegotiationInput,
  SignedProofInput,
  SignedProofKeyInput,
  StatusListInput,
  WorkloadIdentityInput,
  WorkloadRole,
} from './types.js';
import { isRecord } from '../src/utils/guards.js';
import { parseStatusListIndex } from '../src/utils/statuslist-bits.js';
import {
  CryptoProviderAuditHasher,
  digestAuditEvent,
  parseAuditProducerEvent,
  Rfc9162MerkleTree,
  type Digest,
} from '../src/audit/index.js';
import { canonicalizeJson } from '../src/utils/canonical-json.js';
import { embeddedSignatureVerifier } from '../src/delegation/embedded-signature.js';
import { assertStatusListConfiguration } from './loader.js';
import { statusListGzipCodec } from '../src/utils/statuslist-gzip.js';
import {
  asMessage,
  didLogBodies,
  didOfKid,
  didWebUrl,
  didWebvhUrls,
  entityCardReportOf,
  isUsableEd25519Document,
  listsAssertionKey,
  makeAccountabilityVerifier,
  makeMultiResolver,
  resolveJwksKey,
  statusListCheckers,
  toEd25519PublicJwk,
} from './adapter-helpers.js';

const PASS: AdapterResult = { outcome: 'pass' };
function fail(detail: string): AdapterResult {
  return { outcome: 'fail', detail };
}

/**
 * `ClockProvider` pinned to a fixed epoch-ms "now" so timestamp-skew vectors are
 * deterministic regardless of wall-clock time.
 */
class PinnedClock extends ClockProvider {
  constructor(private readonly nowMs: number) {
    super();
  }
  now(): number {
    return this.nowMs;
  }
  isWithinSkew(timestampMs: number, skewSeconds: number): boolean {
    return Math.abs(this.nowMs - timestampMs) <= skewSeconds * 1000;
  }
  hasExpired(expiresAt: number): boolean {
    return this.nowMs > expiresAt;
  }
  calculateExpiry(ttlSeconds: number): number {
    return this.nowMs + ttlSeconds * 1000;
  }
  format(timestamp: number): string {
    return new Date(timestamp).toISOString();
  }
}

/**
 * Offline `FetchProvider` serving DID documents and status lists from in-memory
 * maps the vector supplies — the harness does no network I/O, so vectors stay
 * hermetic and reproducible. A body given as a string, such as a did:webvh log,
 * is served as that text; any other as its JSON. The map is read at each request,
 * so a vector may serve another body at a URL between two resolutions.
 */
class StaticFetchProvider extends FetchProvider {
  constructor(
    private readonly didDocuments: Record<string, unknown> = {},
    private readonly urlBodies: Record<string, unknown> = {},
  ) {
    super();
  }
  async resolveDID(did: string): Promise<DIDDocument | null> {
    return (this.didDocuments[did] as DIDDocument) ?? null;
  }
  async fetchStatusList(): Promise<StatusList2021Credential | null> {
    return null;
  }
  async fetchDelegationChain(): Promise<never[]> {
    return [];
  }
  async fetch(url: string): Promise<Response> {
    const body = this.urlBodies[url];
    if (body === undefined) {
      return new Response('not found', { status: 404 });
    }
    if (typeof body === 'string') {
      return new Response(body, { status: 200 });
    }
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  }
}

/**
 * The card-proof verifier a `card-proof` vector, or an `entity-card` vector's `callerProof`, is held
 * by: the package's `verifyCardProof`, its keys from the vector's JWKS, with a single-use nonce
 * cache of its own and the vector's clock.
 */
function cardProofVerifier(input: CardProofInput): CardProofVerifier {
  const keys = input.jwks.keys.map(toEd25519PublicJwk);
  // A fresh single-use nonce cache per vector: race-free consume, pinned clock.
  const nonceCache = new InMemoryNonceCache({ now: () => input.nowMs });
  return (proof, request) =>
    verifyCardProofPrimitive(proof, request, {
      resolveKey: (kid) => resolveJwksKey(keys, kid),
      resolveDidKeys: (did) => keys.filter((k) => didOfKid(k.kid) === did),
      expectedAudience: input.expectedAudience,
      // Omit the seam for the nonce-seam-missing vector; the verifier MUST fail closed without it.
      ...(input.omitNonceSeam ? {} : { consumeNonceIfFresh: nonceCache.consume }),
      now: () => input.nowMs,
      skewSec: input.skewSeconds,
      ...(input.tokenCnfJkt !== undefined ? { tokenCnfJkt: input.tokenCnfJkt } : {}),
    });
}

/**
 * What the package's `verifyCard` reports of an `entity-card` vector's Card. Its credentials, the
 * capability credentials and the attestations, are checked by the package's
 * `createCapabilityVerifier` and `createAttestationVerifier`, whose issuers resolve offline (a
 * did:key from the DID itself; any other through the runner's `resolveDid`, or, called with the
 * vector's input as it is, from its `didDocuments`, or else from nothing), at
 * the vector's `nowMs`. The vector's `statusLists`, when it gives them, are the only lists its credentials' and
 * its Card's status entries are read from, each held to its proof, a list given as a string served
 * as that text; without them there is no status-list checker. Its `accountability` is the chain the
 * accountability verifier recomputes, and without it there is no accountability verifier; where
 * `accountabilityUnanswered` is `true`, the accountability verifier never answers. Its
 * `callerProof` is held as a `card-proof` vector is. Throws for a Card `parseCard` refuses, and for
 * requirements `verifyCard` cannot take.
 */
export async function entityCardReport(input: EntityCardInput): Promise<VerifyCardResult> {
  return (await entityCardVerification(input)).result;
}

/** How long `verifyCard` waits on each seam where an `entity-card` vector's accountability check gets no answer. */
const UNANSWERED_DEADLINE_MS = 50;

/**
 * The resolver a vector's credentials are verified with: a did:key from the DID itself, and any
 * other DID through `resolveDid`, which says no why. The verifiers never ask it for a did:key that
 * does not decode to an Ed25519 key, which they refuse as `did_invalid` from the DID alone
 * (SPEC-ENTITY-CARD.md Appendix D.6), so it need not say why it finds none.
 */
function runnerResolver(resolveDid: (did: string) => Promise<Record<string, unknown> | null>): DIDResolver {
  const didKey = createDidKeyResolver();
  return {
    resolve: async (did: string): Promise<DIDDocument | null> =>
      did.startsWith('did:key:') ? didKey.resolve(did) : ((await resolveDid(did)) as DIDDocument | null),
  };
}

/** What {@link entityCardReport} reports. */
async function entityCardVerification(input: EntityCardInput): Promise<{ result: VerifyCardResult }> {
  // A Card given as its JSON text is read as the library reads a fetched one, with JSON.parse, which
  // keeps the lexically last of the members that share a name (SPEC-ENTITY-CARD.md §4.1.2).
  const card = parseCard(typeof input.card === 'string' ? JSON.parse(input.card) : input.card); // throws on a malformed card → fail-closed
  const nowMs = input.nowMs;
  const now = nowMs === undefined ? undefined : (): number => nowMs;
  const didResolver = input.resolveDid === undefined
    ? makeMultiResolver(input.didDocuments ?? {}, new StaticFetchProvider({}))
    : runnerResolver(input.resolveDid);
  const lists = input.statusLists === undefined ? undefined : statusListCheckers(input.statusLists, didResolver, now);
  const credentials = {
    didResolver,
    ...(now ? { now } : {}),
    ...(lists ? { statusListChecker: lists.revocation, suspensionChecker: lists.suspension } : {}),
  };
  const caller = input.callerProof;
  const deps: VerifyCardDeps = {
    ...(input.trustedIssuers ? { trustedIssuers: input.trustedIssuers } : {}),
    ...(input.cimdKeyProven !== undefined ? { cimdKeyProven: input.cimdKeyProven } : {}),
    // An accountability verifier that never answers, under a deadline short enough that the vector
    // does not wait on it; the deadline holds every seam, so such a vector asks no other that could take as long.
    ...(input.accountabilityUnanswered === true
      ? { accountabilityVerifier: (): Promise<never> => new Promise<never>(() => {}), dependencyTimeoutMs: UNANSWERED_DEADLINE_MS }
      : input.accountability
        ? { accountabilityVerifier: makeAccountabilityVerifier(input.accountability) }
        : {}),
    capabilityVerifier: createCapabilityVerifier(credentials),
    attestationVerifier: createAttestationVerifier(credentials),
    // verifyCard holds each requirement to its rules, and rejects one it cannot take.
    ...(input.requireAttestations
      ? { requireAttestations: input.requireAttestations as readonly AttestationRequirement[] }
      : {}),
    ...(lists ? { statusListChecker: lists.revocation } : {}),
    ...(caller
      ? { proof: caller.proof, request: caller.request as ToolRequest, proofVerifier: cardProofVerifier(caller) }
      : {}),
  };
  const result = await verifyCard(card, deps);
  return { result };
}

/** A clock that gives no time, for a workload profile vector whose `clockFails` says so. */
const failingClock = (): number => {
  throw new Error('the clock gives no time');
};

/**
 * The lookup of whom a relying party accepts, or believes as a deployment issuer, for each trust
 * domain, from a vector's table: a copy of the trust domain's list, or `undefined` for one the table
 * does not list. Where `unanswered`, the configuration fails to answer, and every lookup throws.
 */
function deploymentTrust(table: Record<string, string[]> | undefined, unanswered: boolean): DeploymentTrust {
  return (trustDomain) => {
    if (unanswered) throw new Error('the configuration that names the issuers did not answer');
    const listed = table !== undefined && Object.hasOwn(table, trustDomain) ? table[trustDomain] : undefined;
    return Array.isArray(listed) ? [...listed] : undefined;
  };
}

/**
 * The trust bundle source of a `workload-identity` vector: a copy of the trust domain's entries, or
 * `undefined` for one it has no bundle for. A trust domain whose bundle could not be read throws,
 * and one whose bundle is not read in time never answers.
 */
function vectorBundles(input: WorkloadIdentityInput): TrustBundleSource {
  const unreadable = new Set(input.unreadableBundles ?? []);
  const unanswered = new Set(input.unansweredBundles ?? []);
  return (trustDomain) => {
    if (unreadable.has(trustDomain)) throw new Error('the trust bundle could not be read');
    if (unanswered.has(trustDomain)) return new Promise<never>(() => {});
    const entries = Object.hasOwn(input.bundles, trustDomain) ? input.bundles[trustDomain] : undefined;
    return Array.isArray(entries) ? (structuredClone(entries) as NonNullable<Awaited<ReturnType<TrustBundleSource>>>) : undefined;
  };
}

/**
 * The record of the `jti`s a `workload-identity` vector's relying party accepted: one for each
 * vector, kept in memory, which `replayRecord` may make fail or never answer.
 */
function vectorReplayRecord(input: WorkloadIdentityInput): WorkloadProofReplayStore {
  if (input.replayRecord === 'fails') return { consume: () => Promise.reject(new Error('the replay record could not be written')) };
  if (input.replayRecord === 'unanswered') return { consume: () => new Promise<never>(() => {}) };
  return new MemoryNonceCacheProvider();
}

/**
 * A presentation as the verifier takes it: an X.509-SVID's chain, which a vector writes as standard
 * base64 of each certificate's DER, as bytes, and anything else as the vector gives it.
 */
function presentationOf(presented: unknown): unknown {
  if (!isRecord(presented) || !Array.isArray(presented['x509Svid'])) return presented;
  const chain = presented['x509Svid'] as unknown[];
  if (!chain.every((der) => typeof der === 'string')) return presented;
  return { ...presented, x509Svid: chain.map((der) => new Uint8Array(Buffer.from(der as string, 'base64'))) };
}

export class ReferenceConformanceAdapter implements ConformanceAdapter {
  readonly name = '@kya-os/mcp (reference)';
  /** The reference implementation verifies deployment credentials and workload identities. */
  readonly roles: readonly WorkloadRole[] = ['deployment-verifier', 'workload-verifier'];
  private readonly crypto = new NodeCryptoProvider();

  async verifySignedProof(input: SignedProofInput | SignedProofKeyInput): Promise<AdapterResult> {
    try {
      // The verifier's clock and skew, as numbers. A vector that gives either
      // otherwise is refused, as conformance/verify.py refuses it, not coerced.
      if (typeof input.now !== 'number' || typeof input.skewSeconds !== 'number') {
        return fail('a signed-proof vector gives now and skewSeconds as numbers');
      }
      const verifier = new ProofVerifier({
        cryptoProvider: this.crypto,
        clockProvider: new PinnedClock(input.now * 1000),
        nonceCacheProvider: new MemoryNonceCacheProvider(),
        fetchProvider: new StaticFetchProvider('didDocuments' in input ? input.didDocuments : {}),
        timestampSkewSeconds: input.skewSeconds,
      });
      const proof = input.proof as Parameters<ProofVerifier['verifyProof']>[0];
      const key = 'didDocuments' in input
        ? await verifier.fetchPublicKeyFromDID(proof.meta.did, input.keyId)
        : input.publicKeyJwk as Ed25519JWK;
      if (!key) return fail('no assertionMethod key');
      if (!('didDocuments' in input) && input.expected !== undefined && 'presentedDelegation' in input.expected) {
        return await this.verifyRequestProof(input, input.expected, verifier);
      }
      const result = await verifier.verifyProof(
        input.proof as Parameters<ProofVerifier['verifyProof']>[0],
        key,
        // Content binding (suite ≥ 1.1.0): when the vector says what the
        // verifier "received", re-hash it under the proof's own `prf` profile
        // and compare to the bound hashes.
        input.expected as Parameters<ProofVerifier['verifyProof']>[2],
      );
      return result.valid ? PASS : fail(result.reason ?? 'proof rejected');
    } catch (error) {
      return fail(`verifySignedProof threw: ${asMessage(error)}`);
    }
  }

  /**
   * A holder's request proof, held to the delegation its call presented (SPEC.md §7.8, suite
   * 1.13.0 or later). The holder is the did:key of the key the vector gives, so a proof of any
   * other key is not bound.
   */
  private async verifyRequestProof(
    input: SignedProofInput,
    expected: NonNullable<SignedProofInput['expected']>,
    proofVerifier: ProofVerifier,
  ): Promise<AdapterResult> {
    const result = await verifyDelegatedCallProof({
      proof: input.proof as DetachedProof,
      subjectDid: generateDidKeyFromBase64(Buffer.from(input.publicKeyJwk.x, 'base64url').toString('base64')),
      request: expected.request as ToolRequest,
      proofVerifier,
      presented: expected.presentedDelegation as ReceivedCredential | null,
      ...(expected.requestBinding === undefined ? {} : { mode: expected.requestBinding }),
      hash: (bytes) => this.crypto.hash(bytes),
    });
    return result.status === 'bound' ? PASS : fail(result.cause ?? result.reason ?? 'request proof not bound');
  }

  async verifyDelegationChain(input: DelegationChainInput): Promise<AdapterResult> {
    try {
      const fetchProvider = new StaticFetchProvider(input.didDocuments, didLogBodies(input.didLogs));
      const didResolver = makeMultiResolver(input.didDocuments, fetchProvider);

      const credentialVerifier = new DelegationCredentialVerifier({
        didResolver,
        signatureVerifier: embeddedSignatureVerifier(this.crypto),
      });
      // A leaf that travels as a VC-JWT is the credential its claims carry, verified as that VC-JWT.
      const jwt = typeof input.leaf === 'string' ? input.leaf : undefined;
      const leaf = (jwt === undefined ? input.leaf : parseVCJWT(jwt)?.payload.vc) as DelegationCredential;
      const verifierPort: DelegationCredentialVerifierPort = {
        verifyDelegationCredential: (credential, options) =>
          jwt !== undefined && credential === leaf
            ? credentialVerifier.verifyDelegationJwt(jwt, { skipStatus: true })
            : credentialVerifier.verifyDelegationCredential(credential, {
                skipStatus: true, // status handled by the dedicated status-list vectors
                ...(options?.skipSignature ? { skipSignature: true } : {}),
              }),
      };

      const ancestors = (input.ancestors ?? []) as DelegationCredential[];
      const result = await validateDelegationChain(
        leaf,
        {
          serverDid: input.serverDid,
          verifier: verifierPort,
          statusListConfigured: false,
          resolveDelegationChain:
            ancestors.length > 0
              ? async () => [...ancestors, leaf]
              : undefined,
        },
      );
      return result.valid ? PASS : fail(result.reason ?? 'chain rejected');
    } catch (error) {
      return fail(`verifyDelegationChain threw: ${asMessage(error)}`);
    }
  }

  async verifyStatusList(input: StatusListInput): Promise<AdapterResult> {
    try {
      assertStatusListConfiguration(input);
      const credential = input.credential as DelegationCredential;
      const status = credential.credentialStatus;
      if (!status) {
        return fail('credential has no credentialStatus to verify');
      }

      const fetchProvider = new StaticFetchProvider(input.didDocuments);
      const didResolver = makeMultiResolver(input.didDocuments, fetchProvider);
      const signatureVerifier = embeddedSignatureVerifier(this.crypto);

      // Status resolver backed by the supplied status lists, decoded with the
      // SAME bitstring primitive the manager uses (DRY). A list is signed like
      // a delegation credential (SPEC.md §6.2), so its proof is checked on the
      // same path before any bit is read. The proof shows only who signed the
      // list, so the list is first held, by the acceptance rule the library's
      // proof-verifying readers share, to the issuer of the credential it
      // covers, which the verifier names in `context`, and to the chain root
      // and the status-list issuers the vector configures the verifier with
      // (suite ≥ 1.4.0). Once its proof verifies, the list is read only
      // inside the validity window it states (suite ≥ 1.7.0). A throw here
      // denies the credential as status_unresolvable.
      const pinnedRoot = {
        ...(input.trustedRootIssuer === undefined ? {} : { trustedRootIssuer: input.trustedRootIssuer }),
        ...(input.trustedRootStatusList === undefined ? {} : { trustedRootStatusList: input.trustedRootStatusList }),
      };
      const statusListResolver = {
        checkStatus: async (s: CredentialStatus, context: StatusCheckContext): Promise<boolean> => {
          const list = input.statusLists[s.statusListCredential] as
            | StatusList2021Credential
            | undefined;
          if (!list) {
            throw new RefusalError('status_unavailable', `status list not found: ${s.statusListCredential}`);
          }
          // One bit is read per entry, so the shared rule refuses an entry of any other size.
          const size = acceptEntrySize(s.statusSize);
          if (!size.valid) {
            throw new RefusalError('delegation_malformed', size.reason);
          }
          const verdict = acceptStatusList(
            list,
            statusListExpectationFor(s, { ...context, ...pinnedRoot }, input.statusListIssuers),
          );
          if (!verdict.valid) {
            throw new RefusalError('status_signer_untrusted', verdict.reason);
          }
          const listProof = await verifySignature(
            list as unknown as DelegationCredential,
            didResolver,
            signatureVerifier,
          );
          if (!listProof.valid) {
            throw new RefusalError(
              'status_signer_untrusted',
              `status list ${s.statusListCredential} proof rejected: ${listProof.reason ?? 'invalid'}`,
            );
          }
          // A list outside the validity window it states is refused (suite >= 1.7.0).
          assertStatusListValidity(list, Date.now());
          const manager = await BitstringManager.decode(
            list.credentialSubject.encodedList,
            statusListGzipCodec,
            statusListGzipCodec,
          );
          return manager.getBit(parseStatusListIndex(s.statusListIndex));
        },
      };

      const verifier = new DelegationCredentialVerifier({
        didResolver,
        statusListResolver,
        signatureVerifier,
      });

      const result = await verifier.verifyDelegationCredential(credential, {
        skipCache: true,
      });
      return result.valid ? PASS : fail(result.reason ?? 'credential rejected');
    } catch (error) {
      return fail(`verifyStatusList threw: ${asMessage(error)}`);
    }
  }

  async resolveDidKey(input: DidResolutionInput): Promise<AdapterResult> {
    try {
      const resolver = createDidKeyResolver();
      const doc = await resolver.resolve(input.did);
      return isUsableEd25519Document(doc)
        ? PASS
        : fail(`did:key resolution produced no usable verification method for ${input.did}`);
    } catch (error) {
      return fail(`resolveDidKey threw: ${asMessage(error)}`);
    }
  }

  async resolveDidWeb(input: DidResolutionInput): Promise<AdapterResult> {
    try {
      // did:web is fetched from its well-known URL; serve the vector's document
      // there (or nothing, for the not-found negative case).
      const url = didWebUrl(input.did);
      const urlBodies = url && input.didDocument !== undefined
        ? { [url]: input.didDocument }
        : {};
      const resolver = createDidWebResolver(new StaticFetchProvider({}, urlBodies));
      const doc = await resolver.resolve(input.did);
      return isUsableEd25519Document(doc)
        ? PASS
        : fail(`did:web resolution produced no usable verification method for ${input.did}`);
    } catch (error) {
      return fail(`resolveDidWeb threw: ${asMessage(error)}`);
    }
  }

  /**
   * A did:webvh DID resolved from the log the vector serves, through the package's resolver, at
   * the vector's signing time and witness policy, after the vector's previous log where it gives
   * one, read as a live request reads it, so that the resolver has seen that log's last version,
   * whether the DID then resolved or not.
   */
  async resolveDidWebvh(input: DidWebvhResolutionInput): Promise<AdapterResult> {
    try {
      const urls = didWebvhUrls(input.did);
      if (urls === null) return fail(`${input.did} names no did:webvh location`);
      const bodies: Record<string, unknown> = {};
      if (input.witness !== undefined) bodies[urls.witness] = input.witness;
      if (input.didWebDocument !== undefined) bodies[urls.didWeb] = input.didWebDocument;
      // A store of its own, so that each vector meets a verifier that has seen no log but the one it gives.
      const resolver = new DidWebvhResolver(new StaticFetchProvider({}, bodies), {
        cacheTtl: 0,
        versionsSeen: new WebvhVersionsSeen(),
        ...(input.requireWitnesses !== undefined ? { requireWitnesses: input.requireWitnesses } : {}),
      });
      if (input.previousLog !== undefined) {
        // Read as a verifier read it before: whether the DID then resolved or not, its version is seen.
        bodies[urls.log] = input.previousLog;
        await resolver.resolve(input.did);
      }
      if (input.log === undefined) delete bodies[urls.log];
      else bodies[urls.log] = input.log;
      const doc = await resolver.resolve(input.did, input.signedAt === undefined ? undefined : { signedAt: new Date(input.signedAt) });
      if (doc === null) return fail(resolver.lastFailure(input.did)?.detail ?? `${input.did} does not resolve`);
      return listsAssertionKey(doc, input.did, input.key)
        ? PASS
        : fail(`the document ${input.did} resolves to does not list ${input.key} under assertionMethod`);
    } catch (error) {
      return fail(`resolveDidWebvh threw: ${asMessage(error)}`);
    }
  }

  async verifyCardProof(input: CardProofInput): Promise<AdapterResult> {
    try {
      const result = await cardProofVerifier(input)(input.proof, input.request as ToolRequest);
      return result.ok ? PASS : fail(result.reasons.join(', '));
    } catch (error) {
      return fail(`verifyCardProof threw: ${asMessage(error)}`);
    }
  }

  /**
   * `pass` when the reference accepts the Card, with what it reports of the Card on either outcome,
   * which the runner holds to the vector's `expected` where it states one.
   */
  async verifyEntityCard(input: EntityCardInput): Promise<AdapterResult> {
    try {
      const { result } = await entityCardVerification(input);
      const report = entityCardReportOf(result);
      return result.ok
        ? { outcome: 'pass', report }
        : { outcome: 'fail', detail: `card rejected (level ${result.conformanceLevel})`, report };
    } catch (error) {
      return fail(`verifyEntityCard rejected: ${asMessage(error)}`);
    }
  }

  async verifyAuditIntegrity(input: AuditIntegrityInput): Promise<AdapterResult> {
    try {
      const hasher = new CryptoProviderAuditHasher(this.crypto);
      const tree = new Rfc9162MerkleTree(hasher);
      const event = parseAuditProducerEvent(input.event);
      const eventValid = canonicalizeJson(event) === input.eventCanonical &&
        await digestAuditEvent(hasher, event) === input.eventDigest;
      const canonicalizationValid = input.canonicalization === undefined ||
        canonicalizeJson(input.canonicalization.value) === input.canonicalization.canonical;
      const leaves = input.leaves as Digest[];
      const root = await tree.root(leaves);
      const inclusion = await tree.verifyInclusion({
        leaf: leaves[input.inclusion.leafIndex]!,
        leafIndex: input.inclusion.leafIndex,
        treeSize: leaves.length,
        root: input.root as Digest,
        auditPath: input.inclusion.auditPath as Digest[],
      });
      const consistency = await tree.verifyConsistency({
        oldSize: input.consistency.oldSize,
        newSize: leaves.length,
        oldRoot: input.consistency.oldRoot as Digest,
        newRoot: input.root as Digest,
        auditPath: input.consistency.auditPath as Digest[],
      });
      return eventValid && canonicalizationValid && root === input.root && inclusion && consistency
        ? PASS
        : fail('audit event canonicalization/digest, Merkle root, or proof rejected');
    } catch (error) {
      return fail(`verifyAuditIntegrity threw: ${asMessage(error)}`);
    }
  }

  async verifyAgentDeployment(input: AgentDeploymentInput): Promise<AdapterResult> {
    try {
      const unanswered = input.issuersUnanswered === true;
      const nowMs = input.nowMs;
      const result = await verifyAgentDeploymentPrimitive(input.credential, {
        didResolver: input.resolveDid === undefined
          ? makeMultiResolver(input.didDocuments ?? {}, new StaticFetchProvider({}))
          : runnerResolver(input.resolveDid),
        accepted: deploymentTrust(input.accepted, unanswered),
        ...(input.deploymentIssuers !== undefined || unanswered ? { deploymentIssuers: deploymentTrust(input.deploymentIssuers, unanswered) } : {}),
        ...(input.expect !== undefined ? { expect: input.expect } : {}),
        now: input.clockFails === true ? failingClock : (): number => nowMs,
        // The most tolerance the reference holds a bound with; each vector decides alike under any up to the 600 seconds SPEC-WORKLOAD.md §6.1 rule 4 allows.
        clockToleranceSec: MAX_CLOCK_TOLERANCE_SEC,
      });
      if (!result.ok) return { outcome: 'fail', code: result.code, transient: result.transient, detail: `refused (${result.reason}): ${result.code}` };
      const { deployment } = result;
      return {
        outcome: 'pass',
        deployment: {
          id: deployment.id,
          issuer: deployment.issuer,
          agent: deployment.agent,
          workload: deployment.workload.id,
          trustDomain: deployment.workload.trustDomain,
          ...(deployment.validUntil !== undefined ? { validUntil: deployment.validUntil } : {}),
          ...(deployment.responsibleParty !== undefined ? { responsibleParty: deployment.responsibleParty } : {}),
          status: deployment.status,
          registration: deployment.registration,
        },
      };
    } catch (error) {
      return fail(`verifyAgentDeployment threw: ${asMessage(error)}`);
    }
  }

  async verifyWorkloadIdentity(input: WorkloadIdentityInput): Promise<AdapterResult> {
    try {
      const nowMs = input.nowMs;
      const waits = (input.unansweredBundles ?? []).length > 0 || input.replayRecord === 'unanswered';
      const verifier = createWorkloadIdentityVerifier({
        bundles: vectorBundles(input),
        audience: input.audience,
        ...(input.workloadProofs !== undefined
          ? {
              workloadProofs: {
                ...(input.workloadProofs.targets !== undefined ? { targets: input.workloadProofs.targets } : {}),
                ...(input.workloadProofs.aliases !== undefined ? { aliases: input.workloadProofs.aliases } : {}),
                replay: vectorReplayRecord(input),
              },
            }
          : {}),
        now: input.clockFails === true ? failingClock : (): number => nowMs,
        // The most tolerance the reference holds a bound with; each vector decides alike under any up to the 600 seconds SPEC-WORKLOAD.md §3.2 rule 6 allows.
        clockToleranceSec: MAX_CLOCK_TOLERANCE_SEC,
        // A dependency that never answers, under a deadline short enough that the vector does not wait on it.
        ...(waits ? { dependencyTimeoutMs: UNANSWERED_DEADLINE_MS } : {}),
        // A vector's chain stands for the one the TLS handshake its request arrived on authenticated (SPEC-WORKLOAD.md §3.3 rule 1).
        trustCallerSuppliedChain: true,
      });
      // Each earlier presentation is verified first, by the same verifier and replay record; only its effect on that record matters.
      for (const earlier of input.earlier ?? []) await verifier.verify(presentationOf(earlier));
      const result = await verifier.verify(presentationOf(input.presented));
      if (!result.ok) return { outcome: 'fail', code: result.code, transient: result.transient, detail: `refused (${result.reason}): ${result.code}` };
      const { identity } = result;
      return {
        outcome: 'pass',
        identity: {
          spiffeId: identity.spiffeId,
          expiresAt: identity.expiresAt,
          form: identity.form,
          ...(identity.confirmation !== undefined ? { confirmation: { ...identity.confirmation } as Record<string, string> } : {}),
        },
      };
    } catch (error) {
      return fail(`verifyWorkloadIdentity threw: ${asMessage(error)}`);
    }
  }

  async evaluateNegotiation(input: NegotiationInput): Promise<AdapterResult> {
    try {
      const serverSettings = parseExtensionSettings(input.serverSettings);
      if (serverSettings === undefined) {
        return fail('vector serverSettings are not a valid settings object');
      }
      const guard = requireExtension(serverSettings);
      const params = isRecord(input.request.params) ? input.request.params : undefined;
      const verdict = guard({
        meta: params?.['_meta'],
        method: input.request.method,
        ...(input.initializeCapabilities !== undefined
          ? { initializeCapabilities: input.initializeCapabilities }
          : {}),
      });
      return verdict.ok
        ? PASS
        : fail(`rejected ${verdict.error.code} (${verdict.error.data.reason})`);
    } catch (error) {
      return fail(`evaluateNegotiation threw: ${asMessage(error)}`);
    }
  }
}
