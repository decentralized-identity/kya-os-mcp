/**
 * Standalone helpers for the {@link ReferenceConformanceAdapter}.
 *
 * These are pure, dependency-light free functions extracted from
 * `reference-adapter.ts` to keep that module under the size guardrail. Like the
 * adapter itself, they only ever compose the package's PUBLIC primitives — no
 * verification logic is re-implemented here.
 */

import {
  createDidKeyResolver,
  createDidWebResolver,
  createDidWebvhResolver,
  WebvhVersionsSeen,
  parseDidWebvh,
  type DIDDocument,
} from '../src/index.js';
import { verificationMethodJwk } from '../src/delegation/index.js';
import { methodsUnder } from '../src/delegation/verification-relationship.js';
import type { FetchProvider } from '../src/providers/base.js';
import { ReadFailureError } from '../src/utils/read-failure.js';
import {
  createRevocationChecker,
  createStatusListProofVerifier,
  evaluateDelegationChain as evaluateCardDelegationChain,
  type Ed25519PublicJwk,
  type AccountabilityVerifier,
  type BitstringRevocationChecker,
  type DelegationChain,
  type DelegationProofVerifier,
  type SafeFetch,
  type VerifyCardResult,
} from '../src/card/index.js';
import type { DIDResolver } from '../src/delegation/vc-verifier.types.js';
import type {
  Ed25519PublicJwkLike,
  EntityCardAccountabilityInput,
  EntityCardReport,
  EntityCardRequirementReport,
} from './types.js';

/**
 * Resolve a DID against the vector's supplied documents, falling back to the
 * offline method resolvers (did:key derives from the DID itself; did:web reads
 * the static fetch map). Keeps signature verification self-contained. A did:webvh
 * DID resolves from its log in the static fetch map alone, never from a supplied
 * document (SPEC-ENTITY-CARD.md §5.5).
 */
export function makeMultiResolver(
  didDocuments: Record<string, unknown>,
  fetchProvider: FetchProvider,
): { resolve(did: string): Promise<DIDDocument | null> } {
  const didKey = createDidKeyResolver();
  const didWeb = createDidWebResolver(fetchProvider);
  // A store of its own, so that each vector meets a verifier that has seen no log but its own.
  const didWebvh = createDidWebvhResolver(fetchProvider, { cacheTtl: 0, versionsSeen: new WebvhVersionsSeen() });
  return {
    resolve: async (did: string): Promise<DIDDocument | null> => {
      if (did.startsWith('did:webvh:')) {
        return didWebvh.resolve(did);
      }
      const supplied = didDocuments[did];
      if (supplied) {
        return supplied as DIDDocument;
      }
      if (did.startsWith('did:key:')) {
        return didKey.resolve(did);
      }
      if (did.startsWith('did:web:')) {
        return didWeb.resolve(did);
      }
      return null;
    },
  };
}

/** Whether the document's first verification method publishes an Ed25519 key, in any key form. */
export function isUsableEd25519Document(doc: DIDDocument | null): boolean {
  const vm = doc?.verificationMethod?.[0];
  const jwk = vm ? verificationMethodJwk(vm) : undefined;
  return Boolean(jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && jwk.x);
}

export function didWebUrl(did: string): string | null {
  if (!did.startsWith('did:web:')) return null;
  const remainder = did.slice('did:web:'.length);
  const parts = remainder.split(':').map((p) => decodeURIComponent(p));
  const domain = parts[0];
  if (!domain) return null;
  const path = parts.slice(1);
  return path.length === 0
    ? `https://${domain}/.well-known/did.json`
    : `https://${domain}/${path.join('/')}/did.json`;
}

/**
 * The URLs did:webvh v1.0 maps `did` to: its log, its witness file beside it, and the did:web
 * document of the same location, which a verifier never reads for it; `null` for a DID that names
 * no location.
 */
export function didWebvhUrls(did: string): { log: string; witness: string; didWeb: string } | null {
  const parsed = parseDidWebvh(did);
  if (parsed === null) return null;
  const base = parsed.path.length > 0 ? `https://${parsed.domain}/${parsed.path.join('/')}` : `https://${parsed.domain}/.well-known`;
  return { log: `${base}/did.jsonl`, witness: `${base}/did-witness.json`, didWeb: `${base}/did.json` };
}

/** The bodies a vector's `didLogs` serve: each DID's log, at the URL its DID maps to. */
export function didLogBodies(didLogs: Record<string, string> | undefined): Record<string, unknown> {
  const bodies: Record<string, unknown> = {};
  for (const [did, log] of Object.entries(didLogs ?? {})) {
    const urls = didWebvhUrls(did);
    if (urls !== null) bodies[urls.log] = log;
  }
  return bodies;
}

/** Whether `doc`, the document of `did`, lists the Multikey `key` under `assertionMethod`. */
export function listsAssertionKey(doc: DIDDocument, did: string, key: string): boolean {
  return methodsUnder(doc, did, 'assertionMethod').some(
    (method) => (method as unknown as Record<string, unknown>).publicKeyMultibase === key,
  );
}

/** Project a vector's loosely-typed JWK into the card layer's `Ed25519PublicJwk`. */
export function toEd25519PublicJwk(k: Ed25519PublicJwkLike): Ed25519PublicJwk {
  return { kty: 'OKP', crv: 'Ed25519', x: k.x, ...(k.kid ? { kid: k.kid } : {}) };
}

/** The DID part of a `did#fragment` key id (`kid.split('#')[0]`), or `''`. */
export function didOfKid(kid: string | undefined): string {
  return kid ? (kid.split('#')[0] ?? '') : '';
}

/**
 * Resolve a signing key by exact `kid`. Fail-closed per the {@link ResolveKey}
 * contract: THROW when the `kid` is unresolvable (the verifier records
 * `key_unresolvable`), never return a prefix match.
 */
export function resolveJwksKey(keys: Ed25519PublicJwk[], kid: string): Ed25519PublicJwk {
  const key = keys.find((k) => k.kid === kid);
  if (!key) throw new Error(`no JWKS key resolves kid ${kid}`);
  return key;
}

/**
 * The entity-card vectors check no hop proof and read no status list: their golden chain carries
 * placeholder proofs and names lists no vector serves. The accountability edge holds the chain's
 * own rules and each hop's commitment to its parent, which need no key and no fetch.
 */
const NO_HOP_PROOF_CHECKED: DelegationProofVerifier = () => true;
const NO_STATUS_READ: BitstringRevocationChecker = async () => ({ revoked: false, fresh: true });

/**
 * Wire the PUBLIC card `evaluateDelegationChain` into an {@link AccountabilityVerifier}:
 * the edge holds iff the chain attenuates correctly, inside every hop's window, with each hop that
 * states `parentCredentialDigest` committed to the hop before it, AND `card.responsibleParty ===
 * issuer(rootVC)` AND the recomputed leaf invoker equals the asserted `proofDid`
 * (the delegation/proof JOIN). `fresh` mirrors the chain's validity.
 */
export function makeAccountabilityVerifier(
  acc: EntityCardAccountabilityInput,
): AccountabilityVerifier {
  return async (card) => {
    const result = await evaluateCardDelegationChain(acc.chain as DelegationChain, NO_STATUS_READ, {
      resourceOwner: acc.resourceOwner,
      ...(acc.resource ? { resource: acc.resource } : {}),
      ...(acc.now !== undefined ? { now: () => acc.now! } : {}),
      verifyHopProof: NO_HOP_PROOF_CHECKED,
    });
    const responsiblePartyOk = card.responsibleParty === result.responsibleParty;
    const joinOk = acc.proofDid === undefined || result.leafInvoker === acc.proofDid;
    return { verified: result.ok && responsiblePartyOk && joinOk, fresh: result.ok };
  };
}

export function asMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * The status-list checkers an `entity-card` vector's `statusLists` gives the verifier: one for the
 * purpose `revocation`, which reads a credential's revocation entries and the Card's own
 * `revocation` entry, and one for `suspension`. Each reads a list only from the vector's map, a URL
 * whose scheme is not https refused before any request as `host_refused`, as the reference's
 * `SafeFetch` refuses it, since SPEC.md §6.6 reads no list over http that the verifier's
 * configuration does not bind and a vector binds none, a URL it does not hold answering 404, a list given as a string served as that text and any other as its
 * JSON, and only once the list's proof verifies under a key its issuer lists under
 * `assertionMethod`, at the vector's clock.
 */
export function statusListCheckers(
  lists: Readonly<Record<string, unknown>>,
  didResolver: DIDResolver,
  now: (() => number) | undefined,
): { revocation: BitstringRevocationChecker; suspension: BitstringRevocationChecker } {
  const fetch: SafeFetch = async (url) => {
    const { protocol } = new URL(url);
    if (protocol !== 'https:') throw new ReadFailureError('host_refused', `only https is allowed (got "${protocol}")`, { beforeRequest: true });
    const body = Object.prototype.hasOwnProperty.call(lists, url) ? lists[url] : undefined;
    if (body === undefined) return { ok: false, status: 404, json: async () => null };
    // A string, such as a list secured as a compact JWT, is the body as sent, which JSON may not decode.
    if (typeof body === 'string') return { ok: true, status: 200, json: async () => JSON.parse(body) as unknown, text: async () => body };
    // A copy, so that nothing the verifier does to a list reaches the vector.
    return { ok: true, status: 200, json: async () => structuredClone(body) };
  };
  const shared = { fetch, verifyStatusList: createStatusListProofVerifier({ didResolver }), ...(now ? { now } : {}) };
  return {
    revocation: createRevocationChecker(shared),
    suspension: createRevocationChecker({ ...shared, statusPurpose: 'suspension' }),
  };
}

/**
 * `result`, what `verifyCard` reports of a Card, as the plain report an `entity-card` vector holds
 * a verifier to: each attestation recognized or not, checked or not, verified or not, and its code
 * and whether that is transient; each requirement met or not, speaking for the caller or not, or
 * its code and whether that is transient; the capabilities whose credentials verified; and the
 * Card's code and whether that is transient; and, when `didResolutions` is given, how many times the
 * verifier asked its DID resolver.
 */
export function entityCardReportOf(result: VerifyCardResult, didResolutions?: number): EntityCardReport {
  return {
    attestations: result.attestations.map((entry) => ({
      recognized: entry.recognized !== false,
      checked: entry.checked !== false,
      verified: entry.verified,
      ...(entry.code !== undefined ? { code: entry.code, transient: entry.transient === true } : {}),
    })),
    ...(result.requiredAttestations !== undefined
      ? {
          requiredAttestations: result.requiredAttestations.map(
            (requirement): EntityCardRequirementReport =>
              requirement.met
                ? { met: true, forCaller: requirement.forCaller }
                : { met: false, code: requirement.code, transient: requirement.transient === true },
          ),
        }
      : {}),
    verifiedCapabilities: [...result.verifiedCapabilities],
    ...(result.code !== undefined ? { code: result.code, transient: result.transient === true } : {}),
    ...(didResolutions !== undefined ? { didResolutions } : {}),
  };
}
