/**
 * KYA-OS Entity Card — DevX middleware (the 10-minute adoption path).
 *
 * Two ergonomic wrappers hide the RFC 9421 / 9449 / 8785 machinery behind one call each:
 *
 *   - `withKyaOsCard(card)` — the EMIT side. Bundles the three artifacts a server must publish
 *     (the `card.json` body, the `KyaOsEntityCard` DID-document service entry, and the
 *     `server.json` `_meta['org.kya-os/card']` fragment) and MOUNTS them onto existing objects —
 *     merging the `_meta` into a server.json and appending the service entry to a DID document,
 *     both immutably (a shallow clone; a stripped `_meta` degrades to a fetch, never a failure).
 *
 *   - `requireProof(deps, { minLevel? })` — the VERIFY side. Returns a per-request guard that
 *     reads the holder-of-key proof from `_meta['org.kya-os/request-proof']` (legacy `org.kya-os/proof.v1` accepted), RECOMPUTES it via
 *     `./proof` ({@link verifyCardProof}) — every binding, fail-closed — enforces a minimum
 *     assurance, and returns a 401-shaped result on any failure. The caller passes the call as
 *     it arrived; the recomputed `requestHash` leaves out `params._meta`, and params left empty.
 *
 * Pure composition over the shipped engine — no new crypto, no runtime (`mcp-i-core`) dependency.
 */

import type { StatedDelegation } from '../delegation/stated-delegation.js';
import type { ToolRequest } from '../proof/generator.js';
import { dependencyTimeout } from '../utils/deadline.js';
import { describeOptionValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import {
  toDidServiceEntry,
  toServerCardMeta,
  type DidServiceEntry,
  type ServerCardMeta,
} from './emit.js';
import { skewOption } from './proof/clock-skew.js';
import {
  verifyCardProof,
  KYA_OS_CARD_PROOF_META_KEY,
  LEGACY_CARD_PROOF_META_KEY,
  type CardProofMeta,
  type ProofAssurance,
  type ProofVerifyResult,
  type VerifyProofDeps,
} from './proof/index.js';
import type { EntityCard } from './schema.js';

// ── Emit side: withKyaOsCard ────────────────────────────────────────────────

/** A structurally-typed MCP `server.json` (open shape; only `_meta` is read/merged). */
export interface ServerJsonLike {
  _meta?: Record<string, unknown>;
  [key: string]: unknown;
}

/** A structurally-typed DID document (open shape; only `service[]` is read/appended). */
export interface DidDocumentLike {
  service?: unknown[];
  [key: string]: unknown;
}

/** The three publishable artifacts of a card + immutable mounters for a server.json / DID doc. */
export interface KyaOsCardMount {
  /** Serve this at the entity's `card.json` endpoint (the canonical source of truth). */
  cardJson: EntityCard;
  /**
   * Add this to the entity's `did:web` DID-document `service[]` (the card's canonical home), or, for
   * a `did:webvh` card, to the document of the next entry of its log.
   * `undefined` for a `did:key` card, which has no HTTPS card endpoint: publish `serverMeta` instead,
   * and for a `did:webvh` card given no `serviceEndpoint`.
   */
  didServiceEntry?: DidServiceEntry;
  /** Merge this into an MCP `server.json` / catalog `_meta`. */
  serverMeta: ServerCardMeta;
  /** Return a shallow clone of `serverJson` with the card `_meta` merged in (other keys preserved). */
  mountServerJson<T extends ServerJsonLike>(serverJson: T): T & { _meta: Record<string, unknown> };
  /** Return a shallow clone of `didDoc` with the `KyaOsEntityCard` service entry appended (dedup by id). */
  mountDidDocument<T extends DidDocumentLike>(didDoc: T): T & { service: unknown[] };
}

/** Options of {@link withKyaOsCard}. */
export interface WithKyaOsCardOptions {
  /** Project the `_meta` as a lazy-fetch `cardRef` instead of an inline summary. */
  byRef?: boolean;
  /**
   * The HTTPS URL the card is served at, for the service entry and a by-ref `_meta`. A `did:web`
   * card defaults to its conventional URL (`didWebToCardUrl`); a `did:webvh` card has none, so it
   * names this to get a service entry or a by-ref `_meta`.
   */
  serviceEndpoint?: string;
}

/**
 * Bundle a card into its three discovery artifacts and hand back immutable mounters. `opts.byRef`
 * projects the `_meta` as a lazy-fetch `cardRef` instead of an inline summary. NOTE: the DID
 * service entry (and a by-ref `_meta`) require an HTTPS card URL: a `did:web` card's own, or the
 * `serviceEndpoint` a `did:webvh` card names. A `did:key` dev card has no HTTPS card endpoint and
 * a by-ref `_meta` fails closed (see `didWebToCardUrl`).
 */
export function withKyaOsCard(card: EntityCard, opts: WithKyaOsCardOptions = {}): KyaOsCardMount {
  const isDidWeb = card.id.startsWith('did:web:');
  const hasCardUrl = isDidWeb || (card.id.startsWith('did:webvh:') && opts.serviceEndpoint !== undefined);
  if (opts.byRef && !hasCardUrl) {
    throw new Error(
      `withKyaOsCard: { byRef } needs an HTTPS card URL that a did:web card has, or a did:webvh card names as serviceEndpoint (got "${card.id}"); ` +
        'use the default inline summary for a did:key card',
    );
  }
  // The DID-document service entry anchors the card at an HTTPS endpoint: a did:web card's own, or
  // the one a did:webvh card names. A did:key dev card still projects an inline `serverMeta`; it just
  // has no web service entry, so building one is skipped rather than thrown (the caller may only
  // want `mountServerJson`).
  const urlOverride = opts.serviceEndpoint === undefined ? {} : { serviceEndpoint: opts.serviceEndpoint };
  const didServiceEntry = hasCardUrl ? toDidServiceEntry(card, urlOverride) : undefined;
  const serverMeta = toServerCardMeta(card, { ...urlOverride, ...(opts.byRef === undefined ? {} : { byRef: opts.byRef }) });
  return {
    cardJson: card,
    didServiceEntry,
    serverMeta,
    mountServerJson: (serverJson) => mergeServerMeta(serverJson, serverMeta),
    mountDidDocument: (didDoc) => {
      if (!didServiceEntry) {
        throw new Error(
          `withKyaOsCard: card "${card.id}" has no HTTPS card URL (a did:web card, or a did:webvh card given serviceEndpoint), so it has no DID-document service ` +
            'entry to mount — publish its inline serverMeta with mountServerJson instead',
        );
      }
      return appendService(didDoc, didServiceEntry);
    },
  };
}

/** Merge the card `_meta` fragment into a server.json `_meta` (shallow clone; card key wins). */
function mergeServerMeta<T extends ServerJsonLike>(
  serverJson: T,
  meta: ServerCardMeta,
): T & { _meta: Record<string, unknown> } {
  return { ...serverJson, _meta: { ...(serverJson._meta ?? {}), ...meta } };
}

/** Append the `KyaOsEntityCard` service entry to a DID document's `service[]` (dedup by id, clone). */
function appendService<T extends DidDocumentLike>(
  didDoc: T,
  entry: DidServiceEntry,
): T & { service: unknown[] } {
  const existing = Array.isArray(didDoc.service) ? didDoc.service : [];
  const deduped = existing.filter((s) => !(isRecord(s) && s.id === entry.id));
  return { ...didDoc, service: [...deduped, entry] };
}

// ── Verify side: requireProof ───────────────────────────────────────────────

/** A minimum proof assurance the guard enforces. Default: any valid proof (`L3-minus`) passes. */
export type MinProofLevel = ProofAssurance;

/** A snake_case rejection code (aligned to the `./proof` reason vocabulary). */
export type ProofGateCode = 'proof_missing' | 'proof_invalid' | 'proof_level_insufficient';

/** A 401-shaped rejection: a stable `code`, a human message, and the raw recompute `reasons`. */
export interface ProofGateError {
  code: ProofGateCode;
  message: string;
  reasons: string[];
}

/**
 * The guard verdict: a pass carries the accountable principal, the assurance and the request proof
 * that verified; a fail is 401-shaped.
 */
export type ProofGateResult =
  | {
      ok: true;
      did: string;
      level: ProofAssurance;
      /**
       * The request proof the guard verified for this call, as it read it from `_meta`. Hand the
       * whole pass to `createResponseProofSigner` as `verified`: a response proof for an allowed
       * call names this request proof, and no proof the guard did not verify (SPEC.md §7.8). It is
       * the whole signed proof, so a pass that is logged logs it: it holds no secret, and its nonce
       * is spent, but log the pass without it where a proof should not be kept.
       */
      requestProof: CardProofMeta;
      warnings?: string[];
      /**
       * What the proof states of the delegation its call presents (SPEC.md §7.8), from the protected
       * header that verified. Hand it to the delegation guard as `statedDelegation`.
       */
      statedDelegation?: StatedDelegation;
    }
  | { ok: false; status: 401; error: ProofGateError };

/**
 * A per-request holder-of-key guard. Pass the call as it arrived (`{ method, params }`) and the
 * `_meta` bag that carried the proof; the guard recomputes every binding. The covered request
 * leaves out `params._meta`, and `params` left with no member (SPEC-ENTITY-CARD §8.3).
 */
export type ProofGuard = (req: ToolRequest, meta: unknown) => Promise<ProofGateResult>;

/** Options for {@link requireProof}. */
export interface RequireProofOptions {
  /**
   * Minimum assurance a valid proof must carry (`L3` requires the AS `cnf` fusion): `L3-minus` or
   * `L3`, written exactly so. Any other value throws a `TypeError` where the guard is built.
   */
  minLevel?: MinProofLevel;
}

/** Assurance ordering for the `minLevel` gate (`L3-minus` is the floor, `L3` the ceiling). */
const ASSURANCE_RANK: Record<ProofAssurance, number> = { 'L3-minus': 1, L3: 2 };

/**
 * `minLevel` as the gate reads it, `undefined` when it is left out. A level the gate does not rank
 * would compare as no floor at all, so a value that is not one of its own levels, written exactly,
 * throws a `TypeError` naming the option, and the guard is never built with it.
 */
function minLevelOption(minLevel: unknown): MinProofLevel | undefined {
  if (minLevel === undefined) return undefined;
  if (typeof minLevel === 'string' && Object.hasOwn(ASSURANCE_RANK, minLevel)) return minLevel as MinProofLevel;
  const levels = Object.keys(ASSURANCE_RANK).map((level) => `"${level}"`).join(' or ');
  throw new TypeError(`[kya-os] minLevel must be ${levels} (got ${describeOptionValue(minLevel)})`);
}

/**
 * Build a per-request holder-of-key guard from the pre-bound proof-verification seams. The returned
 * guard reads `_meta['org.kya-os/request-proof']` (legacy `org.kya-os/proof.v1` accepted), RECOMPUTES it against the request via {@link verifyCardProof},
 * enforces `opts.minLevel`, and returns `{ ok: true, did, level, requestProof }` or a 401-shaped rejection. Fail-closed
 * throughout: a missing proof, a broken binding, a throwing verifier, or an assurance below `minLevel`
 * all reject. A `minLevel` other than `L3-minus` or `L3`, a `dependencyTimeoutMs` it cannot wait, or a
 * `skewSec` outside 0 to 600 throws a `TypeError` here, so no guard runs with a floor or a window it does
 * not hold.
 *
 * REPLAY DEFENSE (do NOT skip): `deps.consumeNonceIfFresh` MUST be an ATOMIC test-AND-set — it
 * records the nonce and returns `false` on a replay (SPEC §12.2). A pure read that never persists
 * the nonce is a replay hole. Wire the batteries-included `InMemoryNonceCache` (single-process,
 * race-free) or `consumeFromNonceCacheProvider` (shared store); with neither seam supplied every
 * request FAILS CLOSED (`nonce_seam_missing`).
 */
export function requireProof(deps: VerifyProofDeps, opts: RequireProofOptions = {}): ProofGuard {
  // A mistyped deadline, skew or level fails when the guard is built, not as a proof that did or did not verify.
  dependencyTimeout(deps.dependencyTimeoutMs);
  skewOption(deps.skewSec);
  const minLevel = minLevelOption(opts.minLevel);
  return async (req, meta) => {
    const proof = readCardProof(meta);
    if (proof === undefined) {
      return fail('proof_missing', 'no org.kya-os/request-proof in _meta', ['proof_missing']);
    }
    const result = await recompute(proof, req, deps);
    if (!result.ok || result.did === undefined || result.level === undefined) {
      return fail('proof_invalid', 'holder-of-key proof did not verify', result.reasons);
    }
    const level = result.level;
    if (minLevel !== undefined && ASSURANCE_RANK[level] < ASSURANCE_RANK[minLevel]) {
      const message = `proof assurance ${level} is below the required ${minLevel}`;
      return fail('proof_level_insufficient', message, ['proof_level_insufficient']);
    }
    return {
      ok: true,
      did: result.did,
      level,
      // The proof as read, which verifyCardProof has just parsed as a Card proof and verified.
      requestProof: proof as CardProofMeta,
      ...(result.warnings ? { warnings: result.warnings } : {}),
      ...(result.statedDelegation ? { statedDelegation: result.statedDelegation } : {}),
    };
  };
}

/** Read the card proof out of a `_meta` record (undefined when absent / not an object). Reads the
 *  canonical `org.kya-os/request-proof` key, falling back to the earlier draft key (`org.kya-os/proof.v1`,
 *  accepted for one major version); the canonical key wins when both are present. A legacy session
 *  proof under `org.kya-os/proof` is a different key and is simply not seen. */
export function readCardProof(meta: unknown): unknown {
  if (!isRecord(meta)) return undefined;
  return meta[KYA_OS_CARD_PROOF_META_KEY] ?? meta[LEGACY_CARD_PROOF_META_KEY];
}

/** Recompute the proof, fail-closed: a throwing verifier demotes to a rejected result (never escapes). */
async function recompute(
  proof: unknown,
  req: ToolRequest,
  deps: VerifyProofDeps,
): Promise<ProofVerifyResult> {
  try {
    return await verifyCardProof(proof, req, deps);
  } catch {
    return { ok: false, reasons: ['proof_verifier_threw'] };
  }
}

/** A 401-shaped rejection. */
function fail(code: ProofGateCode, message: string, reasons: string[]): ProofGateResult {
  return { ok: false, status: 401, error: { code, message, reasons } };
}
