/**
 * A WIT and the WPT it rides with, checked as one presentation (draft-ietf-wimse-wpt-02 §2): the
 * WIT first, as draft-ietf-wimse-workload-creds-03 §5.1.3 validates one (wpt §2 cites it as §5.1.4,
 * its number in an earlier draft), then the proof against the key it confirms and the request it
 * arrived with, and last, once everything else has held, whether the proof was presented before.
 *
 * Replay. A WPT's `jti` is accepted once (wpt §3.1.4, which recommends it). The verifier records
 * each `jti` it accepts through the atomic `consume` a {@link WorkloadProofReplayStore} makes, the
 * same seam a nonce store makes for request proofs (`NonceCacheProvider.consume`), scoped to the
 * sending workload. A proof refused for anything else does not use its `jti` up. The WIT's own
 * `jti` is never used: SPIRE may hand one WIT to two instances of a workload (WIT-SVID §3.3).
 *
 * How long a `jti` is held. A verifier accepts a proof until its own clock reads the proof's `exp`
 * and the clock skew allowed. The verifiers of a fleet share the store and not a clock, so the
 * `jti` is held for that long and the skew once more: from now to `exp` and twice the skew. No
 * replica whose clock runs behind this one's by the skew allowed or less can then accept the proof
 * once the store has let it go. One that runs further behind is outside what the operator allowed,
 * and may: the skew allowed is the bound on how far the clocks of a fleet may stand apart.
 */

import { openBudget, type Budget } from '../../utils/bounded-wait.js';
import type { Sha256Digest } from '../../utils/digest.js';
import { methodsOption } from '../../utils/function-option.js';
import { isRecord } from '../../utils/guards.js';
import { readClock } from '../../utils/instant.js';
import { hasExpired } from '../../utils/issued-at.js';
import { passedDeadline } from '../../utils/key-lookup.js';
import { numberOption } from '../../utils/number-option.js';
import { coded, type Coded } from '../../utils/refusal.js';
import type { SpiffeId } from '../../utils/spiffe-id.js';
import type { TrustBundleSource } from '../spiffe/index.js';
import { proofTargetsOption } from './proof-target.js';
import { DEFAULT_MAX_PROOF_LIFETIME_SEC, MAX_PROOF_LIFETIME_SEC, checkProof, type ProofRejection, type ProofSettings, type WorkloadProofRequest } from './wpt.js';
import { DEFAULT_MAX_WIT_LIFETIME_SEC, MAX_WIT_LIFETIME_SEC, checkWit, type WitMoment, type WitRejection, type WitSettings } from './wit.js';

/**
 * Where the `jti` of every WPT accepted is recorded, so it is accepted once. A `NonceCacheProvider`
 * with `consume`, such as `MemoryNonceCacheProvider`, is one.
 */
export interface WorkloadProofReplayStore {
  /**
   * Atomically record an unseen `(sender, nonce)` for `ttlSeconds`, and answer `true` only when this
   * call records it, `false` when it is already recorded. Reject when the store fails. A fleet of
   * verifiers shares one store that does this in one step, a conditional insert with expiry; one
   * that checks and then writes lets two copies of a proof through at once. `ttlSeconds` runs from
   * the call, by the store's own clock, and covers replicas whose clocks stand apart by the clock
   * skew allowed or less.
   */
  consume(nonce: string, ttlSeconds: number, sender: string): Promise<boolean>;
}

/** How WITs and their proofs are accepted. */
export interface WorkloadProofOptions {
  /**
   * The origins this verifier is addressed at, each an `https` URI with no path, query or fragment,
   * e.g. `https://gateway.prod.example`: every name callers address it by. A WPT must name one of
   * them, with the path of the request it arrived with, as the request wrote it. They come from
   * here, and never from the request's `Host` or forwarding headers, which an intermediary may
   * rewrite. One or more, unless `aliases` lists every URI the verifier is addressed by.
   */
  targets?: readonly string[];
  /**
   * Exact target URIs a WPT may name instead, each an `https` URI with no query, fragment or user,
   * e.g. `https://api.example.com/agents/planner/mcp`. They are for a verifier behind an ingress
   * that rewrites paths: a caller's WPT names the URI the caller addressed, which is no longer the
   * path its request arrives on (wpt §2 takes "an acceptable alias" of the target URI).
   *
   * An alias is matched by the same characters, with nothing folded and no prefix taken, and the
   * request's path is not compared: a proof that names one is taken on whatever path the ingress
   * handed its request on by. So every alias is the operator's own word that this URI reaches this
   * verifier and nothing else: list only URIs the ingress routes here. Where the ingress rewrites
   * every path, list aliases and no `targets`, or a proof made for another service's URI at that
   * origin would be taken for this one's path.
   */
  aliases?: readonly string[];
  /** Where the `jti` of every WPT accepted is recorded: one store shared by every instance of the verifier. */
  replay: WorkloadProofReplayStore;
  /**
   * Longest WPT lifetime accepted, from now to its `exp`, in seconds, one or more (default
   * {@link DEFAULT_MAX_PROOF_LIFETIME_SEC}, at most {@link MAX_PROOF_LIFETIME_SEC}).
   */
  maxProofLifetimeSec?: number;
  /**
   * Longest WIT lifetime accepted, from its `nbf` to its `exp`, in seconds, one or more (default
   * {@link DEFAULT_MAX_WIT_LIFETIME_SEC}, at most {@link MAX_WIT_LIFETIME_SEC}).
   */
  maxWitLifetimeSec?: number;
}

/** A WIT with its WPT, and the request they arrived with. */
export interface PresentedWorkloadProof {
  /** The value of the request's `Workload-Identity-Token` header field. */
  wit: string;
  /** The credentials of its `Authorization: WPT` header field: the WPT. */
  proof: string;
  /** The request, as it arrived. */
  request: WorkloadProofRequest;
}

/** A WIT whose holder proved it holds its key, for this request. */
export interface VerifiedWorkloadProof {
  /** The workload the WIT names. */
  spiffeId: SpiffeId;
  /** The WIT's `exp`, in epoch seconds. */
  expiresAt: number;
  /** SHA-256 of the compact WIT. */
  digest: Sha256Digest;
  /** The RFC 7638 SHA-256 thumbprint of the key the WIT confirms and the WPT was signed with. */
  keyThumbprint: string;
  /** The `tth` the proof bound the request's transaction token by, when the request carries one. */
  transactionToken?: string;
}

/**
 * Why a WIT and its proof were refused: `wit-` and why the WIT was, `wit-clock` among them when
 * the clock they are checked by threw or gave no instant; `proof-` and why the WPT was;
 * `proof-replayed` for a WPT whose `jti` was accepted before; and `proof-unavailable` when the
 * replay store failed or did not answer in time, which says nothing against the proof.
 */
export type WorkloadProofRejection = `wit-${WitRejection}` | `proof-${ProofRejection}` | 'proof-replayed' | 'proof-unavailable';

/** The outcome of {@link checkWorkloadProof}. */
export type WorkloadProofResult = { ok: true; verified: VerifiedWorkloadProof } | ({ ok: false; reason: WorkloadProofRejection; detail?: string } & Coded);

/** WITs and their proofs, as the verifier that checks them was configured. */
export interface WorkloadProofSettings {
  wit: WitSettings;
  proof: ProofSettings;
  replay: WorkloadProofReplayStore;
  /**
   * How long one presentation may wait on its dependencies, the bundle source and then the replay
   * store, in milliseconds: one allowance for both, so a slow bundle leaves the store less.
   */
  timeoutMs: number;
}

/** What a verifier of every form shares with the proofs it accepts. */
export interface SharedIdentitySettings {
  bundles: TrustBundleSource;
  toleranceSec: number;
  timeoutMs: number;
}

/**
 * The settings `options` give, under `shared`, each checked: the verifier that holds them is made
 * once, and throws as making it does.
 *
 * @throws {TypeError} naming `${path}.targets` or `${path}.aliases` when it is not what
 *   {@link proofTargetsOption} takes, or `${path}.replay` when it has no `consume`.
 * @throws {RangeError} when a lifetime is not one within its bound.
 */
export function workloadProofSettings(options: WorkloadProofOptions, shared: SharedIdentitySettings, path = 'workloadProofs'): WorkloadProofSettings {
  if (!isRecord(options)) throw new TypeError(`${path} must be an object with targets or aliases, and replay`);
  const targets = proofTargetsOption(path, options);
  methodsOption(`${path}.replay`, options.replay, ['consume']);
  const replay = options.replay;
  const consume = replay.consume.bind(replay);
  return {
    wit: {
      bundles: shared.bundles,
      toleranceSec: shared.toleranceSec,
      maxLifetimeSec: numberOption(`${path}.maxWitLifetimeSec`, options.maxWitLifetimeSec, DEFAULT_MAX_WIT_LIFETIME_SEC, { least: 1, most: MAX_WIT_LIFETIME_SEC }),
    },
    proof: {
      ...targets,
      toleranceSec: shared.toleranceSec,
      maxLifetimeSec: numberOption(`${path}.maxProofLifetimeSec`, options.maxProofLifetimeSec, DEFAULT_MAX_PROOF_LIFETIME_SEC, { least: 1, most: MAX_PROOF_LIFETIME_SEC }),
    },
    replay: { consume: (nonce, ttlSeconds, sender) => consume(nonce, ttlSeconds, sender) },
    timeoutMs: shared.timeoutMs,
  };
}

/**
 * Check a WIT and its WPT, presented with the request they arrived with, by the clock `now` (epoch
 * milliseconds). Nothing about what is presented makes it throw, and nothing the bundle source,
 * the replay store or the clock does.
 *
 * One allowance of time, the dependency timeout, covers both waits: the bundle source, and then
 * the replay store with what the bundle left of it. The clock is read once the bundle has
 * answered, and the WIT and the proof are both held to that instant, never to one from before the
 * wait: a proof that expired while its bundle was awaited is refused. It is read again once the
 * store has answered, and a WIT or a proof that expired while the store was awaited is refused as
 * expired too, the WIT's first, its `jti` used all the same: the store recorded it.
 */
export async function checkWorkloadProof(presented: PresentedWorkloadProof, settings: WorkloadProofSettings, now: () => unknown): Promise<WorkloadProofResult> {
  const budget = openBudget(settings.timeoutMs);
  try {
    return await checkWithin(presented, settings, { wait: budget, now });
  } finally {
    budget.close();
  }
}

/** {@link checkWorkloadProof}, with every wait taken from the one allowance of `moment`. */
async function checkWithin(presented: PresentedWorkloadProof, settings: WorkloadProofSettings, moment: WitMoment & { wait: Pick<Budget, 'within'> }): Promise<WorkloadProofResult> {
  const wit = await checkWit(presented.wit, settings.wit, moment);
  if (!wit.ok) return { ...wit, reason: `wit-${wit.reason}` };
  const { nowMs } = wit;
  const proof = await checkProof(presented.proof, { token: presented.wit, checked: wit.wit }, presented.request, settings.proof, nowMs);
  if (!proof.ok) return { ...proof, reason: `proof-${proof.reason}` };

  const { spiffeId } = wit.wit;
  // Held until a replica whose clock runs behind this one's by the skew allowed stops accepting the proof: its `exp`, and the skew twice.
  const ttlSeconds = Math.max(1, Math.ceil(proof.proof.expiresAt + 2 * settings.proof.toleranceSec - nowMs / 1000));
  let first: unknown;
  try {
    first = await moment.wait.within(() => settings.replay.consume(proof.proof.jti, ttlSeconds, spiffeId.id));
  } catch (error) {
    return { ok: false, reason: 'proof-unavailable', ...coded(passedDeadline(error) ? 'deadline_exceeded' : 'runtime_error') };
  }
  // Only the literal `true` says this call recorded it: any other answer is taken for a replay.
  if (first !== true) return { ok: false, reason: 'proof-replayed', ...coded('holder_binding_failed') };
  // A store that answered late may have outlasted either token: each is held again to the clock as it reads now.
  const answeredMs = readClock(moment.now);
  if (answeredMs === undefined) return { ok: false, reason: 'wit-clock', ...coded('runtime_error') };
  if (hasExpired(wit.wit.expiresAt, answeredMs, settings.wit.toleranceSec)) return { ok: false, reason: 'wit-expired', ...coded('delegation_expired') };
  if (hasExpired(proof.proof.expiresAt, answeredMs, settings.proof.toleranceSec)) return { ok: false, reason: 'proof-expired', ...coded('delegation_expired') };
  return {
    ok: true,
    verified: {
      spiffeId,
      expiresAt: wit.wit.expiresAt,
      digest: wit.wit.digest,
      keyThumbprint: wit.wit.keyThumbprint,
      ...(proof.proof.transactionToken !== undefined ? { transactionToken: proof.proof.transactionToken } : {}),
    },
  };
}
