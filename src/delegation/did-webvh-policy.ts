/**
 * What a verifier holds every did:webvh DID it resolves to beyond the log's own checks
 * (SPEC-ENTITY-CARD.md §5.5), and the bounds on the work a log can ask of a resolution
 * (SPEC.md §4.4.2): the option `didWebvh` of `RuntimeFetchProvider`, of the delegation gate and of
 * `resolveCard`, and the options of `DidWebvhResolver`, each read once, where the verifier is
 * built, so a mistyped value fails there.
 */

import { describeOptionValue } from '../utils/describe-value.js';
import { wholeNumberOption } from '../utils/whole-number-option.js';
import { sharedWebvhVersionsSeen, webvhVersionStoreOption, type WebvhVersionStore } from './did-webvh-seen.js';

/**
 * The most entries a did:webvh log may hold unless the verifier's operator sets another as
 * `maxLogEntries` (SPEC.md §4.4.2): a longer log refuses the DID before any entry is checked.
 */
export const MAX_WEBVH_LOG_ENTRIES = 1_000;

/**
 * The most Ed25519 signatures one did:webvh resolution checks, entry proofs and witness proofs
 * together, unless the verifier's operator sets another as `maxSignatureChecks` (SPEC.md §4.4.2).
 */
export const MAX_WEBVH_SIGNATURE_CHECKS = 8_192;

/**
 * The most witness proof checks a witness file may ask of one resolution (SPEC.md §4.4.2), each
 * proof kept counted once for each entry it can approve, its own and every one before it, or
 * `maxSignatureChecks` where the verifier's operator sets that lower, since each is a signature the
 * method checks: a witness file that would ask more refuses the DID before any witness proof is
 * checked.
 */
export const MAX_WEBVH_WITNESS_PROOF_CHECKS = 8_192;

/**
 * What a verifier holds every did:webvh DID it resolves to beyond the log's own checks
 * (SPEC-ENTITY-CARD.md §5.5): the option `didWebvh` of `RuntimeFetchProvider`, of the delegation
 * gate and of `resolveCard`, and the options of `DidWebvhResolver`.
 */
export interface DidWebvhPolicy {
  /**
   * Refuse a DID whose entry in force names no witnesses, or a threshold below 1. Default `false`:
   * witnesses are optional, and a log that names them is held to their approvals either way. Any
   * value but a boolean throws a `TypeError` naming the option.
   */
  readonly requireWitnesses?: boolean;
  /**
   * Where the last version of each log seen is kept, so that no log older than one seen is taken.
   * Default: the store every verifier of the process shares, `sharedWebvhVersionsSeen()`. Pass one
   * backed by storage that outlives the process to keep the versions across restarts and share them
   * between processes, such as one `createWebvhVersionStore` makes. Anything but an object with
   * `admit` and `lastSeen` methods throws a `TypeError` naming the option.
   */
  readonly versionsSeen?: WebvhVersionStore;
  /**
   * The most entries a log may hold: a longer log refuses the DID before any of its entries is
   * checked. A whole number greater than 0. Default 1,000, the reference implementation's bound
   * (SPEC.md §4.4.2); an operator can lower it, so a DID anyone can mint asks less of the verifier
   * before the signature it names a key for is checked. Any other value throws a `TypeError` naming
   * the option.
   */
  readonly maxLogEntries?: number;
  /**
   * The most Ed25519 signatures one resolution checks, entry proofs and witness proofs together: a
   * log and witness file that ask more refuse the DID at that check, and a witness file whose proofs
   * would ask the method more witness proof checks than this is refused before any is checked. A
   * whole number greater than 0. Default 8,192, the reference implementation's bound (SPEC.md
   * §4.4.2); an operator can lower it. Any other value throws a `TypeError` naming the option.
   *
   * This, with `maxLogEntries`, is the bound on the CPU a resolution spends wherever the clock does
   * not advance while code runs, as on Cloudflare Workers, whose `performance.now()` advances only
   * at I/O: there the deadline, `dependencyTimeoutMs`, bounds the reads and the waits alone.
   */
  readonly maxSignatureChecks?: number;
}

/** What one resolution of a did:webvh DID is asked beyond its verifier's policy. */
export interface DidWebvhResolveOptions {
  /**
   * The instant the evidence being verified was signed, for evidence verified after that instant:
   * the DID resolves to the entry of its log in force then, so a key the log has since rotated out
   * still verifies what it signed while it was in force, and verifies nothing signed after. Omitted,
   * the DID resolves to the log's last entry, as a live request is verified. It must be an instant
   * the verifier trusts, such as when it recorded the evidence, and never one the evidence states
   * alone, which whoever holds a rotated-out key can state as they please. A value that is not a
   * `Date` holding an instant throws a `TypeError`.
   */
  readonly signedAt?: Date;
}

/**
 * A verifier's {@link DidWebvhPolicy} once read: its witness policy, its store, the shared one where
 * it names none, and the bounds it sets, where it sets them.
 */
export interface ReadDidWebvhPolicy {
  readonly requireWitnesses?: boolean;
  readonly versionsSeen: WebvhVersionStore;
  readonly maxLogEntries?: number;
  readonly maxSignatureChecks?: number;
}

/**
 * `value`, the {@link DidWebvhPolicy} whose members are named `${prefix}requireWitnesses`,
 * `${prefix}versionsSeen`, `${prefix}maxLogEntries` and `${prefix}maxSignatureChecks`, read: its
 * store, or the process's when it names none. Throws a `TypeError` naming the member it cannot read.
 */
export function readDidWebvhPolicy(value: DidWebvhPolicy | undefined, prefix: string): ReadDidWebvhPolicy {
  if (value !== undefined && (typeof value !== 'object' || value === null)) {
    throw new TypeError(`[kya-os] ${prefix.replace(/\.$/, '')} must be an object (got ${describeOptionValue(value)})`);
  }
  const requireWitnesses: unknown = value?.requireWitnesses;
  if (requireWitnesses !== undefined && typeof requireWitnesses !== 'boolean') {
    throw new TypeError(`[kya-os] ${prefix}requireWitnesses must be a boolean (got ${describeOptionValue(requireWitnesses)})`);
  }
  const versionsSeen = webvhVersionStoreOption(value?.versionsSeen, `${prefix}versionsSeen`) ?? sharedWebvhVersionsSeen();
  const maxLogEntries = wholeNumberOption(value?.maxLogEntries, `${prefix}maxLogEntries`);
  const maxSignatureChecks = wholeNumberOption(value?.maxSignatureChecks, `${prefix}maxSignatureChecks`);
  return {
    ...(requireWitnesses === undefined ? {} : { requireWitnesses }),
    versionsSeen,
    ...(maxLogEntries === undefined ? {} : { maxLogEntries }),
    ...(maxSignatureChecks === undefined ? {} : { maxSignatureChecks }),
  };
}

/** `value` as the option `signedAt`: a `Date` that holds an instant, copied, or `undefined`; a `TypeError` otherwise. */
export function signedAtOption(value: unknown): Date | undefined {
  if (value === undefined) return undefined;
  if (value instanceof Date && Number.isFinite(value.getTime())) return new Date(value.getTime());
  throw new TypeError(`[kya-os] DidWebvhResolveOptions.signedAt must be a Date that holds an instant (got ${describeOptionValue(value)})`);
}
