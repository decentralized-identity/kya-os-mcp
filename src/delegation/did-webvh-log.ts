/**
 * Resolving a did:webvh DID from its log (SPEC-ENTITY-CARD.md §5.5), through the DIF reference
 * implementation of the method, `didwebvh-ts`, which this module adapts to the library's own reads.
 *
 * The log, `did.jsonl`, is read through the reader the caller gives, which is the library's own
 * read: SafeFetch for Card resolution, the private-network rule and the bounded reader for a DID
 * resolver. `didwebvh-ts` asks for the log, and for the witness file `did-witness.json` when an
 * entry names witnesses, through the `fetch` this module hands it, which reads each through that
 * reader, so no read of a did:webvh resolution is made any other way. It reads those two URLs and
 * no other, both derived from the DID string alone: a URL the method asks for that is neither is
 * refused before it is read, so nothing a log says sends a read, or a pinned root's operator-named
 * one, anywhere else. Each line of the log is held
 * to the shape limits of a DID document's JSON (SPEC.md §4.4.2) before it is parsed.
 *
 * The work a log can ask of a resolution is bounded (SPEC.md §4.4.2): a log of more than
 * `maxLogEntries` entries, {@link MAX_WEBVH_LOG_ENTRIES} unless the verifier's operator sets
 * another, is refused before any entry is checked; the method is given one proof of each witness
 * the log names, the first of its proofs that verifies, latest version first, and the witness file
 * is refused when those proofs would ask more than {@link MAX_WEBVH_WITNESS_PROOF_CHECKS} witness
 * proof checks of it, or more than `maxSignatureChecks` where that is lower; a resolution checks at
 * most `maxSignatureChecks` signatures, {@link MAX_WEBVH_SIGNATURE_CHECKS} unless the operator sets
 * another, the witness proofs this module checks to choose them included; and one deadline,
 * `timeoutMs`, holds the reads, the checks and the store's answer together. The deadline is read
 * from `performance.now()` between checks, so where that clock advances only at I/O, as on
 * Cloudflare Workers, it bounds the reads and the waits alone, and the entry and signature bounds
 * are what bound the CPU. Once a resolution is refused, for any of these or any other reason, nothing more is
 * read or verified for it.
 *
 * `didwebvh-ts` then checks the log: that its first entry hashes to the SCID the DID names, that each
 * entry's hash chains from the entry before it, that each entry's proof verifies under an update key
 * in force when it was made, and its version times, pre-rotation commitments, witness approvals and
 * deactivation. Its Ed25519 checks run through the library's own verifier, the one every other
 * proof of the library is checked with. A log that fails any check refuses the DID, even where an
 * earlier entry would have resolved.
 *
 * A log whose checks hold is then held to the last version the verifier has seen of the DID's log
 * (`./did-webvh-seen`), and its own last version kept, before anything else is decided of the DID:
 * so a log whose last entry deactivates the DID, or that the policy refuses, is a version seen, and
 * the log from before it is refused as a rollback. A DID whose entry in force is deactivated, or
 * whose document names another DID, is refused next; so is one whose entry in force names no
 * witnesses, where the policy requires them.
 *
 * The process checks at most {@link MAX_CONCURRENT_WEBVH_VERIFICATIONS} logs at once, each from the
 * read of its log to the end of the method's checks, but for the read of its witness file: no slot is
 * held while a file is read, so a slow server holds none. At most
 * {@link MAX_WAITING_WEBVH_VERIFICATIONS} more resolutions wait for a slot, each within its own
 * deadline; one beyond them, or one whose deadline passes while it waits, is refused as unavailable
 * before it checks a signature, so a flood of DIDs minted for it waits or is refused rather than
 * spending the verifier's CPU without limit.
 *
 * A log whose checks hold is given back as a {@link VerifiedWebvhLog}: its text, its witness file as
 * the method was given it, and each signature check that verified. A caller that keeps it hands it to
 * a later resolution of the same DID, at another signing time, which then reads nothing and checks
 * no signature it holds again: the method walks the same bytes to the entry in force then, and each
 * check it asks is answered from those that verified, so a batch of evidence signed at many times
 * costs one verification of the log.
 *
 * `didwebvh-ts` is imported the first time a did:webvh DID is resolved, so a process that never
 * meets one never loads it. Where it cannot be loaded, as where an install or a bundle left it out,
 * every did:webvh DID is refused as unavailable, and the reason says what it needs.
 */

import type { DIDDocument } from './vc-verifier.types.js';
import { logger } from '../logging/index.js';
import { ed25519VerifyRaw, sha256 } from '../card/proof/canonical.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { checkJsonTokens } from '../utils/json-preflight.js';
import { loggedWords } from '../utils/thrown-words.js';
import { admitParsedDidDocument } from './did-document-walk.js';
import { DID_DOCUMENT_JSON } from './did-resource-policy.js';
import { hasIdTypeAndController } from './verification-method-shape.js';
import { describeOptionValue } from '../utils/describe-value.js';
import { DeadlineExceededError, describeTimeout } from '../utils/deadline.js';
import { isRecord } from '../utils/guards.js';
import { sharedWebvhVersionsSeen, webvhVersionStoreOption, type WebvhVersionStore } from './did-webvh-seen.js';
import { admitWithin, keepVersion } from './did-webvh-store-calls.js';

/**
 * `didwebvh-ts`, pinned at exactly 3.2.1 in package.json. This module names the check a log fails by
 * the library's words ({@link logRefusal}) and checks witness proofs as the library does before it
 * hands the library the file (`keptWitnessFile`). A bump of the version needs
 * `__tests__/didwebvh-ts-contract.test.ts` green, which drives the library into each of those words
 * and pins what the witness check assumes of it, and `keptWitnessFile` read again against the
 * library's `verifyWitnessProofs`.
 */
type Didwebvh = typeof import('didwebvh-ts');

/**
 * Reads the body of one https URL a did:webvh resolution asks for, as text, within `timeoutMs`, what
 * the resolution has left of its deadline; throws why it could not.
 */
export type WebvhRead = (url: string, timeoutMs: number) => Promise<string>;

/** The most did:webvh logs the process checks at once (SPEC.md §4.4.2), all its verifiers together. */
export const MAX_CONCURRENT_WEBVH_VERIFICATIONS = 8;

/**
 * The most did:webvh resolutions that wait for a check of a log to end (SPEC.md §4.4.2): one more is
 * refused as unavailable at once.
 */
export const MAX_WAITING_WEBVH_VERIFICATIONS = 256;

/** The checks of logs under way in the process, and the resolutions waiting for one to end, first come first. */
const verificationSlots: { running: number; readonly waiting: Array<() => void> } = { running: 0, waiting: [] };

/** A function that frees the slot it was given with, once. */
function slotFreer(): () => void {
  let freed = false;
  return () => {
    if (freed) return;
    freed = true;
    const next = verificationSlots.waiting.shift();
    if (next !== undefined) next();
    else verificationSlots.running -= 1;
  };
}

/**
 * A slot to check a log in, within `ms`: the function that frees it, `'busy'` when as many
 * resolutions wait as may, or `'late'` when none was free by then.
 */
function verificationSlot(ms: number): Promise<(() => void) | 'busy' | 'late'> {
  if (verificationSlots.running < MAX_CONCURRENT_WEBVH_VERIFICATIONS) {
    verificationSlots.running += 1;
    return Promise.resolve(slotFreer());
  }
  if (verificationSlots.waiting.length >= MAX_WAITING_WEBVH_VERIFICATIONS) return Promise.resolve('busy');
  return new Promise((resolve) => {
    // A slot freed is handed to the first waiting, without the count of those running changing.
    const grant = (): void => {
      clearTimeout(timer);
      resolve(slotFreer());
    };
    const timer = setTimeout(() => {
      const index = verificationSlots.waiting.indexOf(grant);
      if (index >= 0) verificationSlots.waiting.splice(index, 1);
      resolve('late');
    }, ms);
    verificationSlots.waiting.push(grant);
  });
}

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
   * between processes. Anything but an object with `admit` and `lastSeen` methods throws a
   * `TypeError` naming the option.
   */
  readonly versionsSeen?: WebvhVersionStore;
  /**
   * The most entries a log may hold: a longer log refuses the DID before any of its entries is
   * checked. A whole number of 1 or more. Default 1,000, the reference implementation's bound
   * (SPEC.md §4.4.2); an operator can lower it, so a DID anyone can mint asks less of the verifier
   * before the signature it names a key for is checked. Any other value throws a `TypeError` naming
   * the option.
   */
  readonly maxLogEntries?: number;
  /**
   * The most Ed25519 signatures one resolution checks, entry proofs and witness proofs together: a
   * log and witness file that ask more refuse the DID at that check, and a witness file whose proofs
   * would ask the method more witness proof checks than this is refused before any is checked. A
   * whole number of 1 or more. Default 8,192, the reference implementation's bound (SPEC.md §4.4.2);
   * an operator can lower it. Any other value throws a `TypeError` naming the option.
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
 * What {@link resolveWebvhLog} holds a DID to: a verifier's policy, its store given, the signing
 * time of one resolution, and the deadline of the resolution, its reads and its checks together.
 */
export interface WebvhLogOptions extends DidWebvhResolveOptions {
  readonly requireWitnesses?: boolean;
  readonly versionsSeen: WebvhVersionStore;
  /** The most entries a log may hold. Default {@link MAX_WEBVH_LOG_ENTRIES}. */
  readonly maxLogEntries?: number;
  /** The most signatures the resolution checks. Default {@link MAX_WEBVH_SIGNATURE_CHECKS}. */
  readonly maxSignatureChecks?: number;
  /** The resolution's deadline: every read, check and store call ends `timeoutMs` after `startedAt`. */
  readonly timeoutMs: number;
  /** The `performance.now()` the resolution began at, where it began before this call. Default: now. */
  readonly startedAt?: number;
  /** `did` is a root the verifier's operator pins, which the store is told as it keeps its version. */
  readonly pinned?: boolean;
  /**
   * `did`'s log as an earlier resolution verified it, which the caller has held to the last version
   * of the log the store keeps: it is read from here, not again, its version is not kept again, and
   * each signature check it records as verified is not made again.
   */
  readonly verifiedLog?: VerifiedWebvhLog;
}

/**
 * A did:webvh log `didwebvh-ts` verified, and that reached the last version of it the store keeps:
 * what a later resolution of its DID, at another signing time, is answered from without reading or
 * checking it again.
 */
export interface VerifiedWebvhLog {
  /** The URL it was read from. */
  readonly logUrl: string;
  /** The log as it was read. */
  readonly logText: string;
  /** The witness file as the method was given it, the proofs kept, where the method asked for it. */
  readonly witnessText?: string;
  /** Each signature check that verified, by the digest of its key, signature and signed bytes. */
  readonly verifiedChecks: ReadonlySet<string>;
  /** The `versionId` of the log's last entry. */
  readonly version: string;
  /** About how much memory it holds, in bytes, for a cache to bound. */
  readonly bytes: number;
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

/** `value` as the bound named `name`: a whole number of 1 or more, or `undefined`; a `TypeError` naming it otherwise. */
function boundOption(value: unknown, name: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 1) return value;
  throw new TypeError(`[kya-os] ${name} must be a whole number of 1 or more (got ${describeOptionValue(value)})`);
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
  const maxLogEntries = boundOption(value?.maxLogEntries, `${prefix}maxLogEntries`);
  const maxSignatureChecks = boundOption(value?.maxSignatureChecks, `${prefix}maxSignatureChecks`);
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

/** Why a did:webvh DID did not resolve. */
export interface WebvhLogFailure {
  /**
   * `read`: a read of the log or the witness file failed, with `error` the read's error; `refused`:
   * the log, the document or the policy refuses the DID; `deadline`: the resolution's deadline
   * passed before its reads and checks were done; `unavailable`: `didwebvh-ts` could not be loaded,
   * or the store of the versions seen failed.
   */
  readonly kind: 'read' | 'refused' | 'deadline' | 'unavailable';
  /** What refused the DID, in the library's words; it quotes nothing the log's server chose. */
  readonly reason: string;
  /** The URL whose read failed, for `read`, and otherwise the log's URL, once it was asked for. */
  readonly url?: string;
  /** The read's error, for `read`. */
  readonly error?: unknown;
}

/** What resolving a did:webvh DID from its log came to. */
export type WebvhLogResolution =
  | {
      readonly ok: true;
      /** The DID document of the entry in force, walked and frozen. */
      readonly document: DIDDocument;
      /** The document's compact JSON in UTF-8 bytes, as the walk measured it. */
      readonly bytes: number;
      /** The `versionId` of each entry of the log, first to last: the log's last version is the last. */
      readonly versionIds: readonly string[];
      /** The URL the log was read from. */
      readonly logUrl: string;
      /** The log verified, for a later resolution of the DID at another signing time. */
      readonly verifiedLog: VerifiedWebvhLog;
    }
  | {
      readonly ok: false;
      readonly failure: WebvhLogFailure;
      /**
       * The log, where it verified and reached the last version seen and the DID was refused after:
       * deactivated, without the witnesses the policy requires, or for its document, at this signing
       * time, which another may not be.
       */
      readonly verifiedLog?: VerifiedWebvhLog;
    };

let loading: Promise<Didwebvh> | undefined;

/**
 * `didwebvh-ts`, imported the first time a did:webvh DID is resolved. A failed import is forgotten,
 * so the next resolution tries it again.
 */
function didwebvh(): Promise<Didwebvh> {
  loading ??= import('didwebvh-ts').catch((error: unknown) => {
    loading = undefined;
    throw error;
  });
  return loading;
}

/** How a signature is checked: over `message`, under the 32-byte Ed25519 `publicKey`. */
type Ed25519Verify = (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array) => Promise<boolean>;

/**
 * The Ed25519 verifier `didwebvh-ts` checks each entry proof and witness proof with: the library's
 * own, WebCrypto with a small-order key refused, given the 32-byte key the proof's `did:key` names.
 */
const LIBRARY_ED25519 = {
  verify: (signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> =>
    ed25519VerifyRaw({ kty: 'OKP', crv: 'Ed25519', x: base64urlEncodeFromBytes(publicKey) }, signature, message),
};

/** The two files a did:webvh resolution reads, derived from the DID string alone. */
interface WebvhFileUrls {
  /** The log, `did.jsonl`. */
  readonly log: string;
  /** The witness file, `did-witness.json`. */
  readonly witness: string;
}

/**
 * The URLs of the log and the witness file of the DID whose location `didwebvh-ts` writes as `base`
 * (its `didWebvhToHttps`, as it builds the URLs it asks for): beside each other at the location, or
 * under `/.well-known` for a bare host.
 */
function webvhFileUrls(base: string): WebvhFileUrls {
  const files = new URL(base).pathname === '/' ? `${base}/.well-known` : base;
  return { log: `${files}/did.jsonl`, witness: `${files}/did-witness.json` };
}

/**
 * Why `didwebvh-ts` refused the log, in the library's words, from the words it refused it with,
 * which may quote what the log's server chose and so go only to the log. The first that matches
 * names the check; anything else is a log that fails verification.
 */
const LOG_CHECKS: ReadonlyArray<readonly [RegExp, string]> = [
  [/SCID in state\.id .* does not match SCID in log/, "an entry's id names another SCID than its log's"],
  [/does not match SCID in log/, "the SCID the DID names is not its log's SCID"],
  [/\bSCID\b/, 'its first entry does not hash to the SCID the DID names'],
  [/Hash chain broken/, 'an entry does not hash to its versionId from the entry before it'],
  [/not authorized to update/, 'an entry is signed by a key that is not an update key in force'],
  [/failed verification/, "an entry's proof does not verify"],
  [/nextKeyHashes/, 'an entry names update keys the entry before it did not commit to'],
  [/Witness threshold not met/, 'an entry lacks the witness approvals its threshold requires'],
  [/does not match state\.id/, 'no entry of its log names the DID as its id'],
  [/follows a deactivation entry/, 'an entry follows the entry that deactivated it'],
  [/versionTime/, "an entry's versionTime is not after the one before it, or is in the future"],
];

/** Why `didwebvh-ts` found no entry in force at a signing time before the log's first entry. */
const NONE_IN_FORCE = /version selector did not match/;

/**
 * The reason a log `didwebvh-ts` refused with `words` fails for, or why it holds no entry in force at
 * the signing time. Exported for the contract test of the library's words
 * (`__tests__/didwebvh-ts-contract.test.ts`), not from the package.
 */
export function logRefusal(words: string): string {
  if (NONE_IN_FORCE.test(words)) return 'no entry of its log was in force when the evidence was signed';
  const check = LOG_CHECKS.find(([pattern]) => pattern.test(words));
  return `its log fails verification: ${check === undefined ? 'a check of the did:webvh method fails' : check[1]}`;
}

/** Hold each line of a log, and a witness file whole, to the shape limits of a DID document's JSON. */
function checkShape(text: string, isLog: boolean): void {
  for (const line of isLog ? text.split('\n') : [text]) checkJsonTokens(line, DID_DOCUMENT_JSON);
}

/** The lines of `logText` as `didwebvh-ts` reads them, one entry each: the text trimmed, split at each line feed. */
function linesOf(logText: string): string[] {
  return logText.trim().split('\n');
}

/** The DID part of a DID URL, or of a DID: what comes before its `#`. */
function didPart(id: string): string {
  const fragment = id.indexOf('#');
  return fragment === -1 ? id : id.slice(0, fragment);
}

/** The DIDs `logText` names as witnesses in any entry's `witness` parameter. */
function witnessesNamedIn(logText: string): Set<string> {
  const named = new Set<string>();
  for (const line of linesOf(logText)) {
    const parameters = (JSON.parse(line) as { parameters?: { witness?: { witnesses?: unknown } } }).parameters;
    const witnesses = parameters?.witness?.witnesses;
    if (!Array.isArray(witnesses)) continue;
    for (const witness of witnesses) if (isRecord(witness) && typeof witness['id'] === 'string') named.add(didPart(witness['id']));
  }
  return named;
}

/** A witness proof in the form `didwebvh-ts` takes one, with the witness it is by and that witness's key. */
interface WitnessProof {
  /** The number of the entry it approves, and that entry's `versionId`. */
  readonly number: number;
  readonly versionId: string;
  readonly proof: Readonly<Record<string, unknown>>;
  /** The `did:key` DID of the witness whose key it names. */
  readonly witness: string;
  /** The 32 bytes of that Ed25519 key. */
  readonly publicKey: Uint8Array;
}

/** A did:key verification method as `didwebvh-ts` reads a witness proof's: the DID, then its key again as the fragment, if any. */
const DID_KEY_METHOD = /^did:key:([^#/?]+)(?:#([^#/?]+))?$/;

/**
 * `proof`, of the entry `versionId`, number `number`, as a {@link WitnessProof}, when it is in the
 * form `didwebvh-ts` checks before it verifies one: a `DataIntegrityProof` of `eddsa-jcs-2022` for
 * `assertionMethod`, with a `proofValue`, whose verification method is an Ed25519 did:key. `undefined`
 * otherwise, as the method would reject it unverified.
 */
function witnessProofOf(proof: unknown, versionId: string, number: number, method: Didwebvh): WitnessProof | undefined {
  if (!isRecord(proof) || proof['type'] !== 'DataIntegrityProof' || proof['proofPurpose'] !== 'assertionMethod') return undefined;
  if (proof['cryptosuite'] !== 'eddsa-jcs-2022' || typeof proof['proofValue'] !== 'string') return undefined;
  const parsed = typeof proof['verificationMethod'] === 'string' ? DID_KEY_METHOD.exec(proof['verificationMethod']) : null;
  if (parsed === null || (parsed[2] !== undefined && parsed[2] !== parsed[1])) return undefined;
  let key: Uint8Array;
  try {
    key = method.multibaseDecode(parsed[1]!).bytes;
  } catch {
    return undefined;
  }
  if (key.length !== 34 || key[0] !== 0xed || key[1] !== 0x01) return undefined;
  return { number, versionId, proof, witness: `did:key:${parsed[1]!}`, publicKey: key.slice(2) };
}

/** Whether `candidate` verifies over its entry's `{ versionId }`, as `didwebvh-ts` verifies a witness proof, through `verify`. */
async function witnessProofVerifies(candidate: WitnessProof, method: Didwebvh, verify: Ed25519Verify): Promise<boolean> {
  const { proofValue, ...unsigned } = candidate.proof;
  let input: Uint8Array;
  let signature: Uint8Array;
  try {
    input = await method.prepareDataForSigning({ versionId: candidate.versionId }, unsigned as never);
    signature = method.multibaseDecode(proofValue as string).bytes;
  } catch {
    return false;
  }
  return verify(signature, input, candidate.publicKey);
}

/**
 * The witness file `text` as `didwebvh-ts` is given it, for the log `logText`: of each witness the
 * log names, the first of its proofs that verifies, its proofs at the latest version of the log
 * first and in the file's order within a version, since an approval of a version approves every
 * version before it. A proof of a version the log does not hold, of a DID the log names no witness,
 * or not in the form the method checks, is dropped unverified; every proof verified goes through
 * `verify`, which counts it against the resolution's signature budget. Its text, or why the file is
 * refused: it is not a list, or the proofs kept, each counted once for each entry it can approve,
 * would ask more than `maxChecks` witness proof checks of the method.
 */
async function keptWitnessFile(
  text: string,
  logText: string,
  method: Didwebvh,
  verify: Ed25519Verify,
  maxChecks: number,
): Promise<{ readonly text: string } | { readonly refusal: string }> {
  const file: unknown = JSON.parse(text);
  if (!Array.isArray(file)) return { refusal: 'its witness file is not a list of approvals' };
  const numberOf = new Map(versionIdsOf(logText).map((versionId, index) => [versionId, index + 1]));
  const named = witnessesNamedIn(logText);
  const candidates = new Map<string, WitnessProof[]>();
  for (const approval of file) {
    if (!isRecord(approval) || typeof approval['versionId'] !== 'string' || !Array.isArray(approval['proof'])) continue;
    const versionId = approval['versionId'];
    const number = numberOf.get(versionId);
    if (number === undefined) continue;
    for (const proof of approval['proof'] as unknown[]) {
      const candidate = witnessProofOf(proof, versionId, number, method);
      if (candidate === undefined || !named.has(candidate.witness)) continue;
      const proofs = candidates.get(candidate.witness) ?? [];
      proofs.push(candidate);
      candidates.set(candidate.witness, proofs);
    }
  }
  const kept: WitnessProof[] = [];
  for (const proofs of candidates.values()) {
    // A stable sort: the latest version first, the file's order within a version.
    for (const candidate of proofs.sort((a, b) => b.number - a.number)) {
      if (await witnessProofVerifies(candidate, method, verify)) {
        kept.push(candidate);
        break;
      }
    }
  }
  let checks = 0;
  for (const { number } of kept) checks += number;
  if (checks > maxChecks) {
    return { refusal: `its witness file asks more witness proof checks than the ${maxChecks.toLocaleString('en-US')} a resolution makes` };
  }
  const byVersion = new Map<string, unknown[]>();
  for (const { versionId, proof } of kept.sort((a, b) => a.number - b.number)) {
    const proofs = byVersion.get(versionId) ?? [];
    proofs.push(proof);
    byVersion.set(versionId, proofs);
  }
  return { text: JSON.stringify([...byVersion].map(([versionId, proof]) => ({ versionId, proof }))) };
}

/** The `versionId` of each entry of `logText`, a log `didwebvh-ts` has verified, first to last. */
function versionIdsOf(logText: string): string[] {
  return logText
    .trim()
    .split('\n')
    .map((line) => String((JSON.parse(line) as { versionId?: unknown }).versionId));
}

/** Roughly what a recorded signature check holds in memory: its digest, written out, and its place in a set. */
const BYTES_PER_RECORDED_CHECK = 96;

/** The digest a signature check is recorded under: of its key, its signature and the bytes signed, each after its length. */
async function checkDigest(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<string> {
  const parts = [publicKey, signature, message];
  const input = new Uint8Array(parts.reduce((length, part) => length + 4 + part.length, 0));
  const view = new DataView(input.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length);
    input.set(part, offset + 4);
    offset += 4 + part.length;
  }
  return base64urlEncodeFromBytes(await sha256(input));
}

/** The 1-based number of `versionId`, as `n-hash` writes it, or `NaN`. */
function versionNumberOf(versionId: unknown): number {
  return typeof versionId === 'string' ? Number(versionId.slice(0, versionId.indexOf('-'))) : Number.NaN;
}

/**
 * The number of the log's entry that deactivated the DID, the first entry whose parameters say
 * `deactivated: true`, or `undefined` when none does. In a log whose checks hold it is the last.
 */
function deactivationNumberOf(logText: string): number | undefined {
  const lines = logText.trim().split('\n');
  const index = lines.findIndex((line) => {
    const parameters = (JSON.parse(line) as { parameters?: { deactivated?: unknown } }).parameters;
    return parameters?.deactivated === true;
  });
  return index === -1 ? undefined : index + 1;
}

/** Whether the witness metadata of the entry in force names witnesses and a threshold of 1 or more. */
function namesWitnesses(witness: unknown): boolean {
  if (typeof witness !== 'object' || witness === null) return false;
  const { witnesses, threshold } = witness as { witnesses?: unknown; threshold?: unknown };
  const required = Number(threshold);
  return Array.isArray(witnesses) && witnesses.length > 0 && Number.isInteger(required) && required >= 1;
}

/** Whether `document` states its `verificationMethod`, when it states one, as methods each with an `id`, a `type` and a `controller`. */
function hasWellFormedMethods(document: DIDDocument): boolean {
  const methods: unknown = (document as unknown as Record<string, unknown>)['verificationMethod'];
  return methods === undefined || (Array.isArray(methods) && methods.every((method) => hasIdTypeAndController(method)));
}

/**
 * Resolve `did`, a did:webvh DID, from its log, read through `read`, under `policy`: the document of
 * the log's last entry, or of the entry in force at `policy.signedAt`, once the whole log verifies
 * and reaches the last version of the log `policy.versionsSeen` keeps, which it then keeps. Never
 * throws: every failure is a {@link WebvhLogFailure}.
 */
export async function resolveWebvhLog(did: string, read: WebvhRead, policy: WebvhLogOptions): Promise<WebvhLogResolution> {
  let method: Didwebvh;
  try {
    method = await didwebvh();
  } catch (error) {
    logger.debug(`[did:webvh] didwebvh-ts could not be loaded: ${loggedWords(error)}`);
    return refused('unavailable', 'did:webvh needs the didwebvh-ts package, which declares Node 22.12.0 or later, and it could not be loaded; its error is logged');
  }
  let own: WebvhFileUrls;
  try {
    own = webvhFileUrls(method.didWebvhToHttps(did));
  } catch (error) {
    logger.debug(`[did:webvh] ${did} names no location didwebvh-ts reads: ${loggedWords(error)}`);
    return refused('refused', 'it names no location its log can be read from');
  }

  const known = policy.verifiedLog;
  let logUrl: string | undefined;
  let logText: string | undefined;
  /** The witness file as the method is given it, once it has asked for it. */
  let witnessGiven: string | undefined;
  let failure: WebvhLogFailure | undefined;
  /** Each signature check that verified, the known log's included. */
  const verifiedChecks = new Set<string>(known?.verifiedChecks ?? []);
  // One deadline over every read, check and store call, and one count of the signatures checked.
  const deadline = (policy.startedAt ?? performance.now()) + policy.timeoutMs;
  const maxLogEntries = policy.maxLogEntries ?? MAX_WEBVH_LOG_ENTRIES;
  const maxSignatureChecks = policy.maxSignatureChecks ?? MAX_WEBVH_SIGNATURE_CHECKS;
  const maxWitnessProofChecks = Math.min(MAX_WEBVH_WITNESS_PROOF_CHECKS, maxSignatureChecks);
  let signatureChecks = 0;
  /** Frees the slot the resolution checks its log in, once it has one. */
  let freeSlot: (() => void) | undefined;
  /** Take a slot to check the log in, within what is left of the deadline, or refuse the DID as unavailable. */
  const takeSlot = async (url: string): Promise<void> => {
    if (freeSlot !== undefined) return;
    const slot = await verificationSlot(timeLeft());
    if (slot === 'busy') {
      stop({ kind: 'unavailable', reason: 'the verifier is checking as many did:webvh logs as it checks at once, and as many wait', url });
    } else if (slot === 'late') {
      stop({ kind: 'unavailable', reason: `no check of a did:webvh log ended within ${describeTimeout(policy.timeoutMs)} for this one to begin`, url });
    } else {
      freeSlot = slot;
      // A resolution refused or past its deadline as it gets the slot frees it at once.
      timeLeft();
    }
  };
  /** Record `refusal` as the failure, unless one is recorded already, and throw it, to stop `didwebvh-ts`. */
  const stop = (refusal: WebvhLogFailure): never => {
    failure ??= refusal;
    throw new Error(failure.reason);
  };
  /** The time the resolution has left, once it is neither refused nor past its deadline. */
  const timeLeft = (): number => {
    if (failure !== undefined) throw new Error(failure.reason);
    const left = deadline - performance.now();
    if (!(left > 0)) stop({ kind: 'deadline', reason: `its log was not read and verified within ${describeTimeout(policy.timeoutMs)}`, ...(logUrl ? { url: logUrl } : {}) });
    return left;
  };

  /**
   * Every signature the resolution checks, the method's and the witness filter's: counted, and
   * checked only while the resolution may go on. A check the known log records as verified is
   * answered from it, neither counted nor made again; every other is recorded once it verifies.
   */
  const verify: Ed25519Verify = async (signature, message, publicKey) => {
    timeLeft();
    const digest = await checkDigest(signature, message, publicKey);
    if (known?.verifiedChecks.has(digest) === true) return true;
    if (++signatureChecks > maxSignatureChecks) {
      stop({
        kind: 'refused',
        reason: `its log and witness file ask more than the ${maxSignatureChecks.toLocaleString('en-US')} signature checks a resolution makes`,
        ...(logUrl ? { url: logUrl } : {}),
      });
    }
    const verified = await LIBRARY_ED25519.verify(signature, message, publicKey);
    if (verified) verifiedChecks.add(digest);
    return verified;
  };

  const fetch = async (input: string): Promise<Response> => {
    const url = String(input);
    const isLog = url === own.log;
    if (isLog) logUrl = url;
    if (!isLog && url !== own.witness) {
      stop({ kind: 'refused', reason: 'it would have a URL read that is neither its own log nor its own witness file', url });
    }
    const left = timeLeft();
    // The known log, and the witness file the method was given with it, are given again, not read.
    const given = known === undefined ? undefined : isLog ? known.logText : known.witnessText;
    if (given !== undefined) {
      if (isLog) {
        logText = given;
        await takeSlot(url);
      } else witnessGiven = given;
      return new Response(given, { status: 200 });
    }
    // No slot is held while a file is read, so a slow server holds none.
    freeSlot?.();
    freeSlot = undefined;
    let text: string;
    try {
      text = await read(url, Math.ceil(left));
    } catch (error) {
      failure ??= { kind: 'read', reason: `its ${isLog ? 'log' : 'witness file'} could not be read`, url, error };
      throw error;
    }
    try {
      checkShape(text, isLog);
    } catch (error) {
      return stop({ kind: 'refused', reason: `its ${isLog ? 'log' : 'witness file'} is refused: ${(error as Error).message}`, url });
    }
    if (isLog) {
      const lines = linesOf(text);
      if (lines.length > maxLogEntries) {
        stop({ kind: 'refused', reason: `its log holds more than ${maxLogEntries.toLocaleString('en-US')} entries`, url });
      }
      if (lines.some((line) => line.trim() === '')) stop({ kind: 'refused', reason: 'its log holds a blank line, which is no entry', url });
      logText = text;
      await takeSlot(url);
    } else {
      if (logText === undefined) return stop({ kind: 'refused', reason: 'its witness file would be read before its log', url });
      await takeSlot(url);
      const kept = await keptWitnessFile(text, logText, method, verify, maxWitnessProofChecks);
      if ('refusal' in kept) return stop({ kind: 'refused', reason: kept.refusal, url });
      text = kept.text;
      witnessGiven = text;
    }
    return new Response(text, { status: 200 });
  };

  let result: Awaited<ReturnType<Didwebvh['resolveDID']>>;
  try {
    result = await method.resolveDID(did, {
      fetch,
      verifier: { verify },
      ...(policy.signedAt !== undefined ? { versionTime: policy.signedAt } : {}),
    });
  } catch (error) {
    logger.debug(`[did:webvh] Resolving ${did} threw: ${loggedWords(error)}`);
    return { ok: false, failure: failure ?? { kind: 'refused', reason: logRefusal(''), ...(logUrl ? { url: logUrl } : {}) } };
  } finally {
    freeSlot?.();
  }
  if (failure !== undefined) return { ok: false, failure };

  const words = result.didResolutionMetadata.error;
  const message = String(result.didResolutionMetadata.message ?? words ?? 'no log was read');
  // The method walks and checks the whole log before it says no entry was in force at `signedAt`:
  // the log verified, and only this signing time is refused.
  const noneInForce = words !== undefined && NONE_IN_FORCE.test(message);
  if ((words !== undefined && !noneInForce) || logText === undefined || logUrl === undefined) {
    logger.debug(`[did:webvh] The log of ${did} is refused: ${message}`);
    return refused('refused', logRefusal(message), logUrl);
  }

  const versionIds = versionIdsOf(logText);
  const deactivatedAt = deactivationNumberOf(logText);
  // Kept before anything else is decided, so a deactivation or a refusal is a version seen, within
  // what is left of the deadline: a store that does not answer by then refuses the DID. A log
  // whose checks passed only after the deadline is refused, and its version still kept, unwaited.
  const checked = { versionIds, deactivated: deactivatedAt !== undefined };
  const pinned = policy.pinned === true;
  const left = deadline - performance.now();
  if (!(left > 0)) {
    if (known === undefined) keepVersion(policy.versionsSeen, did, checked, pinned);
    return refused('deadline', `its log was not read and verified within ${describeTimeout(policy.timeoutMs)}`, logUrl);
  }
  // A known log was held to the store's last version by the caller, and its version kept before.
  if (known === undefined) {
    let older: string | undefined;
    try {
      older = await admitWithin(policy.versionsSeen, did, checked, pinned, left);
    } catch (error) {
      if (error instanceof DeadlineExceededError) {
        logger.warn(`[kya-os] The store of the did:webvh versions seen did not answer for ${did} within the resolution's deadline`);
        return refused('unavailable', `the store of the versions of did:webvh logs this verifier has seen did not answer within the ${describeTimeout(policy.timeoutMs)} of the resolution`, logUrl);
      }
      logger.warn(`[kya-os] The store of the did:webvh versions seen failed for ${did}: ${loggedWords(error)}`);
      return refused('unavailable', 'the store of the versions of did:webvh logs this verifier has seen failed; its error is logged', logUrl);
    }
    if (older !== undefined) {
      logger.debug(`[did:webvh] The log of ${did} ${older}`);
      return refused('refused', `its log ${older}`, logUrl);
    }
  }

  const verifiedLog: VerifiedWebvhLog = known ?? {
    logUrl,
    logText,
    ...(witnessGiven === undefined ? {} : { witnessText: witnessGiven }),
    verifiedChecks,
    version: versionIds[versionIds.length - 1]!,
    bytes: logText.length + (witnessGiven?.length ?? 0) + verifiedChecks.size * BYTES_PER_RECORDED_CHECK,
  };
  /** The DID refused after its log verified, at this signing time: the log is still given back. */
  const refusedAfter = (reason: string): WebvhLogResolution => ({ ok: false, failure: { kind: 'refused', reason, url: logUrl }, verifiedLog });
  if (noneInForce) return refusedAfter(logRefusal(message));

  const document = result.didDocument;
  const metadata = result.didDocumentMetadata as Record<string, unknown>;
  const inForce = versionNumberOf(metadata['versionId']);
  if (document === null || (metadata['deactivated'] === true && deactivatedAt !== undefined && !(inForce < deactivatedAt))) {
    return refusedAfter(policy.signedAt === undefined ? 'it is deactivated' : 'it was deactivated when the evidence was signed');
  }
  if (policy.requireWitnesses === true && !namesWitnesses(metadata['witness'])) {
    return refusedAfter('its entry in force names no witnesses, and the verifier requires them');
  }
  const measure = admitParsedDidDocument(document);
  if (!measure.ok) return refusedAfter(`its document is refused: ${measure.reason}`);
  if (measure.document.id !== did) return refusedAfter('its document names another DID as its id');
  if (!hasWellFormedMethods(measure.document)) {
    return refusedAfter('its document has a verification method without an id, a type and a controller');
  }
  return { ok: true, document: measure.document, bytes: measure.bytes, versionIds, logUrl, verifiedLog };
}

/** A failure of `kind` for `reason`, at `url` when there is one. */
function refused(kind: WebvhLogFailure['kind'], reason: string, url?: string): WebvhLogResolution {
  return { ok: false, failure: { kind, reason, ...(url !== undefined ? { url } : {}) } };
}
