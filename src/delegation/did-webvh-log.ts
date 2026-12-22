/**
 * Resolving a did:webvh DID from its log (SPEC-ENTITY-CARD.md §5.5), through the DIF reference
 * implementation of the method, `didwebvh-ts` (`./did-webvh-method`), which a
 * {@link WebvhSession} hands the library's own reads and its own Ed25519 verifier, within the
 * bounds of SPEC.md §4.4.2 (`./did-webvh-session`, `./did-webvh-witness`, `./did-webvh-slots`).
 *
 * `didwebvh-ts` checks the log: that its first entry hashes to the SCID the DID names, that each
 * entry's hash chains from the entry before it, that each entry's proof verifies under an update key
 * in force when it was made, and its version times, pre-rotation commitments, witness approvals and
 * deactivation. A log that fails any check refuses the DID, even where an earlier entry would have
 * resolved.
 *
 * A log whose checks hold is then held to the last version the verifier has seen of the DID's log
 * (`./did-webvh-seen`), and its own last version kept, before anything else is decided of the DID:
 * so a log whose last entry deactivates the DID, or that the policy refuses, is a version seen, and
 * the log from before it is refused as a rollback. A DID whose entry in force is deactivated, or
 * whose document names another DID, is refused next; so is one whose entry in force names no
 * witnesses, where the policy requires them.
 *
 * A log whose checks hold is given back as a {@link VerifiedWebvhLog}, which a caller that keeps it
 * hands to a later resolution of the same DID, at another signing time, so that resolution reads
 * nothing and checks no signature again.
 *
 * Where `didwebvh-ts` cannot be loaded, as where an install or a bundle left it out, every
 * did:webvh DID is refused as unavailable, and the reason says what it needs.
 */

import type { DIDDocument } from './vc-verifier.types.js';
import { logger } from '../logging/index.js';
import { loggedWords } from '../utils/thrown-words.js';
import { DeadlineExceededError } from '../utils/deadline.js';
import { admitParsedDidDocument } from './did-document-walk.js';
import { hasWellFormedMethods } from './verification-method-shape.js';
import { didwebvh, linesOf, logRefusal, noEntryInForce, versionIdsOf, type WebvhMethod, type WebvhMethodResult } from './did-webvh-method.js';
import type { DidWebvhResolveOptions } from './did-webvh-policy.js';
import type { CheckedWebvhLog, WebvhVersionStore } from './did-webvh-seen.js';
import {
  logDeadlineReason,
  webvhFileUrls,
  WebvhSession,
  type VerifiedWebvhLog,
  type WebvhFileUrls,
  type WebvhLogFailure,
  type WebvhRead,
  type WebvhSessionBounds,
} from './did-webvh-session.js';
import { admitWithin, keepVersion, lastSeenWithin, storeUnansweredReason, warnStoreFailed } from './did-webvh-store-calls.js';

/**
 * What {@link resolveWebvhLog} holds a DID to: a verifier's policy, its store given, the signing
 * time of one resolution, and the deadline of the resolution, its reads and its checks together.
 */
export interface WebvhLogOptions extends DidWebvhResolveOptions, WebvhSessionBounds {
  readonly requireWitnesses?: boolean;
  readonly versionsSeen: WebvhVersionStore;
  /**
   * `did` is a root the verifier's operator pins: the store is told so as it keeps its version, and
   * its log is checked in a slot kept back for pinned roots (`./did-webvh-slots`).
   */
  readonly pinned?: boolean;
  /**
   * `did`'s log as an earlier resolution verified it, which the caller has held to the last version
   * of the log the store keeps: it is read from here, not again, its version is not kept again, and
   * each signature check it records as verified is not made again.
   */
  readonly verifiedLog?: VerifiedWebvhLog;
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

/** The 1-based number of `versionId`, as `n-hash` writes it, or `NaN`. */
function versionNumberOf(versionId: unknown): number {
  return typeof versionId === 'string' ? Number(versionId.slice(0, versionId.indexOf('-'))) : Number.NaN;
}

/**
 * The number of the log's entry that deactivated the DID, the first entry whose parameters say
 * `deactivated: true`, or `undefined` when none does. In a log whose checks hold it is the last.
 */
function deactivationNumberOf(logText: string): number | undefined {
  const index = linesOf(logText).findIndex((line) => {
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

/**
 * Hold `log`, a log of `did` whose method checks held, to the last version `policy.versionsSeen`
 * keeps, and keep its own, within `left` ms, what the resolution has left of its deadline: why the
 * DID is refused, or `undefined` when the log is taken. A log whose checks passed only after the
 * deadline is refused, and its version still kept, unwaited. A known log was held to the store's
 * last version by the caller, and its version kept before, so it is not again.
 */
async function keepLastVersion(did: string, log: CheckedWebvhLog, policy: WebvhLogOptions, left: number): Promise<Pick<WebvhLogFailure, 'kind' | 'reason'> | undefined> {
  const known = policy.verifiedLog !== undefined;
  const pinned = policy.pinned === true;
  const startedAt = performance.now();
  if (!(left > 0)) {
    if (!known) keepVersion(policy.versionsSeen, did, log, pinned);
    return { kind: 'deadline', reason: logDeadlineReason(policy.timeoutMs) };
  }
  if (known) return undefined;
  let older: string | undefined;
  try {
    older = await admitWithin(policy.versionsSeen, did, log, pinned, left);
  } catch (error) {
    if (error instanceof DeadlineExceededError) {
      logger.warn(`[kya-os] The store of the did:webvh versions seen did not answer for ${did} within the resolution's deadline`);
      return { kind: 'unavailable', reason: storeUnansweredReason(policy.timeoutMs) };
    }
    warnStoreFailed(did, error);
    return { kind: 'unavailable', reason: 'the store of the versions of did:webvh logs this verifier has seen failed; its error is logged' };
  }
  if (older === undefined) return undefined;
  logger.debug(`[did:webvh] The log of ${did} ${older}`);
  const kind = (await endsBeforeSeen(policy.versionsSeen, did, log, left - (performance.now() - startedAt))) ? 'older' : 'refused';
  return { kind, reason: `its log ${older}` };
}

/**
 * Whether all that is wrong with `log`, which `store` refused, is that it ends before the last
 * version kept of it: its host may have been put back from an older copy, and may serve the log
 * whole again. It is asked of the version kept, since a store words its refusal as it likes. A log
 * that ends before a deactivation is refused for good, since the DID does not come back, and so is
 * one of which the store does not say, within `left`, what it keeps.
 */
async function endsBeforeSeen(store: WebvhVersionStore, did: string, log: CheckedWebvhLog, left: number): Promise<boolean> {
  if (!(left > 0)) return false;
  try {
    const seen = await lastSeenWithin(store, did, left);
    return seen !== undefined && !seen.deactivated && log.versionIds.length < seen.number;
  } catch {
    return false;
  }
}

/**
 * The document of the entry in force the method found, walked, or why the DID is refused at this
 * signing time though its log verified: deactivated, without the witnesses the policy requires, or
 * for its document.
 */
function documentInForce(
  did: string,
  result: WebvhMethodResult,
  deactivatedAt: number | undefined,
  policy: WebvhLogOptions,
): { readonly document: DIDDocument; readonly bytes: number } | { readonly refusal: string } {
  const document = result.didDocument;
  const metadata = result.didDocumentMetadata as Record<string, unknown>;
  const inForce = versionNumberOf(metadata['versionId']);
  if (document === null || (metadata['deactivated'] === true && deactivatedAt !== undefined && !(inForce < deactivatedAt))) {
    return { refusal: policy.signedAt === undefined ? 'it is deactivated' : 'it was deactivated when the evidence was signed' };
  }
  if (policy.requireWitnesses === true && !namesWitnesses(metadata['witness'])) {
    return { refusal: 'its entry in force names no witnesses, and the verifier requires them' };
  }
  const measure = admitParsedDidDocument(document);
  if (!measure.ok) return { refusal: `its document is refused: ${measure.reason}` };
  if (measure.document.id !== did) return { refusal: 'its document names another DID as its id' };
  if (!hasWellFormedMethods(measure.document)) {
    return { refusal: 'its document has a verification method without an id, a type and a controller' };
  }
  return { document: measure.document, bytes: measure.bytes };
}

/**
 * Resolve `did`, a did:webvh DID, from its log, read through `read`, under `policy`: the document of
 * the log's last entry, or of the entry in force at `policy.signedAt`, once the whole log verifies
 * and reaches the last version of the log `policy.versionsSeen` keeps, which it then keeps. Never
 * throws: every failure is a {@link WebvhLogFailure}.
 */
export async function resolveWebvhLog(did: string, read: WebvhRead, policy: WebvhLogOptions): Promise<WebvhLogResolution> {
  let method: WebvhMethod;
  try {
    method = await didwebvh();
  } catch (error) {
    logger.debug(`[did:webvh] didwebvh-ts could not be loaded: ${loggedWords(error)}`);
    return refused('unavailable', 'did:webvh needs the didwebvh-ts package, which declares Node 22.12.0 or later, and it could not be loaded; its error is logged');
  }
  let files: WebvhFileUrls;
  try {
    files = webvhFileUrls(method.didWebvhToHttps(did));
  } catch (error) {
    logger.debug(`[did:webvh] ${did} names no location didwebvh-ts reads: ${loggedWords(error)}`);
    return refused('refused', 'it names no location its log can be read from');
  }

  const session = new WebvhSession(method, files, read, policy);
  let result: WebvhMethodResult;
  try {
    result = await method.resolveDID(did, {
      fetch: session.fetch,
      verifier: { verify: session.verify },
      ...(policy.signedAt !== undefined ? { versionTime: policy.signedAt } : {}),
    });
  } catch (error) {
    logger.debug(`[did:webvh] Resolving ${did} threw: ${loggedWords(error)}`);
    return { ok: false, failure: session.failure ?? { kind: 'refused', reason: logRefusal(''), ...session.atLog() } };
  } finally {
    session.release();
  }
  if (session.failure !== undefined) return { ok: false, failure: session.failure };

  const { logUrl, logText } = session;
  const words = result.didResolutionMetadata.error;
  const message = String(result.didResolutionMetadata.message ?? words ?? 'no log was read');
  const noneInForce = words !== undefined && noEntryInForce(message);
  if ((words !== undefined && !noneInForce) || logText === undefined || logUrl === undefined) {
    logger.debug(`[did:webvh] The log of ${did} is refused: ${message}`);
    return refused('refused', logRefusal(message), logUrl);
  }

  const versionIds = versionIdsOf(logText);
  const deactivatedAt = deactivationNumberOf(logText);
  // Kept before anything else is decided, so a deactivation or a refusal is a version seen.
  const notKept = await keepLastVersion(did, { versionIds, deactivated: deactivatedAt !== undefined }, policy, session.deadline - performance.now());
  if (notKept !== undefined) return refused(notKept.kind, notKept.reason, logUrl);

  const verifiedLog = policy.verifiedLog ?? session.verifiedLog(logUrl, logText, versionIds[versionIds.length - 1]!);
  /** The DID refused after its log verified, at this signing time: the log is still given back. */
  const refusedAfter = (reason: string): WebvhLogResolution => ({ ok: false, failure: { kind: 'refused', reason, url: logUrl }, verifiedLog });
  if (noneInForce) return refusedAfter(logRefusal(message));
  const inForce = documentInForce(did, result, deactivatedAt, policy);
  if ('refusal' in inForce) return refusedAfter(inForce.refusal);
  return { ok: true, document: inForce.document, bytes: inForce.bytes, versionIds, logUrl, verifiedLog };
}

/** A failure of `kind` for `reason`, at `url` when there is one. */
function refused(kind: WebvhLogFailure['kind'], reason: string, url?: string): WebvhLogResolution {
  return { ok: false, failure: { kind, reason, ...(url !== undefined ? { url } : {}) } };
}
