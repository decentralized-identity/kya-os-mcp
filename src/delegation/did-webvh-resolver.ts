/**
 * The did:webvh resolver (SPEC-ENTITY-CARD.md §5.5): a DID's log, `did.jsonl`, read through the
 * private-network rule and the bounded reader, as a did:web document is, and verified whole by
 * `./did-webvh-log`, before the document of the entry in force is returned: of the log's last entry
 * for a live request, or of the entry in force at the `signedAt` a call gives, for evidence.
 *
 * Each log is held to the last version of it the verifier has seen, kept in `versionsSeen`, by
 * default the store every verifier of the process shares: a log that ends before that version, or
 * holds another entry at it, is refused, so a server that serves an older copy of the log, before a
 * key was rotated out or the DID deactivated, or a rewritten one, gets the DID refused, never
 * resolved to that older entry (`./did-webvh-seen`).
 *
 * A resolved document is cached for `cacheTtl`, as a did:web document is, under the DID and the
 * signing time it was resolved at, with the version of the log it came from; a cached document is
 * served only while that version is still the last the store has seen of the DID's log, so the
 * cache never serves a document older than a version seen since.
 *
 * The verified log is cached for `cacheTtl` too, under the DID alone, and held to the store the
 * same way: a resolution at a signing time no document is cached for is answered from it, with no
 * read and no signature checked again, so evidence signed at many times costs one verification of
 * the log. Resolutions of one DID that run at once share one verification of its log, whatever
 * signing times they ask for: the first reads and checks it, and the others wait for it, within
 * their own deadlines, and are answered from what it verified.
 *
 * Like every DID-method resolver of the library, it never throws: a DID it cannot resolve is `null`,
 * with the cause in `lastFailure` and the words of the failure in the log at debug level.
 *
 * @see https://identity.foundation/didwebvh/v1.0/
 */

import type { FetchProvider } from '../providers/base.js';
import type { DIDDocument, DIDResolver, DidResolutionFailure } from './vc-verifier.types.js';
import { logger } from '../logging/index.js';
import { fetchBoundedText } from '../utils/bounded-read.js';
import { cacheTtlOption } from '../utils/cache-options.js';
import { DeadlineExceededError, dependencyTimeout, describeTimeout } from '../utils/deadline.js';
import { developmentMode } from '../utils/development-mode.js';
import { whyNotDid } from '../utils/did-syntax.js';
import { operatorNamedRequests } from '../utils/operator-named.js';
import { underPrivateNetworkRead } from '../utils/private-network-read.js';
import { admittingPrivateHosts, type PrivateNetworkTransport } from '../utils/private-network-rule.js';
import { loggedWords } from '../utils/thrown-words.js';
import { boundedDid, DidDocumentCache, MAX_DID_DOCUMENT_BYTES, type LoadedDidDocument } from './did-resource-limits.js';
import {
  DidResolutionFailures,
  invalidDid,
  invalidDocument,
  loggedFailure,
  readFailureOf,
  resolutionDeadlineFailure,
} from './did-resolution-failure.js';
import { isDidWebvh, parseDidWebvh } from './did-webvh-url.js';
import { noteDidRead } from './did-recent-reads.js';
import { RememberedRefusals, VerifiedLogs, WEBVH_REFUSAL_TTL_MS } from './did-webvh-caches.js';
import { resolveWebvhLog } from './did-webvh-log.js';
import {
  readDidWebvhPolicy,
  signedAtOption,
  type DidWebvhPolicy,
  type DidWebvhResolveOptions,
  type ReadDidWebvhPolicy,
} from './did-webvh-policy.js';
import type { VerifiedWebvhLog, WebvhLogFailure, WebvhRead } from './did-webvh-session.js';
import { lastSeenWithin, storeUnansweredReason } from './did-webvh-store-calls.js';
import { assertTrustedRootIssuers } from './root-admission.js';

export { isDidWebvh, parseDidWebvh, didWebvhLocationUrl, type ParsedDidWebvh } from './did-webvh-url.js';
export type { DidWebvhPolicy, DidWebvhResolveOptions } from './did-webvh-policy.js';
export {
  DEFAULT_MAX_DEACTIVATED_DIDS,
  DEFAULT_MAX_SEEN_DIDS,
  lastVersionOf,
  sharedWebvhVersionsSeen,
  webvhVersionRefusal,
  WebvhVersionsSeen,
  type CheckedWebvhLog,
  type SeenWebvhVersion,
  type WebvhAdmitOptions,
  type WebvhStoreCallOptions,
  type WebvhVersionsSeenOptions,
  type WebvhVersionStore,
} from './did-webvh-seen.js';

/** Why the resolver finds no document for a did:webvh DID whose SCID, host and path make no URL. */
const UNADDRESSABLE_DID_WEBVH = 'the DID is not a did:webvh DID whose SCID, host and path make a URL';

/**
 * Options of {@link DidWebvhResolver} and {@link createDidWebvhResolver}: the verifier's policy,
 * `requireWitnesses` and `versionsSeen`, and how it reads and caches.
 */
export interface DidWebvhResolverOptions extends DidWebvhPolicy {
  /**
   * How long a resolved document is cached, in milliseconds: a finite number, 0 or more. Default
   * 300,000, as for a did:web document. Any other value throws a `TypeError` naming the option.
   */
  cacheTtl?: number;
  /**
   * How long, in milliseconds, one resolution may take: the reads of the log and the witness file,
   * the signatures checked and the answers of the store of the versions seen, together. A number
   * greater than 0 and at most 2,147,483,647. Default 5,000. Any other value throws a `TypeError`
   * naming the option.
   *
   * The deadline is read from `performance.now()` between checks. On Cloudflare Workers that clock
   * advances only at I/O, not while code runs, so there the deadline bounds the reads and the waits,
   * for the store and for a slot to check a log in, and not the CPU the checks spend:
   * `maxSignatureChecks` and `maxLogEntries` bound that (SPEC.md §4.4.2).
   */
  dependencyTimeoutMs?: number;
  /**
   * Read logs on private and local hosts, as a provider with `allowPrivateNetworkHosts: true` does,
   * for development only, as `DidWebResolverOptions.development` says: while `NODE_ENV` is
   * `production` it throws when the resolver is built. Any value but a boolean throws a `TypeError`.
   */
  development?: boolean;
  /**
   * The DIDs the verifier pins as roots, as its `trustedRootIssuers` names them: their logs are read
   * wherever they are, a private or local host included, as `DidWebResolverOptions.trustedRootIssuers`
   * says, the store of the versions seen is told they are pinned, so a bounded store never forgets
   * them, and their logs are checked in slots kept back for pinned roots, so no number of other
   * DIDs has them wait for a slot or refused (SPEC.md §4.4.2). Anything but an array of DIDs throws
   * a `TypeError`.
   */
  trustedRootIssuers?: readonly string[];
}

/**
 * What one verification of a DID's log gives the resolutions that waited for it: the log, where it
 * verified, or the refusal of the log itself, which holds at every signing time. A failed read, a
 * missed deadline or a store that failed gives neither, and each waiting resolution tries itself.
 */
interface Verification {
  readonly log?: VerifiedWebvhLog;
  readonly refusal?: WebvhLogFailure;
}

/** The failure of a DID that could not be resolved for `reason`, which no verdict on its log gave. */
function unavailable(reason: string): DidResolutionFailure {
  return loggedFailure({ cause: 'unavailable', detail: `The DID could not be resolved: ${reason}` });
}

/** Whether `failure` is what a log read and checked whole came to, which another read of it at once would come to as well. */
const isFinding = (failure: WebvhLogFailure): boolean => failure.kind === 'refused' || failure.kind === 'older';

/** The key a document resolved for `did` at `signedAt`, or live, is cached under: a space never appears in a DID. */
function cacheKeyOf(did: string, signedAt: Date | undefined): string {
  return signedAt === undefined ? did : `${did} ${signedAt.toISOString()}`;
}

/** The did:webvh resolver. */
export class DidWebvhResolver implements DIDResolver {
  /** It serves did:webvh, which the delegation middleware reads to take its answer for a did:webvh DID as final. */
  readonly methods: readonly string[] = Object.freeze(['webvh']);
  /** What every read goes through: the provider, admitting private hosts under `development: true`. */
  private readonly fetchProvider: PrivateNetworkTransport;
  private readonly operatorDids: ReadonlySet<string>;
  private readonly cache: DidDocumentCache;
  private readonly cacheTtl: number;
  private readonly timeoutMs: number;
  /** The witness policy, and the store of the last version of each DID's log seen. */
  private readonly policy: ReadDidWebvhPolicy;
  private readonly failures = new DidResolutionFailures();
  /** The refusals of logs remembered, by cache key. */
  private readonly refusals = new RememberedRefusals();
  /** The verified logs kept, by DID. */
  private readonly logs = new VerifiedLogs();
  /** The verification of each DID's log under way, which other resolutions of the DID wait for. */
  private readonly verifying = new Map<string, Promise<Verification>>();

  constructor(fetchProvider: Pick<FetchProvider, 'fetch' | 'allowPrivateNetworkHosts'>, options?: DidWebvhResolverOptions) {
    const development = developmentMode(options?.development, 'DidWebvhResolverOptions.development');
    assertTrustedRootIssuers(options?.trustedRootIssuers, 'DidWebvhResolverOptions.');
    this.policy = readDidWebvhPolicy(options, 'DidWebvhResolverOptions.');
    this.fetchProvider = development ? admittingPrivateHosts(fetchProvider) : fetchProvider;
    this.operatorDids = new Set(options?.trustedRootIssuers ?? []);
    this.timeoutMs = dependencyTimeout(options?.dependencyTimeoutMs);
    this.cache = new DidDocumentCache(this.timeoutMs);
    this.cacheTtl = cacheTtlOption(options?.cacheTtl, 'cacheTtl') ?? 300_000;
  }

  /**
   * The document of `did`'s log, once the whole log verifies, of its last entry, or of the entry in
   * force at `options.signedAt`; `null` for a DID of another method, and for one whose log could not
   * be read, fails a check, or is older than a version already seen. A `signedAt` that is not a
   * `Date` holding an instant throws a `TypeError`.
   */
  async resolve(did: string, options?: DidWebvhResolveOptions): Promise<DIDDocument | null> {
    const signedAt = signedAtOption(options?.signedAt);
    // One deadline over the whole call: the store's answer for a cached document, and any load.
    const startedAt = performance.now();
    if (!boundedDid(did) || !isDidWebvh(did)) return null;
    const malformed = whyNotDid(did, ['webvh']);
    if (malformed !== undefined) return this.failed(did, invalidDid(`The DID ${malformed}`));
    if (parseDidWebvh(did) === null) return this.failed(did, invalidDid(UNADDRESSABLE_DID_WEBVH));
    const key = cacheKeyOf(did, signedAt);
    const refusal = this.refusals.get(key);
    if (refusal !== undefined) return this.failed(did, refusal);
    const cached = this.cache.loaded(key);
    if (cached !== undefined) {
      const current = await this.isLastSeen(did, cached.version, startedAt);
      if (current === 'unanswered') return this.failed(did, this.storeUnanswered());
      if (current) {
        this.failures.clear(did);
        return cached.document;
      }
      this.cache.delete(key);
      // The log the document came from is no longer the last version either.
      if (this.logs.versionOf(did) === cached.version) this.logs.delete(did);
    }
    return this.cache.resolve(key, this.cacheTtl, () => this.load(did, signedAt, key, startedAt));
  }

  /**
   * The document of the last entry of `did`'s log, read and verified now, in place of the one
   * cached, or, when the process has read the log in the last 30 seconds, the one cached, as
   * `DIDResolver.resolveAnew` says. The version it reads is a version seen, so every resolver that
   * shares the store drops an older document it caches. A log that cannot be read or is refused
   * leaves the document cached, as long as its version is still the last seen.
   */
  async resolveAnew(did: string): Promise<DIDDocument | null> {
    const startedAt = performance.now();
    if (!boundedDid(did) || !isDidWebvh(did) || parseDidWebvh(did) === null) return null;
    return this.cache.resolveAnew(did, this.cacheTtl, () => this.load(did, undefined, did, startedAt, true));
  }

  /**
   * Why the last resolution of `did` found no document, as `DIDResolver.lastFailure` says; a DID of
   * another method records nothing, and one resolved since has none.
   */
  lastFailure(did: string): DidResolutionFailure | undefined {
    return this.failures.get(did);
  }

  /** Clear the resolved documents, the verified logs and the refusals remembered. The last version seen of each log is kept. */
  clearCache(): void {
    this.cache.clear();
    this.logs.clear();
    this.refusals.clear();
  }

  /**
   * Clear one DID's resolved document, and its refusal, live or at the signing time given, and its
   * verified log. Its last version seen is kept.
   */
  clearCacheEntry(did: string, options?: DidWebvhResolveOptions): void {
    const key = cacheKeyOf(did, signedAtOption(options?.signedAt));
    this.cache.delete(key);
    this.logs.delete(did);
    this.refusals.delete(key);
  }

  /**
   * Whether `version`, of a cached document of `did`, is the last version of its log the store keeps,
   * as the store answers within the deadline of the call that began at `startedAt`: `false` when the
   * store fails, so the log is read again, and `'unanswered'` when it gives no answer by the deadline,
   * which leaves no time to read it.
   */
  private async isLastSeen(did: string, version: string | undefined, startedAt: number): Promise<boolean | 'unanswered'> {
    if (version === undefined) return false;
    try {
      const left = startedAt + this.timeoutMs - performance.now();
      const seen = await lastSeenWithin(this.policy.versionsSeen, did, left);
      return seen?.versionId === version;
    } catch (error) {
      if (error instanceof DeadlineExceededError) {
        logger.debug(`[DidWebvhResolver] The store of the versions seen did not answer for ${did} within the resolution's deadline`);
        return 'unanswered';
      }
      logger.debug(`[DidWebvhResolver] The store of the versions seen failed for ${did}: ${loggedWords(error)}`);
      return false;
    }
  }

  /**
   * `did`'s verified log, as this resolver keeps it, while its version is still the last the store
   * keeps, as the store answers within the deadline of the call that began at `startedAt`:
   * `undefined` when it keeps none, or none current, and the failure to answer when the store gives
   * no answer by the deadline.
   */
  private async keptLog(did: string, startedAt: number): Promise<VerifiedWebvhLog | DidResolutionFailure | undefined> {
    const kept = this.logs.get(did);
    if (kept === undefined) return undefined;
    const current = await this.isLastSeen(did, kept.version, startedAt);
    if (current === 'unanswered') return this.storeUnanswered();
    if (current) return kept;
    this.logs.delete(did);
    return undefined;
  }

  /** What the verification `underWay` gives, or `'late'` once the deadline of the call that began at `startedAt` passes first. */
  private async waitFor(underWay: Promise<Verification>, startedAt: number): Promise<Verification | 'late'> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<'late'>((resolve) => {
      timer = setTimeout(() => resolve('late'), Math.max(0, startedAt + this.timeoutMs - performance.now()));
    });
    try {
      return await Promise.race([underWay, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Read and verify `did`'s log, hold it to the last version seen, and return its document at
   * `signedAt`, or `null`, within the deadline of the call that began at `startedAt`, remembering a
   * refusal of the log under `key` for a while. A log this resolver keeps, or one a resolution of the
   * DID under way verifies, is not read or checked again; otherwise this resolution verifies it, and
   * the others of the DID that start meanwhile wait for it. `anew` passes over the log it keeps.
   */
  private async load(did: string, signedAt: Date | undefined, key: string, startedAt: number, anew = false): Promise<LoadedDidDocument | null> {
    const kept = anew ? undefined : await this.keptLog(did, startedAt);
    if (kept !== undefined && !('verifiedChecks' in kept)) return this.failed(did, kept);
    let known = kept;
    while (known === undefined) {
      const underWay = this.verifying.get(did);
      if (underWay === undefined) break;
      const verified = await this.waitFor(underWay, startedAt);
      if (verified === 'late') return this.failed(did, this.notVerifiedInTime());
      if (verified.refusal !== undefined) return this.refused(did, key, this.failureOf(did, verified.refusal));
      known = verified.log;
    }
    // No await since the last look at the verifications under way: this one is registered before another can look.
    let settle: ((verification: Verification) => void) | undefined;
    let verification: Promise<Verification> | undefined;
    if (known === undefined) {
      verification = new Promise((resolve) => (settle = resolve));
      this.verifying.set(did, verification);
      noteDidRead(did);
    }
    let resolution: Awaited<ReturnType<typeof resolveWebvhLog>> | undefined;
    try {
      resolution = await resolveWebvhLog(did, this.reader(did), {
        ...this.policy,
        timeoutMs: this.timeoutMs,
        startedAt,
        ...(this.operatorDids.has(did) ? { pinned: true } : {}),
        ...(signedAt === undefined ? {} : { signedAt }),
        ...(known === undefined ? {} : { verifiedLog: known }),
      });
      if (known === undefined && resolution.verifiedLog !== undefined) this.logs.set(did, resolution.verifiedLog, this.cacheTtl);
    } finally {
      if (verification !== undefined && this.verifying.get(did) === verification) this.verifying.delete(did);
      const failure = resolution !== undefined && !resolution.ok ? resolution.failure : undefined;
      settle?.(
        resolution?.verifiedLog !== undefined
          ? { log: resolution.verifiedLog }
          : failure !== undefined && isFinding(failure)
            ? { refusal: failure }
            : {},
      );
    }
    if (!resolution.ok) {
      // Only what the log itself says is remembered, a verdict or that it ends before a version seen: a failed read, a missed deadline or a failed store
      // may pass at once, and remembering one would let whoever causes it deny the DID.
      const failure = this.failureOf(did, resolution.failure);
      // A read anew that finds none says nothing of the document cached, which is served on, so nothing is remembered against it.
      if (anew && this.cache.get(key) !== undefined) return null;
      return isFinding(resolution.failure) ? this.refused(did, key, failure) : this.failed(did, failure);
    }
    this.failures.clear(did);
    return { document: resolution.document, bytes: resolution.bytes, version: resolution.versionIds[resolution.versionIds.length - 1] };
  }

  /**
   * How `did`'s log and witness file are read: through the private-network rule, bounded, within
   * what the resolution has left of its deadline. A pinned DID's own two files, the only URLs
   * `resolveWebvhLog` hands a read, are read on any host, and a redirect from either is held to the
   * rule.
   */
  private reader(did: string): WebvhRead {
    return (url, timeoutMs) => {
      const policy = { label: 'DID resolution', maxBytes: MAX_DID_DOCUMENT_BYTES, timeoutMs };
      const pinned = this.operatorDids.has(did) ? operatorNamedRequests(url, (hop) => hop === url) : undefined;
      const held = underPrivateNetworkRead(this.fetchProvider, {
        maxBytes: MAX_DID_DOCUMENT_BYTES,
        ...(pinned ? { operatorNamed: pinned } : {}),
      });
      return fetchBoundedText(held, url, {}, policy);
    };
  }

  /** The {@link DidResolutionFailure} `failure` stands for, its words logged at debug level. */
  private failureOf(did: string, failure: WebvhLogFailure): DidResolutionFailure {
    if (failure.kind === 'read' && failure.url !== undefined) {
      logger.debug(`[DidWebvhResolver] Reading ${failure.url} for ${did} failed: ${loggedWords(failure.error)}`);
      return readFailureOf(failure.error, failure.url, this.timeoutMs);
    }
    logger.debug(`[DidWebvhResolver] ${did} is refused: ${failure.reason}`);
    if (failure.kind === 'deadline') return this.notVerifiedInTime();
    if (failure.kind === 'unavailable' || failure.kind === 'older') return unavailable(failure.reason);
    return failure.url !== undefined
      ? invalidDocument(failure.url, `is refused: ${failure.reason}`)
      : loggedFailure({ cause: 'invalid_document', detail: `The DID is refused: ${failure.reason}` });
  }

  /** The failure of a resolution whose log was not read and verified within its deadline. */
  private notVerifiedInTime(): DidResolutionFailure {
    return resolutionDeadlineFailure(`The DID's log was not read and verified within ${describeTimeout(this.timeoutMs)}`);
  }

  /** The failure of a resolution whose store of the versions seen gave no answer within its deadline. */
  private storeUnanswered(): DidResolutionFailure {
    return unavailable(storeUnansweredReason(this.timeoutMs));
  }

  /**
   * Record `failure` as the last for `did`, remember it under `key` for {@link WEBVH_REFUSAL_TTL_MS}
   * or `cacheTtl`, whichever is shorter, and find no document.
   */
  private refused(did: string, key: string, failure: DidResolutionFailure): null {
    this.refusals.remember(key, failure, Math.min(this.cacheTtl, WEBVH_REFUSAL_TTL_MS));
    return this.failed(did, failure);
  }

  /** Record `failure` as the last for `did`, and find no document. */
  private failed(did: string, failure: DidResolutionFailure): null {
    this.failures.record(did, failure);
    return null;
  }
}

/**
 * A did:webvh resolver reading through `fetchProvider`, under the private-network rule unless it
 * has `allowPrivateNetworkHosts: true` or `options.development` is true.
 */
export function createDidWebvhResolver(
  fetchProvider: Pick<FetchProvider, 'fetch' | 'allowPrivateNetworkHosts'>,
  options?: DidWebvhResolverOptions,
): DidWebvhResolver {
  return new DidWebvhResolver(fetchProvider, options);
}
