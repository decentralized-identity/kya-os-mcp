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
import {
  readDidWebvhPolicy,
  resolveWebvhLog,
  signedAtOption,
  type DidWebvhPolicy,
  type DidWebvhResolveOptions,
  type ReadDidWebvhPolicy,
  type WebvhLogFailure,
  type WebvhRead,
} from './did-webvh-log.js';
import { lastSeenWithin } from './did-webvh-store-calls.js';
import { assertTrustedRootIssuers } from './root-admission.js';

export { isDidWebvh, parseDidWebvh, didWebvhLocationUrl, type ParsedDidWebvh } from './did-webvh-url.js';
export type { DidWebvhPolicy, DidWebvhResolveOptions } from './did-webvh-log.js';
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
   * says, and the store of the versions seen is told they are pinned, so a bounded store never
   * forgets them. Anything but an array of DIDs throws a `TypeError`.
   */
  trustedRootIssuers?: readonly string[];
}

/**
 * The longest a refusal of a log is remembered (SPEC.md §4.4.2), when `cacheTtl` is longer: so the
 * same hostile log is not read and verified again at once, and a log put right is taken soon after.
 * Only a verdict on the log is remembered, never a failed read, a missed deadline or a store that
 * failed or did not answer, which may pass on the next call.
 */
export const WEBVH_REFUSAL_TTL_MS = 30_000;

/** The most refusals a resolver remembers; the least recent is forgotten first. */
const MAX_REMEMBERED_REFUSALS = 1_024;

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
  /** The refusals remembered, by cache key, each with when it is forgotten. */
  private readonly refusals = new Map<string, { readonly failure: DidResolutionFailure; readonly expires: number }>();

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
    if (refusal !== undefined) {
      if (Date.now() < refusal.expires) return this.failed(did, refusal.failure);
      this.refusals.delete(key);
    }
    const cached = this.cache.loaded(key);
    if (cached !== undefined) {
      const current = await this.isLastSeen(did, cached.version, startedAt);
      if (current === 'unanswered') {
        return this.failed(did, loggedFailure({
          cause: 'unavailable',
          detail: `The store of the versions of did:webvh logs this verifier has seen did not answer within the ${describeTimeout(this.timeoutMs)} of the resolution`,
        }));
      }
      if (current) {
        this.failures.clear(did);
        return cached.document;
      }
      this.cache.delete(key);
    }
    return this.cache.resolve(key, this.cacheTtl, () => this.load(did, signedAt, key, startedAt));
  }

  /**
   * Why the last resolution of `did` found no document, as `DIDResolver.lastFailure` says; a DID of
   * another method records nothing, and one resolved since has none.
   */
  lastFailure(did: string): DidResolutionFailure | undefined {
    return this.failures.get(did);
  }

  /** Clear the resolved documents and the refusals remembered. The last version seen of each log is kept. */
  clearCache(): void {
    this.cache.clear();
    this.refusals.clear();
  }

  /**
   * Clear one DID's resolved document, and its refusal, live or at the signing time given. Its last
   * version seen is kept.
   */
  clearCacheEntry(did: string, options?: DidWebvhResolveOptions): void {
    const key = cacheKeyOf(did, signedAtOption(options?.signedAt));
    this.cache.delete(key);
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
   * Read and verify `did`'s log, hold it to the last version seen, and return its document at
   * `signedAt`, or `null`, within the deadline of the call that began at `startedAt`, remembering a
   * refusal of the log under `key` for a while.
   */
  private async load(did: string, signedAt: Date | undefined, key: string, startedAt: number): Promise<LoadedDidDocument | null> {
    const resolution = await resolveWebvhLog(did, this.reader(did), {
      ...this.policy,
      timeoutMs: this.timeoutMs,
      startedAt,
      ...(this.operatorDids.has(did) ? { pinned: true } : {}),
      ...(signedAt === undefined ? {} : { signedAt }),
    });
    if (!resolution.ok) {
      // Only a verdict on the log is remembered: a failed read, a missed deadline or a failed store
      // may pass at once, and remembering one would let whoever causes it deny the DID.
      const failure = this.failureOf(did, resolution.failure);
      return resolution.failure.kind === 'refused' ? this.refused(did, key, failure) : this.failed(did, failure);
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
    if (failure.kind === 'deadline') return resolutionDeadlineFailure(`The DID's log was not read and verified within ${describeTimeout(this.timeoutMs)}`);
    if (failure.kind === 'unavailable') {
      return loggedFailure({ cause: 'unavailable', detail: `The DID could not be resolved: ${failure.reason}` });
    }
    return failure.url !== undefined
      ? invalidDocument(failure.url, `is refused: ${failure.reason}`)
      : loggedFailure({ cause: 'invalid_document', detail: `The DID is refused: ${failure.reason}` });
  }

  /**
   * Record `failure` as the last for `did`, remember it under `key` for {@link WEBVH_REFUSAL_TTL_MS}
   * or `cacheTtl`, whichever is shorter, and find no document.
   */
  private refused(did: string, key: string, failure: DidResolutionFailure): null {
    const ttl = Math.min(this.cacheTtl, WEBVH_REFUSAL_TTL_MS);
    if (ttl > 0) {
      this.refusals.delete(key);
      this.refusals.set(key, { failure, expires: Date.now() + ttl });
      if (this.refusals.size > MAX_REMEMBERED_REFUSALS) this.refusals.delete(this.refusals.keys().next().value!);
    }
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
