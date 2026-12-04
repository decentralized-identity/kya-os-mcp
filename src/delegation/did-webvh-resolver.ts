/**
 * The did:webvh resolver (SPEC-ENTITY-CARD.md §5.5): a DID's log, `did.jsonl`, read through the
 * private-network rule and the bounded reader, as a did:web document is, and verified whole by
 * `./did-webvh-log`, before the document of the entry in force is returned.
 *
 * A resolved document is cached for `cacheTtl`, as a did:web document is. The resolver also keeps,
 * for each DID it has resolved, the last version of the log it has seen, and refuses a log that ends
 * before that version, or that holds another entry at it: a server that serves an older copy of the
 * log, before a key was rotated out, or a rewritten one, gets the DID refused, never resolved to that
 * older entry (`./did-webvh-seen`).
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
import { dependencyTimeout } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { developmentMode } from '../utils/development-mode.js';
import { whyNotDid } from '../utils/did-syntax.js';
import { operatorNamedRequests } from '../utils/operator-named.js';
import { underPrivateNetworkRead } from '../utils/private-network-read.js';
import { admittingPrivateHosts, type PrivateNetworkTransport } from '../utils/private-network-rule.js';
import { loggedWords } from '../utils/thrown-words.js';
import { boundedDid, DidDocumentCache, MAX_DID_DOCUMENT_BYTES, type LoadedDidDocument } from './did-resource-limits.js';
import { DidResolutionFailures, invalidDid, invalidDocument, loggedFailure, readFailureOf } from './did-resolution-failure.js';
import { isDidWebvh, parseDidWebvh } from './did-webvh-url.js';
import { resolveWebvhLog, type DidWebvhPolicy, type WebvhLogFailure, type WebvhRead } from './did-webvh-log.js';
import { WebvhVersionsSeen } from './did-webvh-seen.js';
import { assertTrustedRootIssuers } from './root-admission.js';

export { isDidWebvh, parseDidWebvh, didWebvhLocationUrl, type ParsedDidWebvh } from './did-webvh-url.js';
export type { DidWebvhPolicy } from './did-webvh-log.js';
export { MAX_SEEN_LOGS, WebvhVersionsSeen } from './did-webvh-seen.js';

/** Why the resolver finds no document for a did:webvh DID whose SCID, host and path make no URL. */
const UNADDRESSABLE_DID_WEBVH = 'the DID is not a did:webvh DID whose SCID, host and path make a URL';

/** Options of {@link DidWebvhResolver} and {@link createDidWebvhResolver}. */
export interface DidWebvhResolverOptions extends DidWebvhPolicy {
  /**
   * How long a resolved document is cached, in milliseconds: a finite number, 0 or more. Default
   * 300,000, as for a did:web document. Any other value throws a `TypeError` naming the option.
   */
  cacheTtl?: number;
  /**
   * How long, in milliseconds, one read, of the log or of the witness file, headers and body, may
   * take: a number greater than 0 and at most 2,147,483,647. Default 5,000. Any other value throws a
   * `TypeError` naming the option.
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
   * says. Anything but an array of DIDs throws a `TypeError`.
   */
  trustedRootIssuers?: readonly string[];
}

/** `value` as the option `signedAt`: a `Date` that holds an instant, or `undefined`; a `TypeError` otherwise. */
function signedAtOption(value: unknown): Date | undefined {
  if (value === undefined) return undefined;
  if (value instanceof Date && Number.isFinite(value.getTime())) return new Date(value.getTime());
  throw new TypeError(`[kya-os] DidWebvhResolverOptions.signedAt must be a Date that holds an instant (got ${describeValue(value)})`);
}

/** `value` as the option `requireWitnesses`: a boolean, or `undefined`; a `TypeError` otherwise. */
function requireWitnessesOption(value: unknown): boolean | undefined {
  if (value === undefined || typeof value === 'boolean') return value;
  throw new TypeError(`[kya-os] DidWebvhResolverOptions.requireWitnesses must be a boolean (got ${describeValue(value)})`);
}

/** The did:webvh resolver. */
export class DidWebvhResolver implements DIDResolver {
  /** What every read goes through: the provider, admitting private hosts under `development: true`. */
  private readonly fetchProvider: PrivateNetworkTransport;
  private readonly operatorDids: ReadonlySet<string>;
  private readonly cache: DidDocumentCache;
  private readonly cacheTtl: number;
  private readonly timeoutMs: number;
  private readonly policy: DidWebvhPolicy;
  private readonly failures = new DidResolutionFailures();
  /** The last version of each DID's log seen. */
  private readonly seen = new WebvhVersionsSeen();

  constructor(fetchProvider: Pick<FetchProvider, 'fetch' | 'allowPrivateNetworkHosts'>, options?: DidWebvhResolverOptions) {
    const development = developmentMode(options?.development, 'DidWebvhResolverOptions.development');
    assertTrustedRootIssuers(options?.trustedRootIssuers, 'DidWebvhResolverOptions.');
    const signedAt = signedAtOption(options?.signedAt);
    const requireWitnesses = requireWitnessesOption(options?.requireWitnesses);
    this.fetchProvider = development ? admittingPrivateHosts(fetchProvider) : fetchProvider;
    this.operatorDids = new Set(options?.trustedRootIssuers ?? []);
    this.timeoutMs = dependencyTimeout(options?.dependencyTimeoutMs);
    this.cache = new DidDocumentCache(this.timeoutMs);
    this.cacheTtl = cacheTtlOption(options?.cacheTtl, 'cacheTtl') ?? 300_000;
    this.policy = {
      ...(signedAt !== undefined ? { signedAt } : {}),
      ...(requireWitnesses !== undefined ? { requireWitnesses } : {}),
    };
  }

  /**
   * The document of `did`'s log, once the whole log verifies, of its last entry, or of the entry in
   * force at the `signedAt` this resolver was given; `null` for a DID of another method, and for one
   * whose log could not be read, fails a check, or is older than a version already seen.
   */
  async resolve(did: string): Promise<DIDDocument | null> {
    if (!boundedDid(did) || !isDidWebvh(did)) return null;
    const malformed = whyNotDid(did, ['webvh']);
    if (malformed !== undefined) return this.failed(did, invalidDid(`The DID ${malformed}`));
    if (parseDidWebvh(did) === null) return this.failed(did, invalidDid(UNADDRESSABLE_DID_WEBVH));
    return this.cache.resolve(did, this.cacheTtl, () => this.load(did));
  }

  /**
   * Why the last resolution of `did` found no document, as `DIDResolver.lastFailure` says; a DID of
   * another method records nothing, and one resolved since has none.
   */
  lastFailure(did: string): DidResolutionFailure | undefined {
    return this.failures.get(did);
  }

  /** Clear the resolved documents. The last version seen of each log is kept. */
  clearCache(): void {
    this.cache.clear();
  }

  /** Clear one DID's resolved document. Its last version seen is kept. */
  clearCacheEntry(did: string): void {
    this.cache.delete(did);
  }

  /** Read and verify `did`'s log, hold it to the last version seen, and return its document, or `null`. */
  private async load(did: string): Promise<LoadedDidDocument | null> {
    const resolution = await resolveWebvhLog(did, this.reader(did), this.policy);
    if (!resolution.ok) return this.failed(did, this.failureOf(did, resolution.failure));

    const older = this.seen.admit(did, resolution.versionIds);
    if (older !== undefined) {
      logger.debug(`[DidWebvhResolver] The log of ${did} ${older}`);
      return this.failed(did, invalidDocument(resolution.logUrl, older));
    }
    this.failures.clear(did);
    return { document: resolution.document, bytes: resolution.bytes };
  }

  /** How `did`'s log and witness file are read: through the private-network rule, bounded, a pinned DID's own files on any host. */
  private reader(did: string): WebvhRead {
    const policy = { label: 'DID resolution', maxBytes: MAX_DID_DOCUMENT_BYTES, timeoutMs: this.timeoutMs };
    return (url) => {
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
    if (failure.kind === 'unavailable') {
      return loggedFailure({ cause: 'unavailable', detail: `The DID ${failure.reason}; the error is logged` });
    }
    return failure.url !== undefined
      ? invalidDocument(failure.url, `is refused: ${failure.reason}`)
      : loggedFailure({ cause: 'invalid_document', detail: `The DID is refused: ${failure.reason}` });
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
): DIDResolver {
  return new DidWebvhResolver(fetchProvider, options);
}
