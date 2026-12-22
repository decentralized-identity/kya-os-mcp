/**
 * DID:web Resolver
 *
 * Resolves did:web DIDs by fetching /.well-known/did.json from the domain.
 * Supports both root domain DIDs and path-based DIDs.
 *
 * Examples:
 *   did:web:example.com → https://example.com/.well-known/did.json
 *   did:web:example.com:agents:bot1 → https://example.com/agents/bot1/did.json
 *
 * @see https://w3c-ccg.github.io/did-method-web/
 */

import type { FetchProvider } from '../providers/base.js';
import type { DIDResolver, DIDDocument, DidResolutionFailure } from './vc-verifier.js';
import { logger } from '../logging/index.js';
import { hasWellFormedMethods } from './verification-method-shape.js';

import { noteDidRead } from './did-recent-reads.js';
import { admitParsedDidDocument, boundedDid, DidDocumentCache, type LoadedDidDocument } from './did-resource-limits.js';
import { dependencyTimeout } from '../utils/deadline.js';
import { cacheTtlOption } from '../utils/cache-options.js';
import { developmentMode } from '../utils/development-mode.js';
import { admittingPrivateHosts, type PrivateNetworkTransport } from '../utils/private-network-rule.js';
import { operatorNamedRequests } from '../utils/operator-named.js';
import { fetchDidJson } from './read-did-json.js';
import { didWebToUrl, isDidWeb } from './did-web-url.js';
import { DidResolutionFailures, invalidDid, invalidDocument, readFailureOf } from './did-resolution-failure.js';
import { assertTrustedRootIssuers } from './root-admission.js';

export { didWebToUrl, isDidWeb, parseDidWeb } from './did-web-url.js';

/** Why the did:web resolver finds no document for a did:web DID whose host and path make no URL. */
const UNADDRESSABLE_DID_WEB = 'the DID is not a did:web DID whose host and path make a URL';

/** Options of {@link DidWebResolver} and {@link createDidWebResolver}. */
export interface DidWebResolverOptions {
  /**
   * How long a resolved document is cached, in milliseconds: a finite number, 0 or more. Default
   * 300,000. Any other value throws a `TypeError` naming the option.
   */
  cacheTtl?: number;
  /**
   * How long, in milliseconds, one read of a did:web document, headers and body, may take: a number greater than 0 and at most
   * 2,147,483,647. Default 5,000. Any other value throws a `TypeError` naming the option.
   */
  dependencyTimeoutMs?: number;
  /**
   * Read documents on private and local hosts, such as a `*.localhost` name in a local demo, as a
   * provider with `allowPrivateNetworkHosts: true` does, whatever the provider. Nothing else
   * changes: the scheme rule, checked redirects, byte caps and deadlines all hold. For development
   * only: while `NODE_ENV` is `production` it throws when the resolver is built, and it warns once
   * per process. A production deployment that reads intranet hosts gives its fetch provider
   * `allowPrivateNetworkHosts: true` instead. Any value but a boolean throws a `TypeError`. A runtime
   * with no `process`, such as Workers, has no `NODE_ENV` to read unless its bundler defines
   * `process.env.NODE_ENV`, so there it does not throw: keep it out of production configuration.
   */
  development?: boolean;
  /**
   * The DIDs the verifier pins as roots, as its `trustedRootIssuers` names them. The operator names
   * these, so their documents are read wherever they are, a private or local host included, as a
   * provider with `allowPrivateNetworkHosts: true` reads them, through the provider's own `fetch`;
   * every other DID is held to the private-network rule. The scheme rule, checked redirects, byte
   * caps and deadlines still hold. Pass the list the verifier is given; the delegation middleware
   * passes its `delegation.trustedRootIssuers` itself. Anything but an array of DIDs throws a
   * `TypeError`.
   */
  trustedRootIssuers?: readonly string[];
}

/**
 * DID:web resolver implementation
 */
export class DidWebResolver implements DIDResolver {
  /** What every document is read through: the provider, admitting private hosts under `development: true`. */
  private fetchProvider: PrivateNetworkTransport;
  private readonly operatorDids: ReadonlySet<string>;
  private cache: DidDocumentCache;
  private cacheTtl: number;
  private readonly timeoutMs: number;
  private readonly failures = new DidResolutionFailures();

  constructor(fetchProvider: Pick<FetchProvider, 'fetch' | 'allowPrivateNetworkHosts'>, options?: DidWebResolverOptions) {
    const development = developmentMode(options?.development, 'DidWebResolverOptions.development');
    assertTrustedRootIssuers(options?.trustedRootIssuers, 'DidWebResolverOptions.');
    this.fetchProvider = development ? admittingPrivateHosts(fetchProvider) : fetchProvider;
    this.operatorDids = new Set(options?.trustedRootIssuers ?? []);
    this.timeoutMs = dependencyTimeout(options?.dependencyTimeoutMs);
    this.cache = new DidDocumentCache(this.timeoutMs);
    this.cacheTtl = cacheTtlOption(options?.cacheTtl, 'cacheTtl') ?? 300_000; // 5 minutes default
  }

  /**
   * Resolve a did:web DID to its DID Document
   *
   * @param did - The did:web DID to resolve
   * @returns The DID Document or null if resolution fails
   */
  async resolve(did: string): Promise<DIDDocument | null> {
    // Check if it's a did:web
    if (!boundedDid(did) || !isDidWeb(did)) {
      return null;
    }

    // Convert to URL. A DID that names none can never be resolved, so it is a verdict, never a retry.
    const url = didWebToUrl(did);
    if (!url) {
      logger.warn(`[DidWebResolver] Invalid did:web format: ${did}`);
      return this.failed(did, invalidDid(UNADDRESSABLE_DID_WEB));
    }

    // A cached document is frozen and was walked when it was fetched; concurrent
    // resolutions of one DID share one fetch.
    return this.cache.resolve(did, this.cacheTtl, () => this.fetchDocument(did, url));
  }

  /**
   * `did`'s document fetched now, in place of the one cached, or, when the process has read it in
   * the last 30 seconds, the one cached, as `DIDResolver.resolveAnew` says. A fetch that finds none
   * leaves the one cached.
   */
  async resolveAnew(did: string): Promise<DIDDocument | null> {
    const url = boundedDid(did) && isDidWeb(did) ? didWebToUrl(did) : null;
    return url ? this.cache.resolveAnew(did, this.cacheTtl, () => this.fetchDocument(did, url)) : null;
  }

  /**
   * Why the last read of `did`'s document found none: its host refused, its deadline passed, its
   * host unavailable, its document over the byte cap, or its document invalid; or the DID names no
   * URL, which is `invalid_document` too. A DID of another method records nothing, so a resolver
   * that composes this one with others reports the failure of the one that serves the DID. `undefined` once a read of it has found one, and for
   * a DID this resolver never read.
   */
  lastFailure(did: string): DidResolutionFailure | undefined {
    return this.failures.get(did);
  }

  /** Fetch, measure, freeze and check the document `did` names at `url`, or `null`. */
  private async fetchDocument(did: string, url: string): Promise<LoadedDidDocument | null> {
    noteDidRead(did);
    try {
      // A pinned DID's own document URL is read on any host; a redirect from it is held to the rule as any other.
      const pinned = this.operatorDids.has(did) ? operatorNamedRequests(url, (hop) => hop === url) : undefined;
      const json: unknown = await fetchDidJson(this.fetchProvider, url, { timeoutMs: this.timeoutMs, ...(pinned ? { operatorNamed: pinned } : {}) });
      const measure = admitParsedDidDocument(json);
      if (!measure.ok) {
        logger.warn(`[DidWebResolver] DID Document from ${url} refused: ${measure.reason}`);
        return this.failed(did, invalidDocument(url, `is refused: ${measure.reason}`));
      }

      const { document } = measure;
      if (!hasWellFormedMethods(document)) {
        logger.warn(`[DidWebResolver] Invalid DID Document structure from ${url}`);
        return this.failed(did, invalidDocument(url, 'has a verification method without an id, a type and a controller'));
      }

      // Verify the id matches the DID
      if (document.id !== did) {
        logger.warn(`[DidWebResolver] DID Document id mismatch: expected ${did}, got ${document.id}`);
        return this.failed(did, invalidDocument(url, 'names another DID as its id'));
      }

      this.failures.clear(did);
      return { document, bytes: measure.bytes };
    } catch (error) {
      logger.warn(
        `[DidWebResolver] Error resolving ${did}: ${error instanceof Error ? error.message : 'Unknown error'}`
      );
      return this.failed(did, readFailureOf(error, url, this.timeoutMs));
    }
  }

  /** Record `failure` as the last for `did`, and find no document. */
  private failed(did: string, failure: DidResolutionFailure): null {
    this.failures.record(did, failure);
    return null;
  }

  /**
   * Clear the resolution cache
   */
  clearCache(): void {
    this.cache.clear();
  }

  /**
   * Clear a specific entry from the cache
   */
  clearCacheEntry(did: string): void {
    this.cache.delete(did);
  }
}

/**
 * Create a did:web resolver with the given fetch provider
 *
 * @param fetchProvider - Provider for making HTTP requests, read through the private-network rule
 *   unless it has `allowPrivateNetworkHosts: true` or `options.development` is true
 * @param options - Optional configuration
 * @returns DIDResolver implementation for did:web
 */
export function createDidWebResolver(
  fetchProvider: Pick<FetchProvider, 'fetch' | 'allowPrivateNetworkHosts'>,
  options?: DidWebResolverOptions
): DIDResolver {
  return new DidWebResolver(fetchProvider, options);
}

export { buildDidWebDocument, type BuildDidWebDocumentOptions } from './did-web-document.js';
