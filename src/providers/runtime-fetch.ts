/**
 * Runtime FetchProvider
 *
 * `BaseRuntimeFetchProvider` (`./runtime-fetch-base.ts`) with the package's
 * did:webvh resolver. It resolves DIDs (did:key locally, did:web and did:webvh
 * over HTTPS), fetches StatusList2021 credentials, and exposes the raw `fetch`
 * escape hatch the delegation resolvers build on, under the private-network
 * rule the base class describes. A did:webvh DID is resolved from its log,
 * `did.jsonl`, verified whole by `didwebvh-ts`, so that resolver and
 * `didwebvh-ts` come into every bundle that builds this class. A bundle that
 * reads no did:webvh DID, or reads one only through a resolver it passes in,
 * can build `BaseRuntimeFetchProvider` instead.
 *
 * @example
 * ```typescript
 * import { ProofVerifier, RuntimeFetchProvider, SystemClockProvider, NodeCryptoProvider, MemoryNonceCacheProvider } from '@kya-os/mcp';
 *
 * const verifier = new ProofVerifier({
 *   cryptoProvider: new NodeCryptoProvider(),
 *   clockProvider: new SystemClockProvider(),
 *   nonceCacheProvider: new MemoryNonceCacheProvider(),
 *   fetchProvider: new RuntimeFetchProvider(), // resolves the signer's did:key / did:web
 * });
 * ```
 */

import { FetchProvider } from "./base.js";
import {
  BaseRuntimeFetchProvider,
  BUILT_IN_DID_WEBVH,
  CLASS_NAME,
  type BaseRuntimeFetchProviderOptions,
  type BuiltInDidWebvhSettings,
} from "./runtime-fetch-base.js";
import { createDidWebvhResolver } from "../delegation/did-webvh-resolver.js";
import { readDidWebvhPolicy, type DidWebvhPolicy, type ReadDidWebvhPolicy } from "../delegation/did-webvh-policy.js";
import type { DIDDocument } from "../delegation/vc-verifier.js";
import type {
  StatusList2021Credential,
  DelegationRecord,
} from "../types/protocol.js";

export interface RuntimeFetchProviderOptions extends BaseRuntimeFetchProviderOptions {
  /**
   * How `resolveDID` holds a did:webvh DID beyond its log's own checks
   * (SPEC-ENTITY-CARD.md §5.5): `requireWitnesses`, and `versionsSeen`, where
   * the last version of each log seen is kept, by default the store every
   * verifier of the process shares. A member it cannot read throws a
   * `TypeError` naming it.
   */
  didWebvh?: DidWebvhPolicy;
}

export class RuntimeFetchProvider extends BaseRuntimeFetchProvider {
  static override readonly [CLASS_NAME]: string = "RuntimeFetchProvider";

  private didWebvhResolver: ReturnType<typeof createDidWebvhResolver> | undefined;
  private readonly didWebvh: ReadDidWebvhPolicy;

  constructor(options?: RuntimeFetchProviderOptions) {
    // Read before the base class builds the resolvers didResolvers names, which are given this provider.
    const didWebvh = readDidWebvhPolicy(options?.didWebvh, "RuntimeFetchProviderOptions.didWebvh.");
    super(options);
    this.didWebvh = didWebvh;
  }

  /**
   * A did:webvh DID from its log, `did.jsonl`, verified whole before the
   * document of its last entry is returned (SPEC-ENTITY-CARD.md §5.5), held to
   * `didWebvh`. As for did:web, it reads only through this.fetch(), under the
   * private-network rule.
   */
  override [BUILT_IN_DID_WEBVH](did: string, settings: BuiltInDidWebvhSettings): Promise<DIDDocument | null> {
    this.didWebvhResolver ??= createDidWebvhResolver(this, {
      dependencyTimeoutMs: settings.dependencyTimeoutMs,
      ...this.didWebvh,
      ...(settings.trustedRootIssuers === undefined ? {} : { trustedRootIssuers: settings.trustedRootIssuers }),
    });
    return this.didWebvhResolver.resolve(did);
  }
}

/**
 * No-op {@link FetchProvider} for runtimes without a global `fetch`, and the
 * offline fallback when a verifier is constructed without one. Every network
 * lookup resolves empty so verification fails closed on anything that would
 * need the network, and the raw `fetch` escape hatch throws rather than
 * pretending to succeed. A single named definition (vs. an inline literal) so
 * it is covered once and reused everywhere the offline fallback is needed.
 */
export class NoopFetchProvider extends FetchProvider {
  async resolveDID(_did: string): Promise<DIDDocument | null> {
    return null;
  }
  async fetchStatusList(_url: string): Promise<StatusList2021Credential | null> {
    return null;
  }
  async fetchDelegationChain(_id: string): Promise<DelegationRecord[]> {
    return [];
  }
  async fetch(_url: string, _options?: unknown): Promise<Response> {
    throw new Error("fetch unavailable");
  }
}
