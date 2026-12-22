/**
 * KYA-OS Middleware: what the check of a delegation reads through. The DID resolver the gate verifies
 * with (`./with-kya-os.did-resolver.ts`), over the host's resolvers and the library's own, and the
 * status list resolver: the host's, or, for a host that leaves the lists to the check, one that reads
 * them through the same fetch provider and checks their proofs with the same DID resolver.
 */

import { createDidKeyResolver } from "../delegation/did-key-resolver.js";
import { buildDidResolverRegistry } from "../delegation/did-resolver-registry.js";
import { createDidWebResolver } from "../delegation/did-web-resolver.js";
import { readDidWebvhPolicy } from "../delegation/did-webvh-policy.js";
import { createDidWebvhResolver } from "../delegation/did-webvh-resolver.js";
import { createStatusListReaders } from "../delegation/status-list-reader.js";
import type { DIDResolver, StatusListResolver } from "../delegation/vc-verifier.types.js";
import type { StatusListIssuers } from "../utils/statuslist-keeper.js";
import { RuntimeFetchProvider } from "../providers/runtime-fetch.js";
import type { KyaOsDelegationConfig } from "./with-kya-os.config-types.js";
import { createGateDidResolver } from "./with-kya-os.did-resolver.js";

/** How the readers wait and what they keep. */
export interface ReaderSettings {
  readonly development: boolean;
  readonly dependencyTimeoutMs: number;
  /** How long the built-in did:web and did:webvh resolvers keep a document; their own default when left out. */
  readonly didCacheTtlMs?: number;
  /** Set to read status lists where the host gives no resolver for them, each kept for `cacheTtlMs`. */
  readonly statusLists?: { readonly cacheTtlMs: number };
}

/** The DID resolver and the status list resolver a delegation is checked with under `delegationConfig`. */
export function delegationReaders(
  delegationConfig: KyaOsDelegationConfig | undefined,
  { development, dependencyTimeoutMs, didCacheTtlMs, statusLists }: ReaderSettings,
): {
  readonly didResolver: DIDResolver;
  readonly statusListResolver: StatusListResolver | undefined;
  readonly builtInStatusList: boolean;
  readonly forIssuers: (issuers: StatusListIssuers) => StatusListResolver;
  readonly explicitSigners: boolean;
} {
  // The operator names the roots it pins and the wallets whose notes it takes, so their did:web
  // documents and did:webvh logs are read wherever they are. A root a wallet's note admits is not
  // named, so it is not pinned.
  const { trustedRootIssuers, trustedRootWallets } = delegationConfig ?? {};
  const pinnedRoots = trustedRootIssuers === undefined && trustedRootWallets === undefined
    ? {}
    : { trustedRootIssuers: [...(trustedRootIssuers ?? []), ...(trustedRootWallets ?? [])] };
  // Read once, so the gate's own resolver and the default provider's share one store.
  const didWebvh = readDidWebvhPolicy(delegationConfig?.didWebvh, "delegation.didWebvh.");
  const caching = didCacheTtlMs === undefined ? {} : { cacheTtl: didCacheTtlMs };
  const didKeyResolver = createDidKeyResolver();
  // In development every resolver built here admits private and local hosts, whatever provider it reads through.
  const developing = development ? { development } : {};
  const fetchProvider =
    delegationConfig?.fetchProvider ??
    (typeof globalThis.fetch === "function"
      ? new RuntimeFetchProvider({ dependencyTimeoutMs, ...developing, ...pinnedRoots, didWebvh })
      : undefined);
  const didWebResolver = fetchProvider
    ? createDidWebResolver(fetchProvider, { dependencyTimeoutMs, ...caching, ...developing, ...pinnedRoots })
    : undefined;
  const didWebvhResolver = fetchProvider
    ? createDidWebvhResolver(fetchProvider, { dependencyTimeoutMs, ...caching, ...developing, ...pinnedRoots, ...didWebvh })
    : undefined;
  const configuredDidResolvers = buildDidResolverRegistry(
    delegationConfig?.didResolvers,
    fetchProvider,
    { dependencyTimeoutMs, ...developing },
  );
  const didResolver = createGateDidResolver({
    custom: delegationConfig?.didResolver,
    configured: configuredDidResolvers,
    didKey: didKeyResolver,
    didWeb: didWebResolver,
    didWebvh: didWebvhResolver,
    dependencyTimeoutMs,
  });
  const customStatus = delegationConfig?.statusListResolver;
  const issuers = delegationConfig?.statusListIssuers;
  const builtIn = customStatus === undefined && (statusLists || issuers !== undefined) && fetchProvider
    ? createStatusListReaders({ fetchProvider, didResolver, dependencyTimeoutMs, cacheTtlMs: statusLists?.cacheTtlMs ?? 0, development, versionsSeen: didWebvh.versionsSeen })
    : undefined;
  function forIssuers(assignments: StatusListIssuers): StatusListResolver {
    if (!builtIn) throw new TypeError("statusListIssuers requires fetch and cannot be combined with statusListResolver");
    return builtIn(assignments);
  }
  const statusListResolver = issuers === undefined ? customStatus ?? builtIn?.() : forIssuers(issuers);
  return { didResolver, statusListResolver, builtInStatusList: !!builtIn, forIssuers, explicitSigners: issuers !== undefined };
}
