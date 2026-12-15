/**
 * Base Runtime FetchProvider
 *
 * Network-capable `FetchProvider` for any runtime that exposes a global
 * `fetch` (Node 18+, Deno, Bun, Cloudflare Workers, browsers). It resolves
 * DIDs (did:key locally, did:web over HTTPS, and any method a resolver in
 * `didResolvers` serves), fetches StatusList2021 credentials, and exposes the
 * raw `fetch` escape hatch the delegation resolvers build on. It has no
 * did:webvh resolver of its own, and this module imports none, so a bundle
 * that builds it carries no did:webvh code: `RuntimeFetchProvider`
 * (`./runtime-fetch.ts`) is this class with the package's did:webvh resolver.
 *
 * Security (SSRF): `resolveDID` (did:web) and `fetchStatusList` issue outbound
 * HTTPS GETs to hosts named by counterparty-controlled data: the DID or
 * status-list URL embedded in a proof or credential. Both read through the
 * package's private-network rule (`utils/private-network-rule.ts`), as every
 * did:web and status-list read does whatever provider it goes through: a
 * private, loopback, link-local or otherwise non-public IP-literal host (e.g.
 * did:web:169.254.169.254, the cloud-metadata endpoint), a local name (a single
 * label, or a special-use domain the rule lists as `LOCAL_DOMAINS`, such as
 * `localhost`, or a name under one), and a scheme other than http and https are
 * refused, a status list is read over https unless the operator binds its
 * exact http URL, and redirects are followed
 * by hand up to the limit of `utils/redirect-follower.ts`, each target held to
 * the same rule. Where the runtime resolves names, as Node does, this provider
 * also resolves each host before it connects, every redirect's included,
 * refuses a host with any address that is not public (so
 * did:web:169.254.169.254.nip.io is refused too), and connects only to the
 * addresses it checked, trying each in turn, pinned so a second lookup cannot
 * rebind it, by SafeFetch's
 * own means: the `lookup` and `transport` options are SafeFetch's seams. A
 * runtime that resolves no name, such as a Worker or a browser, keeps the rule
 * on the URL alone, and its egress must refuse private addresses. So does a
 * subclass whose `fetch` is its own: that `fetch` makes its own connections.
 * The hosts the operator names are its own: the did:web documents of the DIDs
 * in `trustedRootIssuers` and the status lists `statusListIssuers` binds are
 * read wherever they are. Pass `{ allowPrivateNetworkHosts: true }` for trusted
 * internal use, or `{ development: true }` in local development alone. Every
 * read keeps the limits of SPEC §4.4.2.
 * The raw `fetch()` escape hatch is intentionally unguarded: it is the caller's
 * responsibility.
 *
 * @example
 * ```typescript
 * import { BaseRuntimeFetchProvider, createDidWebvhResolver } from '@kya-os/mcp';
 *
 * // did:key and did:web: a did:webvh DID resolves to nothing, and nothing of did:webvh is bundled.
 * const fetchProvider = new BaseRuntimeFetchProvider();
 * // did:webvh too, through the resolver passed in, which the bundle then carries.
 * const withDidWebvh = new BaseRuntimeFetchProvider({ didResolvers: { webvh: createDidWebvhResolver } });
 * ```
 */

import { FetchProvider } from "./base.js";
import {
  boundedDid,
  resolutionDeadline,
  resolveWithinLimits,
  type ResolutionDeadline,
} from "../delegation/did-resource-limits.js";
import { fetchStatusListJson } from "../delegation/status-list-fetch.js";
import { createDidKeyResolver } from "../delegation/did-key-resolver.js";
import {
  createDidWebResolver,
  isDidWeb,
} from "../delegation/did-web-resolver.js";
import { isDidWebvh } from "../delegation/did-webvh-url.js";
import {
  buildDidResolverRegistry,
  type DIDResolverRegistry,
} from "../delegation/did-resolver-registry.js";
import { assertTrustedRootIssuers } from "../delegation/root-admission.js";
import { dependencyTimeout } from "../utils/deadline.js";
import { developmentMode } from "../utils/development-mode.js";
import { getDidMethod } from "../utils/did-helpers.js";
import { ADDRESS_PINNING, type AddressPinning } from "../utils/fetch-port.js";
import { addressPinning } from "../utils/pinned-connection.js";
import { providerName, warnHeldToUrlAlone } from "../utils/url-only-reads.js";
import { operatorNamedRequests } from "../utils/operator-named.js";
import type { DnsLookup, SafeFetchTransport } from "../utils/safe-fetch-types.js";
import { assertStatusListIssuers, statusListIssuersBind, type StatusListIssuers } from "../utils/statuslist-keeper.js";
import { sayBindingsNoRedirectReaches } from "../utils/statuslist-binding-reach.js";
import type { DIDDocument } from "../delegation/vc-verifier.js";
import type {
  StatusList2021Credential,
  DelegationRecord,
} from "../types/protocol.js";

/**
 * Where a runtime fetch provider's class keeps its name, which its refusals,
 * its warnings and the name of its options say: a static member, so a
 * subclass of `RuntimeFetchProvider` says `RuntimeFetchProvider`. Not exported
 * from the package.
 */
export const CLASS_NAME = Symbol("kya-os.runtimeFetchProviderClass");

/**
 * Where a subclass keeps its own resolution of a did:webvh DID that no
 * resolver in `didResolvers` serves, as `RuntimeFetchProvider` keeps the
 * package's did:webvh resolver. Not exported from the package.
 */
export const BUILT_IN_DID_WEBVH = Symbol("kya-os.builtInDidWebvh");

/** What a subclass's own did:webvh resolver is held to: the provider's deadline and the roots its operator names. */
export interface BuiltInDidWebvhSettings {
  readonly dependencyTimeoutMs: number;
  readonly trustedRootIssuers: readonly string[] | undefined;
}

export interface BaseRuntimeFetchProviderOptions {
  /**
   * Allow outbound requests to private / loopback / link-local IP-literal hosts
   * and local names, such as `localhost`. Default `false` (such hosts are refused to blunt
   * SSRF). Enable only for trusted internal deployments. Only `true` opts in, as the rule reads
   * it: any other value, `1` or `'true'` included, leaves such hosts refused.
   */
  allowPrivateNetworkHosts?: boolean;
  /**
   * Read DID documents and status lists on private and local hosts, such as a
   * `*.localhost` name in a local demo, as `allowPrivateNetworkHosts: true`
   * does, and a status list over http from such a host, which that opt-out
   * does not. Nothing else changes: checked redirects, byte caps and
   * deadlines all hold. For development only: while `NODE_ENV` is
   * `production` it throws when the provider is built, and it warns once per
   * process. A production deployment that reads intranet hosts sets
   * `allowPrivateNetworkHosts: true` instead. Any value but a boolean throws a
   * `TypeError`. A runtime with no `process`, such as Workers, has no
   * `NODE_ENV` to read unless its bundler defines `process.env.NODE_ENV`, so
   * there it does not throw: keep it out of production configuration.
   */
  development?: boolean;
  /**
   * Optional DID method resolver registry. Entries dispatch by DID method before
   * built-in did:key and did:web fallback. A factory receives this fetch provider
   * so network-backed resolvers can share the same fetch implementation.
   */
  didResolvers?: DIDResolverRegistry;
  /**
   * How long, in milliseconds, one `resolveDID`, across a configured resolver and the built-in one, or one `fetchStatusList` may take: a number greater than 0 and at most
   * 2,147,483,647. Default 5,000. Any other value throws a `TypeError` naming the option.
   */
  dependencyTimeoutMs?: number;
  /**
   * The DNS seam of the reads this provider makes of hosts a counterparty
   * names, SafeFetch's `lookup`: it answers every address a host name
   * resolves to, and the provider refuses the host when any is not public.
   * Default: `node:dns`, where the runtime resolves names; where it does not,
   * as in a Worker or a browser, those reads go through the runtime's `fetch`
   * and are held to the URL alone. Inject one to resolve through a resolver
   * of your own, such as DNS over HTTPS, or in tests.
   */
  lookup?: DnsLookup;
  /**
   * The connection seam of those reads, SafeFetch's `transport`: it makes one
   * request connected to the address the provider checked. Default: SafeFetch's
   * default, `nodeHttpsTransport`, which pins the connection to that address,
   * where `node:https` loads. A serverless runtime where the pinned path is
   * present but broken passes `fetchTransport`, which connects by name after
   * the check, as SafeFetch's options say. So does an application whose global
   * `fetch` goes through a proxying dispatcher of its own, other than undici's
   * `ProxyAgent` and `EnvHttpProxyAgent`, which the provider reads itself.
   */
  transport?: SafeFetchTransport;
  /**
   * The DIDs the verifier pins as roots, as its `trustedRootIssuers` names
   * them. The operator names these, so `resolveDID` reads their did:web
   * documents wherever they are, a private or local host included, through
   * this provider's `fetch`; every other DID is held to the rule. Pass the list
   * the verifier is given. Anything but an array of DIDs throws a `TypeError`.
   */
  trustedRootIssuers?: readonly string[];
  /**
   * The verifier's `statusListIssuers`, in the shape it takes. The operator
   * names the URLs and `https:` origins it binds, so `fetchStatusList` reads a
   * list at one wherever it is, a private or local host included, through this
   * provider's `fetch`, and an exact `http:` URL it binds over http; every
   * other list, and every redirect to http, is held to the rule and to https. Only where a list
   * may be read is decided here: which issuer must sign it is the status-list
   * reader's to decide. A value the verifier would refuse throws a `TypeError`.
   */
  statusListIssuers?: StatusListIssuers;
}

export class BaseRuntimeFetchProvider extends FetchProvider {
  /** The class's name, as its refusals and warnings say it and the name of its options. */
  static readonly [CLASS_NAME]: string = "BaseRuntimeFetchProvider";

  private readonly didKeyResolver = createDidKeyResolver();
  private didWebResolver: ReturnType<typeof createDidWebResolver> | undefined;
  private readonly didResolvers: Record<string, { resolve(did: string): Promise<DIDDocument | null> }>;
  /**
   * The private-network rule's opt-out, read by every did:web and status-list
   * read through this provider, including the delegation gate's: `true` when
   * `allowPrivateNetworkHosts` or `development` is.
   */
  readonly allowPrivateNetworkHosts: boolean;
  /** Whether `development` is on, of all the opt-outs the one that also reads a status list over http from a private or local host. */
  private readonly development: boolean;
  private readonly timeoutMs: number;
  private readonly pinning: (url: string) => Promise<AddressPinning | undefined>;
  private readonly trustedRootIssuers: readonly string[] | undefined;
  private readonly statusListIssuers: StatusListIssuers | undefined;

  /** A subclass's own did:webvh resolution, for a did:webvh DID no resolver in `didResolvers` serves: none in this class. */
  [BUILT_IN_DID_WEBVH]?(did: string, settings: BuiltInDidWebvhSettings): Promise<DIDDocument | null>;

  constructor(options?: BaseRuntimeFetchProviderOptions) {
    super();
    const name = (new.target as typeof BaseRuntimeFetchProvider)[CLASS_NAME];
    this.timeoutMs = dependencyTimeout(options?.dependencyTimeoutMs);
    this.development = developmentMode(options?.development, `${name}Options.development`);
    this.allowPrivateNetworkHosts = this.development || options?.allowPrivateNetworkHosts === true;
    assertTrustedRootIssuers(options?.trustedRootIssuers, `${name}Options.`);
    assertStatusListIssuers(options?.statusListIssuers);
    sayBindingsNoRedirectReaches(options?.statusListIssuers);
    if (this[BUILT_IN_DID_WEBVH] === undefined && (options as { didWebvh?: unknown } | undefined)?.didWebvh !== undefined) {
      throw new TypeError(
        `[kya-os] ${name}Options has no didWebvh: ${name} has no did:webvh resolver of its own to hold to it. ` +
          "Pass the policy to the resolver didResolvers names for did:webvh, or use RuntimeFetchProvider.",
      );
    }
    this.trustedRootIssuers = options?.trustedRootIssuers;
    this.statusListIssuers = options?.statusListIssuers;
    this.pinning = addressPinning({ lookup: options?.lookup, transport: options?.transport });
    this.didResolvers = buildDidResolverRegistry(options?.didResolvers, this, { dependencyTimeoutMs: this.timeoutMs });
  }

  /**
   * How the private-network rule connects this provider's reads to the
   * addresses it checks, while its `fetch` is the runtime's own: a subclass
   * whose `fetch` is its own makes its own connections, offers none, and
   * says once that its reads are held to the URL alone.
   */
  readonly [ADDRESS_PINNING] = (url: string): Promise<AddressPinning | undefined> => {
    if (this.fetch === BaseRuntimeFetchProvider.prototype.fetch) return this.pinning(url);
    const name = (this.constructor as typeof BaseRuntimeFetchProvider)[CLASS_NAME];
    warnHeldToUrlAlone(`${providerName(this, `A subclass of ${name}`)} has a fetch of its own, which makes its own connections`);
    return Promise.resolve(undefined);
  };

  /**
   * Resolve a DID to its DID Document. did:key is decoded locally (no network);
   * did:web is fetched from its HTTPS `/.well-known/did.json`; did:webvh only
   * by a resolver `didResolvers` names for it, or by a subclass's own, as
   * `RuntimeFetchProvider` reads its log. A configured
   * resolver for the DID's method is asked first, and the built-in one only
   * when it finds no document: a document of its that the limits refuse ends
   * the resolution, and so does any answer of a configured did:webvh
   * resolver, whose refusal a subclass's own, under another policy, would
   * undo. Both share one deadline, `dependencyTimeoutMs`, and a miss ends the
   * resolution too. Returns null for unsupported methods, a did:webvh DID no
   * resolver serves, a blocked
   * (private-network) did:web host, a refused document, a missed deadline or
   * any resolution failure (never throws).
   */
  async resolveDID(did: string): Promise<DIDDocument | null> {
    if (!boundedDid(did)) return null;
    const deadline = resolutionDeadline(this.timeoutMs);
    try {
      return await this.resolveWithin(did, deadline);
    } catch {
      return null;
    } finally {
      deadline.clear();
    }
  }

  private async resolveWithin(did: string, deadline: ResolutionDeadline): Promise<DIDDocument | null> {
    const method = getDidMethod(did);
    // Only a method the registry holds as its own: `constructor` or `__proto__` names no resolver.
    const configuredResolver = method !== null && Object.hasOwn(this.didResolvers, method) ? this.didResolvers[method] : undefined;
    if (configuredResolver) {
      const resolution = await resolveWithinLimits(configuredResolver, did, undefined, deadline);
      if (resolution.status === "found") return resolution.document;
      if (resolution.status === "refused") return null;
      // A did:webvh resolver the operator configures decides the DID: asking a subclass's own,
      // under another policy and another store of the versions seen, would undo its refusal.
      if (isDidWebvh(did)) return null;
    }

    if (did.startsWith("did:key:")) {
      return this.didKeyResolver.resolve(did);
    }
    if (isDidWeb(did)) {
      // The did:web resolver only calls this.fetch(), under the private-network
      // rule, never resolveDID, so it does not recurse. Cache it to reuse its doc
      // cache. A read the deadline abandons ends at its own deadline.
      if (!this.didWebResolver) {
        this.didWebResolver = createDidWebResolver(this, {
          dependencyTimeoutMs: this.timeoutMs,
          ...(this.trustedRootIssuers === undefined ? {} : { trustedRootIssuers: this.trustedRootIssuers }),
        });
      }
      return deadline.within(this.didWebResolver.resolve(did));
    }
    if (isDidWebvh(did)) {
      const builtIn = this[BUILT_IN_DID_WEBVH];
      if (builtIn === undefined) return null;
      return deadline.within(builtIn.call(this, did, { dependencyTimeoutMs: this.timeoutMs, trustedRootIssuers: this.trustedRootIssuers }));
    }
    return null;
  }

  /**
   * Fetch and validate a StatusList2021 credential by URL. Returns null on a
   * blocked (private-network) host, an http URL other than an exact one
   * `statusListIssuers` binds, or one on a private or local host under
   * `development`, a non-ok response,
   * malformed payload, or transport error (never throws). A request for a URL
   * `statusListIssuers` binds is read on any host, decided request by
   * request, so a redirect to a URL it does not bind is held to the rule
   * as any other. Bit decoding is the
   * verifier's job: this only retrieves the credential.
   */
  async fetchStatusList(url: string): Promise<StatusList2021Credential | null> {
    try {
      const issuers = this.statusListIssuers;
      const bound = issuers === undefined ? undefined : operatorNamedRequests(url, (hop) => statusListIssuersBind(hop, issuers));
      const json = await fetchStatusListJson(this, url, {
        timeoutMs: this.timeoutMs,
        development: this.development,
        ...(bound ? { operatorNamed: bound } : {}),
      });
      return isStatusList2021Credential(json) ? json : null;
    } catch {
      return null;
    }
  }

  /**
   * No remote delegation-chain wire format is defined: chains are assembled from
   * a populated delegation graph, not fetched by id. Returns [] so consumers
   * treat the chain as locally supplied.
   */
  async fetchDelegationChain(_id: string): Promise<DelegationRecord[]> {
    return [];
  }

  /** Raw HTTP escape hatch: delegates to the runtime's global `fetch`. */
  async fetch(url: string, options?: unknown): Promise<Response> {
    if (typeof globalThis.fetch !== "function") {
      throw new Error("Global fetch is not available in this runtime");
    }
    return globalThis.fetch(url, options as RequestInit);
  }
}

/** Structural guard: a JSON payload is a StatusList2021 credential. */
function isStatusList2021Credential(
  value: unknown,
): value is StatusList2021Credential {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const cred = value as Record<string, unknown>;
  if (
    !Array.isArray(cred["type"]) ||
    !cred["type"].includes("StatusList2021Credential")
  ) {
    return false;
  }
  const subject = cred["credentialSubject"];
  if (typeof subject !== "object" || subject === null) {
    return false;
  }
  const s = subject as Record<string, unknown>;
  return s["type"] === "StatusList2021" && typeof s["encodedList"] === "string";
}
