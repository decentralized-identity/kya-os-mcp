/**
 * KYA-OS Middleware: the DID resolver the delegation gate verifies with. It asks the host's own
 * resolver first, then the resolver `delegation.didResolvers` configures for the DID's method, then
 * the built-in did:key, did:web and did:webvh resolvers, the network ones only while the verifier's deadline
 * holds, and goes on to the next whenever one finds no document. For each DID it reports the
 * failure of the first resolver it asked that reported one, so a refusal of the DID as unresolvable
 * shows the failure of a resolver the host chose before one of the gate's own, as
 * `DIDResolver.lastFailure` documents. A reported failure is a diagnosis: it never stops the
 * resolvers after it from being asked. A DID of a method none of them serves, with no resolver of
 * the host's to ask, is `invalid_document`: asking again cannot change that.
 *
 * A did:webvh DID is decided by one resolver, chosen by what the host declares, never by what a
 * resolver answers (SPEC-ENTITY-CARD.md §5.5): the host's own resolver when its `methods` names
 * `webvh`, or the resolver `delegation.didResolvers` configures for `webvh`, the two together being
 * refused as the gate is built; otherwise the gate's own did:webvh resolver, under
 * `delegation.didWebvh`. The resolver chosen decides the DID whatever it answers, and no other is
 * asked for it: a did:webvh resolver holds a log to a policy, the witnesses it requires, and to a
 * store of the versions it has seen, so asking another after one that found no document would take
 * the DID under another policy and another store, and undo the refusal. The host's own resolver
 * that does not declare `webvh` is never asked for a did:webvh DID; where no `delegation.didResolvers`
 * entry holds a did:webvh policy of the host's either, the gate says so once, in a warning that
 * names the two ways to keep one.
 *
 * A resolver of the host's that throws ends the resolution, and is answered as the verifier answers
 * the host's own resolver that throws: a `RefusalError` is passed on, for the refusal to take its
 * code and words, and any other error is logged for the operator and never shown, the DID refused as
 * unavailable. The host's own resolver's throw reaches the verifier as it is; the gate catches one of
 * a resolver `delegation.didResolvers` configures, to name its method in the log.
 */

import { DidResolutionFailures, loggedFailure, reportedFailure, unservedMethod } from "../delegation/did-resolution-failure.js";
import type { DIDDocument, DIDResolver, DidResolutionFailure } from "../delegation/vc-verifier.js";
import { logger } from "../logging/index.js";
import { describeValue } from "../utils/describe-value.js";
import { BoundedCache } from "../utils/ttl-cache.js";
import { getDidMethod } from "../utils/did-helpers.js";
import { RefusalError } from "../utils/refusal.js";
import { loggedWords } from "../utils/thrown-words.js";

/** The most DIDs the gate remembers the resolver of; the one resolved longest ago is forgotten first. */
const MAX_REMEMBERED_GIVERS = 1_024;

/** The resolvers the gate's resolver asks, in the order it asks them, and the verifier's deadline. */
export interface GateDidResolvers {
  /** The host's own resolver, `delegation.didResolver`, asked first. */
  readonly custom?: DIDResolver;
  /** The resolvers `delegation.didResolvers` configures, by DID method. */
  readonly configured: Readonly<Record<string, DIDResolver>>;
  /** The built-in did:key resolver. */
  readonly didKey: DIDResolver;
  /** The built-in did:web resolver, when the middleware has a fetch provider to build it on. */
  readonly didWeb?: DIDResolver;
  /** The built-in did:webvh resolver, when the middleware has a fetch provider to build it on. */
  readonly didWebvh?: DIDResolver;
  /** How long the verifier waits on one resolution; no network resolver is asked once it has passed. */
  readonly dependencyTimeoutMs: number;
}

/**
 * Throws a `TypeError` when both the host's own resolver, `custom`, declares did:webvh in its
 * `methods` and `configured`, the resolvers `delegation.didResolvers` builds, has one for `webvh`:
 * the gate decides a did:webvh DID with one resolver, and two that claim it leave the choice unsaid.
 */
function assertOneDidWebvhResolver(custom: DIDResolver | undefined, configured: Readonly<Record<string, DIDResolver>>): void {
  const entry: DIDResolver | undefined = Object.hasOwn(configured, "webvh") ? configured["webvh"] : undefined;
  if (custom !== undefined && declares(custom, "webvh") && entry !== undefined) {
    throw new TypeError(
      "[kya-os] delegation.didResolver declares did:webvh in its methods, and delegation.didResolvers.webvh is configured too: " +
        "the gate decides a did:webvh DID with one resolver, so configure one of them",
    );
  }
}

/**
 * The gate's DID resolver over `resolvers`, with `lastFailure` reporting why it last found no
 * document for a DID. Throws as {@link assertOneDidWebvhResolver} does.
 */
export function createGateDidResolver(resolvers: GateDidResolvers): DIDResolver {
  const { custom, configured, didKey, didWeb, didWebvh, dependencyTimeoutMs } = resolvers;
  assertOneDidWebvhResolver(custom, configured);
  const failures = new DidResolutionFailures();
  // The resolver that gave each DID's last document, which alone is asked for it anew: another's would come under another policy.
  const givers = new BoundedCache<DIDResolver>({ maxEntries: MAX_REMEMBERED_GIVERS });
  // Whether the host has been told its own resolver is passed over for did:webvh, which it is once.
  let toldOfSkip = false;

  /**
   * The resolver `delegation.didResolvers` configures for `method`, when the registry holds one as
   * its own: a name only an object's prototype holds, such as `constructor`, names none.
   */
  const configuredFor = (method: string | null): DIDResolver | undefined =>
    method !== null && Object.hasOwn(configured, method) ? configured[method] : undefined;

  /** Whether a resolver other than the host's own serves `did`'s method, `method`, deadline or not. */
  const serves = (did: string, method: string | null): boolean =>
    configuredFor(method) !== undefined ||
    did.startsWith("did:key:") ||
    (didWeb !== undefined && did.startsWith("did:web:")) ||
    (didWebvh !== undefined && did.startsWith("did:webvh:"));

  return {
    async resolve(did: string) {
      // The verifier stops waiting at its deadline, so no further resolver is asked once it has passed.
      const deadline = Date.now() + dependencyTimeoutMs;
      // The failure of the first resolver asked that reported one, which a later one's never replaces.
      let failure: DidResolutionFailure | undefined;

      /** The document `resolver` finds for `did`, or `null`, noting the failure it reports for none. */
      const ask = async (resolver: DIDResolver): Promise<DIDDocument | null> => {
        const document = await resolver.resolve(did);
        if (document) {
          givers.set(did, resolver, Number.POSITIVE_INFINITY);
          return document;
        }
        failure ??= reportedFailure(resolver, did);
        return null;
      };

      /** `document`, after recording for `did` the failure noted when it is `null`, or clearing it. */
      const settle = (document: DIDDocument | null): DIDDocument | null => {
        if (document === null && failure !== undefined) failures.record(did, failure);
        else failures.clear(did);
        return document;
      };

      const webvh = did.startsWith("did:webvh:");
      // The host's own resolver is asked for a did:webvh DID only when it declares the method, and
      // then decides it, as the module says.
      const askCustom = custom !== undefined && (!webvh || declares(custom, "webvh"));
      if (webvh && custom !== undefined && !askCustom && configuredFor("webvh") === undefined && !toldOfSkip) {
        toldOfSkip = true;
        logger.warn(
          "[kya-os] delegation.didResolver does not declare did:webvh in its methods, so the gate does not ask it for a did:webvh DID " +
            "and decides one with its own did:webvh resolver, under delegation.didWebvh. To keep a did:webvh policy of the host's, " +
            "give that resolver methods: ['webvh'], or configure it as delegation.didResolvers.webvh.",
        );
      }

      if (askCustom) {
        const resolved = await ask(custom);
        if (resolved || webvh) return settle(resolved);
      }

      const method = getDidMethod(did);
      const configuredResolver = Date.now() < deadline ? configuredFor(method) : undefined;
      if (configuredResolver) {
        try {
          const resolved = await ask(configuredResolver);
          // The did:webvh resolver the host configures decides the DID, as the module says.
          if (resolved || webvh) return settle(resolved);
        } catch (error) {
          if (error instanceof RefusalError) throw error;
          failure ??= configuredResolverThrew(method, did, error);
          return settle(null);
        }
      }

      if (did.startsWith("did:key:")) {
        return settle(await ask(didKey));
      }

      if (didWeb && did.startsWith("did:web:") && Date.now() < deadline) {
        return settle(await ask(didWeb));
      }

      if (didWebvh && webvh && Date.now() < deadline) {
        return settle(await ask(didWebvh));
      }

      if (!askCustom && !serves(did, method)) {
        failure = unservedMethod("the delegation gate", did);
      }
      return settle(null);
    },
    resolveAnew: async (did: string) => (await givers.get(did)?.resolveAnew?.(did)) ?? null,
    lastFailure: (did: string) => failures.get(did),
  };
}

/** Whether `resolver` declares that it serves `method`, in its `methods`. */
function declares(resolver: DIDResolver, method: string): boolean {
  const methods: unknown = resolver.methods;
  return Array.isArray(methods) && methods.includes(method);
}

/**
 * The failure the resolver `delegation.didResolvers` configures for `method` stands for when it threw
 * `error`, not a `RefusalError`, resolving `did`, once the operator's log is told its words:
 * `unavailable`, as a library resolver's failed read is, so the DID is refused as `did_unavailable`,
 * transient, as for the host's own resolver that throws, with a detail that shows the presenter none
 * of the error's words.
 */
function configuredResolverThrew(method: string | null, did: string, error: unknown): DidResolutionFailure {
  const resolver = `DID resolver delegation.didResolvers configures for ${describeValue(method)}`;
  logger.warn(`[kya-os] The ${resolver} threw resolving ${describeValue(did)}: ${loggedWords(error)}`);
  return loggedFailure({ cause: "unavailable", detail: `The ${resolver} threw; its error is logged` });
}
