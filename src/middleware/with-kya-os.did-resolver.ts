/**
 * KYA-OS Middleware: the DID resolver the delegation gate verifies with. It asks the host's own
 * resolver first, then the resolver `delegation.didResolvers` configures for the DID's method, then
 * the built-in did:key, did:web and did:webvh resolvers, the network ones only while the verifier's deadline
 * holds, and goes on to the next whenever one finds no document. For each DID it reports the
 * failure of the first resolver it asked that reported one, so a refusal of the DID as unresolvable
 * shows the failure of a resolver the host chose before one of the gate's own, as
 * `DIDResolver.lastFailure` documents. A reported failure is a diagnosis: it never stops the
 * resolvers after it from being asked, but for a did:webvh DID. A DID of a method none of them
 * serves, with no resolver of the host's to ask, is `invalid_document`: asking again cannot change
 * that.
 *
 * A did:webvh DID is decided by the first resolver of the host's that serves it: the resolver
 * `delegation.didResolvers` configures for `webvh`, whatever it answers, and the host's own
 * resolver, when it finds no document and reports why. A did:webvh resolver holds a log to a
 * policy, the witnesses it requires, and to a store of the versions it has seen, so asking the
 * gate's own resolver after one that refused would take the DID under another policy and another
 * store, and undo the refusal (SPEC-ENTITY-CARD.md §5.5). A host's own resolver that serves other
 * methods alone reports no failure for a did:webvh DID, as a resolver records nothing for a DID of
 * a method it does not serve, and the gate's own did:webvh resolver is asked after it.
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
import { getDidMethod } from "../utils/did-helpers.js";
import { RefusalError } from "../utils/refusal.js";
import { loggedWords } from "../utils/thrown-words.js";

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

/** The gate's DID resolver over `resolvers`, with `lastFailure` reporting why it last found no document for a DID. */
export function createGateDidResolver(resolvers: GateDidResolvers): DIDResolver {
  const { custom, configured, didKey, didWeb, didWebvh, dependencyTimeoutMs } = resolvers;
  const failures = new DidResolutionFailures();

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
        if (document) return document;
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

      if (custom) {
        const resolved = await ask(custom);
        if (resolved) return settle(resolved);
        // The host's own resolver refused the did:webvh DID and said why: it has decided it.
        if (webvh && failure !== undefined) return settle(null);
      }

      const method = getDidMethod(did);
      const configuredResolver = Date.now() < deadline ? configuredFor(method) : undefined;
      if (configuredResolver) {
        try {
          const resolved = await ask(configuredResolver);
          if (resolved) return settle(resolved);
          // The did:webvh resolver the host configures decides the DID, as the module says.
          if (webvh) return settle(null);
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

      if (custom === undefined && !serves(did, method)) {
        failure = unservedMethod("the delegation gate", did);
      }
      return settle(null);
    },
    lastFailure: (did: string) => failures.get(did),
  };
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
