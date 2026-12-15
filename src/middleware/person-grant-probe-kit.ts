/**
 * What the refusal suite (`./person-grant-refusals.ts`) swaps into a server's own check for one probe call, and the one place that remembers
 * which calls are probes. Nothing here is exported from the package: a probe is switched on only by a private entry in a `WeakMap`, keyed by the
 * very trust object the suite made, so no member a caller sets on a `CallTrust`, and nothing a package entry point exports, can turn one on for
 * a real call. A real call's trust is made by the server (or by the host for `createPresentedGrantCheck`) and is never in the map.
 */

import type { DIDDocument, DIDResolver } from "../delegation/vc-verifier.types.js";
import type { CryptoProvider, NonceCacheProvider } from "../providers/base.js";
import type { PrivateNetworkTransport } from "../utils/private-network-rule.js";
import type { HolderRule } from "./with-kya-os.holder.js";
import type { CallTrust, PresentationCheck } from "./with-kya-os.presentation.js";

/** The DIDs and lists of one run of the suite: made at run time, with keys that are never written anywhere. */
export interface ProbeKit {
  /** The documents of the probe's DIDs. */
  readonly documents: ReadonlyMap<string, DIDDocument>;
  /** Serves the probe's status lists, by URL, as the package's own reader fetches them. */
  readonly listFetch: PrivateNetworkTransport;
}

/** The top-level domain no one can register or resolve (RFC 6761), on which every DID of a probe is. */
export const PROBE_TLD = "probe.invalid";

/** Whether `did` is one a probe made, or one that could be mistaken for it: a did:web on the reserved domain. */
export const isProbeDid = (did: string): boolean => did.startsWith("did:web:") && did.endsWith(`.${PROBE_TLD}`) || did.endsWith(`:${PROBE_TLD}`);

const kits = new WeakMap<object, ProbeKit>();

/** The kit `trust` was made a probe's with, or `undefined`: every real call. */
export function probeKitOf(trust: object): ProbeKit | undefined {
  return kits.get(trust);
}

/**
 * A probe's trust over the server's own: the same server and the same denials, and the one wallet of the probe in place of the list the host
 * gave, which the suite never asks. Roots the host pins stay, since nothing of the probe is under them.
 */
export function probeTrust(own: CallTrust, kit: ProbeKit, wallet: string): CallTrust {
  const trust: CallTrust = { ...own, trustedRootWallets: [wallet] };
  kits.set(trust, kit);
  return trust;
}

/** A DID resolver that answers the probe's documents, null for any other probe-looking DID, and the server's own resolver for the rest. */
export function frontedBy(kit: ProbeKit, own: DIDResolver): DIDResolver {
  return {
    resolve: async (did) => (kit.documents.get(did) ?? (isProbeDid(did) ? null : await own.resolve(did))),
    ...(own.methods === undefined ? {} : { methods: own.methods }),
  };
}

/** How a server that lists wallets treats the suite at its start: not at all, log what it finds, refuse to serve on a failure, or on anything but a pass. */
export type RefusalSuiteMode = "off" | "warn" | "enforce" | "strict";

/** What the suite takes of a server's own check: the check itself and the settings it reads a call by. */
export interface ProbeHost {
  readonly cryptoProvider: CryptoProvider;
  readonly serverDid: string;
  /** The server's own trust, from which a probe's trust is made. */
  readonly trust: CallTrust;
  readonly presentation: PresentationCheck;
  /** The rule the server holds a holder proof to, over `nonces` in place of its own store of used proofs. */
  readonly holderRule: (serverDid: string, nonces: NonceCacheProvider) => HolderRule;
  /** A store of used proofs of the probe's own, that nothing else reads. */
  readonly throwawayNonces: () => NonceCacheProvider;
  readonly mode: RefusalSuiteMode;
  /** The server and the settings it reads a grant by: values, and which hooks are given. Two servers with one key run the suite once. */
  readonly key: string;
}

const hosts = new WeakMap<object, (server?: unknown) => ProbeHost | undefined>();

/** Remember how to reach the check behind `handle`, the object a host holds: private to the package, and never a member of `handle`. */
export function registerProbeHost(handle: object, make: (server?: unknown) => ProbeHost | undefined): void {
  hosts.set(handle, make);
}

/** The check behind `handle`, for the server it answers for (`server`, where it answers for many), or `undefined` for anything else. */
export function probeHostOf(handle: object, server?: unknown): ProbeHost | undefined {
  return hosts.get(handle)?.(server);
}

/** What a setting is as part of a key: a string, number or boolean as it is, a list of strings as it is, `"given"` for anything else, and `"unreadable"` where reading it threw. */
type Plain = string | number | boolean | readonly string[] | null | undefined;

function plainOf(value: unknown): Plain {
  if (value === undefined || value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : "given";
  if (Array.isArray(value) && value.every((one): one is string => typeof one === "string")) return [...value];
  return "given";
}

/** The setting `name` of `config` as a plain value, read once and never walked: anything a host passes that is not plain is only "given". */
function settingOf(config: unknown, name: string): Plain {
  try {
    return plainOf((config as Record<string, unknown> | null | undefined)?.[name]);
  } catch {
    return "unreadable";
  }
}

/** The settings of `delegation` a server reads a grant by, by name: these, and which hooks are given, and nothing else of it. */
const READING_SETTINGS = [
  "trustedRootIssuers", "trustedRootWallets", "holderBinding", "requestBinding", "dependencyTimeoutMs", "totalTimeoutMs", "maxChainLength",
  "allowAnyRootIssuer", "refusalSuite", "operatorList", "statusListResolver", "revocationChecker", "resolveDelegationChain", "didResolver",
  "didResolvers", "fetchProvider", "verificationCache", "didWebvh", "statusListCacheTtlMs", "didCacheTtlMs", "development",
] as const;

/**
 * The key of a server's settings: its server DID, the values of the named settings of `delegation` that are plain, and "given" for each that is not, a
 * hook or anything else. Two servers with one key run the suite once. Nothing a host passes is walked, so none can throw, loop, or change the key by
 * what it holds: a client, a counter or a BigInt in a hook is "given" and no more. The key therefore cannot tell two functions given as one hook apart.
 */
export function settingsKey(serverDid: string, delegation: unknown, extra: Record<string, unknown> = {}): string {
  const plain: Record<string, Plain> = { serverDid: plainOf(serverDid) };
  for (const name of READING_SETTINGS) plain[name] = settingOf(delegation, name);
  for (const name of Object.keys(extra).sort()) plain[`x.${name}`] = plainOf(extra[name]);
  return JSON.stringify(plain);
}

const verifications = new WeakMap<object, { readonly trust: CallTrust; readonly presentation: PresentationCheck }>();

/** Remember, for the middleware built over `deps`, the check and trust its gate reads grants by. */
export function noteVerification(deps: object, verification: { readonly trust: CallTrust; readonly presentation: PresentationCheck }): void {
  verifications.set(deps, verification);
}

/** The check and trust remembered for `deps`. */
export function verificationOf(deps: object): { readonly trust: CallTrust; readonly presentation: PresentationCheck } | undefined {
  return verifications.get(deps);
}
