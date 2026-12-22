/**
 * What the refusal suite (`./person-grant-refusals.ts`) swaps into a server's own check for one probe call, and the one place that remembers
 * which calls are probes. Nothing here is exported from the package: a probe is switched on only by a private entry in a `WeakMap`, keyed by the
 * very trust object the suite made, so no member a caller sets on a `CallTrust`, and nothing a package entry point exports, can turn one on for
 * a real call. A real call's trust is made by the server (or by the host for `createPresentedGrantCheck`) and is never in the map.
 */

import type { ProbeKit } from "./person-grant-fixtures.js";
import type { CryptoProvider, NonceCacheProvider } from "../providers/base.js";
import type { PersonGrantRefusalReport } from "./person-grant-refusals.js";
import type { HolderRule } from "./with-kya-os.holder.js";
import type { CallTrust, PresentationCheck } from "./with-kya-os.presentation.js";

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

/** The testing entry point supplies the implementation. Ordinary servers never import it. */
export const setupRefusals = Symbol("personGrantRefusals");
export interface RefusalSuite {
  [setupRefusals](serverDid: string, delegation: unknown, settings: Record<string, unknown>): ProbeStartup;
}

export interface ProbeStartup {
  start(target: object): Promise<void>;
  report?: PersonGrantRefusalReport;
}

/** What the suite takes of a server's own check: the check itself and the settings it reads a call by. */
export interface ProbeHost {
  readonly cryptoProvider: CryptoProvider;
  readonly serverDid: string;
  /** The server's own trust, from which a probe's trust is made. */
  readonly trust: CallTrust;
  readonly presentation: PresentationCheck;
  /** The rule the server holds a holder proof to, over `nonces` in place of its own store of used proofs. */
  readonly holderRule: (serverDid: string, nonces: NonceCacheProvider) => HolderRule;
}

type MakeHost = (server?: unknown) => ProbeHost | undefined;
const hosts = new WeakMap<object, { make: MakeHost; startup?: ProbeStartup }>();

/** Keep the check and the startup policy private, off the handle callers can inspect or alter. */
export function registerProbeHost(handle: object, make: MakeHost, startup?: ProbeStartup): void {
  hosts.set(handle, { make, startup });
}

export function probeHostOf(handle: object, server?: unknown): ProbeHost | undefined {
  return hosts.get(handle)?.make(server);
}

export function probeStartupOf(handle: object): ProbeStartup | undefined {
  return hosts.get(handle)?.startup;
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
