/** A weak key keeps neither a hook nor the client it closes over alive. */
const identities = new WeakMap<object, number>();
let nextIdentity = 0;
type KeyPart = string | number | boolean | readonly string[] | null | undefined | { ref: number };

function keyPart(value: unknown): KeyPart {
  if (value === undefined || value === null || typeof value === "boolean" || typeof value === "string") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : "given";
  if (Array.isArray(value) && value.every((one): one is string => typeof one === "string")) return [...value];
  if (typeof value === "object" || typeof value === "function") {
    let ref = identities.get(value);
    if (ref === undefined) {
      ref = ++nextIdentity;
      identities.set(value, ref);
    }
    return { ref };
  }
  return "given";
}

/** Read only the named setting. Hooks can hold cycles, mutable counters or clients. */
function settingOf(config: unknown, name: string): KeyPart {
  try {
    const value = (config as Record<string, unknown> | null | undefined)?.[name];
    return name === "statusListIssuers" ? JSON.stringify(value) : keyPart(value);
  } catch {
    return "unreadable";
  }
}

/** Only these delegation settings affect how a server reads a grant. */
const READING_SETTINGS = [
  "trustedRootIssuers", "trustedRootWallets", "holderBinding", "requestBinding", "dependencyTimeoutMs", "totalTimeoutMs", "maxChainLength",
  "allowAnyRootIssuer", "operatorList", "statusListIssuers", "statusListResolver", "revocationChecker", "resolveDelegationChain", "didResolver",
  "didResolvers", "fetchProvider", "verificationCache", "didWebvh", "statusListCacheTtlMs", "didCacheTtlMs", "development",
] as const;

/**
 * Compare scalar settings and lists of strings by value. Compare callbacks and other objects by reference
 * so replacing a resolver requires a new run, while calls counted inside the same resolver leave its key intact.
 */
export function settingsKey(serverDid: string, delegation: unknown, extra: Record<string, unknown> = {}): string {
  const plain: Record<string, KeyPart> = { serverDid };
  for (const name of READING_SETTINGS) plain[name] = settingOf(delegation, name);
  for (const name of Object.keys(extra).sort()) plain[`x.${name}`] = settingOf(extra, name);
  return JSON.stringify(plain);
}
