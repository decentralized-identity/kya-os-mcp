/** Opt-in history for one host, agent and server. The ordinary grant agent imports none of this. */
import type { AgentRequest } from './grant-agent.js';
import { DEFAULT_CLOCK_SKEW_SECONDS } from '../proof/verifier.js';
import { verifiedUsage, type UsageTrust, type VerifiedUsage } from './verified-usage.js';

export type { UsageTrust, VerifiedUsage } from './verified-usage.js';

const MAX_ENTRIES = 100;
const MAX_AGE_SECONDS = 30 * 86400;
const MAX_PENDING = 8;
const now = (): number => Math.floor(Date.now() / 1000);

type Send<Result> = (request: AgentRequest) => Promise<Result>;

export interface UsageHistory {
  /** Wrap the transport passed to createGrantAgent. Its return values and errors pass through unchanged. */
  wrap<Result>(send: Send<Result>): Send<Result>;
  /** Wait for checks already started, then return the newest summaries first. */
  entries(): Promise<readonly VerifiedUsage[]>;
  /** Forget the history, including any checks that are still pending. */
  clear(): void;
}

/**
 * Retain up to 100 verified decisions in memory for 30 days, for a single server assertion
 * key the host already trusts. This observes the exchange after send succeeds. A missing proof,
 * a full verification queue or a local error can leave gaps. Never use this as an audit log.
 */
export function createUsageHistory({ agentDid, serverDid, serverKey, verifier }: UsageTrust): UsageHistory {
  const trust = { agentDid, serverDid, verifier, serverKey: { ...serverKey } };
  let recent: VerifiedUsage[] = [];
  const pending = new Set<Promise<void>>();
  let generation = 0;

  function prune(): void {
    const oldest = now() - MAX_AGE_SECONDS;
    recent = recent.filter((entry) => entry.at > oldest);
  }

  function observe(request: AgentRequest, result: unknown): void {
    if (pending.size >= MAX_PENDING) return;
    const started = generation;
    const check = Promise.resolve().then(async () => {
      const entry = await verifiedUsage(request, result, trust);
      if (!entry || started !== generation || entry.at > now() + DEFAULT_CLOCK_SKEW_SECONDS) return;
      prune();
      if (entry.at <= now() - MAX_AGE_SECONDS || recent.some(({ id }) => id === entry.id)) return;
      recent = [Object.freeze(entry), ...recent].sort((a, b) => b.at - a.at).slice(0, MAX_ENTRIES);
    }).catch(() => {
      // A failed observation cannot change tool behavior. Never log requests, responses or keys.
    }).finally(() => pending.delete(check));
    pending.add(check);
  }

  async function entries(): Promise<readonly VerifiedUsage[]> {
    await Promise.all(pending);
    prune();
    return recent.slice();
  }

  return {
    wrap: (send) => async (request) => {
      const result = await send(request);
      observe(request, result);
      return result;
    },
    entries,
    clear() {
      generation++;
      recent = [];
      pending.clear();
    },
  };
}
