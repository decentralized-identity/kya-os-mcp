/** Automatic refusal checks share one in-flight or completed run per server and configuration. */
import { logger } from "../logging/index.js";
import { loggedWords } from "../utils/thrown-words.js";
import { probeHostOf, setupRefusals, type ProbeStartup, type RefusalSuite } from "./person-grant-probe-kit.js";
import { PersonGrantRefusalError, runWithin, type PersonGrantRefusalReport } from "./person-grant-refusals.js";
import { settingsKey } from "./person-grant-settings.js";

const MAX_RUNS = 64;
const RETRY_UNFINISHED_MS = 60_000;
interface StartupRun {
  readonly pending: Promise<PersonGrantRefusalReport>;
  retryAt: number;
}
const runs = new Map<string, StartupRun>();

async function sharedRun(target: object, key: string, now: number): Promise<PersonGrantRefusalReport> {
  const cached = runs.get(key);
  if (cached && now < cached.retryAt) return cached.pending;

  const host = probeHostOf(target);
  if (!host) throw new Error("Person-grant verification unavailable");
  const run = { pending: runWithin(host, {}).then(report => Object.freeze(report)), retryAt: Infinity };
  runs.delete(key);
  runs.set(key, run);
  if (runs.size > MAX_RUNS) runs.delete(runs.keys().next().value!);
  try {
    const report = await run.pending;
    if (report.status === "unfinished") run.retryAt = now + RETRY_UNFINISHED_MS;
    return report;
  } catch (error) {
    if (runs.get(key) === run) runs.delete(key);
    throw error;
  }
}

type Mode = "strict" | "enforce" | "warn";

/**
 * Opt in to a check before transport startup. Strict requires a complete pass,
 * enforce blocks known bad admissions and warn only logs the results.
 */
export function personGrantRefusals(mode: Mode): RefusalSuite {
  if (mode !== "strict" && mode !== "enforce" && mode !== "warn") {
    throw new TypeError('[kya-os] personGrantRefusals expects "strict", "enforce" or "warn"');
  }
  return Object.freeze({
    [setupRefusals](serverDid: string, delegation: unknown, settings: Record<string, unknown>): ProbeStartup {
      const key = (): string => settingsKey(serverDid, delegation, { ...settings, mode });
      return {
        start(target): Promise<void> {
          return ensurePersonGrantRefusals(target, this, mode, key);
        },
      };
    },
  });
}

async function ensurePersonGrantRefusals(target: object, startup: ProbeStartup, mode: Mode, key: () => string): Promise<void> {
  const started = Date.now();
  try {
    startup.report = await sharedRun(target, key(), started);
  } catch (error) {
    logger.error(`[kya-os] The person-grant refusal suite did not run: ${loggedWords(error)}`);
    startup.report = { status: "unfinished", control: "unfinished", cases: [], elapsedMs: Date.now() - started };
  }

  const { report } = startup;
  if (mode === "strict" ? report.status !== "passed" : mode === "enforce" && report.status === "failed") {
    throw new PersonGrantRefusalError(report);
  }
}
