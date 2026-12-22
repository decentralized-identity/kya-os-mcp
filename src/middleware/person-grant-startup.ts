/** Automatic refusal checks share one in-flight or completed run per server and configuration. */
import { logger } from "../logging/index.js";
import { loggedWords } from "../utils/thrown-words.js";
import { probeHostOf, probeStartupOf } from "./person-grant-probe-kit.js";
import { PersonGrantRefusalError, runWithin, type PersonGrantRefusalReport } from "./person-grant-refusals.js";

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

/** Read the policy before any setup step that may fail. Strict startup requires a completed pass. */
export async function ensurePersonGrantRefusals(target: object): Promise<void> {
  const startup = probeStartupOf(target);
  if (!startup) return;
  const started = Date.now();
  try {
    startup.report = await sharedRun(target, startup.key(), started);
  } catch (error) {
    logger.error(`[kya-os] The person-grant refusal suite did not run: ${loggedWords(error)}`);
    startup.report = { status: "unfinished", control: "unfinished", cases: [], elapsedMs: Date.now() - started };
  }

  const { mode, report } = startup;
  if (mode === "strict" ? report.status !== "passed" : mode === "enforce" && report.status === "failed") {
    throw new PersonGrantRefusalError(report);
  }
}
