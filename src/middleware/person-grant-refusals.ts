/**
 * Present the control and each invalid grant to the server's own verification path.
 * The probe kit supplies temporary identities and one disposable replay store.
 * The host's own callbacks still run, but no application tool or audit sink runs.
 */
import { MemoryNonceCacheProvider } from "../providers/memory.js";
import { logger } from "../logging/index.js";
import { answerWithinDeadline, DeadlineExceededError, totalTimeout } from "../utils/deadline.js";
import { loggedWords } from "../utils/thrown-words.js";
import { probeHostOf, probeTrust, type ProbeHost } from "./person-grant-probe-kit.js";
import { createGrantFixtures, DEFECTS, LIST, TOOL, WALLET, type CustomReader, type Defect, type Probe } from "./person-grant-fixtures.js";
import { checkHolder, type HolderRule } from "./with-kya-os.holder.js";
import type { RefusalCode } from "../refusal-codes.js";
import type { PresentedGrantCheck, PresentedGrantServer } from "./presented-grant-check.js";
import type { KyaOsMiddleware } from "./with-kya-os.types.js";

/** How one case ended. */
export type PersonGrantRefusalOutcome = "refused" | "admitted" | "unexercised" | "unfinished";

/** One bad grant, and what the server did with it. */
export interface PersonGrantRefusalCase {
  /** What is wrong with the grant. */
  readonly name: string;
  /** The part of `kya-person-grant-1` it breaks. */
  readonly rule: Defect["rule"];
  readonly outcome: PersonGrantRefusalOutcome;
  /** The codes the server may refuse it with for this defect. */
  readonly expected: readonly string[];
  /** The code the server refused it with, when it did. */
  readonly code?: string;
}

/** What a run found. */
export interface PersonGrantRefusalReport {
  /** `failed` when a bad grant was admitted; `unexercised` when the run could say nothing; `unfinished` when it could not finish; else `passed`. */
  readonly status: "passed" | "failed" | "unexercised" | "unfinished";
  /** How the good grant, which the cases are compared with, fared: it must be admitted for the cases to say anything. */
  readonly control: "admitted" | "refused" | "unfinished";
  /** The code the server refused the good grant with, when it did. */
  readonly controlCode?: string;
  /**
   * Set where the server reads status lists with its own `statusListResolver`. `answered`: it answered for the suite's list, and the
   * cases rest on its answers. `refused`: it refused that list, so the suite read it, and the resolver itself was not tried.
   */
  readonly customStatusReader?: "answered" | "refused";
  readonly cases: readonly PersonGrantRefusalCase[];
  readonly elapsedMs: number;
}

const admittedNames = (cases: readonly PersonGrantRefusalCase[]): string =>
  cases.filter((one) => one.outcome === "admitted").map((one) => one.name).join("; ");

/** Carries a report that did not meet the deployment or startup policy. */
export class PersonGrantRefusalError extends Error {
  constructor(readonly report: PersonGrantRefusalReport) {
    super(
      report.status === "failed"
        ? `[kya-os] This server would admit a bad grant: ${admittedNames(report.cases)}.`
        : `[kya-os] The person-grant refusal suite was ${report.status}. A complete pass is required.`,
    );
    this.name = "PersonGrantRefusalError";
  }
}

/** Options of a run. */
export interface PersonGrantRefusalOptions {
  /** The most the whole run may take, in milliseconds. Default 15,000. */
  readonly totalTimeoutMs?: number;
}

type Presented = { readonly admitted: true } | { readonly admitted: false; readonly code: string };

async function present(host: ProbeHost, { grant, note, kit, proof }: Probe, rule: HolderRule): Promise<Presented> {
  const trust = probeTrust(host.trust, kit, WALLET);
  const check = await host.presentation.verifyEncodableDelegation(grant, note, trust);
  if (!check.valid) return { admitted: false, code: check.code ?? "unknown" };
  const holder = await checkHolder(check, { toolName: TOOL, args: {}, proof }, rule, null);
  if (holder.proved || holder.refused === undefined) return { admitted: true };
  return { admitted: false, code: "holder_binding_failed" satisfies RefusalCode };
}

interface Run {
  readonly started: number;
  readonly cases: PersonGrantRefusalCase[];
  control: "unfinished" | "admitted";
  custom?: CustomReader;
  stopped?: PersonGrantRefusalReport;
}

const metBy = ({ custom }: Run): Pick<PersonGrantRefusalReport, "customStatusReader"> =>
  custom?.met === undefined ? {} : { customStatusReader: custom.met };

/** An incomplete run still proves any admission already observed. Snapshot it before late work can return. */
function reportOf(run: Run, interrupted = false): PersonGrantRefusalReport {
  const cases = interrupted ? run.cases.slice() : run.cases;
  const has = (outcome: PersonGrantRefusalOutcome): boolean => cases.some((one) => one.outcome === outcome);
  const status = has("admitted") ? "failed" : interrupted || has("unfinished") ? "unfinished" : has("unexercised") ? "unexercised" : "passed";
  return { status, control: run.control, ...metBy(run), cases, elapsedMs: Date.now() - run.started };
}

async function evaluate(host: ProbeHost, run: Run): Promise<PersonGrantRefusalReport> {
  const { started, cases } = run;
  const say = (line: string): void => {
    if (!run.stopped) logger.error(line);
  };
  const prepare = await createGrantFixtures(host.cryptoProvider, host.serverDid);
  if (run.stopped) return run.stopped;
  const rule = host.holderRule(host.serverDid, new MemoryNonceCacheProvider());
  const good = await prepare();
  if (run.stopped) return run.stopped;
  const custom = (run.custom = good.kit.custom);
  let control: Presented | "unfinished";
  try {
    control = await present(host, good, rule);
  } catch (error) {
    say(`[kya-os] The person-grant refusal suite could not finish: ${loggedWords(error)}`);
    control = "unfinished";
  }
  if (run.stopped) return run.stopped;
  if (control === "unfinished") return reportOf(run, true);
  if (!control.admitted && control.code === "deadline_exceeded") {
    say("[kya-os] The person-grant refusal suite could not finish: the server's own check did not answer its good control grant within its deadline, so no bad grant was tried.");
    return reportOf(run, true);
  }
  if (!control.admitted) {
    say(`[kya-os] The person-grant refusal suite could not exercise this server: it refused its good control grant with ${control.code}, so no bad grant was tried and nothing was learned. Fix what refuses it (a status list resolver of your own must be able to answer the probe's list, ${LIST}).`);
    return { status: "unexercised", control: "refused", controlCode: control.code, ...metBy(run), cases, elapsedMs: Date.now() - started };
  }

  run.control = "admitted";
  if (custom.met === "refused") {
    logger.info(`[kya-os] Your statusListResolver refused the refusal suite's own list, so the suite read it: ${loggedWords(custom.thrown)}. Cover a revoked entry and a list's signer in your resolver's own tests.`);
  }
  for (const defect of DEFECTS) {
    if (run.stopped) return run.stopped;
    // A reader that answers for the suite's list is asked the same of this grant as of the good one: no answer would be right for both.
    if (defect.listSignedBy && custom.met === "answered") continue;
    const base = { name: defect.name, rule: defect.rule, expected: defect.expected };
    try {
      const probe = await prepare(defect);
      if (run.stopped) return run.stopped;
      if (defect.proof === "twice") {
        const first = await present(host, probe, rule);
        if (run.stopped) return run.stopped;
        if (!first.admitted) {
          cases.push({ ...base, outcome: "unexercised", code: first.code });
          continue;
        }
      }
      const result = await present(host, probe, rule);
      if (result.admitted) cases.push({ ...base, outcome: "admitted" });
      else if (result.code === "deadline_exceeded") cases.push({ ...base, outcome: "unfinished", code: result.code });
      else cases.push({ ...base, outcome: defect.expected.includes(result.code) ? "refused" : "unexercised", code: result.code });
    } catch (error) {
      say(`[kya-os] The person-grant refusal suite could not finish "${defect.name}": ${loggedWords(error)}`);
      cases.push({ ...base, outcome: "unfinished" });
    }
  }
  if (run.stopped) return run.stopped;
  const report = reportOf(run);
  if (report.status === "failed") say(`[kya-os] This server would admit a bad grant: ${admittedNames(cases)}.`);
  else if (report.status === "unexercised") say(`[kya-os] The person-grant refusal suite could not exercise: ${cases.filter((one) => one.outcome === "unexercised").map((one) => `${one.name} (refused as ${one.code})`).join("; ")}.`);
  else if (report.status === "unfinished") say("[kya-os] The person-grant refusal suite could not finish every case: see the report.");
  return report;
}

/** Bound startup without sleeping. An outstanding host call can settle late, so snapshot the report. */
export async function runWithin(host: ProbeHost, options: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport> {
  const budget = options.totalTimeoutMs === undefined ? RUN_BUDGET_MS : totalTimeout(options.totalTimeoutMs);
  const run: Run = { started: Date.now(), control: "unfinished", cases: [] };
  try {
    return await answerWithinDeadline("person-grant refusal suite", () => evaluate(host, run), budget);
  } catch (error) {
    run.stopped = reportOf(run, true);
    const reason = error instanceof DeadlineExceededError ? `did not finish within ${budget} ms` : `could not finish: ${loggedWords(error)}`;
    const failure = run.stopped.status === "failed" ? ` This server would admit a bad grant: ${admittedNames(run.stopped.cases)}.` : "";
    logger.error(`[kya-os] The person-grant refusal suite ${reason}.${failure}`);
    return run.stopped;
  }
}

/** Default deadline for a complete run, including host callbacks. */
export const RUN_BUDGET_MS = 15_000;

/**
 * Test the deployed verifier and its hooks before sending traffic. Each call
 * runs independently of startup checks. Require `report.status === "passed"`
 * and block deployment on exceptions.
 *
 * Pass the middleware from `withKyaOs` or `createKyaOsMiddleware`, or pass
 * a standalone `createPresentedGrantCheck` result and its server settings.
 *
 * @throws TypeError for an unsupported target or invalid deadline.
 */
export function runPersonGrantRefusals(middleware: KyaOsMiddleware, options?: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport>;
export function runPersonGrantRefusals(check: PresentedGrantCheck, server: PresentedGrantServer, options?: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport>;
export async function runPersonGrantRefusals(target: object, serverOrOptions?: unknown, maybeOptions?: PersonGrantRefusalOptions): Promise<PersonGrantRefusalReport> {
  const forCheck = maybeOptions !== undefined || (typeof serverOrOptions === "object" && serverOrOptions !== null && "serverDid" in serverOrOptions);
  const options = (forCheck ? maybeOptions : (serverOrOptions as PersonGrantRefusalOptions | undefined)) ?? {};
  const host = probeHostOf(target, forCheck ? serverOrOptions : undefined);
  if (host === undefined) throw new TypeError("[kya-os] runPersonGrantRefusals takes the result of withKyaOs or createKyaOsMiddleware, or the result of createPresentedGrantCheck with the server it answers for");
  return runWithin(host, options);
}
