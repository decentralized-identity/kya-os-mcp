/**
 * Present the control and each invalid grant to the server's own verification path.
 * The probe kit supplies temporary identities and one disposable replay store.
 * The host's own callbacks still run, but no application tool or audit sink runs.
 */
import { logger } from "../logging/index.js";
import { answerWithinDeadline, DeadlineExceededError, totalTimeout } from "../utils/deadline.js";
import { loggedWords } from "../utils/thrown-words.js";
import { probeHostOf, probeTrust, type ProbeHost } from "./person-grant-probe-kit.js";
import { createGrantFixtures, DEFECTS, LIST, TOOL, WALLET, type Defect, type Probe } from "./person-grant-fixtures.js";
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
  readonly cases: readonly PersonGrantRefusalCase[];
  readonly elapsedMs: number;
}

const admittedNames = (cases: readonly PersonGrantRefusalCase[]): string =>
  cases.filter((one) => one.outcome === "admitted").map((one) => one.name).join("; ");

/** Thrown, with the report, where a server that lists wallets would admit a bad grant, so that it does not serve. */
export class PersonGrantRefusalError extends Error {
  constructor(readonly report: PersonGrantRefusalReport) {
    super(
      report.status === "failed"
        ? `[kya-os] This server would admit a bad grant, so it does not serve: ${admittedNames(report.cases)}. Its person-grant settings (delegation.trustedRootWallets and what reads the grant's status) do not refuse what kya-person-grant-1 requires.`
        : `[kya-os] The person-grant refusal suite was ${report.status}, so this server does not serve (delegation.refusalSuite is "strict").`,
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
  stopped?: PersonGrantRefusalReport;
}

/** An incomplete run still proves any admission already observed. Snapshot it before late work can return. */
function reportOf(run: Run, interrupted = false): PersonGrantRefusalReport {
  const cases = interrupted ? run.cases.slice() : run.cases;
  const has = (outcome: PersonGrantRefusalOutcome): boolean => cases.some((one) => one.outcome === outcome);
  const status = has("admitted") ? "failed" : interrupted || has("unfinished") ? "unfinished" : has("unexercised") ? "unexercised" : "passed";
  return { status, control: run.control, cases, elapsedMs: Date.now() - run.started };
}

async function evaluate(host: ProbeHost, run: Run): Promise<PersonGrantRefusalReport> {
  const { started, cases } = run;
  const say = (line: string): void => {
    if (!run.stopped) logger.error(line);
  };
  const prepare = await createGrantFixtures(host.cryptoProvider, host.serverDid);
  if (run.stopped) return run.stopped;
  const rule = host.holderRule(host.serverDid, host.throwawayNonces());
  const good = await prepare();
  if (run.stopped) return run.stopped;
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
    say(`[kya-os] The person-grant refusal suite could not exercise this server: it refused its good control grant with ${control.code}, so no bad grant was tried and nothing was learned. Fix what refuses it (a status list resolver of your own must be able to answer the probe's list, ${LIST}), or set delegation.refusalSuite to "off".`);
    return { status: "unexercised", control: "refused", controlCode: control.code, cases, elapsedMs: Date.now() - started };
  }

  run.control = "admitted";
  for (const defect of DEFECTS) {
    if (run.stopped) return run.stopped;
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

/** The most a run may take, in milliseconds, unless it is told otherwise: what a server can wait at its start for hooks of its own that do not answer. */
export const RUN_BUDGET_MS = 15_000;

/**
 * Run the suite through a server's own check, as the middleware `withKyaOs` or `createKyaOsMiddleware` made it, or through a
 * `createPresentedGrantCheck` result and the server it answers for. It never serves a call and writes nothing a call would: see the notes at the
 * head of this module. A host with no start, such as a gateway or a Workers runtime, calls it in its deploy test or at its own start; so does
 * a server built over the low-level `Server` with `createKyaOsMiddleware`, which never goes through the KYA-OS transport that runs it at a start.
 *
 * @throws TypeError when `target` is neither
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
