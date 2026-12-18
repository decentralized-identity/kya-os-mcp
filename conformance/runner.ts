/**
 * KYA-OS Conformance Runner.
 *
 * Feeds each loaded vector to the supplied {@link ConformanceAdapter}, compares
 * the adapter's accept/reject outcome to the vector's `expected`, and aggregates
 * a {@link ConformanceReport}. A vector PASSES the suite when the adapter's
 * outcome equals `expected` — so a `fail` vector (a tampered proof, broken chain,
 * revoked credential, malformed DID) passes the suite only when the
 * implementation correctly REJECTS it. An `entity-card` vector that states
 * `expectedReport` (suite 1.17.0 or later) also needs the adapter's `report` of
 * the Card, on either outcome, to match it: the runner holds the report, and
 * gives the adapter only the vector's `input`, so an adapter cannot pass such a
 * vector by its outcome alone, nor by giving back what it was given. A vector
 * the loader's `loadReferenceVectors` gives a `referenceReport`, the reference
 * suite's, needs the report to match that as well (CONFORMANCE.md, "The
 * normative suite and the reference suite"). An `agent-deployment` or
 * `workload-identity` vector (suite 1.18.0 or later) needs the adapter's `code`
 * and `transient`, and what it states of a credential it verified, to match the
 * vector's `expectedReport`; the runner skips such a vector, and counts it as
 * skipped, for an adapter that has no method for its category, as the profile
 * is optional.
 *
 * The runner is implementation-agnostic: it never imports `@kya-os/mcp`. To run
 * the reference implementation, pass {@link ./reference-adapter}; a third party
 * passes their own adapter (see CONFORMANCE.md).
 */

import type {
  AdapterResult,
  AgentDeploymentInput,
  AuditIntegrityInput,
  CardProofInput,
  ConformanceAdapter,
  ConformanceVector,
  DelegationChainInput,
  DidResolutionInput,
  DidWebvhResolutionInput,
  EntityCardExpectation,
  EntityCardInput,
  EntityCardReport,
  ExpectedCode,
  ExpectedOutcome,
  NegotiationInput,
  SignedProofInput,
  SignedProofKeyInput,
  StatusListInput,
  WorkloadExpectation,
  WorkloadIdentityInput,
  WorkloadRole,
} from './types.js';

export interface VectorRunResult {
  id: string;
  category: ConformanceVector['category'];
  description: string;
  expected: ExpectedOutcome;
  /** The adapter's outcome; `error` when it threw, and `skipped` when it has no method for the vector's category. */
  actual: ExpectedOutcome | 'error' | 'skipped';
  ok: boolean;
  detail?: string;
}

export interface ConformanceReport {
  adapter: string;
  total: number;
  passed: number;
  failed: number;
  /**
   * The vectors of an optional category the adapter has no method for (suite 1.18.0 or later: an
   * `agent-deployment` or `workload-identity` vector), which it neither passed nor failed.
   */
  skipped: number;
  /** Checks with an actual verdict or an adapter error. */
  executed: number;
  skippedCategories: ConformanceVector['category'][];
  /** The roles of SPEC-WORKLOAD.md the adapter declared (`ConformanceAdapter.roles`), or none. */
  declaredRoles: WorkloadRole[];
  /**
   * How the adapter's `roles` is not a list of roles, when it is not: an entry that is no role, a
   * value that is no list, or a `roles` that threw when read. A vector of an optional category whose
   * method is missing then fails rather than being skipped.
   */
  rolesError?: string;
  status: 'pass' | 'pass_with_skips' | 'no_checks_run' | 'fail';
  /** Every selected vector ran and passed. A filtered selection can still be a subset of the suite. */
  allSelectedPassed: boolean;
  results: VectorRunResult[];
  /**
   * True iff the adapter ran at least one vector and every executed check passed: its actual outcome matched its expected outcome,
   * and, for an `entity-card` vector that states what a verifier reports of its Card, or an
   * `agent-deployment` or `workload-identity` vector, the adapter's report matched that. A skipped
   * vector is not run.
   */
  allMatched: boolean;
}

/**
 * An `entity-card` vector's input as the adapter gets it: its `didDocuments` withheld, and served
 * instead through `resolveDid`, which adds one to `resolutions.count` each time it is called and
 * answers a copy of the document, so no adapter changes the vector it reads.
 */
export function servedEntityCardInput(input: EntityCardInput, resolutions: { count: number }): EntityCardInput {
  const { didDocuments = {}, ...rest } = input;
  return {
    ...rest,
    resolveDid: async (did: string): Promise<Record<string, unknown> | null> => {
      resolutions.count += 1;
      const document = typeof did === 'string' && Object.hasOwn(didDocuments, did) ? didDocuments[did] : undefined;
      return typeof document === 'object' && document !== null ? (structuredClone(document) as Record<string, unknown>) : null;
    },
  };
}

/**
 * An `agent-deployment` vector's input as the adapter gets it: its `didDocuments` withheld and served
 * through `resolveDid`, as {@link servedEntityCardInput} serves an `entity-card` vector's.
 */
function servedDeploymentInput(input: AgentDeploymentInput, resolutions: { count: number }): AgentDeploymentInput {
  const { didDocuments = {}, ...rest } = input;
  return {
    ...rest,
    resolveDid: async (did: string): Promise<Record<string, unknown> | null> => {
      resolutions.count += 1;
      const document = typeof did === 'string' && Object.hasOwn(didDocuments, did) ? didDocuments[did] : undefined;
      return typeof document === 'object' && document !== null ? (structuredClone(document) as Record<string, unknown>) : null;
    },
  };
}

type OptionalMethod = 'verifyAgentDeployment' | 'verifyWorkloadIdentity';

/** The optional categories, each with the role it holds and the adapter method that role needs. */
const OPTIONAL_CATEGORIES: Partial<Record<ConformanceVector['category'], { role: WorkloadRole; method: OptionalMethod }>> = {
  'agent-deployment': { role: 'deployment-verifier', method: 'verifyAgentDeployment' },
  'workload-identity': { role: 'workload-verifier', method: 'verifyWorkloadIdentity' },
};

/** The roles `ConformanceAdapter.roles` may hold. */
const WORKLOAD_ROLES: readonly WorkloadRole[] = ['deployment-verifier', 'workload-verifier'];

/** `value` in words for a report, whatever it is. */
function shown(value: unknown): string {
  try {
    return typeof value === 'string' ? JSON.stringify(value) : String(value);
  } catch {
    return `a ${typeof value}`;
  }
}

/**
 * What the adapter states in `roles`, read once and checked as it runs, since a JavaScript adapter
 * or a bridge from another language is not held to the type: the roles it declares, and, where
 * `roles` is anything but a list of {@link WORKLOAD_ROLES}, an `error` that says how. A `roles` left
 * out, or given as `null`, declares none. Never throws: a `roles` that throws when read is an `error`.
 */
function readRoles(adapter: ConformanceAdapter): { declared: WorkloadRole[]; error?: string } {
  const expected = `expected a list of ${WORKLOAD_ROLES.join(', ')}`;
  try {
    const stated: unknown = adapter.roles;
    if (stated === undefined || stated === null) return { declared: [] };
    if (!Array.isArray(stated)) return { declared: [], error: `roles is ${shown(stated)}, not a list (${expected})` };
    const entries: unknown[] = Array.from(stated);
    const declared = WORKLOAD_ROLES.filter((role) => entries.includes(role));
    const unknown = entries.filter((entry) => !(WORKLOAD_ROLES as readonly unknown[]).includes(entry));
    return unknown.length === 0 ? { declared } : { declared, error: `roles holds ${unknown.map(shown).join(', ')}, which is no role (${expected})` };
  } catch (error) {
    return { declared: [], error: `reading roles threw: ${error instanceof Error ? error.message : String(error)}` };
  }
}

/**
 * Why a vector of an optional category whose method the adapter lacks did not run, and whether that
 * fails it. It fails for a declared role, and for a `roles` that is not valid, as the runner cannot
 * then tell which roles the adapter claims; it is skipped where the adapter validly declares no such role.
 */
function missingMethod(optional: { role: WorkloadRole; method: OptionalMethod }, roles: { declared: WorkloadRole[]; error?: string }): { fails: boolean; why: string } {
  if (roles.declared.includes(optional.role)) return { fails: true, why: `the adapter declares the role ${optional.role} and has no ${optional.method}` };
  if (roles.error !== undefined) return { fails: true, why: `no ${optional.method}, and the adapter's roles do not say whether it claims ${optional.role}: ${roles.error}` };
  return { fails: false, why: `no ${optional.method}, and the adapter declares no ${optional.role} role` };
}

/**
 * Dispatch a single vector to the adapter method for its category; for an `entity-card` or
 * `agent-deployment` vector, counting in `resolutions` each DID the adapter resolves. A vector of an
 * optional category goes to `optional`, the method the runner read from the adapter for it.
 */
async function dispatch(
  adapter: ConformanceAdapter,
  vector: ConformanceVector,
  resolutions: { count: number },
  optional: unknown,
): Promise<AdapterResult> {
  const callOptional = (name: OptionalMethod, input: unknown): Promise<AdapterResult> => {
    if (typeof optional !== 'function') throw new TypeError(`${name} is not a function`);
    return Reflect.apply(optional, adapter, [input]) as Promise<AdapterResult>;
  };
  switch (vector.category) {
    case 'signed-proof':
      return adapter.verifySignedProof(vector.input as SignedProofInput | SignedProofKeyInput);
    case 'delegation-chain':
      return adapter.verifyDelegationChain(vector.input as DelegationChainInput);
    case 'status-list':
      return adapter.verifyStatusList(vector.input as StatusListInput);
    case 'did-key-resolution':
      return adapter.resolveDidKey(vector.input as DidResolutionInput);
    case 'did-web-resolution':
      return adapter.resolveDidWeb(vector.input as DidResolutionInput);
    case 'did-webvh-resolution':
      return adapter.resolveDidWebvh(vector.input as DidWebvhResolutionInput);
    case 'card-proof':
      return adapter.verifyCardProof(vector.input as CardProofInput);
    case 'entity-card':
      return adapter.verifyEntityCard(servedEntityCardInput(vector.input as EntityCardInput, resolutions));
    case 'audit-integrity':
      return adapter.verifyAuditIntegrity(vector.input as AuditIntegrityInput);
    case 'negotiation':
      return adapter.evaluateNegotiation(vector.input as NegotiationInput);
    case 'agent-deployment':
      return callOptional('verifyAgentDeployment', servedDeploymentInput(vector.input as AgentDeploymentInput, resolutions));
    case 'workload-identity':
      return callOptional('verifyWorkloadIdentity', vector.input as WorkloadIdentityInput);
    default: {
      const exhaustive: never = vector.category;
      throw new Error(`Unknown vector category: ${String(exhaustive)}`);
    }
  }
}

/**
 * The transient codes SPEC-ENTITY-CARD.md §4.1.2 lists, each saying something the verifier depends
 * on failed, so asking again may decide otherwise: a report gives `transient` for each, and for no
 * other code.
 */
export const TRANSIENT_CODES: ReadonlySet<string> = new Set(['did_unavailable', 'status_unavailable', 'deadline_exceeded', 'runtime_error']);

/**
 * The transient codes SPEC-WORKLOAD.md's Conformance section lists, which the codes of an
 * `agent-deployment` or `workload-identity` vector are held to: those of {@link TRANSIENT_CODES},
 * and `bundle_unavailable`.
 */
export const WORKLOAD_TRANSIENT_CODES: ReadonlySet<string> = new Set([...TRANSIENT_CODES, 'bundle_unavailable']);

/**
 * Where `report`, what an adapter says its implementation reports of an
 * `entity-card` vector's Card, differs from `expected`, what the vector says
 * it reports, or `undefined` when it does not. `attestations` and `code` are
 * compared always, an absent `code` meaning none, and a member given as `null` is
 * read as one left out, as a bridge from another language may write it; `requiredAttestations`,
 * `verifiedCapabilities` and the Card's `transient` when `expected` gives
 * them; and, when it gives `didResolutions`, `resolutions`, the number of
 * times the runner counted the adapter calling its `resolveDid`. Each attestation is compared in whether its kind was recognized,
 * where the report states it, as SPEC-ENTITY-CARD.md §4.1.2 lets a verifier report that and does
 * not require it, whether it was checked, whether it verified and its code, and in whether
 * that code is transient where `expected` says; each requirement in whether
 * it was met and, when met, whether it speaks for the caller, or, when not,
 * its code and, where `expected` says, whether that code is transient. A code `expected` gives as
 * a list is met by any code the list holds, and where `expected` gives no `transient` beside such a
 * list, the report's `transient` must say whether the code it gives is one of {@link TRANSIENT_CODES}.
 */
export function entityCardReportMismatch(
  report: EntityCardReport,
  expected: EntityCardExpectation,
  resolutions: number,
): string | undefined {
  const differences: string[] = [];
  const differ = (what: string, wanted: unknown, got: unknown): void => {
    if (wanted !== (got ?? undefined)) differences.push(`${what}: expected ${String(wanted)}, got ${String(got)}`);
  };
  // A code and whether it is transient: one of the codes a list gives, and, where no `transient` is
  // given beside a list, `transient` as the code it gave is.
  const differInCode = (what: string, wanted: ExpectedCode | undefined, wantedTransient: boolean | undefined, got: Partial<Record<string, unknown>> | null | undefined): void => {
    const code = got?.['code'] ?? undefined;
    if (typeof wanted === 'string' || wanted === undefined) {
      differ(`${what} code`, wanted, code);
    } else if (typeof code !== 'string' || !wanted.includes(code)) {
      differences.push(`${what} code: expected one of ${wanted.join(', ')}, got ${String(code)}`);
      return;
    }
    if (wantedTransient !== undefined) differ(`${what} transient`, wantedTransient, got?.['transient']);
    else if (typeof wanted !== 'string' && wanted !== undefined) differ(`${what} transient`, TRANSIENT_CODES.has(code as string), got?.['transient']);
  };
  // A report an adapter builds may hold anything, so each member is read as it may be.
  const attestations: unknown[] = Array.isArray(report.attestations) ? report.attestations : [];
  differ('attestations reported', expected.attestations.length, attestations.length);
  expected.attestations.forEach((wanted, index) => {
    if (index >= attestations.length) return;
    const got = attestations[index] as Partial<Record<string, unknown>> | null;
    if (got?.['recognized'] != null) differ(`attestation ${index} recognized`, wanted.recognized, got['recognized']);
    differ(`attestation ${index} checked`, wanted.checked, got?.['checked']);
    differ(`attestation ${index} verified`, wanted.verified, got?.['verified']);
    differInCode(`attestation ${index}`, wanted.code, wanted.transient, got);
  });
  // A vector that states no requirements gave the verifier none, so a report of any is another report.
  const requirements: unknown[] = Array.isArray(report.requiredAttestations) ? report.requiredAttestations : [];
  const wantedRequirements = expected.requiredAttestations ?? [];
  differ('requirements reported', wantedRequirements.length, requirements.length);
  wantedRequirements.forEach((wanted, index) => {
    if (index >= requirements.length) return;
    const got = requirements[index] as Partial<Record<string, unknown>> | null;
    differ(`requirement ${index} met`, wanted.met, got?.['met']);
    if (wanted.met && got?.['met'] === true) differ(`requirement ${index} forCaller`, wanted.forCaller, got['forCaller']);
    if (!wanted.met && got?.['met'] === false) differInCode(`requirement ${index}`, wanted.code, wanted.transient, got);
  });
  if (expected.verifiedCapabilities !== undefined) {
    const capabilities: unknown[] = Array.isArray(report.verifiedCapabilities) ? report.verifiedCapabilities : [];
    differ('verified capabilities reported', expected.verifiedCapabilities.length, capabilities.length);
    expected.verifiedCapabilities.forEach((wanted, index) => {
      if (index < capabilities.length) differ(`verified capability ${index}`, wanted, capabilities[index]);
    });
  }
  differInCode('Card', expected.code, expected.transient, report as unknown as Partial<Record<string, unknown>>);
  if (expected.didResolutions !== undefined) differ('DID resolutions', expected.didResolutions, resolutions);
  return differences.length === 0 ? undefined : differences.join('; ');
}

/** JSON text of `value` with each object's members in code-point order, so two values compare by what they hold. */
function canonicalText(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((each) => canonicalText(each ?? null)).join(',')}]`;
  if (typeof value === 'object' && value !== null) {
    const members = Object.entries(value as Record<string, unknown>)
      .filter(([, each]) => each !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${members.map(([name, each]) => `${JSON.stringify(name)}:${canonicalText(each)}`).join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/**
 * Where `result`, what an adapter returns for an `agent-deployment` or `workload-identity` vector,
 * differs from `expected`, what the vector says a verifier reports, or `undefined` when it does not.
 * The `code` is compared always, an absent one meaning none, and a code `expected` gives as a list
 * is met by any code it holds; `transient` where `expected` gives it, and, beside a list that
 * gives none, as {@link WORKLOAD_TRANSIENT_CODES} says of the code the result gives. `deployment`
 * and `identity` are compared as JSON, member by member, where `expected` gives them, and
 * `didResolutions` with `resolutions`, the number of times the runner counted the adapter calling
 * its `resolveDid`, where it gives that.
 */
export function workloadReportMismatch(result: AdapterResult, expected: WorkloadExpectation, resolutions: number): string | undefined {
  const differences: string[] = [];
  const code: unknown = result.code ?? undefined;
  const wanted = expected.code;
  if (typeof wanted === 'string' || wanted === undefined) {
    if (wanted !== code) differences.push(`code: expected ${String(wanted)}, got ${String(code)}`);
  } else if (typeof code !== 'string' || !wanted.includes(code)) {
    differences.push(`code: expected one of ${wanted.join(', ')}, got ${String(code)}`);
  }
  if (differences.length === 0 && code !== undefined) {
    const transient = expected.transient ?? (typeof wanted === 'string' || wanted === undefined ? undefined : WORKLOAD_TRANSIENT_CODES.has(code as string));
    if (transient !== undefined && transient !== (result.transient ?? undefined)) {
      differences.push(`transient: expected ${String(transient)}, got ${String(result.transient)}`);
    }
  }
  for (const member of ['deployment', 'identity'] as const) {
    if (expected[member] === undefined) continue;
    const wantedText = canonicalText(expected[member]);
    const gotText = result[member] === undefined ? 'nothing' : canonicalText(result[member]);
    if (wantedText !== gotText) differences.push(`${member}: expected ${wantedText}, got ${gotText}`);
  }
  if (expected.didResolutions !== undefined && expected.didResolutions !== resolutions) {
    differences.push(`DID resolutions: expected ${expected.didResolutions}, got ${resolutions}`);
  }
  return differences.length === 0 ? undefined : differences.join('; ');
}

/**
 * Why `result` fails `vector` although its outcome is the vector's `expected`,
 * or `undefined` when it does not: an `entity-card` vector that states
 * `expectedReport` needs a `report` that matches it, and one the reference suite gives a
 * `referenceReport` needs one that matches that too. An `agent-deployment` or `workload-identity`
 * vector needs a result that matches its `expectedReport`, and its `referenceReport` where it has one
 * ({@link workloadReportMismatch}).
 */
function reportMismatch(vector: ConformanceVector, result: AdapterResult, resolutions: number): string | undefined {
  if (vector.category === 'agent-deployment' || vector.category === 'workload-identity') {
    const what = vector.category === 'agent-deployment' ? 'deployment credential' : 'workload identity';
    const normative = vector.expectedReport === undefined ? undefined : workloadReportMismatch(result, vector.expectedReport as WorkloadExpectation, resolutions);
    if (normative !== undefined) return `another report of the ${what}: ${normative}`;
    const reference = vector.referenceReport === undefined ? undefined : workloadReportMismatch(result, vector.referenceReport as WorkloadExpectation, resolutions);
    return reference === undefined ? undefined : `another report of the ${what} than the reference suite's: ${reference}`;
  }
  if (vector.category !== 'entity-card') return undefined;
  const expected = vector.expectedReport as EntityCardExpectation | undefined;
  if (expected === undefined && vector.referenceReport === undefined) return undefined;
  const report: unknown = result.report;
  if (typeof report !== 'object' || report === null) {
    return 'no report of the Card: this vector states what a verifier reports of it, so the adapter must return its report (AdapterResult.report) on either outcome';
  }
  const mismatch = expected === undefined ? undefined : entityCardReportMismatch(report as EntityCardReport, expected, resolutions);
  if (mismatch !== undefined) return `another report of the Card: ${mismatch}`;
  const reference = vector.referenceReport === undefined ? undefined : entityCardReportMismatch(report as EntityCardReport, vector.referenceReport as EntityCardExpectation, resolutions);
  return reference === undefined ? undefined : `another report of the Card than the reference suite's: ${reference}`;
}

/**
 * Run every vector through the adapter and aggregate the report.
 *
 * A thrown error from an adapter method is recorded as `actual: 'error'` and
 * counts as a mismatch — adapters are required to be fail-closed and return
 * `{ outcome: 'fail' }` rather than throw. A vector of an optional category the
 * adapter has no method for is recorded as `actual: 'skipped'`, and counted in
 * `skipped`, neither passed nor failed. The adapter's `roles` and its two optional methods are
 * each read once: a `roles` that is not valid is reported in `rolesError`, and an optional method
 * that throws when read is an `error` for each vector of its category, as a method that throws is.
 */
export async function runConformance(
  adapter: ConformanceAdapter,
  vectors: ConformanceVector[],
): Promise<ConformanceReport> {
  const results: VectorRunResult[] = [];
  const roles = readRoles(adapter);
  // Each optional method is read from the adapter once, at the first vector that needs it, and what
  // reading it gave or threw is kept, so every vector of the category is held to the same reading.
  const read = new Map<OptionalMethod, { method: unknown } | { threw: unknown }>();
  const optionalMethod = (name: OptionalMethod): unknown => {
    let reading = read.get(name);
    if (reading === undefined) {
      try {
        reading = { method: adapter[name] as unknown };
      } catch (error) {
        reading = { threw: error };
      }
      read.set(name, reading);
    }
    if ('threw' in reading) throw reading.threw;
    return reading.method;
  };

  for (const vector of vectors) {
    let result: AdapterResult | undefined;
    let actual: ExpectedOutcome | 'error' | 'skipped';
    let detail: string | undefined;
    const resolutions = { count: 0 };
    try {
      const optional = OPTIONAL_CATEGORIES[vector.category];
      const method = optional === undefined ? undefined : optionalMethod(optional.method);
      if (optional !== undefined && method === undefined) {
        // A declared role whose method did not land fails; an undeclared one is skipped, with the reason.
        const missing = missingMethod(optional, roles);
        results.push({
          id: vector.id, category: vector.category, description: vector.description, expected: vector.expected,
          actual: missing.fails ? 'error' : 'skipped', ok: false, detail: missing.why,
        });
        continue;
      }
      result = await dispatch(adapter, vector, resolutions, method);
      actual = result.outcome;
      detail = result.detail;
    } catch (error) {
      actual = 'error';
      detail = `adapter threw: ${error instanceof Error ? error.message : String(error)}`;
    }
    let ok = actual === vector.expected;
    const mismatch = ok && result !== undefined ? reportMismatch(vector, result, resolutions.count) : undefined;
    if (mismatch !== undefined) {
      ok = false;
      detail = mismatch;
    }
    results.push({
      id: vector.id,
      category: vector.category,
      description: vector.description,
      expected: vector.expected,
      actual,
      ok,
      detail,
    });
  }

  const passed = results.filter((r) => r.ok).length;
  const skipped = results.filter((r) => r.actual === 'skipped').length;
  const executed = results.length - skipped;
  const failed = executed - passed;
  const allMatched = executed > 0 && failed === 0;
  const skippedCategories = [...new Set(results.filter((r) => r.actual === 'skipped').map((r) => r.category))].sort();

  return {
    adapter: adapter.name,
    total: results.length,
    passed,
    failed,
    skipped,
    results,
    executed,
    skippedCategories,
    declaredRoles: roles.declared,
    ...(roles.error === undefined ? {} : { rolesError: roles.error }),
    status: failed > 0 ? 'fail' : executed === 0 ? 'no_checks_run' : skipped > 0 ? 'pass_with_skips' : 'pass',
    allMatched,
    allSelectedPassed: allMatched && skipped === 0,
  };
}

/** Render a human-readable report suitable for CI logs. */
export function formatReport(report: ConformanceReport): string {
  const lines: string[] = [];
  lines.push(`KYA-OS Conformance — adapter: ${report.adapter}`);
  lines.push('');
  for (const r of report.results) {
    const mark = r.ok ? 'PASS' : r.actual === 'skipped' ? 'SKIP' : 'FAIL';
    lines.push(`  [${mark}] ${r.id} (${r.category}) — expected ${r.expected}, got ${r.actual}`);
    // A skipped vector's reason is its category's, so it is said once below.
    if (!r.ok && r.detail && r.actual !== 'skipped') {
      lines.push(`         ${r.detail}`);
    }
  }
  lines.push('');
  lines.push(
    `Total: ${report.total}  Passed: ${report.passed}  Failed: ${report.failed}${report.skipped > 0 ? `  Skipped: ${report.skipped}` : ''}`,
  );
  for (const category of report.skippedCategories) {
    const skipped = report.results.filter((r) => r.category === category && r.actual === 'skipped');
    lines.push(`Skipped ${category} (${skipped.length}): ${skipped[0]?.detail ?? 'no method for the category'}`);
  }
  if (report.rolesError !== undefined) lines.push(`Invalid roles: ${report.rolesError}`);
  const verdict = {
    pass: 'PASS (all selected vectors matched)',
    pass_with_skips: 'PASS WITH SKIPS (all executed checks matched)',
    no_checks_run: 'NO CHECKS RUN',
    fail: 'FAIL',
  };
  lines.push(`RESULT: ${verdict[report.status]}`);
  return lines.join('\n');
}
