/**
 * The check runner the executable contracts share: the audit provider contracts
 * (`@kya-os/mcp/audit/testing`) and the did:webvh version store contract
 * (`@kya-os/mcp/delegation/testing`). Each contract keeps its own report type;
 * every check in one has this shape.
 */

/** One check of a contract, as its report lists it. */
export interface ContractCheckResult {
  name: string;
  /**
   * Whether the check did not fail. True for a check that was not run, which
   * `skipped` then says, so it never fails the report.
   */
  passed: boolean;
  error?: unknown;
  /** Set when the check was not run, to the reason and what to give the contract to run it. */
  skipped?: string;
}

/** Throws `message` unless `condition` holds. */
export function expectContract(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

/** Runs `execute` as the check `name`, and adds to `checks` whether it passed, with its error when it did not. */
export async function check(
  checks: ContractCheckResult[],
  name: string,
  execute: () => Promise<void>,
): Promise<void> {
  try {
    await execute();
    checks.push({ name, passed: true });
  } catch (error) {
    checks.push({ name, passed: false, error });
  }
}

/** Records the check `name` as not run, for `reason`. */
export function skip(checks: ContractCheckResult[], name: string, reason: string): void {
  checks.push({ name, passed: true, skipped: reason });
}
