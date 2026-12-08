import type { WebvhVersionStoreContractReport } from '@kya-os/mcp/delegation/testing';

/** Prints each check of `report`, with the error of each that failed. */
export function printReport(report: WebvhVersionStoreContractReport): void {
  for (const item of report.checks) {
    if (item.skipped !== undefined) console.log(`skip  ${item.name}: ${item.skipped}`);
    else console.log(`${item.passed ? 'pass' : 'FAIL'}  ${item.name}`);
    if (!item.passed) console.log(`      ${String(item.error)}`);
  }
}
