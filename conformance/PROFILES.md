# Test a capability

Use `pnpm run conformance --tier core` for the 86 Core tests. For the full suite, run `pnpm run conformance --tier all`. These are the two runs that support [suite conformance claims](../CONFORMANCE.md#two-tier-conformance-model-suite-1180).

## Choose a profile

A profile selects existing vectors from both tiers for a capability you implement. The [profile map](./profile-map.json) v1.0.0 pins the version of each selection independently of suite v1.18.0.

| Capability | Profile | Core | Adversarial | Total | What you test |
|---|---|---:|---:|---:|---|
| MCP Binding | `mcp@1.0.0` | 2 | 5 | 7 | [MCP call formats, request hashes and response envelopes](../SPEC.md) |
| Entity Card | `card@1.1` | 18 | 289 | 307 | [Card structure, attestations, request proofs and response binding](../SPEC-ENTITY-CARD.md) |
| Audit Integrity | `audit@1` | 6 | 1 | 7 | [Event digests, inclusion and consistency proofs](../AUDITABILITY.md) |
| Workload Identity | `workload@1.0.0` | 0 | 122 | 122 | [Workload identities and deployment credentials](../SPEC-WORKLOAD.md) |

The [Core verification requirements](../CONFORMANCE.md#core-verification-requirements) apply to both suite claims. The Entity Card profile includes 10 Core Card cases, seven Card proof cases and one response proof shared with Identity. The Audit Integrity profile reuses all six Core audit cases and adds one key ordering check. Running a profile alone cannot establish either suite claim or an assurance level.

**Identity, Proofs & Delegation** is an explorer filter only. It groups 221 vectors across both tiers, including five response binding cases shared with Entity Card. Eight negotiation cases remain in Core outside the filters.

## Run the local harness

From an SDK checkout with dependencies installed, choose the command that matches your question.

```sh
# Verify the published MCP binding cases
pnpm run conformance --profile mcp

# Run the Adversarial cases for Entity Card
pnpm run conformance --profile card --tier adversarial

# Test a specific workload role
pnpm run conformance --profile workload --role workload-verifier

# Record a combined result with explicit profile versions
node --import tsx conformance/bin.ts --profile mcp@1.0.0,card@1.1 --json > report.json
```

Separate profiles with commas to run each matching ID once. Omit `@version` to use the version pinned by this map. Use `--tier` to narrow your selection and `--role` to select a role within a single profile. Each requested profile must contribute at least one case. The CLI rejects duplicates, unknown versions and combinations with `--category` or `--reference`.

Workload Identity covers `workload-verifier` (71 cases) and `deployment-verifier` (51 cases). All 122 are in the Adversarial tier. Each role requires its own cases. MCP Binding, Entity Card and Audit Integrity use the `verifier` role. Issuance requires separate evidence, as do the [Audit Assurance Profile levels](../CONFORMANCE.md#audit-assurance-profile-conformance).

## Test your own verifier

The CLI runs the reference implementation. To test your own verifier, pass its methods to the same runner. This helper accepts an Audit Integrity verifier and runs the seven published audit cases.

```ts
import { loadVectors } from "./conformance/loader.js";
import { selectProfiles } from "./conformance/profiles.mjs";
import { runConformance } from "./conformance/runner.js";
import type { ConformanceAdapter, PartialConformanceAdapter } from "./conformance/types.js";

export async function checkAudit(verifyAuditIntegrity: ConformanceAdapter["verifyAuditIntegrity"]) {
  const adapter: PartialConformanceAdapter = { name: "my-verifier", verifyAuditIntegrity };
  const { vectors, selection } = selectProfiles(loadVectors(), { profile: "audit@1" });
  return { ...await runConformance(adapter, vectors), selection };
}
```

A missing method normally skips its cases. A declared workload role with a missing method fails its cases. Invalid role declarations also fail missing workload checks. See the [adapter contract](../CONFORMANCE.md#running-the-harness-against-your-implementation).

## Report a result

Check the exact selected IDs and require `allSelectedPassed` with zero skips. Save the CLI JSON report with the profile versions, role, tier, map version and map hash from `selection`, and the suite hashes from `manifest`. For a suite claim, run the complete tier without profile filters.
