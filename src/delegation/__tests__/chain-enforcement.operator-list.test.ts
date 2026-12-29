/**
 * The operator's list (`ChainEnforcementDeps.operatorList`): the server's own denials, asked about
 * every credential of a chain that has verified, root first, once the revocation checker has let
 * each of them pass, by the credential's id (`grantId`, as SPEC §7.8 reads it from the form it came
 * in) and the DID it was granted to (`agentDid`). Only a literal `false` lets the chain pass: `true`
 * refuses it as `delegation_revoked`, a throw or any other answer as `status_unavailable`, and no
 * answer within `dependencyTimeoutMs` as `deadline_exceeded`, so a list that cannot be read refuses.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { validateDelegationChain, type ChainEnforcementDeps } from "../chain-enforcement.js";
import type { OperatorList, OperatorListEntry } from "../operator-list.js";
import type { DelegationCredential } from "../../types/protocol.js";
import { DEADLINES, type Hang } from "../../__tests__/utils/deadlines.js";
import { NOT_BOOLEANS } from "../../__tests__/utils/revocation-answers.js";
import { WITHHELD_SUFFIX } from "../../utils/thrown-words.js";
import { baseDeps, chainOfThree, resolving } from "./helpers/chain-fixtures.js";

afterEach(() => {
  vi.useRealTimers();
});

/** The runtime's `setImmediate`, kept from before any test fakes the timers. */
const realSetImmediate = setImmediate;

/** Twenty turns of the real event loop, for work the fake clock does not drive. */
async function realTurns(): Promise<void> {
  for (let turn = 0; turn < 20; turn += 1) await new Promise<void>((resolve) => realSetImmediate(resolve));
}

/** A compact JWS whose payload is `payload`, as the middleware keeps a VC-JWT leaf's: its signature is not read here. */
const compact = (payload: Record<string, unknown>) =>
  [{ alg: "EdDSA" }, payload].map((part) => Buffer.from(JSON.stringify(part)).toString("base64url")).join(".") + ".c2ln";

/**
 * A chain of three: a root whose credential has an id of its own, a middle hop with none, so it is
 * asked by its delegation's id, and a leaf that came as a VC-JWT whose `vc` has no id, so it is
 * asked by the JWT's `jti`.
 */
function chain() {
  const three = chainOfThree();
  const root: DelegationCredential = { ...three.root, id: "urn:uuid:root-grant" };
  const middle = three.middle;
  const jwt = compact({ vc: { credentialSubject: { delegation: { id: "leaf" } } }, jti: "urn:uuid:leaf-grant" });
  const leaf: DelegationCredential = { ...three.leaf, proof: { type: "JwtProof2020", jwt } } as DelegationCredential;
  return { root, middle, leaf };
}

/** What the list is asked about each credential of {@link chain}, root first. */
const ENTRIES: readonly OperatorListEntry[] = [
  { grantId: "urn:uuid:root-grant", agentDid: "did:agent" },
  { grantId: "middle", agentDid: "did:sub" },
  { grantId: "urn:uuid:leaf-grant", agentDid: "did:tool" },
];

/** A list that answers each entry by `answer`, and the entries it was asked about, in order. */
function listAnswering(answer: (entry: OperatorListEntry) => unknown) {
  const asked: OperatorListEntry[] = [];
  const list: OperatorList = {
    isDenied: async (entry) => {
      asked.push(entry);
      return answer(entry) as boolean;
    },
  };
  return { list, asked };
}

/** The walk of {@link chain}'s leaf, with `deps` over a resolver that returns its root and middle. */
async function walk(deps: Partial<ChainEnforcementDeps>) {
  const { root, middle, leaf } = chain();
  const result = await validateDelegationChain(leaf, { ...resolving([root, middle]), ...deps });
  return { result, evaluated: [root, middle, leaf] };
}

/**
 * What `work` has come to on a faked clock, 1 ms before `ms` and at `ms` from when it first asks
 * the dependency it is handed, one that never answers, or from when it settled without asking it:
 * `pending`, or the value it settled to, once it has had a few real turns to settle in; and how
 * many timers it left behind. Work that never settles is read as `pending`, never waited on.
 */
async function byTheClock<T>(ms: number, work: (hang: Hang) => Promise<T>) {
  vi.useFakeTimers();
  let asked!: () => void;
  const reached = new Promise<void>((resolve) => {
    asked = resolve;
  });
  let settled: { value: T } | undefined;
  const done = work(() => {
    asked();
    return new Promise<never>(() => undefined);
  }).then((value) => {
    settled = { value };
  });
  await Promise.race([reached, done]);
  await vi.advanceTimersByTimeAsync(ms - 1);
  await Promise.race([done, realTurns()]);
  const before = settled === undefined ? "pending" : settled.value;
  await vi.advanceTimersByTimeAsync(1);
  await Promise.race([done, realTurns()]);
  return { before, at: settled === undefined ? "pending" : settled.value, timers: vi.getTimerCount() };
}

/** The refusal of {@link chain} with `code` and `reason`. */
const refused = (code: string, reason: string, transient: boolean, evaluated: readonly DelegationCredential[]) => ({
  valid: false,
  reason,
  code,
  transient,
  evaluated,
});

describe("the operator's list", () => {
  it("is asked about every credential, root first, after the revocation checker, by its grant id and the DID it was granted to", async () => {
    const order: string[] = [];
    const operatorList: OperatorList = {
      isDenied: async (entry) => {
        order.push(`list ${entry.grantId} ${entry.agentDid}`);
        return false;
      },
    };
    const revocationChecker = {
      isRevoked: async (id: string) => {
        order.push(`revocation ${id}`);
        return { revoked: false };
      },
    };
    const { result } = await walk({ operatorList, revocationChecker });
    expect({ valid: result.valid, order }).toEqual({
      valid: true,
      order: [
        "revocation root",
        "revocation middle",
        "revocation leaf",
        ...ENTRIES.map(({ grantId, agentDid }) => `list ${grantId} ${agentDid}`),
      ],
    });
  });

  it("is asked with an entry that holds the grant id and the agent DID alone", async () => {
    const { list, asked } = listAnswering(() => false);
    await walk({ operatorList: list });
    expect(asked).toEqual(ENTRIES);
  });

  it("refuses the chain as delegation_revoked when it denies the root, a delegated hop or the leaf, and is asked no further", async () => {
    const denied = [
      [0, 'Delegation "leaf" is denied by the operator\'s list via ancestor "root"'],
      [1, 'Delegation "leaf" is denied by the operator\'s list via ancestor "middle"'],
      [2, 'Delegation "leaf" is denied by the operator\'s list'],
    ] as const;
    for (const [at, reason] of denied) {
      const { list, asked } = listAnswering((entry) => entry.grantId === ENTRIES[at]!.grantId);
      const { result, evaluated } = await walk({ operatorList: list });
      expect({ result, asked }).toEqual({
        result: { ...refused("delegation_revoked", reason, false, evaluated), operatorDenied: true },
        asked: ENTRIES.slice(0, at + 1),
      });
    }
  });

  it("refuses the chain as delegation_revoked when it denies the agent a hop was granted to", async () => {
    const { list } = listAnswering((entry) => entry.agentDid === "did:sub");
    const { result, evaluated } = await walk({ operatorList: list });
    expect(result).toEqual(
      { ...refused("delegation_revoked", 'Delegation "leaf" is denied by the operator\'s list via ancestor "middle"', false, evaluated), operatorDenied: true },
    );
  });

  it("refuses the chain as status_unavailable, transient, when it throws about the root or a delegated hop, an Error or not", async () => {
    for (const [thrown, at, id] of [[new Error("list offline"), 0, "root"], ["offline", 1, "middle"]] as const) {
      const operatorList: OperatorList = {
        isDenied: async (entry) => {
          if (entry.grantId === ENTRIES[at]!.grantId) throw thrown;
          return false;
        },
      };
      const { result, evaluated } = await walk({ operatorList });
      const why = `Operator's list check failed for delegation "${id}": the operator's list failed${WITHHELD_SUFFIX}`;
      expect(result).toEqual({ ...refused("status_unavailable", why, true, evaluated), unchecked: true });
    }
  });

  it("refuses the chain as status_unavailable, transient, when it answers anything but a boolean", async () => {
    for (const [, answer, named] of NOT_BOOLEANS) {
      for (const [at, id] of [[0, "root"], [1, "middle"]] as const) {
        const { list } = listAnswering((entry) => (entry.grantId === ENTRIES[at]!.grantId ? answer : false));
        const { result, evaluated } = await walk({ operatorList: list });
        expect(result).toEqual(
          refused(
            "status_unavailable",
            `Operator's list check failed for delegation "${id}": its answer (${named}) is neither true nor false`,
            true,
            evaluated,
          ),
        );
      }
    }
  });

  it("is not asked about a chain the revocation checker refuses, nor one whose root is not admitted", async () => {
    const { list, asked } = listAnswering(() => false);
    const revoked = await walk({ operatorList: list, revocationChecker: { isRevoked: async () => ({ revoked: true }) } });
    const unadmitted = await walk({ operatorList: list, trustedRootIssuers: ["did:other"] });
    expect({ revoked: revoked.result.code, unadmitted: unadmitted.result.code, asked }).toEqual({
      revoked: "delegation_revoked",
      unadmitted: "untrusted_root",
      asked: [],
    });
  });
});

describe.each(DEADLINES)("the operator's list, %s", (_label, option, ms, stated) => {
  it("refuses the chain as deadline_exceeded when it has not answered about the root or a delegated hop in time", async () => {
    for (const [at, id] of [[0, "root"], [1, "middle"]] as const) {
      const { before, at: settled, timers } = await byTheClock(ms, (never) =>
        walk({
          ...option,
          operatorList: { isDenied: async (entry) => (entry.grantId === ENTRIES[at]!.grantId ? never<boolean>() : false) },
        }),
      );
      vi.useRealTimers();
      const walked = typeof settled === "string" ? { result: settled, evaluated: [] } : settled;
      expect({ before, at: walked.result, timers }).toEqual({
        before: "pending",
        at: {
          ...refused(
            "deadline_exceeded",
            `Operator's list check failed for delegation "${id}": the operator's list did not answer within ${stated}`,
            true,
            walked.evaluated,
          ),
          unchecked: true,
        },
        timers: 0,
      });
    }
  });

  it("refuses the chain when its answer about the root comes after the deadline, a false one included", async () => {
    vi.useFakeTimers();
    const late: OperatorList = {
      isDenied: (entry) =>
        entry.grantId === ENTRIES[0]!.grantId
          ? new Promise<boolean>((resolve) => setTimeout(() => resolve(false), ms + 1))
          : Promise.resolve(false),
    };
    const pending = walk({ ...option, operatorList: late }).then(({ result }) => result);
    await vi.advanceTimersByTimeAsync(ms + 1);
    const result = await Promise.race([pending, realTurns().then(() => "pending" as const)]);
    const read = typeof result === "string" ? result : { valid: result.valid, code: result.valid ? undefined : result.code };
    expect(read).toEqual({ valid: false, code: "deadline_exceeded" });
  });
});
