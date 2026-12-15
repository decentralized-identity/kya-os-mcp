/**
 * The executable contract of a did:webvh version store, `@kya-os/mcp/delegation/testing`: it passes
 * the library's own store, and fails each kind of store that lets a DID be rolled back.
 */

import { describe, expect, it } from 'vitest';
import {
  lastVersionOf,
  webvhVersionRefusal,
  WebvhVersionsSeen,
  type CheckedWebvhLog,
  type SeenWebvhVersion,
  type WebvhVersionStore,
} from '../did-webvh-seen.js';
import {
  assertWebvhVersionStoreContract,
  evaluateWebvhVersionStoreContract,
  type WebvhVersionStoreContractReport,
} from '../testing/index.js';
import { turn } from './helpers/webvh-records.js';

const FIRST_LOGS_AT_ONCE = 'takes one of several first logs of a DID admitted at once';
const FORKS_AT_ONCE = 'takes one of several forks of the version kept admitted at once';
const LENGTHS_AT_ONCE = 'never moves the version kept back when logs of several lengths are admitted at once';
const SHARED = 'shares the versions it keeps with every store createStore makes';
const SHARED_TIMES = 'shares the times it keeps with every store createStore makes';
const FAILING = 'fails, rather than answers, when its storage fails';

const failed = (report: WebvhVersionStoreContractReport): string[] => report.checks.filter((item) => !item.passed).map((item) => item.name);
const errorOf = (report: WebvhVersionStoreContractReport, name: string): string => String(report.checks.find((item) => item.name === name)?.error);
const rejecting = async (): Promise<never> => {
  throw new Error('the storage is down');
};

/** A store over `kept` that reads the version kept and keeps its own in two steps, a turn of the event loop apart. */
function twoStepStore(kept = new Map<string, SeenWebvhVersion>()): WebvhVersionStore {
  return {
    async admit(did: string, log: CheckedWebvhLog) {
      await turn();
      const refusal = webvhVersionRefusal(kept.get(did), log);
      if (refusal !== undefined) return refusal;
      await turn();
      kept.set(did, lastVersionOf(log));
      return undefined;
    },
    async lastSeen(did: string) {
      await turn();
      return kept.get(did);
    },
  };
}

describe('evaluateWebvhVersionStoreContract', () => {
  it('passes the in-memory store, made once and shared, and skips the failing-storage check unless given a store for it', async () => {
    const store = new WebvhVersionsSeen();
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toEqual([]);
    expect(report.passed).toBe(true);
    expect(report.checks).toHaveLength(15);
    expect(report.checks.filter((item) => item.skipped !== undefined)).toEqual([
      { name: FAILING, passed: true, skipped: expect.stringMatching(/fixtures\.createFailingStore/) },
    ]);
  });

  it('runs again against storage that holds a run\'s records, each run on DIDs of its own', async () => {
    const store = new WebvhVersionsSeen();
    expect((await evaluateWebvhVersionStoreContract(() => store)).passed).toBe(true);
    expect((await evaluateWebvhVersionStoreContract(() => store)).passed).toBe(true);
  });

  it('fails a store that reads the version kept and keeps its own in two steps', async () => {
    const store = twoStepStore();
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toEqual([FIRST_LOGS_AT_ONCE, FORKS_AT_ONCE, LENGTHS_AT_ONCE]);
    expect(report.passed).toBe(false);
    expect(errorOf(report, FIRST_LOGS_AT_ONCE)).toMatch(/admit took 8 of 8 first logs of a DID admitted at once, not one/);
    expect(errorOf(report, LENGTHS_AT_ONCE)).toMatch(/lastSeen answered \{"number":4,"versionId":"4-a","deactivated":false\}, not \{"number":8/);
  });

  it('fails a store that each process keeps apart, rather than one over storage they share', async () => {
    const report = await evaluateWebvhVersionStoreContract(() => new WebvhVersionsSeen());
    expect(failed(report)).toEqual([FIRST_LOGS_AT_ONCE, FORKS_AT_ONCE, SHARED, SHARED_TIMES]);
    expect(errorOf(report, SHARED)).toMatch(/lastSeen answered undefined, not \{"number":2/);
  });

  it('skips the status list checks, as one, for a store with no admitStatusList, and runs them for one that has it', async () => {
    const kept = new Map<string, SeenWebvhVersion>();
    const plain: WebvhVersionStore = {
      admit: (did, log) => {
        const refusal = webvhVersionRefusal(kept.get(did), log);
        if (refusal === undefined) kept.set(did, lastVersionOf(log));
        return refusal;
      },
      lastSeen: (did) => kept.get(did),
    };
    const report = await evaluateWebvhVersionStoreContract(() => plain);
    expect(report.checks.filter((item) => item.skipped !== undefined).map((item) => item.name)).toEqual(['keeps the newest time of a status list', FAILING]);
    const withLists = await evaluateWebvhVersionStoreContract(() => new WebvhVersionsSeen());
    expect(withLists.checks.filter((item) => item.name.includes('status list') || item.name.includes('times')).every((item) => item.skipped === undefined)).toBe(true);
  });

  it('fails a store that keeps whatever time of a status list it is given last, refusing none', async () => {
    const times = new Map<string, number>();
    const store: WebvhVersionStore = { admit: () => undefined, lastSeen: () => undefined, admitStatusList: (key, time) => (times.set(key, time), undefined) };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toContain('takes the first time of a status list, and one that is equal or newer, and refuses an older time, keeping the newest');
  });

  it('fails a store that keeps whatever log it is given last, refusing none', async () => {
    const kept = new Map<string, SeenWebvhVersion>();
    const store: WebvhVersionStore = {
      admit: (did, log) => {
        kept.set(did, lastVersionOf(log));
        return undefined;
      },
      lastSeen: (did) => kept.get(did),
    };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toEqual([
      'refuses a log that ends before the version kept, and keeps that version',
      'refuses a log that holds another entry at the version kept, or before it',
      'keeps a deactivation, and refuses a later log that does not end in it',
      FIRST_LOGS_AT_ONCE,
      FORKS_AT_ONCE,
      LENGTHS_AT_ONCE,
      SHARED,
    ]);
    expect(errorOf(report, 'refuses a log that ends before the version kept, and keeps that version')).toMatch(
      /admit answered undefined for a log that ends before the version kept, not a reason/,
    );
  });

  it('fails a store that forgets a deactivation', async () => {
    const memory = new WebvhVersionsSeen();
    const store: WebvhVersionStore = {
      admit: (did, log) => memory.admit(did, { ...log, deactivated: false }),
      lastSeen: (did) => memory.lastSeen(did),
    };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toEqual(['keeps a deactivation, and refuses a later log that does not end in it']);
    expect(errorOf(report, 'keeps a deactivation, and refuses a later log that does not end in it')).toMatch(/"deactivated":false\}, not \{.*"deactivated":true\}/);
  });

  it('fails a store that keeps a deactivation but takes a later log that does not end in it', async () => {
    const kept = new Map<string, SeenWebvhVersion>();
    const store: WebvhVersionStore = {
      admit: (did, log) => {
        const seen = kept.get(did);
        const refusal = webvhVersionRefusal(seen && { ...seen, deactivated: false }, log);
        if (refusal === undefined) kept.set(did, lastVersionOf(log));
        return refusal;
      },
      lastSeen: (did) => kept.get(did),
    };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toEqual(['keeps a deactivation, and refuses a later log that does not end in it']);
    expect(errorOf(report, 'keeps a deactivation, and refuses a later log that does not end in it')).toMatch(
      /admit answered undefined for a later log that does not end in the deactivation kept, not a reason/,
    );
  });

  it('fails a store that answers the number of a version kept as a string', async () => {
    const memory = new WebvhVersionsSeen();
    const store: WebvhVersionStore = {
      admit: (did, log) => memory.admit(did, log),
      lastSeen: (did) => {
        const seen = memory.lastSeen(did);
        return seen && ({ ...seen, number: String(seen.number) } as unknown as SeenWebvhVersion);
      },
    };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(failed(report)).toContain('takes the first log of a DID, and keeps its last version');
    expect(failed(report)).not.toContain('keeps no version of a DID no log of which was admitted');
    expect(errorOf(report, 'takes the first log of a DID, and keeps its last version')).toMatch(/lastSeen answered \{"number":"3"/);
  });

  it('fails a store that answers the number of a version kept as a bigint, as a driver may read a bigint column', async () => {
    const memory = new WebvhVersionsSeen();
    const store: WebvhVersionStore = {
      admit: (did, log) => memory.admit(did, log),
      lastSeen: (did) => {
        const seen = memory.lastSeen(did);
        return seen && ({ ...seen, number: BigInt(seen.number) } as unknown as SeenWebvhVersion);
      },
    };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(errorOf(report, 'takes the first log of a DID, and keeps its last version')).toMatch(/lastSeen answered \{"number":"3n"/);
  });

  it('names in a check\'s error an answer that is not JSON, rather than failing to write it', async () => {
    const circular: Record<string, unknown> = { number: 3 };
    circular['self'] = circular;
    const store: WebvhVersionStore = {
      admit: () => Symbol('taken') as never,
      lastSeen: () => circular as never,
    };
    const report = await evaluateWebvhVersionStoreContract(() => store);
    expect(errorOf(report, 'keeps no version of a DID no log of which was admitted')).toMatch(/lastSeen answered \[object Object\] for a DID/);
    expect(errorOf(report, 'takes the first log of a DID, and keeps its last version')).toMatch(/admit answered Symbol\(taken\) for the first log of a DID/);
  });

  it('fails a store that answers, rather than fails, when its storage fails, and passes one that rejects or throws', async () => {
    const store = new WebvhVersionsSeen();
    const answersAdmit = await evaluateWebvhVersionStoreContract(() => store, {
      createFailingStore: () => ({ admit: async () => undefined, lastSeen: rejecting }),
    });
    expect(failed(answersAdmit)).toEqual([FAILING]);
    expect(errorOf(answersAdmit, FAILING)).toMatch(/admit answered undefined when its storage failed: it must throw or reject/);
    const answersLastSeen = await evaluateWebvhVersionStoreContract(() => store, {
      createFailingStore: () => ({ admit: rejecting, lastSeen: async () => undefined }),
    });
    expect(errorOf(answersLastSeen, FAILING)).toMatch(/lastSeen answered undefined when its storage failed/);
    const fails = await evaluateWebvhVersionStoreContract(() => store, {
      createFailingStore: async () => ({
        admit: rejecting,
        lastSeen: () => {
          throw new Error('the storage is down');
        },
      }),
    });
    expect(fails.checks.find((item) => item.name === FAILING)).toEqual({ name: FAILING, passed: true });
    expect(fails.passed).toBe(true);
  });
});

describe('assertWebvhVersionStoreContract', () => {
  it('throws an AggregateError of the errors of the checks that failed, naming them, and nothing for a report without one', () => {
    expect(() =>
      assertWebvhVersionStoreContract({ passed: true, checks: [{ name: 'a', passed: true }, { name: 'b', passed: true, skipped: 'not given' }] }),
    ).not.toThrow();
    const first = new Error('first');
    const second = new Error('second');
    let thrown: unknown;
    try {
      assertWebvhVersionStoreContract({
        passed: false,
        checks: [{ name: 'a', passed: false, error: first }, { name: 'b', passed: true }, { name: 'c', passed: false, error: second }],
      });
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(AggregateError);
    expect((thrown as AggregateError).message).toBe('did:webvh version store contract failed: a, c');
    expect((thrown as AggregateError).errors).toEqual([first, second]);
  });
});
