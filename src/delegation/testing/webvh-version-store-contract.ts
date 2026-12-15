/**
 * The executable contract of a did:webvh version store (SPEC-ENTITY-CARD.md §5.5): what a
 * {@link WebvhVersionStore} of an operator's, such as one `createWebvhVersionStore` makes over
 * a database, must do for a verifier to hold every log of a DID to the last version any process of
 * the deployment has seen. It runs under any test framework, or none.
 *
 * Every check admits logs of a DID of its own, named for this run, so the contract can run against
 * storage that already holds records, and leaves the records it makes there. The checks that admit
 * logs of one DID at once, through several stores, fail a store that reads the version kept and
 * writes its own in two steps on most runs, but a pass does not prove a store atomic, so its `admit`
 * must also be one step by construction.
 */

import { check, expectContract, skip, type ContractCheckResult } from '../../utils/contract-check.js';
import type { CheckedWebvhLog, SeenWebvhVersion, WebvhVersionStore } from '../did-webvh-seen.js';

/** One check of the contract, as {@link WebvhVersionStoreContractReport} lists it. */
export type WebvhVersionStoreContractCheck = ContractCheckResult;

/** What {@link evaluateWebvhVersionStoreContract} found of a store. */
export interface WebvhVersionStoreContractReport {
  /** Whether every check passed, or was not run. */
  passed: boolean;
  checks: WebvhVersionStoreContractCheck[];
}

/** What the contract needs, beside the store, to run every check. */
export interface WebvhVersionStoreContractFixtures {
  /**
   * Makes the store as `createStore` makes it, over storage that fails every call, such as a
   * database client that has been closed. The contract checks that it throws, or rejects, rather
   * than answers, so that a DID is refused as unavailable while the storage is down. Without it,
   * that check is reported as skipped.
   */
  readonly createFailingStore?: () => WebvhVersionStore | Promise<WebvhVersionStore>;
}

/** How many logs of one DID the checks that admit logs at once admit, each through a store of its own. */
const CONCURRENT_ADMITS = 8;

const FAILING_STORE_CHECK = 'fails, rather than answers, when its storage fails';
const LIST_CHECKS = 'keeps the newest time of a status list';
/** A time of a status list, epoch milliseconds, which the checks of lists add to. */
const LIST_TIME = Date.UTC(2026, 11, 1, 12, 0, 0);

/**
 * Checks `createStore`'s stores against the contract, and reports each check. `createStore` makes a
 * store as each process of the deployment makes its own: over the storage they share, so that what
 * one keeps, another reads. It may answer one store each time; it should not open a connection each
 * time, since the contract closes none.
 */
export async function evaluateWebvhVersionStoreContract(
  createStore: () => WebvhVersionStore | Promise<WebvhVersionStore>,
  fixtures?: WebvhVersionStoreContractFixtures,
): Promise<WebvhVersionStoreContractReport> {
  const checks: WebvhVersionStoreContractCheck[] = [];
  const run = globalThis.crypto.randomUUID().replaceAll('-', '');
  let dids = 0;
  const newDid = (): string => `did:webvh:QmContract${run}:check-${(dids += 1)}.example`;
  let lists = 0;
  const newListKey = (): string => `statuslist:contract${run}:list-${(lists += 1)}`;
  const storesAtOnce = (): Promise<WebvhVersionStore[]> =>
    Promise.all(Array.from({ length: CONCURRENT_ADMITS }, async () => createStore()));

  await check(checks, 'keeps no version of a DID no log of which was admitted', async () => {
    const store = await createStore();
    const seen = await store.lastSeen(newDid());
    expectContract(seen === undefined, `lastSeen answered ${show(seen)} for a DID no log of which was admitted, not undefined`);
  });

  await check(checks, 'takes the first log of a DID, and keeps its last version', async () => {
    const store = await createStore();
    const did = newDid();
    expectTaken(await store.admit(did, chain(3)), 'the first log of a DID');
    await expectKept(store, did, version(3));
  });

  await check(checks, 'takes a log that extends the version kept, or ends at it', async () => {
    const store = await createStore();
    const did = newDid();
    expectTaken(await store.admit(did, chain(2)), 'the first log of a DID');
    expectTaken(await store.admit(did, chain(4)), 'a log that extends the version kept');
    await expectKept(store, did, version(4));
    expectTaken(await store.admit(did, chain(4)), 'a log that ends at the version kept');
    await expectKept(store, did, version(4));
  });

  await check(checks, 'refuses a log that ends before the version kept, and keeps that version', async () => {
    const store = await createStore();
    const did = newDid();
    expectTaken(await store.admit(did, chain(4)), 'the first log of a DID');
    expectRefused(await store.admit(did, chain(2)), 'a log that ends before the version kept');
    await expectKept(store, did, version(4));
  });

  await check(checks, 'refuses a log that holds another entry at the version kept, or before it', async () => {
    const store = await createStore();
    const did = newDid();
    expectTaken(await store.admit(did, chain(3)), 'the first log of a DID');
    expectRefused(await store.admit(did, chain(3, 'b', 3)), 'a log with another entry at the version kept');
    expectRefused(await store.admit(did, chain(5, 'b', 2)), 'a longer log with another entry before the version kept');
    await expectKept(store, did, version(3));
  });

  await check(checks, 'keeps a deactivation, and refuses a later log that does not end in it', async () => {
    const store = await createStore();
    const did = newDid();
    expectTaken(await store.admit(did, chain(1)), 'the first log of a DID');
    expectTaken(await store.admit(did, chain(2, 'a', 3, true)), 'a log that ends in a deactivation');
    await expectKept(store, did, version(2, 'a', true));
    expectRefused(await store.admit(did, chain(3)), 'a later log that does not end in the deactivation kept');
    expectRefused(await store.admit(did, chain(1)), 'a log that ends before the deactivation kept');
    expectTaken(await store.admit(did, chain(2, 'a', 3, true)), 'the log that ends in the deactivation kept');
    await expectKept(store, did, version(2, 'a', true));
  });

  await check(checks, 'takes one of several first logs of a DID admitted at once', async () => {
    const did = newDid();
    const stores = await storesAtOnce();
    const answers = await Promise.all(stores.map((store, index) => store.admit(did, chain(1, `fork${index}`, 1))));
    const taken = expectOneTaken(answers, 'first logs of a DID');
    await expectKept(stores[0]!, did, version(1, `fork${taken}`));
  });

  await check(checks, 'takes one of several forks of the version kept admitted at once', async () => {
    const did = newDid();
    const stores = await storesAtOnce();
    expectTaken(await stores[0]!.admit(did, chain(1)), 'the first log of a DID');
    const answers = await Promise.all(stores.map((store, index) => store.admit(did, chain(2, `fork${index}`, 2))));
    const taken = expectOneTaken(answers, 'forks of the version kept');
    await expectKept(stores[0]!, did, version(2, `fork${taken}`));
  });

  await check(checks, 'never moves the version kept back when logs of several lengths are admitted at once', async () => {
    const did = newDid();
    const stores = await storesAtOnce();
    // The longest first, then the shortest, then the next longest, so each shorter log races one
    // longer than it that began before it.
    const lengths = Array.from({ length: CONCURRENT_ADMITS }, (_, index) =>
      index % 2 === 0 ? CONCURRENT_ADMITS - index / 2 : (index + 1) / 2,
    );
    const answers = await Promise.all(stores.map((store, index) => store.admit(did, chain(lengths[index]!))));
    answers.forEach((answer, index) => {
      if (lengths[index] === CONCURRENT_ADMITS) expectTaken(answer, 'the longest of several logs admitted at once');
      else expectContract(answer === undefined || isRefusal(answer), `admit answered ${show(answer)}, neither undefined nor a reason`);
    });
    await expectKept(stores[0]!, did, version(CONCURRENT_ADMITS));
  });

  await check(checks, 'shares the versions it keeps with every store createStore makes', async () => {
    const did = newDid();
    const first = await createStore();
    const second = await createStore();
    expectTaken(await first.admit(did, chain(2)), 'the first log of a DID');
    await expectKept(second, did, version(2));
    expectRefused(await second.admit(did, chain(1)), 'a log that ends before the version another store kept');
  });

  const listStore = await createStore();
  if (listStore.admitStatusList === undefined) {
    skip(checks, LIST_CHECKS, 'the store has no admitStatusList, so a verifier keeps the times of status lists in memory; add it to run these checks');
  } else {
    await check(checks, 'takes the first time of a status list, and one that is equal or newer, and refuses an older time, keeping the newest', async () => {
      const store = await createStore();
      const key = newListKey();
      expectTaken(await store.admitStatusList!(key, LIST_TIME), 'the first time of a status list');
      expectTaken(await store.admitStatusList!(key, LIST_TIME), 'a time equal to the one kept');
      expectTaken(await store.admitStatusList!(key, LIST_TIME + 60_000), 'a newer time');
      expectRefused(await store.admitStatusList!(key, LIST_TIME), 'a time older than the one kept');
      expectRefused(await store.admitStatusList!(key, LIST_TIME + 59_999), 'a time a moment older than the one kept');
      expectTaken(await store.admitStatusList!(key, LIST_TIME + 60_000), 'the newest time again');
    });

    await check(checks, 'keeps the time of each status list apart, and apart from every DID', async () => {
      const store = await createStore();
      const [one, other] = [newListKey(), newListKey()];
      expectTaken(await store.admitStatusList!(one, LIST_TIME + 60_000), 'a list');
      expectTaken(await store.admitStatusList!(other, LIST_TIME), 'another list, with an older time');
      const did = newDid();
      expectTaken(await store.admit(did, chain(2)), 'the first log of a DID');
      expectRefused(await store.admitStatusList!(one, LIST_TIME), 'an older time of the first list');
      await expectKept(store, did, version(2));
    });

    await check(checks, 'shares the times it keeps with every store createStore makes', async () => {
      const key = newListKey();
      const first = await createStore();
      const second = await createStore();
      expectTaken(await first.admitStatusList!(key, LIST_TIME + 60_000), 'a time of a status list');
      expectRefused(await second.admitStatusList!(key, LIST_TIME), 'a time older than the one another store kept');
    });

    await check(checks, 'never moves the time kept back when times are admitted at once', async () => {
      const key = newListKey();
      const stores = await storesAtOnce();
      const times = stores.map((_, index) => LIST_TIME + (index % 2 === 0 ? CONCURRENT_ADMITS - index / 2 : (index + 1) / 2) * 1000);
      const answers = await Promise.all(stores.map((store, index) => store.admitStatusList!(key, times[index]!)));
      const newest = Math.max(...times);
      answers.forEach((answer, index) => {
        if (times[index] === newest) expectTaken(answer, 'the newest of several times admitted at once');
        else expectContract(answer === undefined || isRefusal(answer), `admitStatusList answered ${show(answer)}, neither undefined nor a reason`);
      });
      expectRefused(await stores[0]!.admitStatusList!(key, newest - 1000), 'a time older than the newest admitted');
    });
  }

  if (fixtures?.createFailingStore === undefined) {
    skip(checks, FAILING_STORE_CHECK, 'pass fixtures.createFailingStore, the store over storage that fails every call, to run it');
  } else {
    const createFailingStore = fixtures.createFailingStore;
    await check(checks, FAILING_STORE_CHECK, async () => {
      const store = await createFailingStore();
      const did = newDid();
      await expectFails(() => store.admit(did, chain(1)), 'admit');
      await expectFails(() => store.lastSeen(did), 'lastSeen');
      if (store.admitStatusList !== undefined) await expectFails(() => store.admitStatusList!(newListKey(), LIST_TIME), 'admitStatusList');
    });
  }

  return { passed: checks.every((item) => item.passed), checks };
}

/** Throws an `AggregateError` of the errors of the checks that failed in `report`, naming them. */
export function assertWebvhVersionStoreContract(report: WebvhVersionStoreContractReport): void {
  const failures = report.checks.filter((item) => !item.passed);
  if (failures.length > 0) {
    throw new AggregateError(
      failures.map((item) => item.error),
      `did:webvh version store contract failed: ${failures.map((item) => item.name).join(', ')}`,
    );
  }
}

/**
 * A log of `length` entries whose method checks held: entry `n`'s `versionId` is `n-a` before
 * entry `forkAt`, and `n-branch` from it.
 */
function chain(length: number, branch = 'a', forkAt = length + 1, deactivated = false): CheckedWebvhLog {
  return {
    versionIds: Array.from({ length }, (_, index) => `${index + 1}-${index + 1 < forkAt ? 'a' : branch}`),
    deactivated,
  };
}

/** The version a store keeps of a log whose last entry is `n-branch`. */
function version(number: number, branch = 'a', deactivated = false): SeenWebvhVersion {
  return { number, versionId: `${number}-${branch}`, deactivated };
}

function isRefusal(answer: unknown): boolean {
  return typeof answer === 'string' && answer !== '';
}

function expectTaken(answer: unknown, what: string): void {
  expectContract(answer === undefined, `admit answered ${show(answer)} for ${what}, not undefined: it should take it`);
}

function expectRefused(answer: unknown, what: string): void {
  expectContract(isRefusal(answer), `admit answered ${show(answer)} for ${what}, not a reason: it should refuse it`);
}

/** The index of the one log in `answers` that was taken, the others refused; throws otherwise. */
function expectOneTaken(answers: readonly unknown[], what: string): number {
  const taken = answers.flatMap((answer, index) => (answer === undefined ? [index] : []));
  expectContract(
    taken.length === 1,
    `admit took ${taken.length} of ${answers.length} ${what} admitted at once, not one: it must compare the version kept and keep its own in one step`,
  );
  answers.forEach((answer, index) => {
    if (index !== taken[0]) expectRefused(answer, `one of several ${what} admitted at once, another of which was taken`);
  });
  return taken[0]!;
}

async function expectKept(store: WebvhVersionStore, did: string, expected: SeenWebvhVersion): Promise<void> {
  const seen: unknown = await store.lastSeen(did);
  const kept = seen as Partial<SeenWebvhVersion> | null | undefined;
  expectContract(
    kept?.number === expected.number && kept.versionId === expected.versionId && kept.deactivated === expected.deactivated,
    `lastSeen answered ${show(seen)}, not ${show(expected)}`,
  );
}

async function expectFails(call: () => unknown, what: string): Promise<void> {
  let answer: unknown;
  try {
    answer = await call();
  } catch {
    return;
  }
  throw new Error(`${what} answered ${show(answer)} when its storage failed: it must throw or reject, so the DID is refused as unavailable`);
}

/** `value` as a check's message shows it: as JSON, so a number kept as a string shows its quotes. */
function show(value: unknown): string {
  if (value === undefined) return 'undefined';
  try {
    return JSON.stringify(value, (_key, item: unknown) => (typeof item === 'bigint' ? `${item}n` : item)) ?? String(value);
  } catch {
    return String(value);
  }
}
