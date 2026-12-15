/**
 * How a did:webvh resolution asks the store of the versions seen (SPEC.md §4.4.2,
 * SPEC-ENTITY-CARD.md §5.5): within what is left of its deadline, and through one pending call for
 * each DID, and for `admit` each version, however many resolutions wait on it, so that a store that
 * is slow to answer is not sent one more call for each request. A call no resolution waits on any
 * longer has its `signal` aborted, for a store that can cancel the work; one started to keep the
 * version of a log checked after its resolution's deadline runs on unwaited and is never aborted.
 * A call is asked again once it has settled, or once every resolution waiting on it has given up.
 */

import { logger } from '../logging/index.js';
import { answerWithinDeadline, describeTimeout } from '../utils/deadline.js';
import { loggedWords } from '../utils/thrown-words.js';
import type { CheckedWebvhLog, SeenWebvhVersion, WebvhVersionStore } from './did-webvh-seen.js';

/** Why a resolution is refused whose store of the versions seen gave no answer within its deadline of `timeoutMs`. */
export function storeUnansweredReason(timeoutMs: number): string {
  return `the store of the versions of did:webvh logs this verifier has seen did not answer within the ${describeTimeout(timeoutMs)} of the resolution`;
}

/** Log, for the operator, that the store of the versions seen failed for `did` with `error`. */
export function warnStoreFailed(did: string, error: unknown): void {
  logger.warn(`[kya-os] The store of the did:webvh versions seen failed for ${did}: ${loggedWords(error)}`);
}

/** One call of the store, with the resolutions waiting on it. */
interface PendingCall<T> {
  readonly answer: Promise<T>;
  readonly controller: AbortController;
  /** Whether the call is aborted once no resolution waits on it: not once a keep of a late version has joined it. */
  abortable: boolean;
  waiting: number;
  settled: boolean;
}

/** The pending calls of each store, by kind and key. */
const pendingByStore = new WeakMap<WebvhVersionStore, Map<string, PendingCall<unknown>>>();

/** Who a deadline names when the store does not answer within it. */
const STORE = 'the store of the did:webvh versions seen';

/**
 * The pending call `key` of `store`, joined, or started through `ask` when there is none, or the one
 * there is was given up by every resolution that waited on it. A call joined by one that is not to
 * be aborted is aborted no longer.
 */
function pendingCall<T>(store: WebvhVersionStore, key: string, did: string, abortable: boolean, ask: (signal: AbortSignal) => T | Promise<T>): PendingCall<T> {
  let calls = pendingByStore.get(store);
  if (calls === undefined) {
    calls = new Map();
    pendingByStore.set(store, calls);
  }
  const found = calls.get(key) as PendingCall<T> | undefined;
  if (found !== undefined && !found.controller.signal.aborted) {
    if (!abortable) found.abortable = false;
    return found;
  }
  const controller = new AbortController();
  const call: PendingCall<T> = {
    answer: Promise.resolve().then(() => ask(controller.signal)),
    controller,
    abortable,
    waiting: 0,
    settled: false,
  };
  const pending = calls;
  pending.set(key, call as PendingCall<unknown>);
  const settle = (): void => {
    call.settled = true;
    if (pending.get(key) === call) pending.delete(key);
  };
  call.answer.then(settle, (error: unknown) => {
    settle();
    // A resolution waiting on the call logs its failure; one no resolution waits on is logged here,
    // unless it was aborted, when the store's failure is the end of the work it was told to stop.
    if (call.waiting === 0 && !call.controller.signal.aborted) warnStoreFailed(did, error);
  });
  return call;
}

/** The answer of `call`, within `timeoutMs`; the call is aborted when this was the last resolution waiting on it. */
async function waitFor<T>(call: PendingCall<T>, timeoutMs: number): Promise<T> {
  call.waiting += 1;
  try {
    return await answerWithinDeadline(STORE, () => call.answer, timeoutMs);
  } finally {
    call.waiting -= 1;
    if (call.waiting === 0 && call.abortable && !call.settled) call.controller.abort();
  }
}

/**
 * The key of a call to keep `log`'s last version for `did`, pinned or not. The last versionId names
 * the whole log, whose checks hold: its entry hash is chained over every entry before it.
 */
function admitKey(did: string, log: CheckedWebvhLog, pinned: boolean): string {
  return JSON.stringify(['admit', did, log.versionIds[log.versionIds.length - 1] ?? '', log.deactivated, pinned]);
}

/** The call to keep `log`'s last version for `did`, through `store.admit`, with `pinned` said when it is. */
function admitCall(store: WebvhVersionStore, did: string, log: CheckedWebvhLog, pinned: boolean, abortable: boolean): PendingCall<string | undefined> {
  return pendingCall(store, admitKey(did, log, pinned), did, abortable, (signal) =>
    store.admit(did, log, pinned ? { pinned: true, signal } : { signal }),
  );
}

/**
 * `store.admit(did, log)`'s answer, within `timeoutMs`: rejects with a `DeadlineExceededError` when
 * the store does not answer by then, and as the store does when it fails.
 */
export function admitWithin(store: WebvhVersionStore, did: string, log: CheckedWebvhLog, pinned: boolean, timeoutMs: number): Promise<string | undefined> {
  return waitFor(admitCall(store, did, log, pinned, true), timeoutMs);
}

/**
 * Have `store` keep `log`'s last version for `did`, a log checked after its resolution's deadline,
 * waiting for no answer: the call is never aborted, and its failure is logged.
 */
export function keepVersion(store: WebvhVersionStore, did: string, log: CheckedWebvhLog, pinned: boolean): void {
  admitCall(store, did, log, pinned, false);
}

/**
 * `store.lastSeen(did)`'s answer, within `timeoutMs`: rejects with a `DeadlineExceededError` when
 * the store does not answer by then, and as the store does when it fails.
 */
export function lastSeenWithin(store: WebvhVersionStore, did: string, timeoutMs: number): Promise<SeenWebvhVersion | undefined> {
  const call = pendingCall(store, JSON.stringify(['lastSeen', did]), did, true, (signal) => store.lastSeen(did, { signal }));
  return waitFor(call, timeoutMs);
}

/**
 * `store.admitStatusList(key, time)`'s answer, within `timeoutMs`: rejects with a `DeadlineExceededError` when the store does not answer by then,
 * and as the store does when it fails. The call is made once for a list and time however many checks wait on it, and its `signal` is aborted when
 * the last of them gives up. The store must have the method.
 */
export function admitStatusListWithin(store: WebvhVersionStore, key: string, time: number, timeoutMs: number): Promise<string | undefined> {
  const call = pendingCall(store, JSON.stringify(['admitStatusList', key, time]), key, true, (signal) => store.admitStatusList!(key, time, { signal }));
  return waitFor(call, timeoutMs);
}
