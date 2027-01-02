/**
 * Holding a status list whose proof verified to the newest time a verifier has seen of it (`../utils/statuslist-newest.ts`).
 *
 * The newest time is kept in the verifier's {@link WebvhVersionStore}, the one that keeps the did:webvh versions seen, so that the times
 * outlive the process and every process of a deployment shares them where the store is over shared storage. A store with no
 * `admitStatusList` keeps none: the process's {@link sharedWebvhVersionsSeen} keeps them in memory then, which a restart loses.
 *
 * When a list arrives that is older than one the verifier holds, and the newer one's window still runs, the newer one answers: a cache or
 * a replica that is behind serves such a list for the minute after each new one, and that is neither a replay nor an outage. When the
 * newer one is not held, as after a restart, the older list is refused, as one older than the time the store kept.
 */

import { logger } from '../logging/index.js';
import { DeadlineExceededError } from '../utils/deadline.js';
import type { HeldStatusList } from '../utils/statuslist-newest.js';
import { acceptStatusListValidity } from '../utils/statuslist-validity.js';
import { NetworkRefusalError, UndecidedRefusalError } from '../utils/thrown-words.js';
import { sharedWebvhVersionsSeen, type WebvhVersionStore } from './did-webvh-seen.js';
import { admitStatusListWithin, warnStoreFailed } from './did-webvh-store-calls.js';

/** What {@link admitNewestStatusList} is asked. */
export interface NewestStatusListAsk {
  /** Where the newest times are kept. */
  readonly store: WebvhVersionStore;
  /** The list's key (`statusListKey`): its signer and URL. */
  readonly key: string;
  /** The time the list states, epoch milliseconds. */
  readonly time: number;
  /** The list, whose proof verified and which the rules before this one accepted. */
  readonly list: Record<string, unknown>;
  /** The newest list this verifier holds under `key`, when it holds one. */
  readonly held: HeldStatusList | undefined;
  /** The verifier's clock, epoch milliseconds, and the tolerance its windows are held with. */
  readonly nowMs: number;
  readonly skewMs: number;
  /** How long the store may take to answer, in milliseconds: the call's `signal` is aborted when the last check waiting on it gives up. */
  readonly timeoutMs: number;
  /**
   * Whether a held list passes the checks the arriving one passed: its purpose, its keeper, and, where the reader checks it, its proof's own
   * expiry. A held list that does not is not answered from, as if none were held.
   */
  readonly holdsUp: (held: Record<string, unknown>) => boolean;
  /** Whether `list` says that the credential asked about is stopped: its bit is set. Asked only where the store fails. */
  readonly saysStopped: (list: Record<string, unknown>) => Promise<boolean>;
}

/**
 * What it decided: the list to read the status from, and whether `list` itself was taken (so that the verifier holds it). A `list`
 * answered and not taken, where none was held, is one the store said nothing of: its set bit stops the one credential asked about, and
 * nothing else may be read from it.
 */
export interface NewestStatusListAnswer {
  readonly list: Record<string, unknown>;
  readonly taken: boolean;
}

/**
 * Hold `list` to the newest time seen. It is taken when no newer time is kept, and the status is read from it; or answered from the
 * newer list held, when that one's window still runs; or refused as `status_unavailable` when the store keeps a newer time and no newer
 * list is held, and when the store cannot be read. A store that cannot be read is the operator's to know of, so the presenter is told of
 * a list that could not be read, as for one its host did not serve. It leaves a list that says the credential is stopped as good as it
 * was: what an older list could hide is a stop, so the status is read from it.
 */
export async function admitNewestStatusList(ask: NewestStatusListAsk): Promise<NewestStatusListAnswer> {
  const { held, time, list } = ask;
  // A held list answers while its window runs and it passes what the arriving one passed. It answers for the very list that arrives again,
  // which was asked of the store when it first came; and for an older copy than it, which a cache or replica that is behind serves.
  if (held !== undefined && acceptStatusListValidity(held.list, ask.nowMs, ask.skewMs).valid && ask.holdsUp(held.list)) {
    if (held.list === list) return { list, taken: false };
    if (held.time > time) return { list: held.list, taken: false };
  }
  const store = ask.store.admitStatusList === undefined ? sharedWebvhVersionsSeen() : ask.store;
  let refusal: string | undefined;
  try {
    refusal = await admitStatusListWithin(store, ask.key, time, ask.timeoutMs);
  } catch (error) {
    const late = error instanceof DeadlineExceededError;
    if (late) logger.warn(`[kya-os] The store of the status list times seen did not answer for ${ask.key} within the deadline`);
    else warnStoreFailed(ask.key, error);
    if (await ask.saysStopped(list)) return { list, taken: false };
    throw new NetworkRefusalError(
      'status_unavailable',
      `the store of the status list times this verifier has seen ${late ? 'did not answer in time' : 'failed'}, so the list is not read`,
    );
  }
  if (refusal !== undefined) throw new UndecidedRefusalError('status_unavailable', refusal);
  return { list, taken: true };
}
