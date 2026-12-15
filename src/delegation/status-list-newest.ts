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
import { RefusalError } from '../utils/refusal.js';
import type { HeldStatusList } from '../utils/statuslist-newest.js';
import { acceptStatusListValidity } from '../utils/statuslist-validity.js';
import { loggedWords } from '../utils/thrown-words.js';
import { sharedWebvhVersionsSeen, type WebvhVersionStore } from './did-webvh-seen.js';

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
  /** Aborted when no one waits for the answer any longer. */
  readonly signal?: AbortSignal;
}

/** What it decided: the list to read the status from, and whether `list` itself was taken (so that the verifier holds it). */
export interface NewestStatusListAnswer {
  readonly list: Record<string, unknown>;
  readonly taken: boolean;
}

/**
 * Hold `list` to the newest time seen. It is taken when no newer time is kept, and the status is read from it; or answered from the
 * newer list held, when that one's window still runs; or refused as `status_unavailable` when the store keeps a newer time and no newer
 * list is held, and when the store cannot be read, in words that name nothing of the store.
 */
export async function admitNewestStatusList(ask: NewestStatusListAsk): Promise<NewestStatusListAnswer> {
  const { held, time, list } = ask;
  if (held !== undefined && held.time > time && acceptStatusListValidity(held.list, ask.nowMs, ask.skewMs).valid) {
    return { list: held.list, taken: false };
  }
  const store = ask.store.admitStatusList === undefined ? sharedWebvhVersionsSeen() : ask.store;
  let refusal: string | undefined;
  try {
    refusal = await store.admitStatusList!(ask.key, time, ask.signal === undefined ? undefined : { signal: ask.signal });
  } catch (error) {
    logger.warn(`[kya-os] The store of the status list times seen failed for ${ask.key}: ${loggedWords(error)}`);
    throw new RefusalError('status_unavailable', 'the store of the status list times this verifier has seen gave no answer, so the list is not read');
  }
  if (refusal !== undefined) throw new RefusalError('status_unavailable', refusal);
  return { list, taken: true };
}
