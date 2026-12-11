/**
 * The slots the process checks did:webvh logs in (SPEC.md §4.4.2), all its verifiers together, in
 * two lanes that share nothing, so that neither kind of DID takes a slot, or a place in the wait,
 * from the other:
 *
 * - the DIDs no operator pins: at most {@link MAX_CONCURRENT_WEBVH_VERIFICATIONS} logs at once;
 * - the roots a verifier's operator pins, as its `trustedRootIssuers` names them: at most
 *   {@link MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS} logs at once, in slots no other DID takes.
 *
 * A check holds its slot from the read of its log to the end of the method's checks, but for the
 * read of its witness file, since a resolution holds no slot while a file is read, so a slow
 * server holds none. In each lane at most {@link MAX_WAITING_WEBVH_VERIFICATIONS} more resolutions
 * wait for a slot of the lane, first come first, each within its own deadline; one beyond them, or
 * one whose deadline passes while it waits, is refused as unavailable before it checks a
 * signature, so a flood of DIDs minted for it waits or is refused rather than spending the
 * verifier's CPU without limit.
 *
 * A DID costs nothing to mint, so the first lane is the one a flood fills, and a pinned root that
 * waited in it would be refused with the flood. Serving a pinned root before the others that wait
 * would not be enough: the checks under way share one thread, and each may run until its own
 * resolution's deadline, so a pinned root given the next slot to come free could be left too
 * little of its own deadline to check its log in, or none. A pinned root is therefore checked in a
 * slot kept back for pinned roots, which it takes whatever the other lane holds. Its check still
 * shares the thread with the checks under way in both lanes, which the lanes hold to
 * {@link MAX_CONCURRENT_WEBVH_VERIFICATIONS} and {@link MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS}.
 *
 * Only a verifier's own configuration says a DID is pinned; nothing a caller sends does. A caller
 * can still have a pinned root resolved at as many signing times as it names, and each such
 * resolution takes a slot, so the pinned lane bounds those that wait as the other lane does. A
 * resolver answers each of them from the log it verified, while it keeps that log, with no
 * signature checked again.
 */

/**
 * The most did:webvh logs of DIDs no operator pins that the process checks at once (SPEC.md
 * §4.4.2), all its verifiers together.
 */
export const MAX_CONCURRENT_WEBVH_VERIFICATIONS = 8;

/**
 * The most did:webvh logs of the roots an operator pins that the process checks at once (SPEC.md
 * §4.4.2), all its verifiers together, in slots kept back for them.
 */
export const MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS = 2;

/**
 * The most did:webvh resolutions that wait, in each lane, for a check of a log of the lane to end
 * (SPEC.md §4.4.2): one more is refused as unavailable at once.
 */
export const MAX_WAITING_WEBVH_VERIFICATIONS = 256;

/** One lane: its slots, the checks of logs under way in them, and the resolutions waiting for one to end, first come first. */
interface Lane {
  readonly slots: number;
  running: number;
  readonly waiting: Array<() => void>;
}

/** The lane of the DIDs no operator pins. */
const others: Lane = { slots: MAX_CONCURRENT_WEBVH_VERIFICATIONS, running: 0, waiting: [] };

/** The lane of the roots an operator pins. */
const pinnedRoots: Lane = { slots: MAX_CONCURRENT_PINNED_WEBVH_VERIFICATIONS, running: 0, waiting: [] };

/** A function that frees the slot of `lane` it was given with, once. */
function slotFreer(lane: Lane): () => void {
  let freed = false;
  return () => {
    if (freed) return;
    freed = true;
    const next = lane.waiting.shift();
    if (next !== undefined) next();
    else lane.running -= 1;
  };
}

/**
 * A slot to check a log in, within `ms`, in the lane of the roots an operator pins when `pinned` is
 * `true` and in the lane of every other DID otherwise: the function that frees it, `'busy'` when as
 * many resolutions wait in the lane as may, or `'late'` when none was free by then.
 */
export function verificationSlot(ms: number, pinned = false): Promise<(() => void) | 'busy' | 'late'> {
  const lane = pinned ? pinnedRoots : others;
  if (lane.running < lane.slots) {
    lane.running += 1;
    return Promise.resolve(slotFreer(lane));
  }
  if (lane.waiting.length >= MAX_WAITING_WEBVH_VERIFICATIONS) return Promise.resolve('busy');
  return new Promise((resolve) => {
    // A slot freed is handed to the first waiting in its lane, without the count of those running changing.
    const grant = (): void => {
      clearTimeout(timer);
      resolve(slotFreer(lane));
    };
    const timer = setTimeout(() => {
      const index = lane.waiting.indexOf(grant);
      if (index >= 0) lane.waiting.splice(index, 1);
      resolve('late');
    }, ms);
    lane.waiting.push(grant);
  });
}
