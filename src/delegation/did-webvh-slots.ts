/**
 * The slots the process checks did:webvh logs in (SPEC.md §4.4.2), all its verifiers together: at
 * most {@link MAX_CONCURRENT_WEBVH_VERIFICATIONS} logs at once, each from the read of its log to the
 * end of the method's checks, but for the read of its witness file, since a resolution holds no
 * slot while a file is read, so a slow server holds none. At most
 * {@link MAX_WAITING_WEBVH_VERIFICATIONS} more resolutions wait for a slot, each within its own
 * deadline; one beyond them, or one whose deadline passes while it waits, is refused as unavailable
 * before it checks a signature, so a flood of DIDs minted for it waits or is refused rather than
 * spending the verifier's CPU without limit.
 */

/** The most did:webvh logs the process checks at once (SPEC.md §4.4.2), all its verifiers together. */
export const MAX_CONCURRENT_WEBVH_VERIFICATIONS = 8;

/**
 * The most did:webvh resolutions that wait for a check of a log to end (SPEC.md §4.4.2): one more is
 * refused as unavailable at once.
 */
export const MAX_WAITING_WEBVH_VERIFICATIONS = 256;

/** The checks of logs under way in the process, and the resolutions waiting for one to end, first come first. */
const verificationSlots: { running: number; readonly waiting: Array<() => void> } = { running: 0, waiting: [] };

/** A function that frees the slot it was given with, once. */
function slotFreer(): () => void {
  let freed = false;
  return () => {
    if (freed) return;
    freed = true;
    const next = verificationSlots.waiting.shift();
    if (next !== undefined) next();
    else verificationSlots.running -= 1;
  };
}

/**
 * A slot to check a log in, within `ms`: the function that frees it, `'busy'` when as many
 * resolutions wait as may, or `'late'` when none was free by then.
 */
export function verificationSlot(ms: number): Promise<(() => void) | 'busy' | 'late'> {
  if (verificationSlots.running < MAX_CONCURRENT_WEBVH_VERIFICATIONS) {
    verificationSlots.running += 1;
    return Promise.resolve(slotFreer());
  }
  if (verificationSlots.waiting.length >= MAX_WAITING_WEBVH_VERIFICATIONS) return Promise.resolve('busy');
  return new Promise((resolve) => {
    // A slot freed is handed to the first waiting, without the count of those running changing.
    const grant = (): void => {
      clearTimeout(timer);
      resolve(slotFreer());
    };
    const timer = setTimeout(() => {
      const index = verificationSlots.waiting.indexOf(grant);
      if (index >= 0) verificationSlots.waiting.splice(index, 1);
      resolve('late');
    }, ms);
    verificationSlots.waiting.push(grant);
  });
}
