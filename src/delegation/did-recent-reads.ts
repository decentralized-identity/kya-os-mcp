/**
 * When the process last read each DID's document or log, so that a proof that fails makes no
 * verifier read one again that any has read in the last {@link READ_ANEW_AFTER_MS}. Whoever sends a
 * verifier a proof chooses the DID it names, so without this a flood of bad proofs would be a flood
 * of reads. It is one record for the process, since a server may build a resolver for each session.
 * It bounds the reads a failed proof asks for alone: a resolver that keeps no document of a DID
 * reads one whenever it is asked for it.
 */

/** How long after a read of a DID's document or log no failed proof has it read again. */
export const READ_ANEW_AFTER_MS = 30_000;

/** The most DIDs whose last read is remembered; the one read longest ago is forgotten first. */
export const MAX_RECENT_READS = 4_096;

/** When each DID was last read, in epoch milliseconds, the one read longest ago first. */
const reads = new Map<string, number>();

/** Record that `did`'s document or log is being read now, whatever comes of the read. */
export function noteDidRead(did: string): void {
  reads.delete(did);
  reads.set(did, Date.now());
  if (reads.size > MAX_RECENT_READS) reads.delete(reads.keys().next().value!);
}

/** Whether a read of `did`'s document or log began less than {@link READ_ANEW_AFTER_MS} ago; one a clock set back puts in the future did not. */
export function didReadLately(did: string): boolean {
  const age = Date.now() - (reads.get(did) ?? Number.NEGATIVE_INFINITY);
  return age >= 0 && age < READ_ANEW_AFTER_MS;
}
