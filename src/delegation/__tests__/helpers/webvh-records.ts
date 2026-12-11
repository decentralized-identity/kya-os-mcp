/**
 * did:webvh version records in memory that answer as storage across a network does, each call a
 * turn of the event loop later, so that calls of several verifiers interleave.
 */

import type { WebvhVersionRecords } from '../../did-webvh-records.js';
import type { SeenWebvhVersion } from '../../did-webvh-seen.js';

/** A turn of the event loop. */
export const turn = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

/** Records whose compare-and-set compares and writes in one step, counting the calls made of them. */
export class MemoryWebvhRecords implements WebvhVersionRecords {
  readonly kept = new Map<string, SeenWebvhVersion>();
  reads = 0;
  writes = 0;

  async read(did: string): Promise<SeenWebvhVersion | undefined> {
    await turn();
    this.reads += 1;
    return this.kept.get(did);
  }

  async compareAndSet(did: string, expected: SeenWebvhVersion | undefined, next: SeenWebvhVersion): Promise<boolean> {
    await turn();
    if (this.kept.get(did)?.versionId !== expected?.versionId) return false;
    this.writes += 1;
    this.kept.set(did, next);
    return true;
  }
}

/**
 * Records that compare as {@link MemoryWebvhRecords} does, and write nothing when the record kept
 * is the version to keep already, as storage may that compares the record where it writes it.
 */
export class SparingWebvhRecords extends MemoryWebvhRecords {
  override async compareAndSet(did: string, expected: SeenWebvhVersion | undefined, next: SeenWebvhVersion): Promise<boolean> {
    await turn();
    const kept = this.kept.get(did);
    if (kept?.versionId !== expected?.versionId) return false;
    if (kept !== undefined && kept.number === next.number && kept.versionId === next.versionId && kept.deactivated === next.deactivated) return true;
    this.writes += 1;
    this.kept.set(did, next);
    return true;
  }
}
