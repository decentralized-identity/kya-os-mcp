/**
 * The last version of each did:webvh log a verifier has seen (SPEC-ENTITY-CARD.md §5.5), so that it
 * never takes an older one: a server that serves the log as it stood before a key was rotated out,
 * or a log rewritten from some version on, gets the DID refused, never resolved to that older entry.
 *
 * A {@link DidWebvhResolver} keeps one of its own. `resolveCard` keeps none unless the caller passes
 * one, as `ResolveCardDeps.didWebvh.seen`, since it holds no state between calls; a caller that
 * resolves Cards over time passes the same one to each call.
 *
 * It keeps the last versions of the {@link MAX_SEEN_LOGS} DIDs held to it most recently, and
 * forgets the least recent first. It holds no document, only a number and a `versionId` for each DID.
 */

/** The DIDs whose last log version a {@link WebvhVersionsSeen} keeps, the least recently held forgotten first. */
export const MAX_SEEN_LOGS = 4_096;

/** The last version of a DID's log seen: its number, and its `versionId`. */
interface SeenVersion {
  readonly number: number;
  readonly versionId: string;
}

/** The last version of each did:webvh log seen, by DID. */
export class WebvhVersionsSeen {
  /** The last version of each DID's log seen, in order of use, least recent first. */
  private readonly seen = new Map<string, SeenVersion>();

  /**
   * Hold `did`'s log, whose entries' `versionId`s are `versionIds`, first to last, to the last
   * version seen of it: why it is older than that version, or holds another entry at it, or
   * `undefined` when it is not, in which case its last version is remembered as the last seen.
   */
  admit(did: string, versionIds: readonly string[]): string | undefined {
    const last: SeenVersion = { number: versionIds.length, versionId: versionIds[versionIds.length - 1] ?? '' };
    const seen = this.seen.get(did);
    if (seen !== undefined && last.number < seen.number) {
      return `ends at version ${last.number}, before version ${seen.number}, which this verifier has seen`;
    }
    if (seen !== undefined && versionIds[seen.number - 1] !== seen.versionId) {
      return `holds another entry at version ${seen.number} than the one this verifier has seen`;
    }
    this.seen.delete(did);
    this.seen.set(did, last);
    if (this.seen.size > MAX_SEEN_LOGS) this.seen.delete(this.seen.keys().next().value!);
    return undefined;
  }

  /** How many DIDs' last versions are kept. */
  get size(): number {
    return this.seen.size;
  }
}
