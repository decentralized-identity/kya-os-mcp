/**
 * The last version of each did:webvh log a verifier has seen (SPEC-ENTITY-CARD.md §5.5), so that it
 * never takes an older one: a server that serves the log as it stood before a key was rotated out,
 * or before the DID was deactivated, or a log rewritten from some version on, gets the DID refused,
 * never resolved to that older entry.
 *
 * A log's last version is kept once the method's own checks of the log hold, its SCID, hash chain,
 * entry proofs and witness approvals, whatever the verifier then decides of the DID: a log whose last
 * entry deactivates the DID, or that the verifier's policy refuses, is still a log the DID's
 * controller made, and a server that later serves the log from before it is rolling the DID back.
 * A deactivation once seen stays seen: no later log of the DID is taken that does not end in it, so
 * the DID never resolves live again.
 *
 * A {@link DidWebvhResolver} keeps one of its own. `resolveCard` keeps none unless the caller passes
 * one, as `ResolveCardDeps.didWebvh.seen`, since it holds no state between calls; a caller that
 * resolves Cards over time passes the same one to each call.
 *
 * It keeps the last versions of the {@link MAX_SEEN_LOGS} DIDs held to it most recently, and
 * forgets the least recent first. It holds no document, only a number, a `versionId` and whether the
 * DID was deactivated, for each DID.
 */

/** The DIDs whose last log version a {@link WebvhVersionsSeen} keeps, the least recently held forgotten first. */
export const MAX_SEEN_LOGS = 4_096;

/** A log of a DID whose method checks hold, as the verifier holds it to the last version it has seen. */
export interface CheckedWebvhLog {
  /** The `versionId` of each entry, first to last. */
  readonly versionIds: readonly string[];
  /** Whether its last entry deactivates the DID. */
  readonly deactivated: boolean;
}

/** The last version of a DID's log seen: its number, its `versionId`, and whether it deactivated the DID. */
interface SeenVersion {
  readonly number: number;
  readonly versionId: string;
  readonly deactivated: boolean;
}

/** The last version of each did:webvh log seen, by DID. */
export class WebvhVersionsSeen {
  /** The last version of each DID's log seen, in order of use, least recent first. */
  private readonly seen = new Map<string, SeenVersion>();

  /**
   * Hold `log`, a log of `did` whose method checks hold, to the last version seen of it: why it ends
   * before that version, holds another entry at it, or does not end in a deactivation seen, or
   * `undefined` when it does none of these, in which case its last version is remembered as the
   * last seen.
   */
  admit(did: string, log: CheckedWebvhLog): string | undefined {
    const { versionIds } = log;
    const last: SeenVersion = {
      number: versionIds.length,
      versionId: versionIds[versionIds.length - 1] ?? '',
      deactivated: log.deactivated,
    };
    const seen = this.seen.get(did);
    if (seen !== undefined && last.number < seen.number) {
      return `ends at version ${last.number}, before version ${seen.number}, which this verifier has seen`;
    }
    if (seen !== undefined && versionIds[seen.number - 1] !== seen.versionId) {
      return `holds another entry at version ${seen.number} than the one this verifier has seen`;
    }
    if (seen?.deactivated === true && !last.deactivated) {
      return `does not end in the deactivation at version ${seen.number}, which this verifier has seen`;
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
