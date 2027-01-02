/**
 * One did:webvh resolution as `didwebvh-ts` runs it (SPEC-ENTITY-CARD.md §5.5, SPEC.md §4.4.2):
 * the reads it asks for, the signatures it checks, the slot the resolution checks its log in, and
 * the one deadline over them all.
 *
 * The log, `did.jsonl`, is read through the reader the caller gives, which is the library's own
 * read: SafeFetch for Card resolution, the private-network rule and the bounded reader for a DID
 * resolver. `didwebvh-ts` asks for the log, and for the witness file `did-witness.json` when an
 * entry names witnesses, through the session's `fetch`, which reads each through that reader, so
 * no read of a did:webvh resolution is made any other way. It reads those two URLs and no other,
 * both derived from the DID string alone: a URL the method asks for that is neither is refused
 * before it is read, so nothing a log says sends a read, or a pinned root's operator-named one,
 * anywhere else. Each line of the log is held to the shape limits of a DID document's JSON
 * (SPEC.md §4.4.2) before it is parsed.
 *
 * The work a log can ask of a resolution is bounded: a log of more than `maxLogEntries` entries is
 * refused before any entry is checked; the witness file is cut to one proof of each witness
 * (`./did-webvh-witness`); a resolution checks at most `maxSignatureChecks` signatures, the witness
 * proofs checked to choose them included; and one deadline, `timeoutMs`, holds the reads, the
 * checks and the store's answer together. The deadline is read from `performance.now()` between
 * checks, so where that clock advances only at I/O, as on Cloudflare Workers, it bounds the reads
 * and the waits alone, and the entry and signature bounds are what bound the CPU. Once a resolution
 * is refused, for any of these or any other reason, nothing more is read or verified for it.
 *
 * A session given a {@link VerifiedWebvhLog} of an earlier resolution of the same DID reads
 * nothing and checks no signature it holds again: the method walks the same bytes to the entry in
 * force at its signing time, and each check it asks is answered from those that verified, so a
 * batch of evidence signed at many times costs one verification of the log.
 */

import { sha256 } from '../utils/digest.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { describeTimeout } from '../utils/deadline.js';
import { checkJsonTokens } from '../utils/json-preflight.js';
import { DID_DOCUMENT_JSON } from './did-resource-policy.js';
import { LIBRARY_ED25519, linesOf, type Ed25519Verify, type WebvhMethod } from './did-webvh-method.js';
import { MAX_WEBVH_LOG_ENTRIES, MAX_WEBVH_SIGNATURE_CHECKS, MAX_WEBVH_WITNESS_PROOF_CHECKS } from './did-webvh-policy.js';
import { verificationSlot } from './did-webvh-slots.js';
import { keptWitnessFile } from './did-webvh-witness.js';

/**
 * Reads the body of one https URL a did:webvh resolution asks for, as text, within `timeoutMs`, what
 * the resolution has left of its deadline; throws why it could not.
 */
export type WebvhRead = (url: string, timeoutMs: number) => Promise<string>;

/** Why a did:webvh DID did not resolve. */
export interface WebvhLogFailure {
  /**
   * `read`: a read of the log or the witness file failed, with `error` the read's error; `refused`:
   * the log, the document or the policy refuses the DID; `deadline`: the resolution's deadline
   * passed before its reads and checks were done; `older`: the log ends before the last version seen
   * of it, which its host may yet serve whole again; `unavailable`: `didwebvh-ts` could not be loaded,
   * or the store of the versions seen failed.
   */
  readonly kind: 'read' | 'refused' | 'deadline' | 'older' | 'unavailable';
  /** What refused the DID, in the library's words; it quotes nothing the log's server chose. */
  readonly reason: string;
  /** The URL whose read failed, for `read`, and otherwise the log's URL, once it was asked for. */
  readonly url?: string;
  /** The read's error, for `read`. */
  readonly error?: unknown;
}

/**
 * A did:webvh log `didwebvh-ts` verified, and that reached the last version of it the store keeps:
 * what a later resolution of its DID, at another signing time, is answered from without reading or
 * checking it again.
 */
export interface VerifiedWebvhLog {
  /** The URL it was read from. */
  readonly logUrl: string;
  /** The log as it was read. */
  readonly logText: string;
  /** The witness file as the method was given it, the proofs kept, where the method asked for it. */
  readonly witnessText?: string;
  /** Each signature check that verified, by the digest of its key, signature and signed bytes. */
  readonly verifiedChecks: ReadonlySet<string>;
  /** The `versionId` of the log's last entry. */
  readonly version: string;
  /** About how much memory it holds, in bytes, for a cache to bound. */
  readonly bytes: number;
}

/** What bounds a session: the resolution's deadline, its entry and signature bounds, and the log an earlier one verified. */
export interface WebvhSessionBounds {
  /** The resolution's deadline: every read, check and store call ends `timeoutMs` after `startedAt`. */
  readonly timeoutMs: number;
  /** The `performance.now()` the resolution began at, where it began before the session. Default: now. */
  readonly startedAt?: number;
  /** The most entries a log may hold. Default {@link MAX_WEBVH_LOG_ENTRIES}. */
  readonly maxLogEntries?: number;
  /** The most signatures the resolution checks. Default {@link MAX_WEBVH_SIGNATURE_CHECKS}. */
  readonly maxSignatureChecks?: number;
  /** The DID's log as an earlier resolution verified it, read from here and not again. */
  readonly verifiedLog?: VerifiedWebvhLog;
  /**
   * The DID is a root the verifier's operator pins: its log is checked in a slot kept back for
   * pinned roots (`./did-webvh-slots`), so no number of other DIDs has it wait for a slot or refused.
   * Only the verifier's configuration sets it, never what a caller sends.
   */
  readonly pinned?: boolean;
}

/** The two files a did:webvh resolution reads, derived from the DID string alone. */
export interface WebvhFileUrls {
  /** The log, `did.jsonl`. */
  readonly log: string;
  /** The witness file, `did-witness.json`. */
  readonly witness: string;
}

/**
 * The URLs of the log and the witness file of the DID whose location `didwebvh-ts` writes as `base`
 * (its `didWebvhToHttps`, as it builds the URLs it asks for): beside each other at the location, or
 * under `/.well-known` for a bare host.
 */
export function webvhFileUrls(base: string): WebvhFileUrls {
  const files = new URL(base).pathname === '/' ? `${base}/.well-known` : base;
  return { log: `${files}/did.jsonl`, witness: `${files}/did-witness.json` };
}

/** Why a resolution is refused whose log was not read and verified within `timeoutMs`. */
export function logDeadlineReason(timeoutMs: number): string {
  return `its log was not read and verified within ${describeTimeout(timeoutMs)}`;
}

/** Hold each line of a log, and a witness file whole, to the shape limits of a DID document's JSON. */
function checkShape(text: string, isLog: boolean): void {
  for (const line of isLog ? text.split('\n') : [text]) checkJsonTokens(line, DID_DOCUMENT_JSON);
}

/** Roughly what a recorded signature check holds in memory: its digest, written out, and its place in a set. */
const BYTES_PER_RECORDED_CHECK = 96;

/** The digest a signature check is recorded under: of its key, its signature and the bytes signed, each after its length. */
async function checkDigest(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<string> {
  const parts = [publicKey, signature, message];
  const input = new Uint8Array(parts.reduce((length, part) => length + 4 + part.length, 0));
  const view = new DataView(input.buffer);
  let offset = 0;
  for (const part of parts) {
    view.setUint32(offset, part.length);
    input.set(part, offset + 4);
    offset += 4 + part.length;
  }
  return base64urlEncodeFromBytes(await sha256(input));
}

/**
 * One resolution's reads and checks, handed to `didwebvh-ts` as its `fetch` and its verifier. A
 * refusal is recorded as {@link failure} and thrown, to stop the method; the first recorded holds.
 */
export class WebvhSession {
  /** The log's URL, once the method has asked for it. */
  logUrl: string | undefined;
  /** The log as the method was given it. */
  logText: string | undefined;
  /** Why the resolution is refused, once it is. */
  failure: WebvhLogFailure | undefined;
  /** The `performance.now()` every read, check and store call of the resolution ends by. */
  readonly deadline: number;
  /** The witness file as the method was given it, once it has asked for it. */
  private witnessGiven: string | undefined;
  /** Each signature check that verified, the known log's included. */
  private readonly verifiedChecks: Set<string>;
  private signatureChecks = 0;
  /** Frees the slot the resolution checks its log in, once it has one. */
  private freeSlot: (() => void) | undefined;
  private readonly known: VerifiedWebvhLog | undefined;
  private readonly maxLogEntries: number;
  private readonly maxSignatureChecks: number;
  private readonly maxWitnessProofChecks: number;

  constructor(
    private readonly method: WebvhMethod,
    private readonly files: WebvhFileUrls,
    private readonly read: WebvhRead,
    private readonly bounds: WebvhSessionBounds,
  ) {
    this.known = bounds.verifiedLog;
    this.verifiedChecks = new Set(this.known?.verifiedChecks ?? []);
    this.deadline = (bounds.startedAt ?? performance.now()) + bounds.timeoutMs;
    this.maxLogEntries = bounds.maxLogEntries ?? MAX_WEBVH_LOG_ENTRIES;
    this.maxSignatureChecks = bounds.maxSignatureChecks ?? MAX_WEBVH_SIGNATURE_CHECKS;
    this.maxWitnessProofChecks = Math.min(MAX_WEBVH_WITNESS_PROOF_CHECKS, this.maxSignatureChecks);
  }

  /**
   * Every signature the resolution checks, the method's and the witness filter's: counted, and
   * checked only while the resolution may go on. A check the known log records as verified is
   * answered from it, neither counted nor made again; every other is recorded once it verifies.
   */
  readonly verify: Ed25519Verify = async (signature, message, publicKey) => {
    this.timeLeft();
    const digest = await checkDigest(signature, message, publicKey);
    if (this.known?.verifiedChecks.has(digest) === true) return true;
    if (++this.signatureChecks > this.maxSignatureChecks) {
      this.stop({
        kind: 'refused',
        reason: `its log and witness file ask more than the ${this.maxSignatureChecks.toLocaleString('en-US')} signature checks a resolution makes`,
        ...this.atLog(),
      });
    }
    const verified = await LIBRARY_ED25519.verify(signature, message, publicKey);
    if (verified) this.verifiedChecks.add(digest);
    return verified;
  };

  /**
   * The `fetch` the method reads through: the DID's own log and witness file, and no other URL; the
   * known log's files given again, not read; each file held to its shape and bounds before the method
   * sees it, and the witness file cut to the proofs it keeps.
   */
  readonly fetch = async (input: string): Promise<Response> => {
    const url = String(input);
    const isLog = url === this.files.log;
    if (isLog) this.logUrl = url;
    if (!isLog && url !== this.files.witness) {
      this.stop({ kind: 'refused', reason: 'it would have a URL read that is neither its own log nor its own witness file', url });
    }
    const left = this.timeLeft();
    // The known log, and the witness file the method was given with it, are given again, not read.
    const given = this.known === undefined ? undefined : isLog ? this.known.logText : this.known.witnessText;
    if (given !== undefined) {
      if (isLog) {
        this.logText = given;
        await this.takeSlot(url);
      } else this.witnessGiven = given;
      return new Response(given, { status: 200 });
    }
    // No slot is held while a file is read, so a slow server holds none.
    this.release();
    let text: string;
    try {
      text = await this.read(url, Math.ceil(left));
    } catch (error) {
      this.failure ??= { kind: 'read', reason: `its ${isLog ? 'log' : 'witness file'} could not be read`, url, error };
      throw error;
    }
    try {
      checkShape(text, isLog);
    } catch (error) {
      return this.stop({ kind: 'refused', reason: `its ${isLog ? 'log' : 'witness file'} is refused: ${(error as Error).message}`, url });
    }
    if (isLog) {
      const lines = linesOf(text);
      if (lines.length > this.maxLogEntries) {
        this.stop({ kind: 'refused', reason: `its log holds more than ${this.maxLogEntries.toLocaleString('en-US')} entries`, url });
      }
      if (lines.some((line) => line.trim() === '')) this.stop({ kind: 'refused', reason: 'its log holds a blank line, which is no entry', url });
      this.logText = text;
      await this.takeSlot(url);
    } else {
      if (this.logText === undefined) return this.stop({ kind: 'refused', reason: 'its witness file would be read before its log', url });
      await this.takeSlot(url);
      const kept = await keptWitnessFile(text, this.logText, this.method, this.verify, this.maxWitnessProofChecks);
      if ('refusal' in kept) return this.stop({ kind: 'refused', reason: kept.refusal, url });
      text = kept.text;
      this.witnessGiven = text;
    }
    return new Response(text, { status: 200 });
  };

  /** Free the slot the resolution holds, if it holds one. */
  release(): void {
    this.freeSlot?.();
    this.freeSlot = undefined;
  }

  /** The log's URL as a failure names it, once the method has asked for the log. */
  atLog(): { readonly url?: string } {
    return this.logUrl ? { url: this.logUrl } : {};
  }

  /** The log this session verified, read at `logUrl` as `logText`, whose last entry is `version`. */
  verifiedLog(logUrl: string, logText: string, version: string): VerifiedWebvhLog {
    const witnessText = this.witnessGiven;
    return {
      logUrl,
      logText,
      ...(witnessText === undefined ? {} : { witnessText }),
      verifiedChecks: this.verifiedChecks,
      version,
      bytes: logText.length + (witnessText?.length ?? 0) + this.verifiedChecks.size * BYTES_PER_RECORDED_CHECK,
    };
  }

  /**
   * Take a slot to check the log in, within what is left of the deadline, or refuse the DID as
   * unavailable: a slot kept back for pinned roots when the DID is one, and one of every other
   * DID's otherwise.
   */
  private async takeSlot(url: string): Promise<void> {
    if (this.freeSlot !== undefined) return;
    const pinned = this.bounds.pinned === true;
    const slot = await verificationSlot(this.timeLeft(), pinned);
    if (slot === 'busy') {
      const logs = pinned ? 'did:webvh logs of the roots it pins' : 'did:webvh logs';
      this.stop({ kind: 'unavailable', reason: `the verifier is checking as many ${logs} as it checks at once, and as many wait`, url });
    } else if (slot === 'late') {
      this.stop({ kind: 'unavailable', reason: `no check of a did:webvh log ended within ${describeTimeout(this.bounds.timeoutMs)} for this one to begin`, url });
    } else {
      this.freeSlot = slot;
      // A resolution refused or past its deadline as it gets the slot frees it at once.
      this.timeLeft();
    }
  }

  /** Record `refusal` as the failure, unless one is recorded already, and throw it, to stop `didwebvh-ts`. */
  private stop(refusal: WebvhLogFailure): never {
    this.failure ??= refusal;
    throw new Error(this.failure.reason);
  }

  /** The time the resolution has left, once it is neither refused nor past its deadline. */
  private timeLeft(): number {
    if (this.failure !== undefined) throw new Error(this.failure.reason);
    const left = this.deadline - performance.now();
    if (!(left > 0)) this.stop({ kind: 'deadline', reason: logDeadlineReason(this.bounds.timeoutMs), ...this.atLog() });
    return left;
  }
}
