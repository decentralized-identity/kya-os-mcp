/**
 * What a did:webvh resolver remembers beside the documents it resolved: the logs it verified, by
 * DID, so one verification of a log answers every signing time, and its refusals of logs, by DID
 * and signing time, so the same hostile log is not read and verified again at once. Each is kept
 * for a while and within a bound, the least recently used forgotten first.
 */

import type { DidResolutionFailure } from './vc-verifier.types.js';
import { MAX_CACHED_BYTES, MAX_CACHED_DOCUMENTS } from './did-resource-policy.js';
import type { VerifiedWebvhLog } from './did-webvh-session.js';

/**
 * The longest a refusal of a log is remembered (SPEC.md §4.4.2), when `cacheTtl` is longer: so the
 * same hostile log is not read and verified again at once, and a log put right is taken soon after.
 * Only a verdict on the log is remembered, never a failed read, a missed deadline or a store that
 * failed or did not answer, which may pass on the next call.
 */
export const WEBVH_REFUSAL_TTL_MS = 30_000;

/** The most refusals a resolver remembers; the least recent is forgotten first. */
export const MAX_REMEMBERED_REFUSALS = 1_024;

/**
 * The verified logs a resolver keeps, by DID, each for its TTL: at most as many, and as many bytes,
 * as its document cache keeps, the least recently used forgotten first.
 */
export class VerifiedLogs {
  /** In order of use, least recent first. */
  private readonly entries = new Map<string, { readonly log: VerifiedWebvhLog; readonly expires: number }>();
  private bytes = 0;

  /** The unexpired log kept for `did`, now the most recently used. */
  get(did: string): VerifiedWebvhLog | undefined {
    const entry = this.entries.get(did);
    if (entry === undefined) return undefined;
    this.delete(did);
    if (!(Date.now() < entry.expires)) return undefined;
    this.entries.set(did, entry);
    this.bytes += entry.log.bytes;
    return entry.log;
  }

  /** The version of the log kept for `did`, expired or not, leaving the order of use as it is. */
  versionOf(did: string): string | undefined {
    return this.entries.get(did)?.log.version;
  }

  /** Keep `log` for `did` for `ttl` ms, forgetting the least recently used until it fits; nothing for a TTL of 0. */
  set(did: string, log: VerifiedWebvhLog, ttl: number): void {
    this.delete(did);
    if (!(ttl > 0) || log.bytes > MAX_CACHED_BYTES) return;
    while (this.entries.size >= MAX_CACHED_DOCUMENTS || this.bytes + log.bytes > MAX_CACHED_BYTES) {
      const leastRecent = this.entries.keys().next();
      if (leastRecent.done) return;
      this.delete(leastRecent.value);
    }
    this.entries.set(did, { log, expires: Date.now() + ttl });
    this.bytes += log.bytes;
  }

  delete(did: string): void {
    const entry = this.entries.get(did);
    if (entry === undefined) return;
    this.bytes -= entry.log.bytes;
    this.entries.delete(did);
  }

  clear(): void {
    this.entries.clear();
    this.bytes = 0;
  }
}

/**
 * The refusals of logs a resolver remembers, by the key of the resolution refused, each until its
 * TTL passes: at most {@link MAX_REMEMBERED_REFUSALS}, the least recently remembered forgotten first.
 */
export class RememberedRefusals {
  private readonly entries = new Map<string, { readonly failure: DidResolutionFailure; readonly expires: number }>();

  /** The refusal remembered under `key`, while its TTL holds; one whose TTL has passed is forgotten. */
  get(key: string): DidResolutionFailure | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) return undefined;
    if (Date.now() < entry.expires) return entry.failure;
    this.entries.delete(key);
    return undefined;
  }

  /** Remember `failure` under `key` for `ttl` ms; nothing for a TTL of 0. */
  remember(key: string, failure: DidResolutionFailure, ttl: number): void {
    if (!(ttl > 0)) return;
    this.entries.delete(key);
    this.entries.set(key, { failure, expires: Date.now() + ttl });
    if (this.entries.size > MAX_REMEMBERED_REFUSALS) this.entries.delete(this.entries.keys().next().value!);
  }

  delete(key: string): void {
    this.entries.delete(key);
  }

  clear(): void {
    this.entries.clear();
  }
}
