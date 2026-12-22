/**
 * Where a server keeps what its approval page reads (`delegation.approvalPage`): each grant request it
 * signed, with the wallet's page for it, and when the newest grant each agent used was made.
 */

import { logger } from '../logging/index.js';
import { BoundedCache } from '../utils/ttl-cache.js';

/**
 * A store of short texts, each kept for a time: `get` and `set` of a key-value store, such as Redis's
 * `GET` and `SET ... EX`. Give one that every instance of the server reads, since the page may ask
 * another instance than the one that signed.
 *
 * The keys are printable ASCII and all of one length, below 100 characters. No value is JSON, so a
 * client that reads JSON for itself gives it back as it was kept.
 */
export interface ApprovalRequestStore {
  /** The value kept under `key`, or `null` or `undefined` where there is none, or its time is over. */
  get(key: string): Promise<string | null | undefined>;
  /** Keep `value` under `key` for `ttlSeconds`, in place of what is there. Reject where it cannot be kept. */
  set(key: string, value: string, ttlSeconds: number): Promise<unknown>;
}

/** The most entries a store in memory holds. */
const MAX_ENTRIES = 10_000;
/** The most characters of keys and values a store in memory holds. */
const MAX_CHARACTERS = 16_777_216;

/**
 * An {@link ApprovalRequestStore} in memory, for a server of one instance. A full one keeps nothing
 * new until an entry's time is over, so whoever fills it breaks no link that was given before.
 */
export class MemoryApprovalRequestStore implements ApprovalRequestStore {
  private readonly kept = new BoundedCache<string>({
    maxEntries: MAX_ENTRIES,
    maxWeight: MAX_CHARACTERS,
    weigh: (key, value) => key.length + value.length,
    whenFull: 'refuse',
  });
  async get(key: string): Promise<string | undefined> {
    return this.kept.get(key);
  }
  async set(key: string, value: string, ttlSeconds: number): Promise<void> {
    if (!this.kept.set(key, value, Date.now() + ttlSeconds * 1000)) throw new Error('the store of approval requests in memory is full');
  }
}

/** Where the process keeps its default store, shared by every copy of the package it loads. */
const DEFAULT_STORE = Symbol.for('@kya-os/mcp/default-approval-request-store');

/**
 * The store for every server of the process whose host gave none: made the first time it is asked
 * for, with a warning, and the same one after, since a host may build a server for each session.
 */
export function defaultApprovalRequestStore(): ApprovalRequestStore {
  const registry = globalThis as { [key: symbol]: ApprovalRequestStore | undefined };
  if (registry[DEFAULT_STORE] === undefined) {
    logger.warn(
      '[kya-os] delegation.approvalPage keeps its requests in memory: another instance of the server knows none of them, and a restart forgets them. Give it a store every instance reads, as { url, store }',
    );
    registry[DEFAULT_STORE] = new MemoryApprovalRequestStore();
  }
  return registry[DEFAULT_STORE];
}
