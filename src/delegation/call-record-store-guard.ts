/**
 * A {@link CallRecordStore} as a sender asks it (./call-record-sender.ts). A store is the host's code, over
 * a database or a disk, so each call of it has a deadline: one that never answered would end all sending.
 * And what it gives back is looked at before any of it is sent, since a row that belongs to another wallet
 * would tell that wallet what somebody else's agent did.
 *
 * Internal; not exported from the package surface.
 */

import { logger } from '../logging/index.js';
import { answerWithinDeadline } from '../utils/deadline.js';
import type { CallRecordStore } from './call-record-store.js';

/** `store`, each call of which rejects after `timeoutMs`. */
export function guardCallRecordStore(store: CallRecordStore, timeoutMs: number): CallRecordStore {
  const said = new Set<string>();
  const sayOnce = (line: string): void => {
    if (!said.has(line)) logger.warn(line);
    said.add(line);
  };
  const inTime = <T>(ask: () => Promise<T>): Promise<T> => answerWithinDeadline('the call record store', ask, timeoutMs);
  return {
    put: (rows, limit) => inTime(() => store.put(rows, limit)),
    queues: (now) => inTime(() => store.queues(now)),
    async due(queue, now, limit) {
      const rows = await inTime(() => store.due(queue, now, limit));
      if (rows.some(({ iss, wallet }) => iss !== queue.iss || wallet !== queue.wallet)) {
        const line = '[kya-os] The call record store gave records of another server or wallet than it was asked for, so none of them is sent.';
        sayOnce(line);
        throw new TypeError(line);
      }
      if (rows.length > limit) sayOnce('[kya-os] The call record store gives more than it was asked for. A sender reads what it needs, and the rest again later.');
      return rows;
    },
    done: (keys) => inTime(() => store.done(keys)),
    later: (rows) => inTime(() => store.later(rows)),
    defer: (wallet, until) => inTime(() => store.defer(wallet, until)),
    // SQL says null for the least of no rows.
    next: async () => (await inTime(() => store.next())) ?? undefined,
  };
}
