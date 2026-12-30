/** Test helper: what a store of call records has due, read as a sender reads it. */
import type { CallRecordRow, CallRecordStore } from '../../index.js';

/** The rows due at `now`, queue by queue, at most `limit` of each. */
export async function dueAt(store: CallRecordStore, now: number, limit = 1_000): Promise<CallRecordRow[]> {
  const queues = await store.queues(now);
  return (await Promise.all(queues.map((queue) => store.due(queue, now, limit)))).flat();
}
