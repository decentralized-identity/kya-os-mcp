/**
 * What the gate calls of a server's call record sink (`delegation.callRecords`, see
 * REFERENCE-IMPLEMENTATION.md, "A call record a server signs"): {@link callRecordSink} makes it of a
 * sink. It is here, behind the import, so that a server that gives no sink carries none of it.
 *
 * A call never waits for a sink and never fails because of one: a throw and a rejection are caught and
 * logged, and a sink that never answers holds nothing up.
 */

import { logger } from '../logging/index.js';
import { loggedWords } from '../utils/thrown-words.js';
import { canonicalArgumentsOf } from './call-record-arguments.js';
import type { CallRecordGate, CallRecordSink } from './call-record-sink.js';

/** The most grants whose stop it remembers having told. */
const MOST_STOPS_KEPT = 1_000;

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/**
 * `sink` as what the gate calls. It takes a call's arguments as canonical bytes when the call is taken
 * up, before the tool runs, and tells the sink after it, whether or not the tool failed with its own
 * error. A call no listed wallet admitted, or whose proof did not verify, is not told, and arguments
 * that cannot be canonicalized give no record, with one log line.
 *
 * @throws {TypeError} for a sink without `record` and `stopped` functions.
 */
export function callRecordSink(sink: CallRecordSink): CallRecordGate {
  const members = sink as Partial<Record<'record' | 'stopped', unknown>> | null;
  if (typeof members?.record !== 'function' || typeof members.stopped !== 'function') {
    throw new TypeError('[kya-os] callRecordSink needs an object with record and stopped functions');
  }
  const told = new Set<string>();
  let saidArguments = false;

  /** Tells the sink, and catches what it throws or rejects with. */
  const tell = (telling: () => void | Promise<void>): void => {
    try {
      const pending = telling();
      if (pending !== undefined) pending.catch((error: unknown) => logger.warn(`[kya-os] A call record sink rejected: ${loggedWords(error)}`));
    } catch (error) {
      logger.warn(`[kya-os] A call record sink threw: ${loggedWords(error)}`);
    }
  };

  return {
    take({ wallet, bound, grant, agent, scopeId, args }, signer) {
      if (wallet === undefined || !bound) return undefined;
      const canonical = canonicalArgumentsOf(args);
      if (canonical === undefined) {
        if (!saidArguments) logger.warn('[kya-os] No call record is made of a call whose arguments cannot be canonicalized (RFC 8785).');
        saidArguments = true;
        return undefined;
      }
      const base = { wallet, grant, agent, scopes: [scopeId], arguments: canonical, at: nowSeconds() };
      return {
        allowed: () => tell(() => sink.record({ ...base, outcome: 'allowed' }, signer)),
        refused: (reason) => tell(() => sink.record({ ...base, outcome: 'refused', reason }, signer)),
      };
    },
    stop({ wallet, grant, agent }, signer) {
      if (wallet === undefined || told.has(`${signer.did}\u0000${grant}`)) return;
      told.add(`${signer.did}\u0000${grant}`);
      if (told.size > MOST_STOPS_KEPT) told.delete(told.values().next().value as string);
      tell(() => sink.stopped({ wallet, grant, agent, at: nowSeconds() }, signer));
    },
  };
}
