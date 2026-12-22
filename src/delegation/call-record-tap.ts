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
import { callRecordServerOnWeb } from './call-record-service.js';
import type { CallRecordCall, CallRecordGate, CallRecordSink, RecordedCall, RecordedGrant } from './call-record-sink.js';
import { grantIdOf } from './operator-list.js';

/** The most grants whose stop it remembers having told. */
const MOST_STOPS_KEPT = 1_000;

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** How a record names a grant: by the credential's own id (SPEC.md section 7.8) and the agent it is made to. */
const namesOf = ({ vc }: RecordedGrant): { grant: string; agent: string } => ({
  grant: grantIdOf(vc, vc.credentialSubject.delegation.id),
  agent: vc.credentialSubject.id,
});

/**
 * `sink` as what `delegation.callRecords` takes. For the server's gate it takes a call's arguments as
 * canonical bytes before the tool runs, and tells the sink after it, whether or not the tool failed
 * with its own error. A call no listed wallet admitted, or whose proof did not verify, is not told,
 * and arguments that cannot be canonicalized give no record, with one log line.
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

  /** Tells the sink, catches what it throws or rejects with, and says whether it kept what it was told. */
  const tell = (telling: () => void | boolean | Promise<void | boolean>): Promise<boolean> => {
    const failed = (error: unknown): boolean => {
      logger.warn(`[kya-os] A call record sink did not keep what it was told: ${loggedWords(error)}`);
      return false;
    };
    try {
      return Promise.resolve(telling()).then((kept) => kept !== false, failed);
    } catch (error) {
      return Promise.resolve(failed(error));
    }
  };

  /** What a record says of `call`, its arguments as they are now, or `undefined` where none is made of it. */
  const factsOf = ({ grant, bound, scopeId, args }: RecordedCall): Omit<CallRecordCall, 'outcome' | 'reason'> | undefined => {
    const { rootWallet: wallet } = grant;
    if (wallet === undefined || !bound) return undefined;
    const canonical = canonicalArgumentsOf(args);
    if (canonical === undefined) {
      if (!saidArguments) logger.warn('[kya-os] No call record is made of a call whose arguments cannot be canonicalized (RFC 8785).');
      saidArguments = true;
      return undefined;
    }
    return { ...namesOf(grant), wallet, scopes: [scopeId], arguments: canonical, at: nowSeconds() };
  };

  return {
    forServer(signer) {
      sink.assertSigner?.(signer);
      return {
        sends: callRecordServerOnWeb(signer.did),
        async allowed(call, tool) {
          // Taken before the tool runs, which may change the arguments it is given.
          const facts = factsOf(call);
          try {
            return await tool();
          } finally {
            // The call was allowed, whatever the tool then did with it.
            if (facts !== undefined) void tell(() => sink.record({ ...facts, outcome: 'allowed' }, signer));
          }
        },
        refused(call, reason) {
          const facts = factsOf(call);
          if (facts !== undefined) void tell(() => sink.record({ ...facts, outcome: 'refused', reason }, signer));
        },
        stopped(denied) {
          const { rootWallet: wallet } = denied;
          if (wallet === undefined) return;
          const names = namesOf(denied);
          const key = `${signer.did}\u0000${names.grant}`;
          if (told.has(key)) return;
          // Remembered once the sink has kept it, and told again at the next call otherwise; two calls at the same moment may both tell it, which its `jti` makes harmless.
          void tell(() => sink.stopped({ ...names, wallet, at: nowSeconds() }, signer)).then((kept) => {
            if (!kept) return;
            told.add(key);
            if (told.size > MOST_STOPS_KEPT) told.delete(told.values().next().value as string);
          });
        },
      };
    },
  };
}
