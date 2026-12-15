/**
 * What a server tells of a call, for a call record (./call-record.ts), and what its gate calls. A
 * server that sends no records carries none of the code behind either: the gate holds a
 * {@link CallRecordGate} only where its author gave one, and the one they import makes the rest.
 *
 * Two interfaces, so that the work that only a server with a sink needs is behind the import:
 * - {@link CallRecordSink} is what an author writes, or `createCallRecordSender()` is: it is given a
 *   record's facts and signs and sends them;
 * - {@link CallRecordGate} is what `delegation.callRecords` is, and what the gate calls: it takes a
 *   call's arguments before the tool runs, and catches whatever a sink throws. `callRecordSink(sink)`
 *   makes one of a sink, and `createCallRecordSender()` returns one already.
 */

import type { CallRecordReason } from './call-record.js';
import type { CallRecordCall, CallRecordSigner, CallRecordStop } from './call-record-signing.js';

export type { CallRecordCall, CallRecordSigner, CallRecordStop } from './call-record-signing.js';

/**
 * Where a call's facts go. It may be asynchronous, as a runtime's is that hands a record to storage
 * that outlives the call. {@link callRecordSink} catches a throw and a rejection, and never waits.
 *
 * A sink says that it did not keep what it was told by throwing, by rejecting, or by answering `false`.
 * A stop that was not kept is told again by the next call that finds it, since the person is not told
 * until it is; the record's `jti` makes a stop told twice harmless.
 */
export interface CallRecordSink {
  /** A call the server took: allowed, or refused where the agent's proof of it verified. */
  record(call: CallRecordCall, signer: CallRecordSigner): void | boolean | Promise<void | boolean>;
  /** The server found that its operator's list denies a grant that verified. */
  stopped(stop: CallRecordStop, signer: CallRecordSigner): void | boolean | Promise<void | boolean>;
}

/** What the gate knows of a call a record may be made of. */
export interface RecordedCall {
  /** The listed wallet that admitted the grant's root. A grant no wallet admitted has no record. */
  readonly wallet: string | undefined;
  /** Whether the agent's proof of this call verified, binding it to the grant. */
  readonly bound: boolean;
  /** The grant credential's own id (SPEC.md section 7.8). */
  readonly grant: string;
  readonly agent: string;
  readonly scopeId: string;
  /** The call's arguments as the tool will receive them, which a tool may change. */
  readonly args: unknown;
}

/** What the gate knows of a grant the operator's list denies. */
export interface RecordedStop {
  readonly wallet: string | undefined;
  readonly grant: string;
  readonly agent: string;
}

/** A call taken up before its tool ran, told once it is known how it came out. */
export interface TakenCall {
  /** The call was allowed: told after the tool has answered, or failed with its own error. */
  allowed(): void;
  /** The call was refused after the agent's proof of it verified. */
  refused(reason: CallRecordReason): void;
}

/** What `delegation.callRecords` is, and the gate calls. Never throws, and never waits for a sink. */
export interface CallRecordGate {
  /** Takes up a call before its tool runs, or `undefined` where no record is to be made of it. */
  take(call: RecordedCall, signer: CallRecordSigner): TakenCall | undefined;
  /** The operator's list denies a grant that verified: told until the sink has kept it, and not again after. */
  stop(stop: RecordedStop, signer: CallRecordSigner): void;
}
