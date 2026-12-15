/**
 * What a server tells of a call, for a call record (./call-record.ts): the one interface the gate
 * knows. A server that sends no records carries none of the code behind it: the gate holds a sink
 * only where its author gave one, such as `createCallRecordSender()`, which they import.
 */

import type { CallRecordCall, CallRecordSigner, CallRecordStop } from './call-record-signing.js';

export type { CallRecordCall, CallRecordSigner, CallRecordStop } from './call-record-signing.js';

/**
 * What `delegation.callRecords` is. The gate calls it after a call, and does not wait for it: a throw
 * or a rejection is caught and logged, and a sink that never answers holds nothing up. An author's own
 * sink may be asynchronous, as a runtime's is that hands a record to storage that outlives the call.
 */
export interface CallRecordSink {
  /** A call the server took: allowed, or refused where the agent's proof of it verified. */
  record(call: CallRecordCall, signer: CallRecordSigner): void | Promise<void>;
  /** The server found that its operator's list denies a grant that verified. */
  stopped(stop: CallRecordStop, signer: CallRecordSigner): void | Promise<void>;
}
