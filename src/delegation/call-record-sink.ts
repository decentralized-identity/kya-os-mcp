/** Internal signing boundary. Only the SDK's sender receives a signer and argument bytes.
 * External stores receive compact signed records. */
import type { CallRecordReason } from './call-record.js';
import type { CallRecordCall, CallRecordSigner, CallRecordStop } from './call-record-signing.js';
import type { DelegationCredential } from '../types/protocol.js';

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
  /** Check the server key configuration once at startup. */
  assertSigner?(signer: CallRecordSigner): void;
  /** A call the server took: allowed, or refused where the agent's proof of it verified. */
  record(call: CallRecordCall, signer: CallRecordSigner): void | boolean | Promise<void | boolean>;
  /** The server found that its operator's list denies a grant that verified. */
  stopped(stop: CallRecordStop, signer: CallRecordSigner): void | boolean | Promise<void | boolean>;
}

/** A grant that verified, as the gate hands it on. */
export interface RecordedGrant {
  readonly vc: DelegationCredential;
  /** The listed wallet that admitted the grant's root. A grant no wallet admitted has no record. */
  readonly rootWallet?: string;
}

/** A call the gate decided, which a record may be made of. */
export interface RecordedCall {
  readonly grant: RecordedGrant;
  /** Whether the agent's proof of this call verified, binding it to the grant. */
  readonly bound: boolean;
  readonly scopeId: string;
  /** The call's arguments as the tool will receive them, which a tool may change. */
  readonly args: Record<string, unknown>;
}

/** What `delegation.callRecords` is. */
export interface CallRecordGate {
  /**
   * The records of the server that signs as `signer`, which the middleware asks for as it is made.
   *
   * @throws {TypeError} for a server the sink could make no record of, saying what to give.
   */
  forServer(signer: CallRecordSigner): ServerCallRecords;
}

/** What the gate of one server calls. Nothing here throws of itself, and nothing waits for a sink. */
export interface ServerCallRecords {
  /** Whether a wallet can check the server's records. */
  readonly sends: boolean;
  /** Runs `tool` for a call the gate allowed, and tells the sink of the call once the tool has answered, or failed with its own error. */
  allowed<Answer>(call: RecordedCall, tool: () => Promise<Answer>): Promise<Answer>;
  /** The gate refused the call after the agent's proof of it verified. */
  refused(call: RecordedCall, reason: CallRecordReason): void;
  /** The operator's list denies a grant that verified: told until the sink has kept it, and not again after. */
  stopped(grant: RecordedGrant): void;
}

// Only SDK factories may see a signing key. Keep the factory private to the package.
const factories = new WeakSet<CallRecordGate['forServer']>();

export function registerSender(gate: CallRecordGate): CallRecordGate {
  factories.add(gate.forServer);
  return gate;
}

export function serverRecords(gate: CallRecordGate | undefined, signer: CallRecordSigner): ServerCallRecords | undefined {
  if (gate === undefined) return undefined;
  const factory = gate?.forServer;
  if (!factories.has(factory)) throw new TypeError('[kya-os] delegation.callRecords must be createCallRecordSender()');
  return factory(signer);
}
