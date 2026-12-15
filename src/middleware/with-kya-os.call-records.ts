/**
 * What the delegation gate tells a server's call record sink (`delegation.callRecords`, see
 * REFERENCE-IMPLEMENTATION.md, "A call record a server signs"): for a call a listed wallet's grant
 * allowed, once the tool has answered, and for a call refused for its scope where the agent's proof of
 * it verified; and, for a grant the operator's list denies, one stop.
 *
 * It holds only the sink's interface, so a server that gives none carries none of the code behind it.
 * A call never waits for a sink and never fails because of one: a throw and a rejection are caught and
 * logged, and a sink that never answers holds nothing up.
 */

import { canonicalArgumentsOf } from "../delegation/call-record-arguments.js";
import type { CallRecordReason } from "../delegation/call-record.js";
import type { CallRecordSigner, CallRecordSink } from "../delegation/call-record-sink.js";
import { logger } from "../logging/index.js";
import { loggedWords } from "../utils/thrown-words.js";

/** What the gate knows of a call a record may be made of. */
export interface RecordedCall {
  /** The listed wallet that admitted the grant's root. A grant no wallet admitted has no record. */
  readonly wallet: string | undefined;
  /** Whether the agent's proof of this call verified, binding it to the grant. */
  readonly bound: boolean;
  /** The grant credential's own id (SPEC.md §7.8). */
  readonly grant: string;
  readonly agent: string;
  readonly scopeId: string;
  /** The call's arguments as the tool will receive them, which a tool may change. */
  readonly args: unknown;
}

/** A call taken up, told once it is known how it came out. */
export interface TakenCall {
  /** The call was allowed: told after the tool has answered, or failed with its own error. */
  allowed(): void;
  /** The call was refused after the agent's proof of it verified. */
  refused(reason: CallRecordReason): void;
}

export interface CallRecordTap {
  /** Takes up a call before its tool runs, or `undefined` where no record is to be made of it. */
  begin(call: RecordedCall): TakenCall | undefined;
  /** The operator's list denies a grant that verified. */
  stopped(stop: { wallet: string | undefined; grant: string; agent: string }): void;
}

/** `sink` as the interface the gate calls, or a `TypeError` naming what is wrong with it. */
export function assertCallRecordSink(sink: unknown): asserts sink is CallRecordSink {
  const members = sink as Partial<Record<"record" | "stopped", unknown>> | null;
  if (typeof members?.record !== "function" || typeof members.stopped !== "function") {
    throw new TypeError("[kya-os] delegation.callRecords must be an object with record and stopped functions, such as createCallRecordSender()");
  }
}

const nowSeconds = (): number => Math.floor(Date.now() / 1000);

/** The tap for `sink`, signing as `signer`, or `undefined` where the server has no sink. */
export function createCallRecordTap(sink: CallRecordSink | undefined, signer: CallRecordSigner): CallRecordTap | undefined {
  if (sink === undefined) return undefined;
  assertCallRecordSink(sink);
  let saidArguments = false;

  /** Tells the sink, and catches what it throws or rejects with. */
  const tell = (told: () => void | Promise<void>): void => {
    try {
      const pending = told();
      if (pending !== undefined) pending.catch((error: unknown) => logger.warn(`[kya-os] A call record sink rejected: ${loggedWords(error)}`));
    } catch (error) {
      logger.warn(`[kya-os] A call record sink threw: ${loggedWords(error)}`);
    }
  };

  return {
    begin({ wallet, bound, grant, agent, scopeId, args }) {
      if (wallet === undefined || !bound) return undefined;
      const canonical = canonicalArgumentsOf(args);
      if (canonical === undefined) {
        if (!saidArguments) logger.warn("[kya-os] No call record is made of a call whose arguments cannot be canonicalized (RFC 8785).");
        saidArguments = true;
        return undefined;
      }
      const at = nowSeconds();
      const base = { wallet, grant, agent, scopes: [scopeId], arguments: canonical, at };
      return {
        allowed: () => tell(() => sink.record({ ...base, outcome: "allowed" }, signer)),
        refused: (reason) => tell(() => sink.record({ ...base, outcome: "refused", reason }, signer)),
      };
    },
    stopped({ wallet, grant, agent }) {
      if (wallet === undefined) return;
      tell(() => sink.stopped({ wallet, grant, agent, at: nowSeconds() }, signer));
    },
  };
}
