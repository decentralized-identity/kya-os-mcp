/**
 * The call record: one server's signed word to a person's wallet that a call was made under a grant of
 * the person's, or that the business that runs the server has stopped the agent. A record is in this
 * format, which REFERENCE-IMPLEMENTATION.md states and no specification requires:
 * - a compact JWS of at most {@link CALL_RECORD_MAX_LENGTH} characters, each segment base64url as
 *   RFC 7515 writes it, and a 64-byte signature;
 * - its header exactly `{ alg: "EdDSA", typ: "kya-call-record+jwt", kid }`, where `kid` is a method of
 *   the server its payload's `iss` names;
 * - its payload the members of {@link CallRecord} its `event` has, each named once;
 * - the Ed25519 signature of `header.payload` by the key of `kid`, which the server's DID document
 *   lists under `assertionMethod`.
 * A member the format does not name is ignored, unless `crit` names it, and then the record is refused:
 * a version that adds a member a reader must understand lists it there. A record with an `event` the
 * format does not name is refused, and that one only.
 *
 * {@link readCallRecord} reads a record's form and nothing else: it fetches nothing, reads no clock and
 * checks no signature. What a wallet then holds a record to, its grant, its audience, its time and its
 * signature, is REFERENCE-IMPLEMENTATION.md's, and the wallet's own.
 */

import { isCanonicalBase64url, strictBase64urlBytes, strictBase64urlText } from '../utils/base64-reading.js';
import { isListOf, isName, isRecord } from '../utils/guards.js';
import { parseStrictJson } from '../utils/strict-json.js';
import { extractPublicKeyFromDidKey } from './did-key-decoding.js';
import { stoppedRecordId } from './call-record-key.js';
import { didHost, isGrantScopeList } from './grant-request.js';
import type { RefusalCode } from '../refusal-codes.js';

/** The type a record's header names. */
export const CALL_RECORD_TYPE = 'kya-call-record+jwt';
/** The most characters a record has. */
export const CALL_RECORD_MAX_LENGTH = 4_096;
/** The most records a request to a wallet carries. */
export const CALL_RECORD_MAX_BATCH = 100;
/** The most bytes the body of a request to a wallet has: 256 KiB. A hundred of the longest records are about 400 KB, so a sender stops at whichever limit it reaches first. */
export const CALL_RECORD_MAX_BODY_BYTES = 262_144;
/** How far ahead of a wallet's clock a record's `iat` may be, in seconds. */
export const CALL_RECORD_SKEW_SECONDS = 120;
/** How long after its `iat` a wallet takes a record, in seconds: 24 hours. A sender stops an hour sooner. */
export const CALL_RECORD_MAX_AGE_SECONDS = 86_400;

/** The events a record has. */
export const CALL_RECORD_EVENTS = ['call', 'stopped'] as const;

/**
 * Why a call under a grant that verified was refused, of the library's refusal codes: the grant ended
 * or was revoked, whether by its status list or by the operator's, the scope is not one it covers, or
 * the status list could not be read. The agent's proof of the call is not among them: a record is made
 * only once that proof has verified, so a record never says that an agent tried.
 */
export const CALL_RECORD_REASONS = [
  'delegation_expired',
  'delegation_revoked',
  'insufficient_scope',
  'status_unavailable',
] as const satisfies readonly RefusalCode[];

export type CallRecordReason = (typeof CALL_RECORD_REASONS)[number];

/** The members every record has. */
interface CallRecordBase {
  /** The DID of the server that signs, a did:web or a did:webvh: the audience the grant names, and never another DID the server has. */
  readonly iss: string;
  /** The DID of the wallet the record is for, with no path, query or fragment. */
  readonly aud: string;
  /** The record's id: 18 random bytes in base64url, or for `stopped` the grant's ({@link stoppedRecordId}). A wallet keeps one row for each grant and `jti`. */
  readonly jti: string;
  /** When the call was made, or the server learned of the stop, in whole seconds since the epoch. */
  readonly iat: number;
  /** The id of the grant's credential, exactly as it stands in the credential (SPEC.md §7.8 reads it). A UUID is `urn:uuid:` and then the UUID, never bare. */
  readonly grant: string;
  /** The agent the grant is for, an Ed25519 did:key. */
  readonly agent: string;
  /** Members a reader must understand, each named by the payload and none that this format defines. Absent for none. */
  readonly crit?: readonly string[];
}

/** A call the server allowed, or refused with a reason. */
interface CallRecordOfCall extends CallRecordBase {
  readonly event: 'call';
  /** The scopes the call needed, as a grant request lists them: 1 to 16, ascending, each once. Never the tool's name. A call that needed none has no record. */
  readonly scopes: readonly string[];
  /** The keyed hash of the call's arguments, 32 bytes in base64url ({@link callRecordArgs}). */
  readonly args: string;
}

export interface AllowedCallRecord extends CallRecordOfCall {
  readonly outcome: 'allowed';
}

export interface RefusedCallRecord extends CallRecordOfCall {
  readonly outcome: 'refused';
  readonly reason: CallRecordReason;
}

/** The business stopped the agent: the server learned that the operator's list denies the grant. */
export interface StoppedRecord extends CallRecordBase {
  readonly event: 'stopped';
}

/** The payload of a call record. */
export type CallRecord = AllowedCallRecord | RefusedCallRecord | StoppedRecord;

/** A record read from its JWS: its payload, and the method of the server's DID its header names. */
export type ReadCallRecord = CallRecord & { readonly kid: string };

/** Why {@link readCallRecord} refuses a record, for a wallet's answer that says which record and why. */
export type CallRecordReadFault = 'too_long' | 'form' | 'header' | 'kid' | 'unknown_event' | 'member' | 'crit';

/** What {@link readCallRecord} comes to. `member` names the first member refused, for `member` and `crit`. */
export type CallRecordReading =
  | { readonly read: true; readonly record: ReadCallRecord }
  | { readonly read: false; readonly fault: CallRecordReadFault; readonly member?: string };

/** 18 bytes in base64url. */
const CALL_ID = /^[A-Za-z0-9_-]{24}$/;
/** A DID, with no path, query or fragment. */
const PLAIN_DID = /^did:[a-z0-9]+:[^/?#\s]+$/;
/** A UUID written bare: the form of a grant's id that some runtimes keep, and that a record never carries, since a record names the credential's own id. */
const BARE_UUID = /^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$/;
/** The name of a member a record's `crit` may name. */
const MEMBER_NAME = /^[A-Za-z0-9_.-]{1,64}$/;

type Payload = Readonly<Record<string, unknown>>;
type Rule = (value: unknown, payload: Payload) => boolean | Promise<boolean>;

const isWhole = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
const isOneOf = (words: readonly string[]) => (value: unknown): boolean => typeof value === 'string' && words.includes(value);

/** The rules of the members every record has, in the order a payload is read in. */
const COMMON: Readonly<Record<string, Rule>> = {
  iss: (value) => isName(value) && didHost(value) !== undefined,
  aud: (value) => isName(value) && PLAIN_DID.test(value),
  // Before `jti`, which for `stopped` is made of it: a rule is asked only once those before it hold.
  grant: (value) => isName(value) && !BARE_UUID.test(value),
  jti: async (value, { event, grant }) =>
    typeof value === 'string' && (event === 'stopped' ? value === (await stoppedRecordId(grant as string)) : CALL_ID.test(value)),
  iat: isWhole,
  agent: (value) => isName(value) && extractPublicKeyFromDidKey(value) !== null,
  event: isOneOf(CALL_RECORD_EVENTS),
};

/** The rules of the members a `call` has beside those. `reason` only with `refused`, checked apart. */
const CALL: Readonly<Record<string, Rule>> = {
  scopes: isGrantScopeList,
  outcome: isOneOf(['allowed', 'refused']),
  args: (value) => typeof value === 'string' && value.length === 43 && isCanonicalBase64url(value) && strictBase64urlBytes(value)?.length === 32,
};

/** Every member the format names, whichever event or outcome has it. */
const NAMED: readonly string[] = [...Object.keys(COMMON), ...Object.keys(CALL), 'reason'];

/** The members a payload of `event` has, in the order they are read in; `reason` is read only when the call is refused. */
function membersOf(event: string, outcome: unknown): Readonly<Record<string, Rule>> {
  if (event === 'stopped') return COMMON;
  const reason: Readonly<Record<string, Rule>> = outcome === 'refused' ? { reason: isOneOf(CALL_RECORD_REASONS) } : {};
  return { ...COMMON, ...CALL, ...reason };
}

/** The member of `crit` that refuses the record, or `crit` itself where it is not a list of 1 or more names, each once. */
function critFault(payload: Payload, defined: readonly string[]): string | undefined {
  const { crit } = payload;
  if (crit === undefined) return undefined;
  const names = isListOf(crit, (name): name is string => typeof name === 'string' && MEMBER_NAME.test(name)) ? crit : undefined;
  if (names === undefined || names.length === 0 || new Set(names).size !== names.length) return 'crit';
  // This version understands no member beyond those it names, so a valid `crit` is refused, naming its first
  // fault or else its first member. A later version that understands one reads a `crit` of only those.
  return names.find((name) => name === 'crit' || defined.includes(name) || !Object.hasOwn(payload, name)) ?? names[0];
}

/** The JSON object a segment carries, every member named once, or `undefined` for a segment that is not base64url of the UTF-8 of one. */
function objectOf(segment: string): Record<string, unknown> | undefined {
  const text = strictBase64urlText(segment);
  if (text === undefined) return undefined;
  try {
    const value = parseStrictJson(text);
    return isRecord(value) && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** Whether `kid` names a method of the DID `did` by its absolute name. */
function isMethodOf(did: unknown, kid: unknown): kid is string {
  return typeof did === 'string' && isName(kid) && kid.startsWith(`${did}#`) && kid.length > did.length + 1;
}

/**
 * The first member of `payload` that is refused: one of those `event` has that is missing or that its
 * rule does not take, asked in order; or one the format names for another event or outcome, such as a
 * `reason` on an allowed call, which a payload does not carry. A member the format does not name at
 * all is not refused here.
 */
async function refusedMember(payload: Payload, members: Readonly<Record<string, Rule>>): Promise<string | undefined> {
  for (const [member, holds] of Object.entries(members)) {
    if (!Object.hasOwn(payload, member) || !(await holds(payload[member], payload))) return member;
  }
  return NAMED.find((member) => !Object.hasOwn(members, member) && Object.hasOwn(payload, member));
}

/**
 * `record` read as a call record, or why it is not one. It fetches nothing, reads no clock and checks no
 * signature. Never throws.
 *
 * A member that is not named by the format is dropped from what is read, unless the payload's `crit`
 * names it, and then the record is refused with the fault `crit`. A member the payload names twice is
 * refused as the `form`.
 */
export async function readCallRecord(record: unknown): Promise<CallRecordReading> {
  if (typeof record !== 'string') return { read: false, fault: 'form' };
  if (record.length > CALL_RECORD_MAX_LENGTH) return { read: false, fault: 'too_long' };
  const segments = record.split('.');
  if (segments.length !== 3 || strictBase64urlBytes(segments[2]!)?.length !== 64) return { read: false, fault: 'form' };
  const header = objectOf(segments[0]!);
  const payload = objectOf(segments[1]!);
  if (header === undefined || payload === undefined) return { read: false, fault: 'form' };
  // `alg`, `typ` and `kid`, each read here, and no other.
  if (Object.keys(header).length !== 3 || header.alg !== 'EdDSA' || header.typ !== CALL_RECORD_TYPE) return { read: false, fault: 'header' };
  if (!isOneOf(CALL_RECORD_EVENTS)(payload.event)) {
    return payload.event === undefined ? { read: false, fault: 'member', member: 'event' } : { read: false, fault: 'unknown_event' };
  }
  const members = membersOf(payload.event as string, payload.outcome);
  const member = await refusedMember(payload, members);
  if (member !== undefined) return { read: false, fault: 'member', member };
  if (!isMethodOf(payload.iss, header.kid)) return { read: false, fault: 'kid' };
  const defined = [...NAMED, 'crit'];
  const refusedCrit = critFault(payload, defined);
  if (refusedCrit !== undefined) return { read: false, fault: 'crit', member: refusedCrit };
  const read = Object.fromEntries(
    [...Object.keys(members), ...(payload.crit === undefined ? [] : ['crit'])].map((name) => [name, payload[name]]),
  );
  return { read: true, record: { ...read, kid: header.kid } as unknown as ReadCallRecord };
}
