/**
 * The grant report: what a server that took a person's grant tells the person's wallet of an agent that
 * misbehaves, so that the wallet ends that one approval. A report is in this format, which
 * REFERENCE-IMPLEMENTATION.md states and no specification requires:
 * - a Security Event Token (RFC 8417), as a compact JWS signed by the server (./grant-jws.ts), of at most
 *   {@link GRANT_REPORT_MAX_LENGTH} characters, whose header's `typ` is {@link GRANT_REPORT_TYPE};
 * - `iss` is the server, `aud` the wallet, `jti` the report's id and `iat` when the server signed it;
 * - `sub_id` names one grant, by the person who gave it and the grant's own id;
 * - `events` has {@link GRANT_REPORTED_EVENT}, with one reason of {@link GRANT_REPORT_REASONS}.
 * It has no words of the server's: a wallet tells the person of a report, and a stranger's text in a
 * message of their wallet's would be a way to deceive them.
 *
 * A reader passes over a member it does not know, as RFC 7519 asks, and an event beside this one, as RFC
 * 8417 lets a format do, where a grant request with a member more is refused: nobody is shown a report as
 * it was signed. It reads a reason it does not know as `other` and gives nobody the text of it, so a later
 * release can add one and a wallet that has not learned it still ends the grant: the event is what counts,
 * and the reason only says more. An `exp` refuses a report, since it says what has happened, which does
 * not come to an end.
 *
 * The server sends one with `reportGrant` (./grant-report-delivery.ts), which signs it with
 * {@link signGrantReport}. The wallet reads it with {@link readGrantReport}, holds it to its own DID and
 * clock ({@link grantReportFault}), and only then reads the server's DID document for the signature
 * ({@link verifyGrantReportSignature}). Any server can sign a report of any grant, so the wallet then ends
 * the grant only where that grant is the person's own and names the report's `iss` as its audience.
 */

import { describeValue } from '../utils/describe-value.js';
import { given, isListOf, isName, isOneOf, isRecord, isTextWithin, isWholeFrom } from '../utils/guards.js';
import type { Checked } from '../utils/refusal.js';
import type { AssertionSignatureOptions } from './assertion-signature.js';
import { isPlainDid } from './attestations-asked.js';
import {
  CLOCK_SKEW_SECONDS,
  isJwsId,
  isServerDid,
  newJwsId,
  readGrantJws,
  refusedBy,
  signGrantJws,
  verifyGrantJws,
  type GrantJwsFormat,
  type GrantJwsSigner,
  type PayloadRules,
} from './grant-jws.js';

/** The type a report's header names, which is RFC 8417's for a Security Event Token. */
export const GRANT_REPORT_TYPE = 'secevent+jwt';
/** The most characters a report has. */
export const GRANT_REPORT_MAX_LENGTH = 4_096;
/** The oldest report a wallet acts on, in seconds: a day, so that a queue which hung for weeks ends nothing. */
export const GRANT_REPORT_MAX_AGE_SECONDS = 86_400;
/** The event a report states. A later one with another meaning has an address of its own. */
export const GRANT_REPORTED_EVENT = 'https://kya-os.org/ns/event/grant-reported/v1';
/**
 * What a server can report of an agent: it called too often, it tried what it may not do, its key may be
 * in other hands, or something else. The wallet tells the person of each in its own words.
 */
export const GRANT_REPORT_REASONS = ['too_many_calls', 'not_allowed', 'key_at_risk', 'other'] as const;
/** One of {@link GRANT_REPORT_REASONS}. */
export type GrantReportReason = (typeof GRANT_REPORT_REASONS)[number];

/** The longest reason a reader takes, in characters. */
const MAX_REASON_LENGTH = 64;
/** The form of a subject that is a JWT, by its issuer and its id (OpenID Shared Signals Framework 1.0, section 3.5.1). */
const GRANT_SUBJECT = 'jwt_id';

/** What {@link signGrantReport} signs, and with which key. */
export interface GrantReportInput {
  /** The server's identity: its key is one its DID document lists under `assertionMethod` as `kid`. */
  readonly identity: GrantJwsSigner;
  /** The DID of the wallet whose entry note admitted the grant. */
  readonly wallet: string;
  /** The DID of the person who gave the grant: the issuer of the root of its chain. */
  readonly person: string;
  /** The id of the grant the person gave. */
  readonly grantId: string;
  readonly reason: GrantReportReason;
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/** A report read from its JWS. */
export interface ReadGrantReport {
  /** The DID of the server that reports, a did:web or a did:webvh. */
  readonly iss: string;
  /** Whom the report is for: the wallet, alone or among others. */
  readonly aud: readonly string[];
  /** The report's id, by which a wallet can tell one it has had: 18 random bytes in base64url. */
  readonly jti: string;
  /** When the server signed, in whole seconds since the epoch. */
  readonly iat: number;
  /** The DID of the person who gave the grant. */
  readonly person: string;
  /** The id of the grant. */
  readonly grantId: string;
  /** Why the server reports it: `other` for a reason this release does not know. */
  readonly reason: GrantReportReason;
  /** The method of the server's DID the header names. */
  readonly kid: string;
}

/** The members of a payload that a reader reads. */
interface ReportPayload {
  readonly iss: string;
  readonly aud: string | readonly string[];
  readonly jti: string;
  readonly iat: number;
  readonly sub_id: { readonly format: typeof GRANT_SUBJECT; readonly iss: string; readonly jti: string };
  readonly events: { readonly [GRANT_REPORTED_EVENT]: { readonly reason: string } };
}

/** The reason `events` states for our event, as it came, or `undefined` where it has none. */
const reasonIn = (events: unknown): unknown => given(given(events, GRANT_REPORTED_EVENT), 'reason');

/** What a payload's members are held to, in the order they are asked. One that is not here is passed over. */
const PAYLOAD_RULES = {
  iss: isServerDid,
  // The wallet's DID, or a list, which RFC 7519 lets hold any other name beside it.
  aud: (value) => isPlainDid(value) || (isListOf(value, isName) && value.length > 0),
  jti: isJwsId,
  iat: (value) => isWholeFrom(0, value),
  exp: (value) => value === undefined,
  // RFC 9493 lets a subject have no member that its form does not describe.
  sub_id: (value) =>
    isRecord(value) && Object.keys(value).length === 3 && value.format === GRANT_SUBJECT && isPlainDid(value.iss) && isName(value.jti),
  events: (value) => {
    const reason = reasonIn(value);
    return isTextWithin(reason, MAX_REASON_LENGTH) && reason !== '';
  },
} satisfies Readonly<Record<keyof ReportPayload | 'exp', PayloadRules[string]>>;

const FORMAT: GrantJwsFormat = {
  name: 'report',
  maxLength: GRANT_REPORT_MAX_LENGTH,
  refused: (typ, payload) => (typ === GRANT_REPORT_TYPE ? refusedBy(PAYLOAD_RULES, payload) : 'typ'),
};

/**
 * Sign a report of the grant `grantId`, which `person` gave through `wallet`, as a compact JWS.
 *
 * @throws {TypeError} for a reason that is not one of {@link GRANT_REPORT_REASONS}, and naming the member
 *   the format does not take, such as `iss` for a server whose DID names no host, `aud` for a wallet that
 *   is no DID, and `sub_id` for a person who is none.
 */
export async function signGrantReport({ identity, wallet, person, grantId, reason, now }: GrantReportInput): Promise<string> {
  // A reader takes more, so that a later release can add a reason. A server signs only one of these.
  if (!isOneOf(GRANT_REPORT_REASONS, reason)) {
    throw new TypeError(`[kya-os] A grant report cannot be signed: its reason, ${describeValue(reason)}, is not one of ${GRANT_REPORT_REASONS.join(', ')}`);
  }
  const payload: ReportPayload = {
    iss: identity.did,
    aud: wallet,
    jti: newJwsId(),
    iat: now ?? Math.floor(Date.now() / 1000),
    sub_id: { format: GRANT_SUBJECT, iss: person, jti: grantId },
    events: { [GRANT_REPORTED_EVENT]: { reason } },
  };
  return signGrantJws(FORMAT, identity, GRANT_REPORT_TYPE, { ...payload });
}

/**
 * `report` read as a grant report, or `undefined` when it is not one in the format. It fetches nothing,
 * reads no clock and checks no signature: {@link grantReportFault} and
 * {@link verifyGrantReportSignature} do. Never throws.
 */
export function readGrantReport(report: unknown): ReadGrantReport | undefined {
  const read = readGrantJws(FORMAT, report) as (ReportPayload & { readonly kid: string }) | undefined;
  if (read === undefined) return undefined;
  const { iss, aud, jti, iat, sub_id: grant, events, kid } = read;
  const reason = reasonIn(events);
  return {
    iss,
    aud: typeof aud === 'string' ? [aud] : aud,
    jti,
    iat,
    person: grant.iss,
    grantId: grant.jti,
    reason: isOneOf(GRANT_REPORT_REASONS, reason) ? reason : 'other',
    kid,
  };
}

/** What a wallet holds a report to before it fetches anything. */
export interface GrantReportReader {
  /** The wallet's own DID. */
  readonly wallet: string;
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/** Why a wallet does not act on a report that is in the format. */
export type GrantReportFault = 'for another wallet' | 'not yet valid' | 'too old';

/**
 * Why the wallet `by` does not act on `report`, or `undefined` when it may: the report names the wallet,
 * and was signed at most 30 seconds ahead of the wallet's clock and at most
 * {@link GRANT_REPORT_MAX_AGE_SECONDS} behind it.
 */
export function grantReportFault(report: ReadGrantReport, by: GrantReportReader): GrantReportFault | undefined {
  const now = by.now ?? Math.floor(Date.now() / 1000);
  if (!report.aud.includes(by.wallet)) return 'for another wallet';
  if (report.iat > now + CLOCK_SKEW_SECONDS) return 'not yet valid';
  return now - report.iat > GRANT_REPORT_MAX_AGE_SECONDS ? 'too old' : undefined;
}

/** How {@link verifyGrantReportSignature} reads the server's DID document. */
export type GrantReportSignatureOptions = AssertionSignatureOptions;

/**
 * Whether `report`, a grant report as it travels, is signed by the key of the method its `kid` names,
 * which the DID document of its `iss` lists under `assertionMethod`. It answers as
 * `verifyGrantRequestSignature` does of a request, with the same codes. Never throws.
 */
export function verifyGrantReportSignature(report: unknown, options: GrantReportSignatureOptions): Promise<Checked> {
  return verifyGrantJws(FORMAT, report, options);
}
