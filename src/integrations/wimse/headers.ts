/**
 * A WIT and its WPT, read from the request they arrived with: the `Workload-Identity-Token` header
 * field (draft-ietf-wimse-workload-creds-03 §5.1.1), the `Authorization` header field with the
 * `WPT` scheme (draft-ietf-wimse-wpt-02 §2), the `Txn-Token` header field
 * (draft-ietf-oauth-transaction-tokens), and any other header field the host takes a token from.
 *
 * A field that arrives twice is ambiguous: two readers may take different ones, so the request is
 * refused (wpt §2: "exactly one Authorization header field in the request"). So the header fields
 * are read only from what says how often each arrived: a Fetch `Headers`, or a record of the list
 * of values of each field. A Fetch `Headers` joins the values of a field that arrived twice with a
 * comma, and HTTP reads a comma in one field as two values (RFC 9110 §5.3), while no token holds
 * one: neither a JWT nor the token68 of an `Authorization` field. So a value with a comma is
 * refused, from either source, as a field that arrived twice is. A record of single values, as
 * Node's `IncomingMessage.headers` is, says nothing of how often a field arrived: Node keeps the
 * first of two `Authorization` fields there and drops the second, so a request with a caller's WPT
 * and another credential beside it would be read as one with the WPT alone. Such a record is
 * refused.
 * A request that carries no `Workload-Identity-Token` field presents no WIT, and is left to the
 * other forms.
 */

import { coded, type Coded } from '../../utils/refusal.js';
import { trimFieldWhitespace } from '../../utils/field-whitespace.js';
import type { PresentedWorkloadProof } from './workload-proof.js';

/** The header field a WIT arrives in, lowercased. */
export const WORKLOAD_IDENTITY_TOKEN_FIELD = 'workload-identity-token';
/** The header field a transaction token arrives in, lowercased. */
export const TRANSACTION_TOKEN_FIELD = 'txn-token';
/** The challenge a response refusing a WPT carries in `WWW-Authenticate` (wpt §2.1). */
export const WPT_CHALLENGE = 'WPT';

/**
 * The header fields of a request, from one of the two sources that say how often each arrived:
 *
 * - a Fetch `Headers`, as a `Request` holds them, which joins the values of a field that arrived
 *   more than once with a comma, into one the reader refuses, as it refuses a comma in any field
 *   it reads;
 * - a record of field names, in any case, each to the list of every value that arrived, as Node's
 *   `IncomingMessage.headersDistinct` gives them.
 *
 * A record of single values is neither, and the type does not take one. Never pass Node's
 * `IncomingMessage.headers`, nor a `Headers` built from it: Node has already dropped every
 * `Authorization` field after the first.
 */
export type HeaderFields = { get(name: string): string | null } | Readonly<Record<string, readonly string[] | undefined>>;

/** The request a WIT and its WPT are read from. */
export interface ProofCarryingRequest {
  /** The request's method, as it arrived. */
  method: string;
  /** The path of its target URI, as it arrived. */
  path: string;
  /** Its header fields. */
  headers: HeaderFields;
}

/** Options for {@link readWorkloadProof}. */
export interface ReadWorkloadProofOptions {
  /**
   * The header fields, other than `Txn-Token`, the host takes a token from to authorize a request.
   * A WPT must bind each that arrives (`oth`).
   */
  otherTokens?: readonly string[];
}

/**
 * What {@link readWorkloadProof} read: the presentation, or why the request is refused. A refusal
 * has a `detail` when it is the host's wiring that is at fault and not the request, in the
 * reader's words and none of the request's.
 */
export type ReadWorkloadProof = { ok: true; presented: PresentedWorkloadProof } | ({ ok: false; reason: 'proof-malformed'; detail?: string } & Coded);

/** A header field that has no one value: it arrived more than once, holds a comma, or cannot be read. */
const AMBIGUOUS = Symbol('a header field with no one value');
/** A header field given as one value, by a record that is to list every value that arrived. */
const UNLISTED = Symbol('a header field given as one value');
/** What a header field holds: its one value, nothing when it did not arrive, or why it has no one value. */
type FieldValue = string | undefined | typeof AMBIGUOUS | typeof UNLISTED;

/** What a refusal says of header fields given as single values. */
const UNLISTED_DETAIL =
  'a header field was given as one value, and not as the list of every value that arrived: pass a Fetch Headers or ' +
  'IncomingMessage.headersDistinct, never IncomingMessage.headers, which keeps the first of two Authorization fields';

/** The `WPT` credentials of an `Authorization` field value (wpt §2, figure 1). */
const WPT_CREDENTIALS = /^wpt +([A-Za-z0-9\-._~+/]+=*)$/i;

/**
 * The WIT, its WPT and the tokens a WPT binds, read from `request`; `undefined` when it carries no
 * WIT. A request with a WIT and no `Authorization: WPT`, or with any of these fields twice, or with
 * a comma in one, is refused as `proof-malformed`, and so is one whose header fields are single
 * values ({@link HeaderFields}), with a `detail` that says what to pass. Never throws.
 */
export function readWorkloadProof(request: ProofCarryingRequest, options: ReadWorkloadProofOptions = {}): ReadWorkloadProof | undefined {
  const read = fieldReader(request.headers);
  const wit = read(WORKLOAD_IDENTITY_TOKEN_FIELD);
  if (wit === undefined) return undefined;
  const authorization = read('authorization');
  const transactionToken = read(TRANSACTION_TOKEN_FIELD);
  const others = (options.otherTokens ?? []).map((name) => {
    const field = name.toLowerCase();
    return [field, read(field)] as const;
  });
  const fields = [wit, authorization, transactionToken, ...others.map(([, value]) => value)];
  if (fields.includes(UNLISTED)) return refused(UNLISTED_DETAIL);
  if (fields.includes(AMBIGUOUS)) return refused();
  const proof = typeof authorization === 'string' ? WPT_CREDENTIALS.exec(trimFieldWhitespace(authorization))?.[1] : undefined;
  if (proof === undefined || typeof wit !== 'string') return refused();
  const otherTokens = Object.fromEntries(others.filter((entry): entry is readonly [string, string] => typeof entry[1] === 'string'));
  return {
    ok: true,
    presented: {
      wit: trimFieldWhitespace(wit),
      proof,
      request: {
        method: request.method,
        path: request.path,
        ...(typeof transactionToken === 'string' ? { transactionToken: trimFieldWhitespace(transactionToken) } : {}),
        ...(Object.keys(otherTokens).length > 0 ? { otherTokens } : {}),
      },
    },
  };
}

const refused = (detail?: string): ReadWorkloadProof => ({
  ok: false,
  reason: 'proof-malformed',
  ...coded('delegation_malformed'),
  ...(detail !== undefined ? { detail } : {}),
});

/**
 * A reader of the one value of a header field ({@link FieldValue}): a value with a comma is none,
 * since HTTP reads it as two, and a Fetch `Headers` writes two so.
 */
function fieldReader(headers: HeaderFields): (name: string) => FieldValue {
  return (name) => {
    try {
      const value = fieldValue(headers, name);
      return typeof value === 'string' && value.includes(',') ? AMBIGUOUS : value;
    } catch {
      return AMBIGUOUS;
    }
  };
}

/**
 * What `headers` hold for the field `name`, lowercased. A Fetch `Headers` answers one value for a
 * field, the values joined when it arrived more than once. A record answers the list of them: one
 * value in it is the field's, more than one, or none, is no one value, and a value that is no list
 * says nothing of how often the field arrived.
 */
function fieldValue(headers: HeaderFields, name: string): FieldValue {
  if (typeof (headers as { get?: unknown }).get === 'function') {
    const value = (headers as { get(name: string): string | null }).get(name);
    return value === null ? undefined : typeof value === 'string' ? value : AMBIGUOUS;
  }
  const record = headers as Readonly<Record<string, unknown>>;
  const found = Object.keys(record).filter((key) => key.toLowerCase() === name);
  if (found.length === 0) return undefined;
  if (found.length > 1) return AMBIGUOUS;
  const value = record[found[0] as string];
  if (value === undefined) return undefined;
  if (typeof value === 'string') return UNLISTED;
  return Array.isArray(value) && value.length === 1 && typeof value[0] === 'string' ? value[0] : AMBIGUOUS;
}
