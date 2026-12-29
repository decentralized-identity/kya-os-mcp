/**
 * The wallets a person's DID document names, as the rule for a root an entry note admits
 * (./wallet-admission.ts) reads them:
 * - `#list-signer`, the wallet the person uses, which signs the lists and the entry notes of the
 *   grants they make;
 * - `#list-signer-before`, for a person who moved to that wallet from another, the wallet before,
 *   with `until`, the moment of the move, an RFC 3339 date-time. A grant made before the move keeps
 *   its status list there, so the note that wallet gave it then goes on admitting it, for
 *   {@link WALLET_BEFORE_MS} and no longer. What that wallet says from the move on admits nothing.
 *
 * Each is a service of type `KyaOsStatusListSigner` whose endpoint is the wallet's DID, the only one
 * of its id, which is relative or under the person's DID. The ids, the type and `until` are the
 * library's own, as the entry note is: REFERENCE-IMPLEMENTATION.md states them, and no
 * specification does.
 */

import { describeValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import { parseDateTime } from '../utils/rfc3339.js';
import { DEFAULT_MAX_CLOCK_SKEW_MS } from '../utils/validity-window.js';
import type { DIDDocument } from './vc-verifier.types.js';

const LIST_SIGNER = '#list-signer';
const LIST_SIGNER_BEFORE = '#list-signer-before';
/** The type of both services. */
const LIST_SIGNER_TYPE = 'KyaOsStatusListSigner';

/**
 * How long after a move a note of the wallet before still admits a grant, in milliseconds: 30 days,
 * the longest a person's wallet is asked for a grant by default. It bounds what that wallet can do
 * with a note it dates back: it needs a grant the person's own key signed besides.
 */
const WALLET_BEFORE_MS = 2_592_000_000;

/** When what a wallet is asked about was made, in epoch milliseconds: its note, by the note's `iat`, and the grant, by the credential's `issuanceDate`, `undefined` where that is no date. */
export interface MadeAt {
  readonly note: number;
  readonly grant: number | undefined;
}

/**
 * Why `document`, the DID document of `did`, lets no note of `wallet` admit what was `made` then, in
 * words that follow a refusal's `and`, or `undefined` where it does. The wallet the person uses is
 * held to no time. The wallet before a move is held to the move: the note and the grant are both from
 * before it, and it was made in the last 30 days. A move to come is none, but for a verifier's clock
 * that runs up to {@link DEFAULT_MAX_CLOCK_SKEW_MS} behind.
 */
export function listSignerFault(document: DIDDocument, did: string, wallet: string, made: MadeAt, nowMs: number = Date.now()): string | undefined {
  if (listSigner(document, did, LIST_SIGNER)?.serviceEndpoint === wallet) return undefined;
  const before = listSigner(document, did, LIST_SIGNER_BEFORE);
  if (before?.serviceEndpoint !== wallet) return `its DID document does not name ${describeValue(wallet)} as its one list signer`;
  const named = `its DID document names ${describeValue(wallet)} as its list signer before a move`;
  const moved = parseDateTime(before.until);
  if (moved === undefined) return `${named}, and gives no time for the move`;
  if (moved > nowMs + DEFAULT_MAX_CLOCK_SKEW_MS) return `${named} that is still to come`;
  if (nowMs >= moved + WALLET_BEFORE_MS) return `${named} made 30 days ago or more`;
  if (made.note >= moved) return `${named}, and the note is not from before it`;
  if (made.grant === undefined || made.grant >= moved) return `${named}, and the grant is not from before it`;
  return undefined;
}

/** The one service of `document`, the DID document of `did`, whose id is `id`, relative or under `did`, where it is a list signer's; `undefined` for none, for two, and for one of another type. */
function listSigner(document: DIDDocument, did: string, id: string): Readonly<Record<string, unknown>> | undefined {
  // `service` is no member of the type: a document is plain data, and this reads it as it came.
  const { service } = document as { readonly service?: unknown };
  const services: unknown[] = Array.isArray(service) ? service : [];
  const [only, ...more] = services.filter((one): one is Record<string, unknown> => isRecord(one) && (one.id === id || one.id === `${did}${id}`));
  return more.length === 0 && only?.type === LIST_SIGNER_TYPE ? only : undefined;
}
