/**
 * KYA-OS Entity Card: the revocation check `verifyCard` runs on a Card's own status entry, and how
 * a revoked Card demotes its level. Every status that is not proven clear reads as revoked, with
 * the code of why: the code the checker gave, `delegation_revoked` when it gave none,
 * `deadline_exceeded` or `status_unavailable` for a checker that did not answer in time, gave an
 * answer that is not a status, or threw, `configuration_error` when no checker was supplied for
 * a Card that declares a revocation entry, and `delegation_malformed`, before the checker is asked,
 * for an entry no list could answer.
 */

import type { BitstringRevocationChecker } from './revocation.js';
import type { EntityCard } from './schema.js';
import type { CapabilityCheckResult } from './verify.js';
import type { RefusalCoding } from '../delegation/vc-verifier.types.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { WRAPPED_REASON_LENGTH, readRevocationAnswer } from '../utils/revocation-answer.js';
import { coded, refusalCodeOf, type Coded } from '../utils/refusal.js';
import type { StatusCheckContext } from '../utils/statuslist-keeper.js';
import type { RefusalCode } from '../refusal-codes.js';
import { checkWithinDeadline } from './revocation-deadline.js';
import { pinnedRootOf, verifiedRootContext } from '../utils/verified-root.js';
import { statusEntryReadingRefusal } from '../utils/status-entry-reading.js';

/**
 * The Card's revocation as `verifyCard` reports it: whether it is revoked and fresh, why when its
 * checker said why or its answer could not be read, and, when revoked, the code of why.
 */
export type CardRevocation = { revoked: boolean; fresh: boolean; reason?: string } & RefusalCoding;

/** Verdict for the card's own credential status entry (`card.revocation`). */
export type CardRevocationVerdict =
  /** The card declares no `revocation`, so there is nothing to check. */
  | { checked: false; revoked: false; fresh: true }
  | { checked: true; revoked: false; fresh: boolean }
  /** Why the Card reads as revoked, when its checker said why or its answer could not be read, and the code of why. */
  | ({ checked: true; revoked: true; fresh: boolean; reason?: string } & Coded);

/** The part of a status check's context that names the root of a Card's chain. */
type CardRoot = Partial<Pick<StatusCheckContext, 'trustedRootIssuer' | 'trustedRootStatusList' | 'trustedRootVerified'>>;

/** What `verifyCard` found of a Card's accountability, as far as the checker is told of it. */
interface VerifiedParty {
  verified: boolean;
  responsibleParty?: string;
  rootStatusList?: string;
}

/**
 * The Card's responsible party as the checker is told of it, once the accountability check has
 * verified it and never before: the root of the Card's chain, with the list URL the verdict
 * reported that root's own credential names, when it reported one. That URL is marked as the root's
 * verified word (`utils/verified-root.ts`), and so read on a private host where that host is the
 * party's own did:web origin, only when the operator pins the
 * party in `trustedRootIssuers` ({@link pinnedRootOf}): a verdict of `verified: true` says the
 * root's proof verified, not that the operator chose the root, and a host that accepts any root
 * lets the presenter be one.
 */
export function verifiedRoot(accountability: VerifiedParty | undefined, trustedRootIssuers?: readonly string[]): CardRoot {
  if (!accountability?.verified || accountability.responsibleParty === undefined) return {};
  const { responsibleParty, rootStatusList } = accountability;
  if (rootStatusList === undefined) return { trustedRootIssuer: responsibleParty };
  const root = { trustedRootIssuer: responsibleParty, trustedRootStatusList: rootStatusList };
  return pinnedRootOf(responsibleParty, { trustedRootIssuers }) === undefined ? root : verifiedRootContext(root);
}

/** Why a Card that declares a revocation entry is refused when nothing was supplied to check it. */
const NO_CHECKER = 'the Card declares a revocation entry and no statusListChecker was supplied to check it';

/** The Card read as revoked and not fresh, with `code`, and `reason` when there is one. */
function unproven(code: RefusalCode, reason?: string): CardRevocationVerdict {
  return { checked: true, revoked: true, fresh: false, ...(reason === undefined ? {} : { reason }), ...coded(code) };
}

/**
 * Live-check `card.revocation` via the injected seam; fail-closed (unreachable ⇒ revoked). The Card's
 * `id` is named as the issuer its status list is held to, and `root` names a verified
 * `responsibleParty` as the root of the Card's delegation chain ({@link verifiedRoot}). A Card that
 * declares a revocation entry, with no checker to read it, is refused as `configuration_error`, as an
 * accountability or attestation with no verifier is; one that declares none is not checked. An entry
 * no list could answer (SPEC-ENTITY-CARD.md §11.1 step 4, as §4.1.2 rule 7(c) says of a credential's)
 * is `delegation_malformed` without the checker being asked, whichever checker the host supplied.
 */
export async function checkCardRevocation(
  card: EntityCard,
  checker: BitstringRevocationChecker | undefined,
  root: CardRoot,
  timeoutMs: number,
): Promise<CardRevocationVerdict> {
  if (!card.revocation) return { checked: false, revoked: false, fresh: true };
  if (!checker) return unproven('configuration_error', NO_CHECKER);
  const unreadable = statusEntryReadingRefusal(card.revocation);
  if (unreadable !== undefined) return unproven('delegation_malformed', unreadable);
  try {
    const asked = await checkWithinDeadline(checker, card.revocation, { credentialIssuer: card.id, ...root }, timeoutMs);
    if ('expired' in asked) return unproven('deadline_exceeded', asked.expired);
    const status = readRevocationAnswer(asked.answer);
    if (status.revoked === undefined) {
      return unproven('status_unavailable', `the Card's revocation status could not be read: ${status.unreadable}`);
    }
    if (!status.revoked) return { checked: true, revoked: false, fresh: status.fresh };
    const given = status.reason ? { reason: sanitizeForMessage(status.reason, WRAPPED_REASON_LENGTH) } : {};
    return { checked: true, revoked: true, fresh: status.fresh, ...given, ...coded(status.code ?? 'delegation_revoked') };
  } catch (error) {
    return unproven(refusalCodeOf(error, 'status_unavailable'));
  }
}

/** The revocation verdict as the result reports it, with its `reason`, `code` and `transient` only when it has them. */
export function reportedRevocation(verdict: CardRevocationVerdict): CardRevocation {
  if (!verdict.revoked) return { revoked: verdict.revoked, fresh: verdict.fresh };
  const { revoked, fresh, reason, code, transient } = verdict;
  return { revoked, fresh, ...(reason === undefined ? {} : { reason }), code, transient };
}

/**
 * A REVOKED card credential voids its attested trust: every otherwise-verified capability drops to
 * unverified so the floor collapses to L1 (revocation demotes L3→L2→L1). A clean verdict that was
 * not read live leaves `check` untouched: it only trims `revocationFresh` (L3→L2). No-op when not revoked.
 */
export function demoteOnRevocation(check: CapabilityCheckResult, revoked: boolean): CapabilityCheckResult {
  if (!revoked) return check;
  return { verified: [], unverified: [...check.verified, ...check.unverified] };
}
