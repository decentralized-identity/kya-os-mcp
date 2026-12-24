/**
 * The reasons chain enforcement gives when its chain resolver, credential verifier or revocation
 * checker fails, refuses or gives an answer that cannot be read. Each quotes a delegation id it names as `describeValue` quotes any value the other party
 * chose, and text the enforcement did not write, the message of an error one of them threw or the
 * reason the checker gave, through `sanitizeForMessage`, so a reason stays bounded, well-formed
 * text with no control character, as a response proof that signs it requires. The chain resolver,
 * the credential verifier and the revocation checker are the host's, and may throw their transport's words, so a thrown
 * message reaches a reason only where it may reach whoever presented the delegation
 * (`utils/thrown-words.ts`), as a `RefusalError`'s or a deadline's may; any other goes to the
 * operator's log, and the reason says only what failed.
 */

import { logger } from "../logging/index.js";
import { describeValue } from "../utils/describe-value.js";
import { sanitizeForMessage } from "../utils/message-text.js";
import { refusal, uncheckedWhere, type Refusal, type RefusalCode } from "../utils/refusal.js";
import { OPERATOR_REASON_LENGTH, readRevocationAnswer, WRAPPED_REASON_LENGTH } from "../utils/revocation-answer.js";
import { thrownRefusal, WITHHELD_SUFFIX } from "../utils/thrown-words.js";

/** The refusal for `error`, of its code or `otherwise`: `opening`, then its words where they may be shown, or else `failed`, with the words logged. */
function thrownByHost(error: unknown, otherwise: RefusalCode, opening: string, failed: string): Refusal {
  return thrownRefusal(error, otherwise, { withheld: `${opening}: ${failed}`, shown: (words) => `${opening}: ${words}`, tag: "[kya-os]" });
}

/**
 * `said`, the reason a refusal gives whoever presented the delegation, ending with
 * {@link WITHHELD_SUFFIX} once the operator's log is told what it withholds there: `withheld`, a
 * reason that names what the chain resolver answered. Both halves of the line hold text the
 * presenter wrote before any signature was checked, so the line is written through
 * `sanitizeForMessage`, free of any character that would rewrite the log.
 *
 * A refusal with this reason is not `unchecked`: the chain was read and does not hold, which `said`
 * already tells the presenter, and only which credential breaks it is withheld.
 */
export function presentedReason(said: string, withheld: string): string {
  logger.warn(`[kya-os] ${sanitizeForMessage(said)}: ${sanitizeForMessage(withheld, OPERATOR_REASON_LENGTH)}`);
  return `${said}${WITHHELD_SUFFIX}`;
}

/** The refusal of a chain whose resolver threw `error`. */
export function chainResolutionFailure(error: unknown): Refusal {
  return thrownByHost(error, "runtime_error", "Failed to resolve delegation chain", "the chain resolver failed");
}

/** Why a chain is refused when its resolver answered `answer`, which is not a list. */
export function unreadableChainAnswer(answer: unknown): string {
  return `The chain resolver answered a value ${describeValue(answer)}, not a list of credentials`;
}

/** The refusal of a chain when the credential verifier threw `error` verifying the delegation `delegationId`. */
export function credentialVerificationFailure(delegationId: unknown, error: unknown): Refusal {
  return thrownByHost(error, "runtime_error", `Delegation ${describeValue(delegationId)} could not be verified`, "the credential verifier failed");
}

/** The refusal of a chain when the revocation checker threw `error` checking `delegationId`. */
export function revocationCheckFailure(delegationId: string, error: unknown): Refusal {
  return thrownByHost(error, "status_unavailable", `Revocation check failed for delegation ${describeValue(delegationId)}`, "the revocation checker failed");
}

/**
 * Why the chain of the delegation `leafId` is refused on the revocation checker's `answer` about
 * `delegationId`, one of its credentials, or `undefined` when the answer lets it pass. The answer
 * is read by the reader every revocation check shares ({@link readRevocationAnswer}): it passes
 * only on an object whose `revoked` is the literal `false`, and is revoked only on the literal
 * `true`, through the ancestor the answer names, or `delegationId` when that is not the leaf, with
 * the code the answer names, else `delegation_revoked`; a library checker answers so for a status it
 * could not read, and the refusal is then `unchecked` where the answer or the reason it gave says so. Any other answer, one with a member whose getter throws included, is a
 * status that could not be read, `status_unavailable`, so no answer makes this throw.
 */
export function revocationRefusal(leafId: string, delegationId: string, answer: unknown): Refusal | undefined {
  const read = readRevocationAnswer(answer);
  if (read.revoked === false) return undefined;
  if (read.revoked === undefined) {
    return refusal(
      "status_unavailable",
      `Revocation status of delegation ${describeValue(delegationId)} could not be read: ${read.unreadable}`,
    );
  }
  const revokedAncestor = read.revokedAncestor ?? (delegationId === leafId ? undefined : delegationId);
  const code = read.code ?? "delegation_revoked";
  const reason = revokedReason(leafId, revokedAncestor, read.reason);
  return { ...refusal(code, reason), ...uncheckedWhere(code, read.unchecked === true || reason.endsWith(WITHHELD_SUFFIX)) };
}

/**
 * Why the delegation `leafId` is refused as revoked: through `revokedAncestor` when one is, or
 * itself, with the reason the revocation checker gave when it gave one, at most
 * `WRAPPED_REASON_LENGTH` UTF-16 code units of it, as a status check keeps a resolver's, so a
 * library checker's reason a checker wrapped in words of its own still ends whole, and a
 * `statusListIssuers` remedy is printed whole or not at all.
 */
export function revokedReason(
  leafId: string,
  revokedAncestor: string | undefined,
  checkerReason: string | undefined,
): string {
  const leaf = describeValue(leafId);
  if (revokedAncestor) return `Delegation ${leaf} is revoked via ancestor ${describeValue(revokedAncestor)}`;
  const given = checkerReason ? `: ${sanitizeForMessage(checkerReason, WRAPPED_REASON_LENGTH)}` : "";
  return `Delegation ${leaf} is revoked${given}`;
}
