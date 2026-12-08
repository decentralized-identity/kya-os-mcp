/**
 * Whether a status entry can be read at all, decided from the entry alone, before any list is read
 * (SPEC.md §6.6, SPEC-ENTITY-CARD.md §4.1.2 rule 7(c)). The Card's revocation checker and the
 * library's delegation status readers hold every entry to it before they fetch the entry's list,
 * and the attestation and capability verifiers hold every entry of a credential to it before they
 * read any list, so an entry no list could answer is refused as malformed and never as a list that
 * could not be read. Not exported from the package.
 */
import { describeValue } from './describe-value.js';
import { acceptEntrySize } from './statuslist-acceptance.js';
import { isUri } from './uri-syntax.js';

/**
 * Why `entry` names no bit a list could answer for, or `undefined` when it names one: its
 * `statusListIndex` is not a string of the ASCII digits 0 to 9 (Bitstring Status List v1.0 §2.1);
 * its `statusListCredential` is not a string that is an absolute URL, a `URI` as RFC 3986 §3
 * writes one ({@link isUri}); it states a `statusSize` other than 1, the one bit a revocation or
 * suspension entry is; or it states as its `id` the URL of its list, which SPEC.md §6.6 forbids. An
 * index of digits too large for any list is read, and is past its list's end once the list is read.
 */
export function statusEntryReadingRefusal(entry: Readonly<Record<string, unknown>>): string | undefined {
  const { statusListIndex, statusListCredential, id } = entry;
  if (typeof statusListIndex !== 'string' || !/^[0-9]+$/.test(statusListIndex)) {
    return `the entry's statusListIndex (${describeValue(statusListIndex)}) is not a string of the digits 0 to 9`;
  }
  if (typeof statusListCredential !== 'string' || !isUri(statusListCredential)) {
    return `the entry's statusListCredential (${describeValue(statusListCredential)}) is not an absolute URL`;
  }
  const size = acceptEntrySize(entry.statusSize);
  if (!size.valid) return size.reason;
  if (id === statusListCredential) return `the entry's id is the URL of its list (${describeValue(id)})`;
  return undefined;
}
