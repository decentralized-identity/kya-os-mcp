/**
 * Asking for a checked person: a tool that only somebody whose identity was checked may use says so
 * with {@link checkedPerson}, and a wallet answers with {@link makeShowing}
 * (REFERENCE-IMPLEMENTATION.md, "Asking for a checked person").
 */
export { checkedPerson, type CheckedPersonOptions } from './checked-person.js';
export { makeShowing, type PresentationKey, type ShowingInput } from './make-showing.js';
export type { Presentation } from './showing.js';
export type {
  AttestationAsked, AttestationCheck, PersonAttestation, ShowingKey, ShowingReads, ShowingServer, ShowingVerdict, ShownWith,
} from '../delegation/attestations-asked.js';
