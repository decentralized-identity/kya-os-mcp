/**
 * The shape a verification method must have before any key is read from it: a map with a non-empty
 * string `id`, `type` and `controller`, the members W3C Controlled Identifiers v1.0 §2.2 requires of
 * every verification method. It checks no more: not that `id` and `controller` are well-formed URLs,
 * nor any other member. The did:web and cheqd resolvers hold every `verificationMethod` entry of a
 * document they resolve to it, and the relationship retrieval (./verification-relationship) holds
 * every method it retrieves to it, referenced or embedded, as the part of §3.3 step 8 that SPEC.md
 * §6.2 requires. Whether the method carries a usable key is a separate question
 * (./verification-method-key).
 */

import { isRecord } from '../utils/guards.js';
import type { DIDDocument, VerificationMethod } from './vc-verifier.types.js';

/** Whether `value` is a map whose `id`, `type` and `controller` are non-empty strings. */
export function hasIdTypeAndController(value: unknown): value is VerificationMethod {
  return isRecord(value) && isNonEmptyString(value.id) && isNonEmptyString(value.type) && isNonEmptyString(value.controller);
}

function isNonEmptyString(value: unknown): boolean {
  return typeof value === 'string' && value.length > 0;
}

/**
 * Whether `document` states its `verificationMethod`, when it states one, as an array of methods
 * that each have a non-empty string `id`, `type` and `controller`.
 */
export function hasWellFormedMethods(document: DIDDocument): boolean {
  const methods: unknown = (document as unknown as Record<string, unknown>)['verificationMethod'];
  return methods === undefined || (Array.isArray(methods) && methods.every((method) => hasIdTypeAndController(method)));
}

/** The verification relationships W3C Controlled Identifiers v1.0 §2.3 defines, each a set. */
export const VERIFICATION_RELATIONSHIPS = ['authentication', 'assertionMethod', 'keyAgreement', 'capabilityInvocation', 'capabilityDelegation'] as const;

/**
 * Why `document` is not a document of `did`, or `undefined` when it is one: a method its
 * `verificationMethod` lists has no `id`, `type` and `controller` that are non-empty strings, in the
 * words the library's did:web, did:webvh and cheqd resolvers refuse one with; a verification
 * relationship it states is not a list, as Controlled Identifiers v1.0 §2.3 makes each a set; or its
 * `id` is not `did`. SPEC-ENTITY-CARD.md Appendix D.6 refuses such a document as `did_invalid`,
 * whichever resolver handed it back, so the Card's checks hold a document to it themselves.
 */
export function notADocumentOf(document: DIDDocument, did: string): string | undefined {
  if (!hasWellFormedMethods(document)) return 'has a verification method without an id, a type and a controller';
  const stated = document as unknown as Record<string, unknown>;
  const notAList = VERIFICATION_RELATIONSHIPS.find((name) => stated[name] !== undefined && !Array.isArray(stated[name]));
  if (notAList !== undefined) return `states its ${notAList} as something other than a list`;
  if (document.id !== did) return 'names another DID as its id';
  return undefined;
}
