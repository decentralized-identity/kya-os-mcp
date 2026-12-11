import type { DIDDocument } from './vc-verifier.js';
import { isListOf, isName, isRecord, isStringList } from '../utils/guards.js';

export interface VerifyDidLinkageOptions {
  primaryDid: string;
  secondaryDid: string;
  primaryDidDocument: DIDDocument | null | undefined;
  secondaryDidDocument: DIDDocument | null | undefined;
  requireBidirectional?: boolean;
}

export interface DidLinkageVerificationResult {
  valid: boolean;
  reason?: string;
  checks: {
    primaryReferencesSecondary: boolean;
    secondaryReferencesPrimary: boolean;
    primaryDocumentMatches: boolean;
    secondaryDocumentMatches: boolean;
  };
}

export function verifyDidLinkage(
  options: VerifyDidLinkageOptions,
): DidLinkageVerificationResult {
  const requireBidirectional = options.requireBidirectional ?? true;
  const primaryDid = normalizeDid(options.primaryDid);
  const secondaryDid = normalizeDid(options.secondaryDid);
  const primaryDoc = options.primaryDidDocument;
  const secondaryDoc = options.secondaryDidDocument;

  const checks = {
    primaryReferencesSecondary: false,
    secondaryReferencesPrimary: false,
    primaryDocumentMatches: false,
    secondaryDocumentMatches: false,
  };

  if (!isDidDocument(primaryDoc)) {
    return { valid: false, reason: 'Primary DID Document is missing or malformed', checks };
  }
  if (!isDidDocument(secondaryDoc)) {
    return { valid: false, reason: 'Secondary DID Document is missing or malformed', checks };
  }

  checks.primaryDocumentMatches = normalizeDid(primaryDoc.id) === primaryDid;
  checks.secondaryDocumentMatches = normalizeDid(secondaryDoc.id) === secondaryDid;
  if (!checks.primaryDocumentMatches || !checks.secondaryDocumentMatches) {
    return { valid: false, reason: 'DID Document id does not match expected DID', checks };
  }

  checks.primaryReferencesSecondary = hasAlsoKnownAs(primaryDoc, secondaryDid);
  checks.secondaryReferencesPrimary = hasAlsoKnownAs(secondaryDoc, primaryDid);

  if (requireBidirectional) {
    if (!checks.primaryReferencesSecondary || !checks.secondaryReferencesPrimary) {
      return { valid: false, reason: 'Bidirectional alsoKnownAs linkage is not present', checks };
    }
    return { valid: true, checks };
  }

  if (!checks.primaryReferencesSecondary && !checks.secondaryReferencesPrimary) {
    return { valid: false, reason: 'No alsoKnownAs linkage is present', checks };
  }

  return { valid: true, checks };
}

export function hasAlsoKnownAs(document: DIDDocument, did: string): boolean {
  return (document.alsoKnownAs ?? []).some((entry) => normalizeDid(entry) === did);
}

export function normalizeDid(did: string): string {
  return did.trim();
}

/** Whether a value is a verification method as far as a DID document is read: a record with an `id` of 1 to 2,048 characters. */
const isMethod = (method: unknown): method is { id: string } => isRecord(method) && isName(method.id);

/**
 * Whether a resolver's answer is a DID document as every reader of this package reads one: a
 * record with an `id` that is not blank, the other names it is also known as, when it gives any,
 * in a list of text, and its verification methods, when it has any, in a list of records that each
 * have an `id`, as DID Core §5.2 requires of every verification method, of 1 to 2,048 characters.
 * A list with a hole in it is no list of anything.
 */
export function isDidDocument(value: unknown): value is DIDDocument {
  if (!isRecord(value)) {
    return false;
  }
  if (typeof value['id'] !== 'string' || value['id'].trim().length === 0) {
    return false;
  }
  const { alsoKnownAs, verificationMethod } = value;
  if (alsoKnownAs !== undefined && !isStringList(alsoKnownAs)) {
    return false;
  }
  return verificationMethod === undefined || isListOf(verificationMethod, isMethod);
}

