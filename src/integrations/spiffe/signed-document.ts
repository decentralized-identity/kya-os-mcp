/**
 * What a signed workload document is made of: its vocabulary, its status entries, its validity
 * window and the one way its proof is checked.
 *
 * The deployment credential is a W3C VC 2.0 credential secured with `DataIntegrityProof` /
 * `eddsa-jcs-2022`, the cryptosuite the delegation hops and the status lists of this package
 * already use, so a verifier of those verifies it with the keys and the resolver it has.
 */

import * as z from 'zod';
import { checkEddsaJcs2022Proof, checkEddsaJcs2022ProofForm } from '../../card/data-integrity.js';
import { StatusMessagesSchema, statusSizeOf } from '../../card/status-entry.js';
import type { DIDResolver } from '../../delegation/index.js';
import type { VerificationRelationship } from '../../delegation/verification-relationship.js';
import { isBoundedDocument } from '../../utils/bounded-document.js';
import { canonicalizeJson } from '../../utils/canonical-json.js';
import { DeadlineExceededError } from '../../utils/deadline.js';
import { A_NAME, holdsProtoMember, isName, isRecord } from '../../utils/guards.js';
import { RefusalError, refusalCodeOf, type RefusalCode } from '../../utils/refusal.js';
import { parseDateTime } from '../../utils/rfc3339.js';
import { STATUS_LIST_INDEX } from '../../utils/status-index.js';

/** The W3C VC 2.0 base context. */
export const CREDENTIALS_CONTEXT = 'https://www.w3.org/ns/credentials/v2';
/** The KYA-OS workload vocabulary: the terms of the deployment credential. */
export const WORKLOAD_CONTEXT = 'https://kya-os.org/ns/workload/v1';

/** Clock skew allowed on a JWT-SVID's times and a credential's validity window, unless the caller sets another. */
export const DEFAULT_CLOCK_TOLERANCE_SEC = 5;

/**
 * The most a signed document of this module weighs, 65,536: the characters of its names and its
 * text, and one for every other value. A deployment credential weighs about a thousand.
 */
export const MAX_DOCUMENT_WEIGHT = 65_536;
/**
 * The most levels of objects and arrays a signed document of this module nests, the document
 * itself being the first. A deployment credential nests seven at most: a message of a status entry
 * of its registration.
 */
export const MAX_DOCUMENT_DEPTH = 32;
/** The most status entries a credential carries: one for each purpose its issuer may exercise, with room. */
export const MAX_STATUS_ENTRIES = 8;

/**
 * Why a document is none this module reads:
 *
 * - `bounds`: it weighs more or nests deeper than one does ({@link MAX_DOCUMENT_WEIGHT},
 *   {@link MAX_DOCUMENT_DEPTH}).
 * - `form`: it is no object, reading it throws, or it has no canonical JSON form: it holds a
 *   number that is not finite, an integer no two readers are sure to read alike (above 2^53 - 1),
 *   text that is not well-formed Unicode, a value JSON does not carry, such as `undefined` or a
 *   date, or a member read through a getter. JSON carries the integer and the text, and a signer
 *   that serialises loosely signs over them, so two parties are not sure to name such a document
 *   by one digest.
 * - `proto`: it names a member `__proto__` at any depth, which its proof covers and a copy of it
 *   drops.
 */
export type DocumentFault = 'bounds' | 'form' | 'proto';

/** A signed document read once: a copy of it as plain data, or why it is none this module reads. */
export type DocumentRead = { ok: true; document: Record<string, unknown> } | { ok: false; fault: DocumentFault };

/**
 * A signed document read once, as every verifier of this module reads it and as an issuer reads
 * what it is about to sign and hand back: a copy of it as plain data, made from its RFC 8785 form,
 * or the {@link DocumentFault} that makes it none. Never throws.
 *
 * Its schema, its signature and its digest are all checked against the copy, so a document handed
 * over as something that answers one thing when it is read and another when its members are looked
 * at, a Proxy, is held to the one reading its signature is checked against. The copy is held to the
 * bounds again: the first look, which keeps the canonical form from walking an unbounded document,
 * is not the reading the copy was made from.
 */
export function readSignedDocument(document: unknown): DocumentRead {
  let copy: unknown;
  try {
    if (!isBoundedDocument(document, MAX_DOCUMENT_WEIGHT, MAX_DOCUMENT_DEPTH)) return { ok: false, fault: 'bounds' };
    copy = JSON.parse(canonicalizeJson(document));
  } catch {
    return { ok: false, fault: 'form' };
  }
  if (!isRecord(copy)) return { ok: false, fault: 'form' };
  if (!isBoundedDocument(copy, MAX_DOCUMENT_WEIGHT, MAX_DOCUMENT_DEPTH)) return { ok: false, fault: 'bounds' };
  return holdsProtoMember(copy) ? { ok: false, fault: 'proto' } : { ok: true, document: copy };
}

/** An RFC 3339 date-time, as {@link parseDateTime} reads every date of the documents this integration reads. */
export const InstantSchema = z.string().refine((value) => parseDateTime(value) !== undefined, {
  message: 'must be an RFC 3339 date-time',
});

/**
 * A W3C Bitstring Status List v1.0 entry as a credential carries it in `credentialStatus` (§2.1):
 * the list, the index of the entry in it, written as text, and the size the entry states. An entry
 * of more than one bit gives a message for each status its bits can hold ({@link statusSizeOf}).
 */
export const StatusListEntrySchema = z
  .object({
    id: z.string().optional(),
    type: z.literal('BitstringStatusListEntry'),
    statusPurpose: z.string().min(1).optional(),
    statusListCredential: z.string().min(1),
    statusListIndex: z.string().regex(STATUS_LIST_INDEX, 'statusListIndex must be a whole number written in decimal digits alone'),
    statusSize: z.number().int().min(1).optional(),
    statusMessage: StatusMessagesSchema.optional(),
  })
  .refine((entry) => statusSizeOf(entry) !== undefined, {
    message: 'statusMessage must give one message for each status the entry can hold, 2 to the power of its statusSize, and an entry of more than one bit must give it',
    path: ['statusMessage'],
  });

/**
 * A credential's status entry ({@link StatusListEntrySchema}), held to the purposes of a workload.
 * `suspension` is reversible and `revocation` is not: a credential carries one entry for each
 * purpose its issuer may exercise, and states which.
 */
export const StatusEntrySchema = StatusListEntrySchema.safeExtend({ statusPurpose: z.enum(['revocation', 'suspension']) });
export type StatusEntry = z.infer<typeof StatusEntrySchema>;

/**
 * A `DataIntegrityProof` / `eddsa-jcs-2022` proof, as far as a schema reads it. Its `expires`, where
 * it states one, is a date (VC Data Integrity 1.0 §2.1), and an end of the document's window.
 */
export const ProofSchema = z.looseObject({
  type: z.literal('DataIntegrityProof'),
  cryptosuite: z.literal('eddsa-jcs-2022'),
  created: InstantSchema,
  expires: InstantSchema.optional(),
  verificationMethod: z.string().min(1),
  proofPurpose: z.string().min(1),
  proofValue: z.string().min(1),
});

/** `type` of a credential that is a `VerifiableCredential` of exactly one further type. */
export const credentialType = <T extends string>(type: T): z.ZodTuple<[z.ZodLiteral<'VerifiableCredential'>, z.ZodLiteral<T>]> =>
  z.tuple([z.literal('VerifiableCredential'), z.literal(type)]);

/** `@context` of a workload credential: the VC 2.0 base, then the workload vocabulary. */
export const WorkloadContextSchema = z.tuple([z.literal(CREDENTIALS_CONTEXT), z.literal(WORKLOAD_CONTEXT)]);

/**
 * What a proof check came to: the proof `holds`, or it does not, with the refusal code of why, as
 * SPEC-ENTITY-CARD.md Appendix D.6 codes a credential's proof and the DID document of its issuer.
 * A code that is transient, or `host_refused`, says the proof could not be checked, and nothing
 * against the document.
 */
export type ProofVerdict = { holds: true } | { holds: false; code: RefusalCode };

/**
 * What {@link proofVerdict} decides of the document's proof with no DID document, and so before any
 * is fetched ({@link checkEddsaJcs2022ProofForm}): that it is one `eddsa-jcs-2022` proof whose
 * `proofValue` is a signature and whose `@context`, where it states one, the document's opens with
 * (`invalid_proof`), made for `proofPurpose` by a key of the document's `issuer`
 * (`key_not_authorized`). It `holds` where nothing of this is wrong, which says nothing yet of the
 * signature. Never throws.
 */
export function proofFormVerdict(document: Record<string, unknown>, proofPurpose: VerificationRelationship): ProofVerdict {
  try {
    const checked = checkEddsaJcs2022ProofForm(document, proofPurpose);
    return checked.valid ? { holds: true } : { holds: false, code: checked.code };
  } catch (error) {
    return { holds: false, code: refusalCodeOf(error, 'runtime_error') };
  }
}

/**
 * Whether the document's `eddsa-jcs-2022` proof, made for `proofPurpose`, verifies against a key
 * of its `issuer`, as VC-DI-EDDSA §3.3.2 verifies one, and not in the 1.x legacy shape. It is
 * checked as an Entity Card's credential is ({@link checkEddsaJcs2022Proof} with `statedKeys`), its
 * issuer's DID document resolved within `timeoutMs`, and coded as Appendix D.6 codes each step:
 *
 * - `invalid_proof` for a proof that is not one, whose `proofValue` is no signature, or whose
 *   signature does not verify;
 * - `key_not_authorized` for a proof made for another purpose, or that names a key the issuer's
 *   DID document does not list under `proofPurpose`, or a key of another DID;
 * - `did_invalid` for a document that is not one of the DID, or over the resolver's limits, or a
 *   key it lists that is no usable Ed25519 key, and for a `did:key` that decodes to none;
 * - `did_unavailable` for a document that could not be read: a resolver that threw, found none and
 *   gave no cause, or reports through `lastFailure` that the host could not be reached;
 * - `deadline_exceeded` for one not read within `timeoutMs`, or that the resolver reports ran out
 *   of time, and `host_refused` for a host the resolver reports its own rules refused.
 *
 * What it checks with no DID document, the proof's purpose, the DID its key names and the form of
 * its `proofValue`, it checks before the issuer is resolved. Never throws: a fault a dependency
 * throws is `runtime_error`.
 */
export async function proofVerdict(
  document: Record<string, unknown>,
  didResolver: DIDResolver,
  proofPurpose: VerificationRelationship,
  timeoutMs: number,
): Promise<ProofVerdict> {
  try {
    const checked = await checkEddsaJcs2022Proof(document, didResolver, proofPurpose, timeoutMs, { statedKeys: true, legacyShape: false });
    return checked.valid ? { holds: true } : { holds: false, code: checked.code };
  } catch (error) {
    // A refusal of the issuer's DID document, coded by why, a deadline, or a fault a dependency
    // throws reaches here, as the Entity Card's credential verifier codes each.
    if (error instanceof RefusalError) return { holds: false, code: error.code };
    if (error instanceof DeadlineExceededError) return { holds: false, code: 'deadline_exceeded' };
    return { holds: false, code: refusalCodeOf(error, 'runtime_error') };
  }
}

/**
 * What a caller expects of a credential, as an option gives it: nothing, or an object whose every
 * member is one of `members`, given as a name, text of 1 to `MAX_NAME_LENGTH` characters, or left
 * out. A member misspelt would compare nothing, so it is refused.
 *
 * @throws {TypeError} naming what is wrong with it.
 */
export function expectationOption<N extends string>(value: unknown, members: readonly N[]): Partial<Record<N, string>> {
  const expectation: Partial<Record<N, string>> = {};
  if (value === undefined) return expectation;
  const named = `${members.slice(0, -1).join(', ')} or ${String(members.at(-1))}`;
  if (!isRecord(value)) throw new TypeError(`expect must be an object with ${named}`);
  const unknown = Object.keys(value).find((name) => !(members as readonly string[]).includes(name));
  if (unknown !== undefined) throw new TypeError(`expect has ${unknown}, which is not ${named}`);
  for (const name of members) {
    const member = value[name];
    if (member === undefined) continue;
    if (!isName(member)) throw new TypeError(`expect.${name} must be ${A_NAME}`);
    expectation[name] = member;
  }
  return expectation;
}
