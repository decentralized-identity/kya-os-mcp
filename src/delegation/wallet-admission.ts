/**
 * Admission of a chain's root by an entry note (./entry-note.ts) that a wallet `trustedRootWallets`
 * lists gave for it. Only the presented credential, presented as a VC-JWT, can be admitted so: a note
 * names its grant by the SHA-256 of the exact JWT, and a credential the chain resolver returns comes
 * with no JWT the verifier authenticates. The checks run in this order, so a note that does not hold
 * costs as little as it can:
 * 1. the note's form, its wallet against the list, its members against the presented root, and that
 *    the root states an audience and an end ({@link unstatedBounds}), reading nothing;
 * 2. the wallet's DID document, read as a pinned root's is, and the note's signature by the key of the
 *    `#entry-note` method the document lists under `assertionMethod`;
 * 3. the person's DID document, the root's issuer's, read under the private-network rule, which must
 *    name the wallet as its one `#list-signer` service, of type `KyaOsStatusListSigner`, or, for a
 *    note and a root from before the person moved to another wallet, as the one before
 *    (./list-signer.ts).
 * A note that fails any of them is `untrusted_root`. One that cannot be checked because a DID
 * document does not resolve within `dependencyTimeoutMs` is refused as the resolution is, with its
 * code, `did_unavailable` and `deadline_exceeded` among them, which are transient.
 */

import { compactVerify, importJWK, type JWK } from 'jose';
import type { DelegationCredential } from '../types/protocol.js';
import type { Ask } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { isSmallOrderEd25519CryptoKey } from '../utils/ed25519-public-key.js';
import { refusal, uncheckedWhere, type Refusal } from '../utils/refusal.js';
import { parseDateTime } from '../utils/rfc3339.js';
import { thrownRefusal } from '../utils/thrown-words.js';
import { checkUnderDocument, type UnderDocument } from './check-under-document.js';
import { entryNoteMismatch, readEntryNote, type EntryNote, type EntryNoteMismatch } from './entry-note.js';
import { listSignerFault } from './list-signer.js';
import { parseVCJWT } from './utils.js';
import type { DIDDocument, DIDResolver } from './vc-verifier.types.js';
import { verificationMethodJwk } from './verification-method-key.js';
import { selectAssertionMethod } from './verification-relationship.js';

/** The entry note a call carries, and what checking it takes. */
export interface EntryNoteCheck {
  /** The note as the call carried it, unread: `params._meta`'s `org.kya-os/entry-note`, or the `_kyaos_entry_note` argument. */
  readonly note: unknown;
  /** The VC-JWT the presented credential arrived as, exactly as it was presented; a credential presented as an object has none. */
  readonly presentedJwt?: string;
  /** Resolves the wallet's DID and the person's: the verifier's own resolver. */
  readonly didResolver: DIDResolver;
}

/** A root a note admitted: the wallet that gave the note, and the status-list URL the root's own entry names, if it names one. */
export interface NotedRoot {
  readonly wallet: string;
  readonly list?: string;
}

/** What each {@link EntryNoteMismatch} says the note names in its place. */
const NAMES_ANOTHER: Readonly<Record<EntryNoteMismatch, string>> = {
  id: 'grant id',
  issuer: 'issuer',
  entry: 'status entry',
  digest: 'JWT',
};

/** What a check of a note under a DID document found. One that is not `valid` is made once more, under the document read anew (./check-under-document.ts). */
interface FaultFound {
  readonly valid: boolean;
  readonly fault: string | undefined;
}

/**
 * The wallet whose note admits `root`, the presented credential, issued by `issuer`, or the refusal of
 * it, under the `trustedRootWallets` list, which `listed` gives, or refuses the call where it cannot be
 * had, once a note names a wallet to look for in it. Each DID resolution is asked through `ask` and
 * given `timeoutMs`.
 */
export async function walletAdmission(
  root: DelegationCredential,
  issuer: string,
  listed: () => Promise<{ readonly wallets: readonly string[] } | Refusal>,
  check: EntryNoteCheck | undefined,
  ask: Ask,
  timeoutMs: number,
): Promise<NotedRoot | Refusal> {
  const id = describeValue(root.credentialSubject.delegation.id);
  const untrusted = (why: string): Refusal =>
    refusal('untrusted_root', `Root delegation ${id} is issued by ${describeValue(issuer)}, which is not a trusted root issuer, and ${why}`);
  if (check?.note === undefined || check.note === null) return untrusted('the call carries no entry note');
  if (check.presentedJwt === undefined) return untrusted('an entry note admits only a root presented as a VC-JWT');
  const note = readEntryNote(check.note);
  if (note === undefined) return untrusted('its entry note is not one in the format');
  const list = await listed();
  if ('valid' in list) return list;
  if (!list.wallets.includes(note.wallet)) return untrusted(`its entry note is ${describeValue(note.wallet)}'s, a wallet this server does not list`);
  const mismatch = await entryNoteMismatch(note, root, check.presentedJwt);
  if (mismatch !== undefined) return untrusted(`its entry note names another ${NAMES_ANOTHER[mismatch]}`);
  const unstated = unstatedBounds(root, check.presentedJwt);
  if (unstated.length > 0) return untrusted(`it states no ${unstated.join(' and no ')}, which a root an entry note admits must`);

  const unread = (did: string): string => `The entry note of root delegation ${id} could not be checked: could not resolve ${describeValue(did)}`;
  /** The refusal of the note for the fault `faultUnder` finds in it under `did`'s document, or where there is no document; `undefined` where it finds none. */
  const heldUnder = async (did: string, key: string | undefined, faultUnder: (document: DIDDocument) => Promise<string | undefined> | string | undefined): Promise<Refusal | undefined> => {
    let outcome: UnderDocument<FaultFound>;
    const checked = async (document: DIDDocument): Promise<FaultFound> => {
      const fault = await faultUnder(document);
      return { valid: fault === undefined, fault };
    };
    try {
      outcome = await ask('the DID resolver', () => checkUnderDocument(check.didResolver, did, key, timeoutMs, checked));
      if ('threw' in outcome) throw outcome.threw;
    } catch (error) {
      // A resolver the host gave may throw its transport's words, which only the operator's log is told.
      return thrownRefusal(error, 'did_unavailable', { withheld: unread(did), shown: (words) => `${unread(did)}: ${words}`, tag: '[kya-os]' });
    }
    if ('why' in outcome) return { ...refusal(outcome.code, `${unread(did)}${outcome.why}`), ...uncheckedWhere(outcome.code, outcome.unchecked) };
    const { fault } = outcome.checked;
    return fault === undefined ? undefined : untrusted(fault);
  };

  const unsigned = `its entry note is not signed by the key of ${describeValue(note.kid)}, listed under assertionMethod`;
  const made = { note: note.iat * 1000, grant: parseDateTime(root.issuanceDate, 'up') };
  const refused =
    (await heldUnder(note.wallet, note.kid, async (document) => ((await signedByEntryNoteKey(check.note as string, note, document)) ? undefined : unsigned))) ??
    (await heldUnder(issuer, undefined, (document) => listSignerFault(document, issuer, note.wallet, made)));
  if (refused !== undefined) return refused;
  const statusList = root.credentialStatus?.statusListCredential;
  return { wallet: note.wallet, ...(typeof statusList === 'string' ? { list: statusList } : {}) };
}

/**
 * What `root`, presented as the VC-JWT `jwt`, leaves unstated of the two bounds a root an entry note
 * admits must state, as a refusal names each: the server it is for, as `constraints.audience`, and an
 * end, as the JWT's `exp`, the credential's `expirationDate` or its `constraints.notAfter`. A wallet
 * list pins no root, so a note admits any person of a listed wallet: a grant with no audience would
 * be one for every server that lists the wallet, and one with no end would be one for good. Each
 * bound is read here as the gate holds a grant to it. An audience `verifyDelegationAudience` takes as
 * none is none. An end is any of the three the gate refuses a grant past and keeps a grant until,
 * stated in a form it can read or not. So a stated bound the gate refuses, an audience without this
 * server or an end that has passed or cannot be read, is refused where it is read, with its own code.
 */
function unstatedBounds(root: DelegationCredential, jwt: string): string[] {
  // The root is not yet verified, so its constraints are read as they came, present or not.
  const constraints = root.credentialSubject.delegation.constraints as Partial<DelegationCredential['credentialSubject']['delegation']['constraints']> | null | undefined;
  const ends = [parseVCJWT(jwt)?.payload.exp, root.expirationDate, constraints?.notAfter];
  return [
    ...(constraints?.audience ? [] : ['constraints.audience']),
    ...(ends.some((end) => end !== undefined) ? [] : ['end (exp, expirationDate or constraints.notAfter)']),
  ];
}

/** Whether `jws`, read as `note`, is signed by the key of the method `note.kid` names, which `document` lists under `assertionMethod`. */
async function signedByEntryNoteKey(jws: string, note: EntryNote, document: DIDDocument): Promise<boolean> {
  const selection = selectAssertionMethod(document, note.wallet, note.kid);
  if (!('method' in selection)) return false;
  const jwk = verificationMethodJwk(selection.method);
  if (jwk === undefined) return false;
  try {
    // Imported extractable whatever the JWK's own `ext` member says, so the small-order check reads the key's bytes.
    const key = await importJWK(jwk as JWK, 'EdDSA', { extractable: true });
    if (await isSmallOrderEd25519CryptoKey(key)) return false;
    await compactVerify(jws, key, { algorithms: ['EdDSA'] });
    return true;
  } catch {
    return false;
  }
}
