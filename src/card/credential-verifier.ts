/**
 * KYA-OS Entity Card: the library's verifiers of the credentials a Card carries, so a host that
 * verifies Cards need not write its own. `createAttestationVerifier` checks an attestation's KYC or
 * KYB credential (SPEC-ENTITY-CARD §4.1.2, §10.4) and `createCapabilityVerifier` each capability's
 * `CapabilityAttestationCredential` (§9.2). Pass them to `verifyCard` as `attestationVerifier` and
 * `capabilityVerifier`.
 *
 * Each credential is checked in this order, and the first rule it breaks is its verdict, with the
 * code of that rule: it is read (`./attestation-credential`); it lists the type it is expected to
 * be and the context that defines that type right after its base context, for an attestation
 * {@link ATTESTATION_CONTEXT} and no other kind and for a capability {@link CAPABILITY_CONTEXT},
 * keeps the rule of its kind,
 * and is about the party it is expected to be about; its issuer is one `trustedIssuers` trusts,
 * spelled as `didNormalForm` writes it (`untrusted_issuer`); its proof verifies under a key its
 * issuer's DID document lists under `assertionMethod`, so a credential the issuer did not sign is
 * never reported as its credential gone out of date; it is inside its window at the verifier's
 * clock; and each status entry it states of purpose `revocation` or `suspension` is read and its
 * bit is clear (`attestation_revoked`, `attestation_suspended`), while an entry of purpose
 * `refresh` or `message`, which says nothing of whether the credential holds, is not read. Only an
 * issuer it trusts is resolved, and a status is read only once the proof has verified, so a
 * credential that merely names an issuer costs no resolution and no read. A proof is checked for
 * what it can be checked for without the issuer's DID document before that document is resolved,
 * so a proof that cannot verify is never refused as a resolution that failed. The check of one
 * credential waits on its dependencies, its resolution and its status reads, for
 * `dependencyTimeoutMs` in all.
 * Credentials one verifier checks at once share one resolution of an issuer, and the capability verifier checks
 * a credential once however many times the capabilities it is asked about carry it, as `verifyCard`
 * asks its attestation verifier once about each, so copies of one credential cost what one does.
 *
 * Two proofs are checked. A credential as an object carries a `DataIntegrityProof` with the
 * `eddsa-jcs-2022` cryptosuite, as a delegation hop does (`./data-integrity`); a credential as a
 * compact JWT is secured by its Ed25519 JWS signature (`../delegation/vc-jwt-signature`). Both forms
 * code a proof that does not verify as a delegation credential's is coded: `invalid_proof` for a
 * proof of another kind, one that states `previousProof`, a JWT `alg` other than `EdDSA` and
 * `Ed25519`, a JWT header that states `crit` or `b64`, or a signature that does not verify,
 * `key_not_authorized` for a key of another DID or one not named as SPEC-ENTITY-CARD §4.1.2 rule 5
 * writes it, a key its issuer does not list under `assertionMethod`, or a proof made for another
 * purpose, and
 * `did_invalid` for a listed key that is not a usable Ed25519 key. An issuer DID document that
 * could not be read is refused with the code of why, `did_unavailable` and `deadline_exceeded`
 * among them, which say the verifier could not decide, never that the credential is bad.
 */

import { checkVcJwtSignature, type IssuerKeyReading } from '../delegation/vc-jwt-signature.js';
import { notADocumentOf } from '../delegation/verification-method-shape.js';
import type { DIDDocument, DIDResolver } from '../delegation/vc-verifier.types.js';
import { ASSERTION_METHOD } from '../delegation/verification-relationship.js';
import type { RefusalCode } from '../refusal-codes.js';
import { dependencyTimeout, DeadlineExceededError } from '../utils/deadline.js';
import { describeOptionValue, describeValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import { DATE_TIME_FORM, parseDateTime } from '../utils/rfc3339.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { coded, refusalCodeOf, RefusalError, type Coded } from '../utils/refusal.js';
import { readRevocationAnswer, WRAPPED_REASON_LENGTH } from '../utils/revocation-answer.js';
import {
  ATTESTATION_KIND_RULES,
  CAPABILITY_ATTESTATION_CREDENTIAL_TYPE,
  capabilityClaimsRefusal,
  expectationRefusal,
  isBitstringStatusListEntry,
  readCredential,
  RFC_8785,
  VC_1_1_CONTEXT,
  windowRefusal,
  type CredentialExpectation,
  type StatedCredential,
} from './attestation-credential.js';
import { checkEddsaJcs2022Proof, namesIssuerKey, signEddsaJcs2022, type EddsaJcs2022Proof } from './data-integrity.js';
import type { ProofSigner } from './proof/types.js';
import { askOncePerCopy } from './once-per-copy.js';
import { checkWithinDeadline } from './revocation-deadline.js';
import { statusEntryReadingRefusal } from '../utils/status-entry-reading.js';
import { statedEd25519Jwk } from './stated-key.js';
import { markOwnDeadline } from './credential-verifier-mark.js';
import type { BitstringRevocationChecker, RevocationStatusEntry } from './revocation.js';
import { readsUnauthenticatedStatusLists, statusPurposeRead } from './status-checker-mark.js';
import { untrustedIssuerReason } from './same-did.js';
import { ATTESTATION_CONTEXT, CAPABILITY_CONTEXT, KNOWN_ATTESTATION_TYPES, isKnownAttestationType } from './schema.js';
import type { AttestationVerdict, AttestationVerifier, CapabilityCheckResult, CapabilityVerifier } from './verify.js';

/**
 * How a credential as a JWT has its issuer's key read, as SPEC-ENTITY-CARD.md §4.1.2 rule 5 reads
 * it: from a document of the issuer (Appendix D.6), the key its verification method states as rule
 * 5(l) reads it.
 */
const CARD_ISSUER_KEY: IssuerKeyReading = { methodKey: statedEd25519Jwk, documentRefusal: notADocumentOf };

/** Options of {@link createAttestationVerifier} and {@link createCapabilityVerifier}. */
export interface CardCredentialVerifierOptions {
  /**
   * Resolves each credential's issuer DID to its DID document, e.g. `createDidWebResolver` for
   * did:web issuers or `createDidKeyResolver` for did:key ones, or one that asks each by method.
   */
  didResolver: DIDResolver;
  /**
   * Reads each status entry a credential states, e.g. `createRevocationChecker` given
   * `verifyStatusList`. It is asked with the credential's issuer as `credentialIssuer`, so a checker
   * that verifies the list reads it only from that issuer, or from the one its `statusListIssuers`
   * binds the URL to. Without it, a credential that states a revocation entry is not verified
   * (`configuration_error`), since nothing shows it is not revoked; one that states none needs none.
   * It reads each entry of purpose `revocation`. It must read each list only from its keeper
   * (SPEC.md §6.6), so one `createRevocationChecker` built with no `verifyStatusList`, which
   * authenticates no list, throws a `TypeError`; a checker of your own must hold each list to its
   * keeper itself.
   */
  statusListChecker?: BitstringRevocationChecker;
  /**
   * Reads each status entry of purpose `suspension` a credential states, e.g. `createRevocationChecker`
   * given `statusPurpose: 'suspension'` and `verifyStatusList`, asked as `statusListChecker` is. A set
   * bit refuses the credential as `attestation_suspended`. Without it, a credential that states a
   * suspension entry is not verified (`configuration_error`), since nothing shows it is not
   * suspended; one that states none needs none. It is held to its lists' keepers as
   * `statusListChecker` is.
   */
  suspensionChecker?: BitstringRevocationChecker;
  /**
   * How long, in milliseconds, the check of one credential may wait on its dependencies, its
   * issuer's DID resolution and each of its status reads together: a number greater than 0 and at
   * most 2,147,483,647. Default 5,000. Any other value throws a `TypeError` naming the option.
   * `verifyCard` gives each call of the verifier its own `dependencyTimeoutMs`, and a call checks
   * its credentials at once, so set `verifyCard`'s to at least this one.
   */
  dependencyTimeoutMs?: number;
  /** The clock each credential's window is read against, in epoch milliseconds. Default `Date.now`. */
  now?: () => number;
}

/** The options as the checks use them, each checked once, where the verifier is built. */
interface CheckedOptions {
  readonly didResolver: DIDResolver;
  readonly statusListChecker: BitstringRevocationChecker | undefined;
  readonly suspensionChecker: BitstringRevocationChecker | undefined;
  readonly timeoutMs: number;
  readonly now: () => number;
}

/** What one credential comes to: verified, with the freshness of its status when it states one, or why not. */
type CredentialVerdict =
  | { readonly verified: true; readonly fresh?: boolean }
  | ({ readonly verified: false; readonly reason: string } & Coded);

const verifiedCredential: CredentialVerdict = { verified: true };

/** The verdict of a credential refused with `code` for `reason`. */
function refusedCredential(code: RefusalCode, reason: string): CredentialVerdict {
  return { verified: false, reason, ...coded(code) };
}

/**
 * The options checked: `didResolver` must have a `resolve` method, `statusListChecker`,
 * `suspensionChecker` and `now`, when given, must be functions, neither checker one
 * `createRevocationChecker` built with no `verifyStatusList`, and `dependencyTimeoutMs` must be one
 * a verifier can wait.
 * @throws TypeError naming the option that is not one it can use.
 */
function checkedOptions(options: CardCredentialVerifierOptions, factory: string): CheckedOptions {
  if (!isRecord(options)) throw new TypeError(`[kya-os] ${factory}: options (${describeOptionValue(options)}) is not an object`);
  const { didResolver, statusListChecker, suspensionChecker, now } = options;
  if (!isRecord(didResolver) || typeof didResolver.resolve !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: didResolver (${describeOptionValue(didResolver)}) is not a DIDResolver, an object with a resolve method`);
  }
  if (statusListChecker !== undefined && typeof statusListChecker !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: statusListChecker (${describeOptionValue(statusListChecker)}) is not a function`);
  }
  if (suspensionChecker !== undefined && typeof suspensionChecker !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: suspensionChecker (${describeOptionValue(suspensionChecker)}) is not a function`);
  }
  for (const [name, checker, asked] of [['statusListChecker', statusListChecker, 'revocation'], ['suspensionChecker', suspensionChecker, 'suspension']] as const) {
    if (readsUnauthenticatedStatusLists(checker)) {
      throw new TypeError(
        `[kya-os] ${factory}: ${name} is a createRevocationChecker with no verifyStatusList, which reads a status list whoever serves it at the entry's URL, so a list nobody signed could show a revoked credential as clear; give it verifyStatusList, which reads each list only from its keeper (SPEC.md §6.6)`,
      );
    }
    const read = statusPurposeRead(checker);
    if (read !== undefined && read !== asked) {
      throw new TypeError(
        `[kya-os] ${factory}: ${name} is a createRevocationChecker built with statusPurpose ${describeValue(read)}, and it is asked about ${asked} entries alone, which it would refuse every one of as malformed; build it with statusPurpose "${asked}"`,
      );
    }
  }
  if (now !== undefined && typeof now !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: now (${describeOptionValue(now)}) is not a function`);
  }
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs);
  return {
    didResolver: coalescing(didResolver as unknown as DIDResolver, timeoutMs),
    statusListChecker,
    suspensionChecker,
    timeoutMs,
    now: now ?? Date.now,
  };
}

/**
 * `resolver`, with resolutions of one DID that run at once sharing one call, so a Card that carries
 * many credentials naming one issuer costs one resolution of it, whatever resolver the host gives.
 * Only a credential whose issuer is trusted, and spelled as `didNormalForm` writes it, is resolved,
 * so the credentials one verifier checks at once cost at most one resolution of each DID it trusts.
 * Each verifier has its own, and `verifyCard` asks its capability and attestation verifiers one
 * after the other, so an issuer trusted by both is resolved by each, unless the resolver given
 * caches, as `createDidWebResolver` does. It keeps nothing once a
 * resolution settles, or once `timeoutMs` has passed without one, so a resolver that hangs holds up
 * no later resolution, and its timer does not keep a process alive.
 */
function coalescing(resolver: DIDResolver, timeoutMs: number): DIDResolver {
  const loading = new Map<string, Promise<DIDDocument | null>>();
  const resolve = (did: string): Promise<DIDDocument | null> => {
    const pending = loading.get(did);
    if (pending !== undefined) return pending;
    let started: Promise<DIDDocument | null>;
    try {
      started = Promise.resolve(resolver.resolve(did));
    } catch (error) {
      started = Promise.reject(error);
    }
    const drop = (): void => {
      if (loading.get(did) === shared) loading.delete(did);
    };
    const deadline = setTimeout(drop, timeoutMs);
    (deadline as { unref?: () => void }).unref?.();
    const shared = started.finally(() => {
      clearTimeout(deadline);
      drop();
    });
    loading.set(did, shared);
    return shared;
  };
  const { lastFailure, resolveAnew } = resolver;
  return {
    resolve,
    ...(typeof resolveAnew === 'function' ? { resolveAnew: (did: string) => resolveAnew.call(resolver, did) } : {}),
    ...(typeof lastFailure === 'function' ? { lastFailure: (did: string) => lastFailure.call(resolver, did) } : {}),
  };
}

/**
 * The wait of a credential's check, which may wait `timeoutMs` in all on its dependencies, its
 * issuer's resolution and its status reads together. One budget for the whole check, rather than
 * one for each wait, keeps the check inside `timeoutMs` however many status entries the credential
 * states.
 */
interface CredentialWait {
  /** The milliseconds left, on a monotonic clock, or `undefined` once none is. */
  left(): number | undefined;
  /**
   * Ends the wait: a read given all of it that the timer then ended has spent it, though a timer
   * may fire a little before a clock shows its time gone.
   */
  spend(): void;
}

function waitBudget(timeoutMs: number): CredentialWait {
  const endsAt = performance.now() + timeoutMs;
  let spent = false;
  return {
    left: () => {
      const left = endsAt - performance.now();
      return !spent && left > 0 ? left : undefined;
    },
    spend: () => {
      spent = true;
    },
  };
}

/** The verdict of a credential whose check ran out its budget before `what`. */
function outOfTime(timeoutMs: number, what: string): CredentialVerdict {
  return refusedCredential('deadline_exceeded', `the credential's check used its ${timeoutMs} ms (dependencyTimeoutMs) before ${what}`);
}

/**
 * Check one credential, `vc`, as the module says: read, held to `expectation`, its issuer one
 * `trustedIssuers` trusts, its proof, inside its window at the clock's now, then its status, its
 * issuer's resolution and its status reads within one `dependencyTimeoutMs` together. Never throws.
 */
async function checkCredential(
  vc: unknown,
  expectation: CredentialExpectation,
  trustedIssuers: unknown,
  options: CheckedOptions,
): Promise<CredentialVerdict> {
  const reading = readCredential(vc);
  if ('refused' in reading) return refusedCredential(reading.refused.code, reading.refused.reason);
  const { stated } = reading;
  const broken = expectationRefusal(stated, expectation);
  if (broken) return refusedCredential(broken.code, broken.reason);
  const untrusted = untrustedIssuerReason(trustedIssuers, stated.issuer, 'trustedIssuers lists');
  if (untrusted !== undefined) return refusedCredential('untrusted_issuer', untrusted);
  const wait = waitBudget(options.timeoutMs);
  // The proof before the window: a credential its issuer did not sign is reported as one, never
  // as an issuer's credential that has expired.
  const proof = await checkProof(stated, options, options.timeoutMs);
  if (!proof.verified) return proof;
  let nowMs: unknown;
  try {
    nowMs = options.now();
  } catch {
    return refusedCredential('configuration_error', 'the clock (now) threw');
  }
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs)) {
    return refusedCredential('configuration_error', `the clock (now) gave ${describeValue(nowMs)}, which is not a time`);
  }
  const outside = windowRefusal(stated, nowMs);
  if (outside) return refusedCredential(outside.code, outside.reason);
  return checkStatus(stated, options, wait);
}

/**
 * The JWS `alg`s a credential as a JWT may be signed with, each an Ed25519 signature: `EdDSA`, and
 * `Ed25519`, the fully specified name RFC 9864 registers for it in place of `EdDSA`, which it
 * deprecates, so an issuer that has moved to it is read.
 */
const CREDENTIAL_JWT_ALGS: readonly string[] = ['EdDSA', 'Ed25519'];

/** The length of an Ed25519 signature (RFC 8032 §5.1.6), the one each `alg` above names. */
const ED25519_SIGNATURE_BYTES = 64;

/**
 * Whether `stated`'s proof verifies under a key its issuer lists under `assertionMethod`, its
 * issuer's DID document read within `timeoutMs`. What can be checked without that document is
 * checked first, so a proof that cannot verify is refused for what it is, never as a resolution
 * that failed: for a JWT, its `alg` and the DID its `kid` names, as `checkEddsaJcs2022Proof` checks
 * an object's proof type, purpose, key DID and signature form before it resolves. Never throws.
 */
async function checkProof(stated: StatedCredential, options: CheckedOptions, timeoutMs: number): Promise<CredentialVerdict> {
  const { secured } = stated;
  if (secured.form === 'jwt') {
    if (!CREDENTIAL_JWT_ALGS.includes(secured.alg as string)) {
      return refusedCredential('invalid_proof', `the credential's JWT is signed with the alg ${describeValue(secured.alg)}, neither "EdDSA" nor "Ed25519"`);
    }
    if (secured.extensions !== undefined) {
      return refusedCredential(
        'invalid_proof',
        `the credential's JWT header states ${secured.extensions.map((name) => `"${name}"`).join(' and ')}, and a credential's JWT uses no JWS extension: RFC 7797 §7 forbids a JWT "b64", and "crit" names extensions this version does not define`,
      );
    }
    const { kid } = secured;
    if (kid !== undefined && !namesIssuerKey(kid, stated.issuer, true)) {
      return refusedCredential(
        'key_not_authorized',
        `the JWT kid ${describeValue(kid)} is not a key of the issuer ${describeValue(stated.issuer)}: neither the issuer's DID, then "#" and a fragment, nor "#" and a fragment alone`,
      );
    }
    // Rule 1 holds each part to base64url with no padding and no spare bits, so its bytes are
    // three quarters of its characters, rounded down.
    const signatureBytes = Math.floor((secured.jwt.length - secured.jwt.lastIndexOf('.') - 1) * 3 / 4);
    if (signatureBytes !== ED25519_SIGNATURE_BYTES) {
      return refusedCredential('invalid_proof', `the credential's JWT signature is ${signatureBytes} bytes, not the ${ED25519_SIGNATURE_BYTES} of an Ed25519 signature`);
    }
    const signature = await checkVcJwtSignature(secured.jwt, stated.issuer, kid, options.didResolver, timeoutMs, CREDENTIAL_JWT_ALGS, CARD_ISSUER_KEY);
    return signature.valid
      ? verifiedCredential
      : refusedCredential(signature.code, signature.reason ?? "the credential's JWT signature does not verify");
  }
  try {
    const proof = await checkEddsaJcs2022Proof(secured.document, options.didResolver, ASSERTION_METHOD, timeoutMs, { canonical: RFC_8785, cardCredential: true });
    return proof.valid ? verifiedCredential : refusedCredential(proof.code, `the credential's proof does not verify: ${proof.reason}`);
  } catch (error) {
    // A refusal of the issuer's DID document, coded by why, a deadline, or a fault a dependency
    // throws reaches here; the credential's own content never does, as rule 1(h) refused any
    // credential with no RFC 8785 form before its issuer was resolved.
    if (error instanceof RefusalError) return refusedCredential(error.code, error.message);
    if (error instanceof DeadlineExceededError) return refusedCredential('deadline_exceeded', error.message);
    return refusedCredential(refusalCodeOf(error, 'runtime_error'), "the credential's proof could not be checked");
  }
}

/**
 * Whether each status entry `stated` states of purpose `revocation` or `suspension` is read, within
 * what is left of the check's `wait`, and its bit is clear, with whether every one was
 * read live as `fresh` when any was read. An entry of purpose `refresh` or `message` says nothing of
 * whether the credential holds, so it is not read. Which checker reads each entry is settled before
 * any list is read: a `revocation` entry by `statusListChecker` and a `suspension` one by
 * `suspensionChecker`; one with no checker to read it, an entry of another type than
 * `BitstringStatusListEntry` or of a purpose Bitstring Status List v1.0 §2.1 does not define among
 * them, is `configuration_error`, since the verifier then cannot show the credential holds and the
 * credential is not at fault. Whether each entry can be read at all is settled then too, so an
 * entry no list could answer, its index not digits, its list's URL not absolute, its `statusSize`
 * not 1 or its `id` its list's URL, is `attestation_malformed` before any list is read, and never
 * the code of a list that could not be read (SPEC-ENTITY-CARD.md §4.1.2 rule 7(c)). The entries are
 * held to both in the order the credential states them. A status checker's refusal of an entry it does
 * not read (`delegation_malformed`) is `attestation_malformed`, and a set bit (`delegation_revoked`,
 * or a revocation the checker gave no code for) is `attestation_revoked` for a revocation entry and
 * `attestation_suspended` for a suspension entry; every other code it gives is kept. The entries are
 * read in the order the credential states them, and the first set bit is the verdict, though an
 * entry before it could not be read: a list that answers for the credential has shown it revoked or
 * suspended, and asking again cannot change that. Only when no entry's bit is set does a read that
 * failed decide, the first in that order. Each read is given all that is left of the wait, so one
 * its timer ends has spent it, and no later entry is read (SPEC-ENTITY-CARD.md §4.1.2 rule 7); one
 * whose checker threw a deadline of its own has not, and the next entry is read. Never throws.
 */
async function checkStatus(stated: StatedCredential, options: CheckedOptions, wait: CredentialWait): Promise<CredentialVerdict> {
  const reads: { entry: Record<string, unknown>; purpose: 'revocation' | 'suspension'; checker: BitstringRevocationChecker }[] = [];
  for (const { entry, purpose } of stated.statusEntries) {
    if (purpose === 'refresh' || purpose === 'message') continue;
    if (purpose === undefined) {
      return refusedCredential(
        'configuration_error',
        `the credential states a status entry of the type ${describeStatusType(entry.type)}, which this verifier has no checker to read`,
      );
    }
    if (purpose !== 'revocation' && purpose !== 'suspension') {
      return refusedCredential(
        'configuration_error',
        `the credential states a status entry of the purpose ${describeValue(purpose)}, which this verifier has no checker to read`,
      );
    }
    const checker = purpose === 'suspension' ? options.suspensionChecker : options.statusListChecker;
    if (!checker) {
      return refusedCredential(
        'configuration_error',
        purpose === 'suspension'
          ? 'the credential states a suspension status and no suspensionChecker was supplied to read it'
          : 'the credential states a status and no statusListChecker was supplied to read it',
      );
    }
    const unreadable = statusEntryReadingRefusal(entry);
    if (unreadable !== undefined) return refusedCredential('attestation_malformed', `the credential's status entry names no bit a list could answer for: ${unreadable}`);
    reads.push({ entry, purpose, checker });
  }
  if (reads.length === 0) return verifiedCredential;
  let fresh = true;
  // The first entry that could not be read, which decides only when no later entry's bit is set.
  let unread: CredentialVerdict | undefined;
  for (const read of reads) {
    const timeoutMs = wait.left();
    if (timeoutMs === undefined) return unread ?? outOfTime(options.timeoutMs, 'its status was read');
    const answer = await readStatusEntry(read, stated.issuer, timeoutMs, wait);
    if ('fresh' in answer) {
      fresh &&= answer.fresh;
      continue;
    }
    // A set bit is the verdict, though an earlier entry could not be read; any other refusal is
    // kept only when no entry before it could be read, on every path here, so the first decides.
    if (answer.bitSet) return answer.refused;
    unread ??= answer.refused;
  }
  return unread ?? { verified: true, fresh };
}

/** What one status entry's read came to: its bit clear, and whether fresh; or a refusal, and whether a bit was set. */
type EntryAnswer = { readonly fresh: boolean } | { readonly refused: CredentialVerdict; readonly bitSet: boolean };

/**
 * Read one status entry with its checker, within `timeoutMs`: its bit clear, a set bit that refuses
 * the credential whatever came before it, or a refusal for an entry that could not be read, the
 * checker's code mapped to the credential's as {@link statusRefusalCode} maps it, whether the
 * checker answered it or threw it.
 */
async function readStatusEntry(
  { entry, purpose, checker }: { entry: Record<string, unknown>; purpose: 'revocation' | 'suspension'; checker: BitstringRevocationChecker },
  credentialIssuer: string,
  timeoutMs: number,
  wait: CredentialWait,
): Promise<EntryAnswer> {
  const unreadAs = (code: RefusalCode, reason: string): EntryAnswer => ({ refused: refusedCredential(code, reason), bitSet: false });
  // Whether the checker itself threw, so that a deadline of its own is told from the wait's.
  let threw = false;
  const reading: BitstringRevocationChecker = async (...given) => {
    try {
      return await checker(...given);
    } catch (error) {
      threw = true;
      throw error;
    }
  };
  let asked: Awaited<ReturnType<typeof checkWithinDeadline>>;
  try {
    asked = await checkWithinDeadline(reading, entry as RevocationStatusEntry, { credentialIssuer }, timeoutMs);
  } catch (error) {
    // A checker that threw read no bit, so a code that says one is set is not the credential's.
    const code = statusRefusalCode(refusalCodeOf(error, 'status_unavailable'), purpose);
    const read = code === 'attestation_revoked' || code === 'attestation_suspended' ? 'status_unavailable' : code;
    return unreadAs(read, "the credential's status could not be read: the status list checker threw");
  }
  if ('expired' in asked) {
    // The read was given all the wait had left, so the timer that ended it spent the wait.
    if (!threw) wait.spend();
    return unreadAs('deadline_exceeded', asked.expired);
  }
  const status = readRevocationAnswer(asked.answer);
  if (status.revoked === undefined) return unreadAs('status_unavailable', `the credential's status could not be read: ${status.unreadable}`);
  if (!status.revoked) return { fresh: status.fresh };
  const code = statusRefusalCode(status.code, purpose);
  const refused = refusedCredential(code, status.reason ? sanitizeForMessage(status.reason, WRAPPED_REASON_LENGTH) : statusReason(status.code, purpose));
  return { refused, bitSet: code === 'attestation_revoked' || code === 'attestation_suspended' };
}

/**
 * A status entry's `type`, which reading the credential held to a string or a non-empty array of
 * strings, as a reason names it: the string quoted, or the first three of the array, quoted.
 */
function describeStatusType(type: unknown): string {
  if (!Array.isArray(type)) return describeValue(type);
  const shown = type.slice(0, 3).map((each) => describeValue(each)).join(', ');
  return `[${shown}${type.length > 3 ? ', ...' : ''}]`;
}

/**
 * Why a credential's status refused it, when its checker gave no reason: a set bit for
 * `delegation_revoked`; for no code, only that the checker reports it revoked or suspended, since
 * the `RevocationStatus` contract lets that mean a set bit or a status not proven clear.
 */
function statusReason(code: RefusalCode | undefined, purpose: 'revocation' | 'suspension'): string {
  const state = purpose === 'suspension' ? 'suspended' : 'revoked';
  if (code === 'delegation_revoked') return `the credential is ${state}: its ${purpose} status bit is set`;
  if (code === undefined) return `the status list checker reports the credential ${state}`;
  return "the credential's status could not be proven clear";
}

/**
 * The code a credential's status refusal carries, from the code its checker gave for an entry of
 * `purpose`, as {@link checkStatus} says. A revocation with no code is read as a set bit, though the
 * `RevocationStatus` contract also lets it mean a status not proven clear: every reader of that
 * contract in the library reads it so (`./revocation-chain.ts`, `./verify-revocation.ts` and
 * `../delegation/chain-reasons.ts`), so one checker's answer means one thing wherever it is read,
 * and either meaning refuses the credential. A checker that gives a code is read by it.
 */
function statusRefusalCode(code: RefusalCode | undefined, purpose: 'revocation' | 'suspension'): RefusalCode {
  if (code === undefined || code === 'delegation_revoked') return purpose === 'suspension' ? 'attestation_suspended' : 'attestation_revoked';
  if (code === 'delegation_malformed') return 'attestation_malformed';
  return code;
}

/**
 * Build the library's {@link AttestationVerifier}, for `verifyCard`'s `attestationVerifier`. It
 * checks the credential of an attestation of a kind this version defines (a `KYCCredential` or a
 * `KYBCredential`) as the module says, holding it to list that kind and no other, to list
 * {@link ATTESTATION_CONTEXT} in its `@context`, to be about `ctx.subjectDid` and to be issued by
 * one of `ctx.trustedIssuers`, and answers an {@link AttestationVerdict}: `{ verified: true }`, or
 * `{ verified: false, code, reason }` naming the first rule it broke. An attestation of any other
 * kind does not verify (`claim_unverified`), and neither does one asked with a `ctx` that names no
 * subject DID (`configuration_error`); `verifyCard` asks about neither. It never throws, and keeps
 * no cache, so each call reads the issuer's DID document and the status list anew unless the
 * resolver or the checker given caches; calls that run at once share one resolution of an issuer.
 *
 * `verifyCard` gives it, as `trustedIssuers`, the issuers the requirements of the attestation's kind
 * name (`requireAttestations`), never the capability verifier's.
 * @throws TypeError when an option is not one it can use.
 */
export function createAttestationVerifier(options: CardCredentialVerifierOptions): AttestationVerifier {
  const checked = checkedOptions(options, 'createAttestationVerifier');
  const verifier: AttestationVerifier = async (attestation, ctx): Promise<AttestationVerdict> => {
    const type: unknown = isRecord(attestation) ? attestation.type : undefined;
    if (typeof type !== 'string' || !isKnownAttestationType(type)) {
      return { verified: false, code: 'claim_unverified', reason: `${describeValue(type)} is not an attestation kind this verifier checks` };
    }
    const { subjectDid, trustedIssuers } = (isRecord(ctx) ? ctx : {}) as Partial<Record<'subjectDid' | 'trustedIssuers', unknown>>;
    if (typeof subjectDid !== 'string') {
      return { verified: false, code: 'configuration_error', reason: `the verifier was asked with no subject DID: ctx.subjectDid is ${describeValue(subjectDid)}` };
    }
    const verdict = await checkCredential(
      attestation.vc,
      {
        type,
        exclusiveOf: KNOWN_ATTESTATION_TYPES,
        context: ATTESTATION_CONTEXT,
        claimsRefusal: ATTESTATION_KIND_RULES[type].claimsRefusal,
        parties: [subjectDid],
      },
      trustedIssuers,
      checked,
    );
    return verdict.verified ? { verified: true } : { verified: false, code: verdict.code, reason: verdict.reason };
  };
  markOwnDeadline(verifier, checked.timeoutMs);
  return verifier;
}

/**
 * Build the library's {@link CapabilityVerifier}, for `verifyCard`'s `capabilityVerifier`. A bare
 * capability name is self-declared and unverified. A capability with attestations is verified when
 * one of them is a `CapabilityAttestationCredential` that lists {@link CAPABILITY_CONTEXT} right
 * after its base context, names the capability as its subject's `capability`, is about `ctx.subjectDid`, the Card's Entity, and verifies as the module says under
 * one of `ctx.trustedIssuers` (SPEC-ENTITY-CARD §9.2). It reports `fresh: false` when the status of
 * a verified capability was not read live, `true` when every status it read for one was, and leaves
 * `fresh` out when no verified capability's credential states a status. Each capability's
 * attestations are checked at once. A capability whose `attestations` is not an array of objects is
 * unverified. It keeps no cache, though credentials checked at once share one resolution of their
 * issuer, and one call checks a credential once for each capability name however many times the
 * capabilities carry it, as the same JSON, member order aside. It rejects only for input outside
 * its type, with a `TypeError`:
 * capabilities that are not an array, a capability that is neither a string nor an object with a
 * string `name`, or a `ctx` that names no subject DID.
 * @throws TypeError when an option is not one it can use.
 */
export function createCapabilityVerifier(options: CardCredentialVerifierOptions): CapabilityVerifier {
  const checked = checkedOptions(options, 'createCapabilityVerifier');
  const verifier: CapabilityVerifier = async (capabilities, ctx): Promise<CapabilityCheckResult> => {
    const asked = 'createCapabilityVerifier: the verifier was asked';
    if (!Array.isArray(capabilities)) throw new TypeError(`[kya-os] ${asked} with capabilities ${describeValue(capabilities)}, which are not an array`);
    const { subjectDid, trustedIssuers } = (isRecord(ctx) ? ctx : {}) as Partial<Record<'subjectDid' | 'trustedIssuers', unknown>>;
    if (typeof subjectDid !== 'string') throw new TypeError(`[kya-os] ${asked} with no subject DID: ctx.subjectDid is ${describeValue(subjectDid)}`);
    capabilities.forEach((capability: unknown, index) => {
      if (typeof capability !== 'string' && !(isRecord(capability) && typeof capability.name === 'string')) {
        throw new TypeError(`[kya-os] ${asked} with capability ${index} ${describeValue(capability)}, which is neither a name nor an object with a string name`);
      }
    });
    const checkedOnce = new Map<string, Promise<CredentialVerdict>>();
    const outcomes = await Promise.all(
      capabilities.map(async (capability) => {
        if (typeof capability === 'string') return { name: capability, verified: false };
        const attestations: unknown = capability.attestations;
        if (!Array.isArray(attestations) || !attestations.every(isRecord)) return { name: capability.name, verified: false };
        const verdicts = await Promise.all(
          attestations.map((attestation) =>
            askOncePerCopy(checkedOnce, [capability.name, attestation.vc], () =>
              checkCredential(
                attestation.vc,
                {
                  type: CAPABILITY_ATTESTATION_CREDENTIAL_TYPE,
                  context: CAPABILITY_CONTEXT,
                  parties: [subjectDid],
                  claimsRefusal: capabilityClaimsRefusal(capability.name),
                },
                trustedIssuers,
                checked,
              ),
            ),
          ),
        );
        const passed = verdicts.filter((verdict) => verdict.verified);
        return { name: capability.name, verified: passed.length > 0, fresh: freshest(passed.map((verdict) => verdict.verified && verdict.fresh)) };
      }),
    );
    const verified = outcomes.filter((outcome) => outcome.verified);
    const fresh = verified.some((outcome) => outcome.fresh === false)
      ? false
      : verified.some((outcome) => outcome.fresh === true) ? true : undefined;
    return {
      verified: verified.map((outcome) => outcome.name),
      unverified: outcomes.filter((outcome) => !outcome.verified).map((outcome) => outcome.name),
      ...(fresh === undefined ? {} : { fresh }),
    };
  };
  markOwnDeadline(verifier, checked.timeoutMs);
  return verifier;
}

/**
 * How fresh a capability is that several verified credentials attest: `true` when the status of
 * one was read live, else `false` when one's was not, else `undefined`, none stating a status.
 */
function freshest(freshness: readonly (boolean | undefined)[]): boolean | undefined {
  if (freshness.includes(true)) return true;
  return freshness.includes(false) ? false : undefined;
}

/** The context that maps the terms of a `DataIntegrityProof` (W3C VC Data Integrity 1.0 §2.4.2). */
const DATA_INTEGRITY_CONTEXT = 'https://w3id.org/security/data-integrity/v2';

/** The context that maps the terms of a `BitstringStatusListEntry` (Bitstring Status List v1.0 §5.2). */
const STATUS_LIST_CONTEXT = 'https://www.w3.org/ns/credentials/status/v1';

/**
 * Sign a credential a Card carries, a KYC, KYB or capability credential, as its issuer, the issuing
 * side of {@link createAttestationVerifier} and {@link createCapabilityVerifier}: a
 * `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite made for `assertionMethod`, which
 * states, and so signs, the credential's whole `@context`, any finite number in it written as RFC
 * 8785 writes it. A VC Data Model 1.1 credential, whose base context maps neither the proof's terms
 * nor a status entry's, is signed with `https://www.w3.org/ns/credentials/status/v1` listed after
 * its other contexts when it states a `BitstringStatusListEntry`, and
 * `https://w3id.org/security/data-integrity/v2` last, each where it does not list it already, as
 * VC Data Integrity 1.0 §2.4.2 asks of a document whose contexts do not map the proof's terms
 * (SPEC-ENTITY-CARD §4.1.2, **Context**).
 * `signer.kid` must be a verification method of the credential's `issuer` that its DID document
 * lists under `assertionMethod`; any {@link ProofSigner} with `signRaw` works.
 */
export function signCardCredential<T extends Record<string, unknown>>(
  credential: T,
  signer: ProofSigner,
  options: { created?: string } = {},
): Promise<T & { proof: EddsaJcs2022Proof }> {
  if (options.created !== undefined && parseDateTime(options.created) === undefined) {
    return Promise.reject(new TypeError(`signCardCredential: created ${describeValue(options.created)} is not ${DATE_TIME_FORM}`));
  }
  if (options.created !== undefined && /[tz]/.test(options.created)) {
    return Promise.reject(new TypeError(`signCardCredential: created ${describeValue(options.created)} writes its T or Z in lower case, which an xsd:dateTimeStamp does not`));
  }
  return signEddsaJcs2022(withVc11Contexts(credential), signer, { proofPurpose: ASSERTION_METHOD, created: options.created, canonical: RFC_8785 });
}

/**
 * `credential`, when it is a VC Data Model 1.1 credential, whose `@context` is an array that lists
 * the 1.1 base context first, with {@link STATUS_LIST_CONTEXT} listed after its contexts when it
 * states a `BitstringStatusListEntry`, then {@link DATA_INTEGRITY_CONTEXT}, each only where it does
 * not list it already; any other credential as it is.
 */
function withVc11Contexts<T extends Record<string, unknown>>(credential: T): T {
  const context: unknown = credential['@context'];
  if (!Array.isArray(context) || context[0] !== VC_1_1_CONTEXT) return credential;
  const entries: readonly unknown[] = context;
  const status: unknown = credential.credentialStatus;
  const statesBitstringEntry = (Array.isArray(status) ? status : [status]).some(isBitstringStatusListEntry);
  const wanted = [...(statesBitstringEntry ? [STATUS_LIST_CONTEXT] : []), DATA_INTEGRITY_CONTEXT];
  const missing = wanted.filter((url) => !entries.some((entry) => entry === url));
  return missing.length === 0 ? credential : { ...credential, '@context': [...entries, ...missing] };
}
