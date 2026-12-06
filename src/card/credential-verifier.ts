/**
 * KYA-OS Entity Card: the library's verifiers of the credentials a Card carries, so a host that
 * verifies Cards need not write its own. `createAttestationVerifier` checks an attestation's KYC or
 * KYB credential (SPEC-ENTITY-CARD §4.1.2, §10.4) and `createCapabilityVerifier` each capability's
 * `CapabilityAttestationCredential` (§9.2). Pass them to `verifyCard` as `attestationVerifier` and
 * `capabilityVerifier`.
 *
 * Each credential is checked in this order, and the first rule it breaks is its verdict, with the
 * code of that rule: it is read (`./attestation-credential`); it lists the type it is expected to
 * be, and for an attestation no other kind and the attestation context, keeps the rule of its kind,
 * and is about the party it is expected to be about; its issuer is one `trustedIssuers` trusts,
 * spelled as `normalizeDid` writes it (`untrusted_issuer`); it is inside its window at the
 * verifier's clock; its proof verifies under a key its issuer's DID document lists under
 * `assertionMethod`; and each status entry it states is read and not revoked
 * (`attestation_revoked`). Only an issuer it trusts is resolved, and a status is read only once the
 * proof has verified, so a credential that merely names an issuer costs no resolution and no read.
 * Credentials checked at once share one resolution of an issuer and one read of a status entry, so
 * copies of one credential cost what one does, but for its signature check.
 *
 * Two proofs are checked. A credential as an object carries a `DataIntegrityProof` with the
 * `eddsa-jcs-2022` cryptosuite, as a delegation hop does (`./data-integrity`); a credential as a
 * compact JWT is secured by its EdDSA JWS signature (`../delegation/vc-jwt-signature`). Both forms
 * code a proof that does not verify as a delegation credential's is coded: `invalid_proof` for a
 * proof of another kind or a signature that does not verify, `key_not_authorized` for a key its
 * issuer does not list under `assertionMethod` or a proof made for another purpose, and
 * `did_invalid` for a listed key that is not a usable Ed25519 key. An issuer DID document that
 * could not be read is refused with the code of why, `did_unavailable` and `deadline_exceeded`
 * among them, which say the verifier could not decide, never that the credential is bad.
 */

import { checkVcJwtSignature } from '../delegation/vc-jwt-signature.js';
import type { DIDDocument, DIDResolver } from '../delegation/vc-verifier.types.js';
import { ASSERTION_METHOD } from '../delegation/verification-relationship.js';
import type { RefusalCode } from '../refusal-codes.js';
import { canonicalizeJson } from '../utils/canonical-json.js';
import { dependencyTimeout, DeadlineExceededError } from '../utils/deadline.js';
import { describeOptionValue, describeValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import { sanitizeForMessage } from '../utils/message-text.js';
import { coded, refusalCodeOf, RefusalError, type Coded } from '../utils/refusal.js';
import { readRevocationAnswer, WRAPPED_REASON_LENGTH } from '../utils/revocation-answer.js';
import {
  ATTESTATION_KIND_RULES,
  CAPABILITY_ATTESTATION_CREDENTIAL_TYPE,
  capabilityClaimsRefusal,
  expectationRefusal,
  readCredential,
  windowRefusal,
  type CredentialExpectation,
  type StatedCredential,
} from './attestation-credential.js';
import { checkEddsaJcs2022Proof, signEddsaJcs2022, type EddsaJcs2022Proof } from './data-integrity.js';
import type { ProofSigner } from './proof/types.js';
import { checkWithinDeadline, type AskedRevocation } from './revocation-deadline.js';
import type { BitstringRevocationChecker, RevocationStatusEntry } from './revocation.js';
import { untrustedIssuerReason } from './same-did.js';
import { ATTESTATION_CONTEXT, KNOWN_ATTESTATION_TYPES, isKnownAttestationType } from './schema.js';
import type { AttestationVerdict, AttestationVerifier, CapabilityCheckResult, CapabilityVerifier } from './verify.js';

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
   * binds the URL to. Without it, a credential that states a status is not verified
   * (`configuration_error`), since nothing shows it is not revoked; one that states none needs none.
   */
  statusListChecker?: BitstringRevocationChecker;
  /**
   * How long, in milliseconds, each issuer DID resolution and each status read may take: a number
   * greater than 0 and at most 2,147,483,647. Default 5,000. Any other value throws a `TypeError`
   * naming the option. `verifyCard` gives the verifier its own `dependencyTimeoutMs` as a whole, so
   * a verifier whose credentials state a status needs that one to cover a resolution and a read.
   */
  dependencyTimeoutMs?: number;
  /** The clock each credential's window is read against, in epoch milliseconds. Default `Date.now`. */
  now?: () => number;
}

/** What the status list checker answers about `entry` of a credential `credentialIssuer` issued, asked under the verifier's deadline. */
type StatusReader = (entry: RevocationStatusEntry, credentialIssuer: string) => Promise<AskedRevocation>;

/** The options as the checks use them, each checked once, where the verifier is built. */
interface CheckedOptions {
  readonly didResolver: DIDResolver;
  /** The status list checker given, as {@link coalescingStatus} shares it, or none. */
  readonly readStatus: StatusReader | undefined;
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
 * The options checked: `didResolver` must have a `resolve` method, `statusListChecker` and `now`,
 * when given, must be functions, and `dependencyTimeoutMs` must be one a verifier can wait.
 * @throws TypeError naming the option that is not one it can use.
 */
function checkedOptions(options: CardCredentialVerifierOptions, factory: string): CheckedOptions {
  if (!isRecord(options)) throw new TypeError(`[kya-os] ${factory}: options (${describeOptionValue(options)}) is not an object`);
  const { didResolver, statusListChecker, now } = options;
  if (!isRecord(didResolver) || typeof didResolver.resolve !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: didResolver (${describeOptionValue(didResolver)}) is not a DIDResolver, an object with a resolve method`);
  }
  if (statusListChecker !== undefined && typeof statusListChecker !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: statusListChecker (${describeOptionValue(statusListChecker)}) is not a function`);
  }
  if (now !== undefined && typeof now !== 'function') {
    throw new TypeError(`[kya-os] ${factory}: now (${describeOptionValue(now)}) is not a function`);
  }
  const timeoutMs = dependencyTimeout(options.dependencyTimeoutMs);
  return {
    didResolver: coalescing(didResolver as unknown as DIDResolver, timeoutMs),
    readStatus: statusListChecker === undefined ? undefined : coalescingStatus(statusListChecker as BitstringRevocationChecker, timeoutMs),
    timeoutMs,
    now: now ?? Date.now,
  };
}

/**
 * `resolver`, with resolutions of one DID that run at once sharing one call, so a Card that carries
 * many credentials naming one issuer costs one resolution of it, whatever resolver the host gives.
 * Only a credential whose issuer is trusted, and spelled as `normalizeDid` writes it, is resolved,
 * so a Card costs at most one resolution per DID `trustedIssuers` lists. It keeps nothing once a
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
  const { lastFailure } = resolver;
  return typeof lastFailure === 'function' ? { resolve, lastFailure: (did) => lastFailure.call(resolver, did) } : { resolve };
}

/**
 * `checker`, asked under `timeoutMs`, with reads of one status entry of one issuer's credentials
 * that run at once sharing one read, so a Card that carries many copies of one credential costs one
 * read of its status, as it costs one resolution of its issuer. Entries are one when they are the
 * same JSON, member order aside; one that is not JSON is read on its own. A read settles by
 * `timeoutMs`, and nothing is kept once it does.
 */
function coalescingStatus(checker: BitstringRevocationChecker, timeoutMs: number): StatusReader {
  const reading = new Map<string, Promise<AskedRevocation>>();
  return (entry, credentialIssuer) => {
    const ask = (): Promise<AskedRevocation> => checkWithinDeadline(checker, entry, { credentialIssuer }, timeoutMs);
    let key: string;
    try {
      key = canonicalizeJson([credentialIssuer, entry]);
    } catch {
      return ask();
    }
    const pending = reading.get(key);
    if (pending !== undefined) return pending;
    const shared = ask().finally(() => {
      if (reading.get(key) === shared) reading.delete(key);
    });
    reading.set(key, shared);
    return shared;
  };
}

/**
 * Check one credential, `vc`, as the module says: read, held to `expectation`, its issuer one
 * `trustedIssuers` trusts, inside its window at the clock's now, its proof, then its status. Never
 * throws.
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
  const proof = await checkProof(stated, options);
  if (!proof.verified) return proof;
  return checkStatus(stated, options);
}

/** Whether `stated`'s proof verifies under a key its issuer lists under `assertionMethod`. Never throws. */
async function checkProof(stated: StatedCredential, options: CheckedOptions): Promise<CredentialVerdict> {
  const { secured } = stated;
  if (secured.form === 'jwt') {
    const signature = await checkVcJwtSignature(secured.jwt, stated.issuer, secured.kid, options.didResolver, options.timeoutMs);
    return signature.valid
      ? verifiedCredential
      : refusedCredential(signature.code, signature.reason ?? "the credential's JWT signature does not verify");
  }
  try {
    const proof = await checkEddsaJcs2022Proof(secured.document, options.didResolver, ASSERTION_METHOD, options.timeoutMs);
    return proof.valid ? verifiedCredential : refusedCredential(proof.code, `the credential's proof does not verify: ${proof.reason}`);
  } catch (error) {
    // Only a refusal of the issuer's DID document, coded by why, or a deadline reaches here.
    if (error instanceof RefusalError) return refusedCredential(error.code, error.message);
    if (error instanceof DeadlineExceededError) return refusedCredential('deadline_exceeded', error.message);
    return refusedCredential(refusalCodeOf(error, 'runtime_error'), "the credential's proof could not be checked");
  }
}

/**
 * Whether each status entry `stated` states is read and not revoked, with whether every one was
 * read live as `fresh`. A status checker's refusal of an entry it does not read
 * (`delegation_malformed`) is `attestation_malformed`, and a set bit (`delegation_revoked`, or a
 * revocation the checker gave no code for) is `attestation_revoked`; every other code it gives is
 * kept. Never throws.
 */
async function checkStatus(stated: StatedCredential, options: CheckedOptions): Promise<CredentialVerdict> {
  if (stated.statusEntries.length === 0) return verifiedCredential;
  const { readStatus } = options;
  if (!readStatus) return refusedCredential('configuration_error', 'the credential states a status and no statusListChecker was supplied to read it');
  let fresh = true;
  for (const entry of stated.statusEntries) {
    let asked: AskedRevocation;
    try {
      asked = await readStatus(entry as RevocationStatusEntry, stated.issuer);
    } catch (error) {
      return refusedCredential(refusalCodeOf(error, 'status_unavailable'), "the credential's status could not be read: the status list checker threw");
    }
    if ('expired' in asked) return refusedCredential('deadline_exceeded', asked.expired);
    const status = readRevocationAnswer(asked.answer);
    if (status.revoked === undefined) return refusedCredential('status_unavailable', `the credential's status could not be read: ${status.unreadable}`);
    if (status.revoked) {
      const code = statusRefusalCode(status.code);
      return refusedCredential(code, status.reason ? sanitizeForMessage(status.reason, WRAPPED_REASON_LENGTH) : statusReason(status.code));
    }
    fresh &&= status.fresh;
  }
  return { verified: true, fresh };
}

/**
 * Why a credential's status refused it, when its checker gave no reason: a set bit for
 * `delegation_revoked`; for no code, only that the checker reports it revoked, since the
 * `RevocationStatus` contract lets that mean a set bit or a status not proven clear.
 */
function statusReason(code: RefusalCode | undefined): string {
  if (code === 'delegation_revoked') return 'the credential is revoked: its status bit is set';
  if (code === undefined) return 'the status list checker reports the credential revoked';
  return "the credential's status could not be proven clear";
}

/** The code a credential's status refusal carries, from the code its checker gave, as {@link checkStatus} says. */
function statusRefusalCode(code: RefusalCode | undefined): RefusalCode {
  if (code === undefined || code === 'delegation_revoked') return 'attestation_revoked';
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
  return async (attestation, ctx): Promise<AttestationVerdict> => {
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
}

/**
 * Build the library's {@link CapabilityVerifier}, for `verifyCard`'s `capabilityVerifier`. A bare
 * capability name is self-declared and unverified. A capability with attestations is verified when
 * one of them is a `CapabilityAttestationCredential` that names the capability as its subject's
 * `capability`, is about `ctx.subjectDid`, the Card's Entity, and verifies as the module says under
 * one of `ctx.trustedIssuers` (SPEC-ENTITY-CARD §9.2). It reports `fresh: false` when the status of
 * a verified capability was not read live, `true` when every status it read for one was, and leaves
 * `fresh` out when no verified capability's credential states a status. Each capability's
 * attestations are checked at once. A capability whose `attestations` is not an array of objects is
 * unverified. It keeps no cache, though credentials checked at once share one resolution of their
 * issuer, and it rejects only for input outside its type, with a `TypeError`:
 * capabilities that are not an array, a capability that is neither a string nor an object with a
 * string `name`, or a `ctx` that names no subject DID.
 * @throws TypeError when an option is not one it can use.
 */
export function createCapabilityVerifier(options: CardCredentialVerifierOptions): CapabilityVerifier {
  const checked = checkedOptions(options, 'createCapabilityVerifier');
  return async (capabilities, ctx): Promise<CapabilityCheckResult> => {
    const asked = 'createCapabilityVerifier: the verifier was asked';
    if (!Array.isArray(capabilities)) throw new TypeError(`[kya-os] ${asked} with capabilities ${describeValue(capabilities)}, which are not an array`);
    const { subjectDid, trustedIssuers } = (isRecord(ctx) ? ctx : {}) as Partial<Record<'subjectDid' | 'trustedIssuers', unknown>>;
    if (typeof subjectDid !== 'string') throw new TypeError(`[kya-os] ${asked} with no subject DID: ctx.subjectDid is ${describeValue(subjectDid)}`);
    capabilities.forEach((capability: unknown, index) => {
      if (typeof capability !== 'string' && !(isRecord(capability) && typeof capability.name === 'string')) {
        throw new TypeError(`[kya-os] ${asked} with capability ${index} ${describeValue(capability)}, which is neither a name nor an object with a string name`);
      }
    });
    const outcomes = await Promise.all(
      capabilities.map(async (capability) => {
        if (typeof capability === 'string') return { name: capability, verified: false };
        const attestations: unknown = capability.attestations;
        if (!Array.isArray(attestations) || !attestations.every(isRecord)) return { name: capability.name, verified: false };
        const verdicts = await Promise.all(
          attestations.map((attestation) =>
            checkCredential(
              attestation.vc,
              {
                type: CAPABILITY_ATTESTATION_CREDENTIAL_TYPE,
                parties: [subjectDid],
                claimsRefusal: capabilityClaimsRefusal(capability.name),
              },
              trustedIssuers,
              checked,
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
}

/**
 * How fresh a capability is that several verified credentials attest: `true` when the status of
 * one was read live, else `false` when one's was not, else `undefined`, none stating a status.
 */
function freshest(freshness: readonly (boolean | undefined)[]): boolean | undefined {
  if (freshness.includes(true)) return true;
  return freshness.includes(false) ? false : undefined;
}

/**
 * Sign a credential a Card carries, a KYC, KYB or capability credential, as its issuer, the issuing
 * side of {@link createAttestationVerifier} and {@link createCapabilityVerifier}: a
 * `DataIntegrityProof` of the `eddsa-jcs-2022` cryptosuite made for `assertionMethod`.
 * `signer.kid` must be a verification method of the credential's `issuer` that its DID document
 * lists under `assertionMethod`; any {@link ProofSigner} with `signRaw` works.
 */
export function signCardCredential<T extends Record<string, unknown>>(
  credential: T,
  signer: ProofSigner,
  options: { created?: string } = {},
): Promise<T & { proof: EddsaJcs2022Proof }> {
  return signEddsaJcs2022(credential, signer, { proofPurpose: ASSERTION_METHOD, created: options.created });
}
