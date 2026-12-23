/**
 * What a server asks where only a checked person may go on, and how it checks what it is shown. A tool
 * takes the value {@link checkedPerson} returns, and the gate calls it, so a server that asks for
 * nothing bundles nothing of this module.
 */

import { compactDecrypt } from 'jose';
import { readCredential } from '../card/attestation-credential.js';
import { createAttestationVerifier } from '../card/credential-verifier.js';
import { IDENTITY_ASSURANCE_LEVELS, type IdentityAssuranceLevel } from '../card/schema.js';
import type { BitstringRevocationChecker } from '../card/revocation.js';
import {
  isAge, isDidList, isPurpose, isShowing, MAX_ATTESTATION_ISSUERS, MAX_PURPOSE_LENGTH,
  type AttestationAsked, type AttestationCheck, type PersonAttestation, type ShowingReads, type ShowingVerdict, type ShownWith,
} from '../delegation/attestations-asked.js';
import { readGrantRequestService } from '../delegation/grant-request-service.js';
import type { StatusListResolver } from '../delegation/vc-verifier.types.js';
import { checkVcJwtSignature } from '../delegation/vc-jwt-signature.js';
import { readWalletDocument } from '../delegation/wallet-document.js';
import { logger } from '../logging/index.js';
import { isTransientRefusal, type RefusalCode } from '../refusal-codes.js';
import type { CredentialStatus } from '../types/protocol.js';
import { describeOptionValue, describeValue } from '../utils/describe-value.js';
import { isRecord } from '../utils/guards.js';
import { segmentObject } from '../utils/json-segment.js';
import { coded } from '../utils/refusal.js';
import { loggedWords, presentable, UndecidedRefusalError, WITHHELD_SUFFIX } from '../utils/thrown-words.js';
import { DEFAULT_MAX_CLOCK_SKEW_MS, windowBreach } from '../utils/validity-window.js';
import { openingKey, showingKey } from './showing-key.js';
import { grantSha256, PRESENTATION_METHOD, PRESENTATION_TYPE, SHOWING_ALGORITHM, SHOWING_CIPHER, type Presentation } from './showing.js';

/** The kind of credential that says an issuer checked a person's identity. */
const KYC = 'KYCCredential';

/** What {@link checkedPerson} asks. */
export interface CheckedPersonOptions {
  /** The issuers whose check of a person the server takes, 1 to 8 DIDs. */
  readonly issuers: readonly string[];
  /** The lowest level the server takes, `IAL1`, `IAL2` or `IAL3`. Default any the issuer states. */
  readonly minLevel?: IdentityAssuranceLevel;
  /**
   * The oldest check the server takes, in whole seconds. Default any. The age is counted from the
   * credential's own issue date, its `issuanceDate` or `validFrom`, so it says how old the check is only
   * where the issuer writes there when the check was made. It is held at every call.
   */
  readonly maxAgeSeconds?: number;
  /**
   * Why the server asks, for the person to read: one line of 1 to 140 characters, with no control
   * character and none that turns the direction of text. Their wallet shows it as the server's own
   * words, which nobody checked.
   */
  readonly purpose: string;
}

const OPTIONS: { readonly [Option in keyof Required<CheckedPersonOptions>]: readonly [holds: (value: unknown) => boolean, form: string] } = {
  issuers: [(value) => isDidList(value, MAX_ATTESTATION_ISSUERS), `a list of 1 to ${MAX_ATTESTATION_ISSUERS} DIDs, each once`],
  minLevel: [
    (value) => value === undefined || (IDENTITY_ASSURANCE_LEVELS as readonly unknown[]).includes(value),
    `one of ${IDENTITY_ASSURANCE_LEVELS.join(', ')}`,
  ],
  maxAgeSeconds: [(value) => value === undefined || isAge(value), 'a whole number of seconds, 1 or more'],
  purpose: [
    isPurpose,
    `one line of 1 to ${MAX_PURPOSE_LENGTH} characters, with no space at either end, no control character and none that turns the direction of text`,
  ],
};

const rankOf = (level: unknown): number => (IDENTITY_ASSURANCE_LEVELS as readonly unknown[]).indexOf(level);

/**
 * Ask a person who gives a grant for a tool to show that their identity was checked:
 *
 * ```ts
 * kyaos.wrapWithDelegation('order_medicine', {
 *   scopeId: 'medicine:order',
 *   consentUrl,
 *   attestations: checkedPerson({
 *     issuers: ['did:web:checks.example'],
 *     minLevel: 'IAL2',
 *     purpose: 'We sell this medicine to checked people only.',
 *   }),
 * }, handler);
 * ```
 *
 * The tool learns the kind, the issuer, the level and the date of the check, as
 * `context.principal.attestations`, and nothing else of the person.
 *
 * @throws {TypeError} naming the first option it cannot use.
 */
export function checkedPerson(options: CheckedPersonOptions): AttestationCheck {
  if (!isRecord(options)) throw new TypeError(`[kya-os] checkedPerson: options (${describeOptionValue(options)}) is not an object`);
  const stray = Object.keys(options).find((name) => !Object.hasOwn(OPTIONS, name));
  if (stray !== undefined) throw new TypeError(`[kya-os] checkedPerson has no option ${describeValue(stray)}`);
  for (const [name, [holds, form]] of Object.entries(OPTIONS)) {
    const value: unknown = options[name as keyof CheckedPersonOptions];
    if (!holds(value)) throw new TypeError(`[kya-os] checkedPerson: ${name} (${describeOptionValue(value)}) is not ${form}`);
  }
  const { issuers, minLevel, maxAgeSeconds, purpose } = options;
  const asked: AttestationAsked = {
    type: KYC, issuers: [...issuers], ...(minLevel === undefined ? {} : { minLevel }), ...(maxAgeSeconds === undefined ? {} : { maxAgeSeconds }), purpose,
  };
  return {
    asks: [asked],
    walletsTaking: (wallets, reads) => walletsTaking(asked.type, wallets, reads),
    lookAhead: (wallets, reads) => void lookAhead(asked.type, wallets, reads),
    keyFor: showingKey,
    check: async (showing, shownWith) => {
      try {
        const presentation = await opened(asked, showing, shownWith);
        return 'valid' in presentation ? presentation : await checkedCredential(asked, presentation, shownWith);
      } catch (error) {
        return refused(asked, 'runtime_error', `the check failed: ${loggedWords(error)}`);
      }
    },
  };
}

type Refused = Extract<ShowingVerdict, { valid: false }>;

/** What `asked` asks, in words for whoever called. */
function wanted({ type, issuers, minLevel, maxAgeSeconds }: AttestationAsked): string {
  const level = minLevel === undefined ? '' : ` of level ${minLevel} or above`;
  const age = maxAgeSeconds === undefined ? '' : `, issued in the last ${maxAgeSeconds} seconds,`;
  return `This tool asks the person to show a ${type}${level}${age} from ${issuers.join(' or ')}`;
}

/**
 * The refusal of code `code`, for the reason `why`, which only the operator's log is told: whoever
 * called carries a showing they cannot read, and learns no more than whether it was enough.
 */
function refused(asked: AttestationAsked, code: RefusalCode, why: string, undecided = false): Refused {
  const unchecked = undecided || isTransientRefusal(code);
  const reason = unchecked ? 'What the person showed could not be checked now' : `${wanted(asked)}, and what they showed is not that`;
  return { valid: false, ...coded(code), ...(unchecked ? { unchecked } : {}), reason: `${reason}${WITHHELD_SUFFIX}`, why };
}

const ENVELOPE_MEMBERS = ['alg', 'cty', 'enc', 'epk', 'kid'];
const HEADER_MEMBERS = ['alg', 'kid', 'typ'];
const PAYLOAD_MEMBERS = ['aud', 'exp', 'grantSha256', 'iat', 'iss', 'nonce', 'pad', 'vp'];

/** Whether `object` has exactly the members `names`, which are in order. */
function hasExactly(object: Record<string, unknown> | undefined, names: readonly string[]): object is Record<string, unknown> {
  return object !== undefined && Object.keys(object).sort().join() === names.join();
}

/** The credentials a presentation lists, or `undefined` for what is no presentation. */
function credentialsOf(vp: unknown): readonly unknown[] | undefined {
  if (!isRecord(vp) || !Array.isArray(vp.verifiableCredential)) return undefined;
  const types: readonly unknown[] = Array.isArray(vp.type) ? vp.type : [vp.type];
  return types.includes('VerifiablePresentation') ? vp.verifiableCredential : undefined;
}

/** What a showing holds once all but its credentials is checked: they are the person's own word, to this server, for this grant. */
interface Opened {
  readonly credentials: readonly unknown[];
}

/** Open `showing` and hold it to whom it is by, for whom, and for which grant. */
async function opened(asked: AttestationAsked, showing: unknown, shownWith: ShownWith): Promise<Opened | Refused> {
  const { server, grant, person, didResolver, dependencyTimeoutMs } = shownWith;
  const no = (code: RefusalCode, why: string): Refused => refused(asked, code, why);
  if (showing === undefined || showing === null) return { ...no('attestation_required', 'the call carries no showing'), reason: wanted(asked) };
  if (typeof grant !== 'string') return no('attestation_required', 'the grant is no VC-JWT, so no showing can name it');
  const envelope = isShowing(showing) ? segmentObject(showing.split('.')[0]!) : undefined;
  if (!hasExactly(envelope, ENVELOPE_MEMBERS) || envelope.cty !== 'JWT' || typeof envelope.kid !== 'string') {
    return no('attestation_required', 'what the call carries as its showing is no JWE in the format');
  }
  const key = await openingKey(server, envelope.kid);
  let jws: string;
  try {
    const { plaintext } = await compactDecrypt(showing as string, key, {
      keyManagementAlgorithms: [SHOWING_ALGORITHM],
      contentEncryptionAlgorithms: [SHOWING_CIPHER],
    });
    jws = new TextDecoder().decode(plaintext);
  } catch {
    return no('attestation_required', "the showing does not open with this server's key: it was made for another server, or before the server changed its identity's key, or it was changed on the way");
  }

  const segments = jws.split('.');
  const header = segmentObject(segments[0]!);
  const payload = segments.length === 3 ? segmentObject(segments[1]!) : undefined;
  if (!hasExactly(header, HEADER_MEMBERS) || header.alg !== 'EdDSA' || header.typ !== PRESENTATION_TYPE) {
    return no('attestation_malformed', 'the showing holds no presentation in the format');
  }
  if (!hasExactly(payload, PAYLOAD_MEMBERS)) return no('attestation_malformed', "the presentation's payload has not exactly the members of the format");
  const { iss, aud, nonce, grantSha256: named, iat, exp, vp, pad } = payload as { [Member in keyof Presentation]: unknown };
  const credentials = credentialsOf(vp);
  if (credentials === undefined || !Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)) {
    return no('attestation_malformed', "the presentation's vp, iat or exp is not of the format");
  }
  if (typeof pad !== 'string' || !/^0*$/.test(pad)) return no('attestation_malformed', "the presentation's pad holds something else than zeros");
  if (nonce !== envelope.kid) return no('attestation_malformed', 'the presentation names another request than the showing was encrypted for');

  if (iss !== person) return no('attestation_subject_mismatch', `the presentation is by ${describeValue(iss)}, and the grant's chain begins with ${describeValue(person)}`);
  const kid = `${person}${PRESENTATION_METHOD}`;
  if (header.kid !== kid) return no('key_not_authorized', `the presentation names the key ${describeValue(header.kid)}, and only ${describeValue(kid)} signs one`);
  const signature = await checkVcJwtSignature(jws, person, kid, didResolver, dependencyTimeoutMs);
  if (!signature.valid) return refused(asked, signature.code, `the presentation's signature: ${signature.reason ?? 'it does not verify'}`, signature.unchecked);
  if (aud !== server.did) return no('audience_mismatch', `the presentation is for ${describeValue(aud)}`);
  if (named !== (await grantSha256(grant))) return no('invalid_proof', 'the presentation was made for another grant');
  const outside = windowBreach((iat as number) * 1000, (exp as number) * 1000, Date.now(), DEFAULT_MAX_CLOCK_SKEW_MS);
  if (outside !== undefined) return no(`attestation_${outside}`, `the presentation is ${outside === 'expired' ? 'past its end' : 'before its start'}`);
  return { credentials };
}

/** The one credential of the kind `asked` among those shown, held to the person, its issuer, its status now, its level and its age. */
async function checkedCredential(asked: AttestationAsked, { credentials }: Opened, shownWith: ShownWith): Promise<ShowingVerdict> {
  const { person, didResolver, dependencyTimeoutMs, statusListResolver } = shownWith;
  const { type, issuers, minLevel, maxAgeSeconds } = asked;
  const ofKind = credentials.flatMap((vc) => {
    const reading = readCredential(vc);
    return 'stated' in reading && reading.stated.types.includes(type) ? [{ vc, stated: reading.stated }] : [];
  });
  const [only] = ofKind;
  if (only === undefined) return refused(asked, 'attestation_required', `none of the ${credentials.length} credentials shown reads as a ${type}`);
  if (ofKind.length > 1) return refused(asked, 'attestation_malformed', `${ofKind.length} of the credentials shown are a ${type}, and a showing has one of each kind`);

  const status = statusReader(statusListResolver);
  const verify = createAttestationVerifier({ didResolver, dependencyTimeoutMs, ...(status && { statusListChecker: status.checker }) });
  const verdict = await verify({ type: KYC, vc: only.vc as string }, { subjectDid: person, trustedIssuers: issuers });
  if (!verdict.verified) {
    return refused(asked, verdict.code ?? 'claim_unverified', `the ${type}: ${verdict.reason ?? 'it does not verify'}`, status?.undecided());
  }

  const { claims, issuer, issued } = only.stated;
  const level = claims.verificationLevel as IdentityAssuranceLevel;
  if (minLevel !== undefined && rankOf(level) < rankOf(minLevel)) {
    return refused(asked, 'attestation_required', `the ${type} is of level ${describeValue(level)}, below ${minLevel}`);
  }
  const date = issued && new Date(issued.ms).toISOString();
  if (maxAgeSeconds !== undefined && (issued === undefined || windowBreach(undefined, issued.ms + maxAgeSeconds * 1000, Date.now(), DEFAULT_MAX_CLOCK_SKEW_MS))) {
    return refused(asked, 'attestation_required', `the ${type} is of ${date ?? 'no stated date'}, and the tool asks for one of the last ${maxAgeSeconds} seconds`);
  }
  const attestation: PersonAttestation = { type, issuer, ...(level === undefined ? {} : { level }), ...(date === undefined ? {} : { issued: date }) };
  return { valid: true, attestations: [attestation] };
}

/**
 * The gate's reader of status lists as the attestation verifier asks one, and whether a read that threw
 * learned nothing of the credential: its words were kept from the presenter, or the list says nothing of now.
 */
function statusReader(resolver: StatusListResolver | undefined): { checker: BitstringRevocationChecker; undecided(): boolean } | undefined {
  if (resolver === undefined) return undefined;
  let undecided = false;
  return {
    undecided: () => undecided,
    checker: async (entry, context) => {
      try {
        return { revoked: await resolver.checkStatus(entry as unknown as CredentialStatus, context), fresh: true };
      } catch (error) {
        undecided = !presentable(error) || error instanceof UndecidedRefusalError;
        throw error;
      }
    },
  };
}

/** Whether `wallet` shows a credential of the kind `type`, by its DID document; `undefined` where that could not be read, which the log says. */
async function shows(type: string, wallet: string, reads: ShowingReads): Promise<boolean | undefined> {
  const read = await readWalletDocument(wallet, reads);
  if ('why' in read) {
    logger.warn(`[kya-os] Whether the wallet ${wallet} shows a ${type} is not known: ${read.why}`);
    return undefined;
  }
  return readGrantRequestService(read.document, wallet, { development: reads.development })?.attestations?.includes(type) ?? false;
}

async function walletsTaking(type: string, wallets: readonly string[], reads: ShowingReads): Promise<readonly string[]> {
  const known = await Promise.all(wallets.map((wallet) => shows(type, wallet, reads)));
  const taking = wallets.filter((_wallet, index) => known[index] !== false);
  if (taking.length === 0) {
    logger.warn(
      `[kya-os] Nobody can be asked to show a ${type}: none of the wallets listed shows one (${wallets.join(', ')}). ` +
        "A wallet that does names it in the 'attestations' of its KyaOsGrantRequests service.",
    );
  }
  return taking;
}

async function lookAhead(type: string, wallets: readonly string[], reads: ShowingReads): Promise<void> {
  await Promise.all(wallets.map(async (wallet) => {
    if ((await shows(type, wallet, reads)) !== false) return;
    logger.error(
      `[kya-os] The wallet ${wallet} does not show a ${type}, so nobody who keeps their grants there can use a tool that asks for one. ` +
        "A wallet that does names it in the 'attestations' of its KyaOsGrantRequests service.",
    );
  }));
}
