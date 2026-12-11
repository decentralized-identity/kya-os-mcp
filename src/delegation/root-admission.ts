/**
 * Admission of a delegation chain's root. The chain walk asks before it verifies any credential, so
 * a root that is not admitted costs no signature or status resolution of a credential. Admission is
 * not authentication: verifying the root afterwards checks its proof with a key from the document
 * of the issuer it names, so an admitted root is signed by the issuer it was admitted as.
 *
 * A root is admitted by `trustedRootIssuers`, which names DIDs, or by `trustedRootWallets`, which
 * names the wallets whose entry notes may admit one (./wallet-admission.ts). A DID a note admits is
 * admitted, not pinned: the resolvers read its document under the private-network rule, as any
 * DID's that no one named, and nothing that trusts a pinned root's word trusts it.
 */

import { extractDelegationFromVC, type DelegationCredential } from '../types/protocol.js';
import type { Ask } from '../utils/deadline.js';
import { describeValue } from '../utils/describe-value.js';
import { refusal, refusalCodeOf, type Refusal } from '../utils/refusal.js';
import { thrownReason } from '../utils/thrown-words.js';
import { jwtAudienceAdmits, verifyDelegationAudience } from './audience-validator.js';
import { presentedReason } from './chain-reasons.js';
import { credentialIssuerDid, credentialIssuerRefusal } from './credential-issuer.js';
import { parseVCJWT } from './utils.js';
import { walletAdmission, type EntryNoteCheck, type NotedRoot } from './wallet-admission.js';

/**
 * The wallets a verifier lists: their DIDs, or a function that gives them, for a list that changes
 * while the verifier runs. The function is asked once for each call that needs the list, under
 * `dependencyTimeoutMs`.
 */
export type TrustedRootWallets = readonly string[] | (() => Promise<readonly string[]>);

/** What admits a chain's root, as the chain walk (`./chain-enforcement.ts`) takes it. */
export interface RootAdmission {
  /**
   * DIDs allowed to sign the chain's root credential (its Responsible Party). When set, a root
   * naming any other issuer that `trustedRootWallets` does not admit is refused before any
   * credential is verified. A list that is not an array of DIDs, each a string that starts with
   * `did:` and has no white space around it, refuses every chain with a reason that says so; the
   * walk does not throw for it. Omit both lists to accept any root issuer.
   */
  trustedRootIssuers?: readonly string[];
  /**
   * The wallets whose entry notes may admit the chain's root, beside `trustedRootIssuers`: a root
   * that list does not name is admitted when it is the presented credential, presented as a VC-JWT,
   * `entryNote` carries a note that holds for it from one of these, and it states an audience and
   * an end (./wallet-admission.ts). With either set, any other root is refused before the
   * credential is verified. A list that is not one refuses every chain, as for `trustedRootIssuers`.
   * A function is asked only for a root whose note could admit it. One that throws refuses the chain
   * as `runtime_error`, or with the code of a `RefusalError` it throws, and one that has not answered
   * within `dependencyTimeoutMs` as `deadline_exceeded`.
   */
  trustedRootWallets?: TrustedRootWallets;
  /** The entry note the call carries, what it was carried beside, and the resolver to check it with. Read only under `trustedRootWallets`. */
  entryNote?: EntryNoteCheck;
  /**
   * The VC-JWT the presented credential arrived as, for a verifier that takes one. When it states an
   * `aud`, that must be `serverDid` or a list that holds it (RFC 7519 section 4.1.3), as the
   * credential's `constraints.audience` must. Default: `entryNote`'s.
   */
  presentedJwt?: string;
}

/**
 * Why `root` is refused by the lists alone, `trustedRootIssuers` and `trustedRootWallets`, or
 * `undefined` when `trustedRootIssuers` admits it or neither list is set. With either set, a root is
 * admitted here only when the first names its issuer; a root it does not name is refused as
 * `untrusted_root`, which an entry note may still overcome ({@link chainRootAdmission}). A list that
 * {@link trustedRootIssuersRefusal} or {@link trustedRootWalletsRefusal} refuses refuses every root;
 * wallets a function gives are read where a note needs them.
 * The issuer is the credential's own `issuer` ({@link credentialIssuerDid}), never the `issuerDid`
 * its delegation claims, and the reason quotes it as {@link describeValue} does, since nothing has
 * authenticated it yet; a root naming no issuer string gets the verifier's basic-stage reason, as
 * it would when verified. A list that is not one is `configuration_error`, and a root naming no
 * issuer `delegation_malformed`.
 */
export function rootAdmissionRefusal(
  root: DelegationCredential,
  trustedRootIssuers: readonly string[] | undefined,
  trustedRootWallets?: TrustedRootWallets,
): (Refusal & { readonly reason: string }) | undefined {
  if (trustedRootIssuers === undefined && trustedRootWallets === undefined) return undefined;
  const invalidList =
    (trustedRootIssuers === undefined ? undefined : trustedRootIssuersRefusal(trustedRootIssuers)) ??
    (trustedRootWallets === undefined || typeof trustedRootWallets === 'function' ? undefined : trustedRootWalletsRefusal(trustedRootWallets));
  if (invalidList !== undefined) return refusal('configuration_error', invalidList);
  const issuer = credentialIssuerDid(root);
  const id = root.credentialSubject.delegation.id;
  if (issuer === undefined) return refusal('delegation_malformed', `Delegation ${id} invalid: ${credentialIssuerRefusal(root)}`);
  if (trustedRootIssuers !== undefined && admitsRootIssuer(trustedRootIssuers, issuer)) return undefined;
  return refusal('untrusted_root', `Root delegation ${id} is issued by ${describeValue(issuer)}, which is not a trusted root issuer`);
}

/**
 * Whether `trustedRootIssuers`, a list {@link trustedRootIssuersRefusal} accepts, admits a root
 * issued by `issuer`: no list admits every issuer, and a list only one of its entries, compared
 * whole. The gate's chain walk and the Card's request check both decide by it; the walk also
 * admits a root by an entry note ({@link chainRootAdmission}).
 */
export function admitsRootIssuer(trustedRootIssuers: readonly string[] | undefined, issuer: string): boolean {
  return trustedRootIssuers === undefined || trustedRootIssuers.includes(issuer);
}

/**
 * Why `value` cannot be a `trustedRootIssuers` list, or `undefined` when it is one: an array of
 * DIDs, each a string that starts with `did:` and has no white space around it, compared whole
 * against a root's issuer. `null` and a string are refused, not read as "no list" or as text to
 * search, so a configuration mistake never admits a root; an entry that could never equal an
 * issuer, such as one with a trailing space, is refused too, so it never refuses every root unseen.
 */
export function trustedRootIssuersRefusal(value: unknown): string | undefined {
  const got = listDefect(value, isListedDid);
  if (got === undefined) return undefined;
  return `trustedRootIssuers must be an array of DIDs, each a string that starts with "did:" and has no white space around it (got ${got})`;
}

/**
 * Throw a `TypeError` naming the option, as `[kya-os] <path>trustedRootIssuers ...`, for a value
 * {@link trustedRootIssuersRefusal} refuses, where an API receives the option. `undefined` sets no
 * list and passes.
 */
export function assertTrustedRootIssuers(value: unknown, path = ''): void {
  const refusal = value === undefined ? undefined : trustedRootIssuersRefusal(value);
  if (refusal !== undefined) throw new TypeError(`[kya-os] ${path}${refusal}`);
}

/** What `value` is instead of an array whose every entry `listed` accepts, or `undefined` when it is one. */
function listDefect(value: unknown, listed: (entry: unknown) => boolean): string | undefined {
  if (typeof value === 'string') return 'a string';
  if (!Array.isArray(value)) return `a value ${describeValue(value)}`;
  for (const entry of value as unknown[]) {
    if (!listed(entry)) return `an array with an entry ${describeValue(entry)}`;
  }
  return undefined;
}

/** Whether `entry` names a DID as a list must: a string that starts with `did:`, with no white space around it. */
function isListedDid(entry: unknown): boolean {
  return typeof entry === 'string' && entry.startsWith('did:') && entry.trim() === entry;
}

/**
 * Whether the root of `chain` is admitted under `admission`, and how: `{}` when `trustedRootIssuers`
 * admits it or neither list is set, `{ noted }` when an entry note of a wallet `trustedRootWallets`
 * lists holds for it ({@link walletAdmission}, its DID resolutions asked through `ask` and given
 * `timeoutMs`), or the refusal. A note admits only a chain of one, the credential the call
 * presents: an ancestor the chain resolver returned is admitted only by `trustedRootIssuers`. A root
 * the chain resolver returned, which its presenter did not write, is named only in the operator's
 * log: the presenter is told, under the same code, that the presented credential descends from a
 * root that is not admitted.
 *
 * A presented credential for another server is refused here as `chain_invalid`, whatever admits its
 * root, before any DID is resolved and before the wallets are asked for: by its
 * `constraints.audience`, and by the `aud` of the JWT it arrived as, when it states one. So what a
 * caller presents to the wrong server costs that server nothing to refuse.
 */
export async function chainRootAdmission(
  chain: readonly DelegationCredential[],
  admission: RootAdmission & { readonly serverDid: string },
  ask: Ask,
  timeoutMs: number,
): Promise<{ readonly noted?: NotedRoot } | Refusal> {
  const { trustedRootIssuers, trustedRootWallets, entryNote, presentedJwt = entryNote?.presentedJwt, serverDid } = admission;
  const root = chain[0]!;
  const refused = rootAdmissionRefusal(root, trustedRootIssuers, trustedRootWallets);
  const presented = chain[chain.length - 1]!;
  const elsewhere = audienceRefusal(presented, serverDid) ?? jwtAudienceRefusal(presented, presentedJwt, serverDid);
  if (refused === undefined) return elsewhere ?? {};
  const issuer = credentialIssuerDid(root);
  if (refused.code !== 'untrusted_root' || trustedRootWallets === undefined || issuer === undefined) return toPresenter(chain, refused);
  if (chain.length > 1) {
    return toPresenter(chain, refusal('untrusted_root', `${refused.reason}, and an entry note admits only the credential a call presents`));
  }
  if (elsewhere !== undefined) return elsewhere;
  const noted = await walletAdmission(root, issuer, () => listedWallets(trustedRootWallets, ask), entryNote, ask, timeoutMs);
  return 'valid' in noted ? noted : { noted };
}

/** Why `credential` is refused for the servers its `constraints.audience` names, or `undefined` when it names none or `serverDid` among them. */
export function audienceRefusal(credential: DelegationCredential, serverDid: string): Refusal | undefined {
  const delegation = extractDelegationFromVC(credential);
  if (verifyDelegationAudience(delegation, serverDid)) return undefined;
  return refusal('chain_invalid', `Delegation ${delegation.id} audience does not include server DID ${serverDid}`);
}

/** Why `presented`, which arrived as the VC-JWT `jwt`, is refused for the servers the JWT's `aud` names, as {@link audienceRefusal} reads the credential's own. */
function jwtAudienceRefusal(presented: DelegationCredential, jwt: string | undefined, serverDid: string): Refusal | undefined {
  if (jwt === undefined || jwtAudienceAdmits(parseVCJWT(jwt)?.payload?.aud, serverDid)) return undefined;
  return refusal('chain_invalid', `Delegation ${extractDelegationFromVC(presented).id} JWT aud does not include server DID ${serverDid}`);
}

/** The wallets `given` lists now, asked through `ask` where it is a function, or why the call is refused when they cannot be had. */
async function listedWallets(given: TrustedRootWallets, ask: Ask): Promise<{ readonly wallets: readonly string[] } | Refusal> {
  if (typeof given !== 'function') return { wallets: given };
  const withheld = 'The list of trusted wallets could not be read';
  let wallets: readonly string[];
  try {
    wallets = await ask('the list of trusted wallets', given);
  } catch (error) {
    return refusal(refusalCodeOf(error, 'runtime_error'), thrownReason(error, { withheld, shown: (words) => `${withheld}: ${words}`, tag: '[kya-os]' }));
  }
  const invalid = trustedRootWalletsRefusal(wallets);
  return invalid === undefined ? { wallets } : refusal('configuration_error', thrownReason(new TypeError(invalid), { withheld, tag: '[kya-os]' }));
}

/** `refused`, the refusal of the root of `chain`, as the presenter is told it when the chain resolver returned that root. */
function toPresenter(chain: readonly DelegationCredential[], refused: Refusal & { readonly reason: string }): Refusal {
  if (chain.length === 1 || refused.code === 'configuration_error') return refused;
  const leafId = extractDelegationFromVC(chain[chain.length - 1]!).id;
  const said = refused.code === 'untrusted_root'
    ? `Delegation ${describeValue(leafId)} descends from a root whose issuer is not a trusted root issuer`
    : `Delegation ${describeValue(leafId)} descends from a root whose credential names no issuer`;
  return refusal(refused.code, presentedReason(said, refused.reason));
}

/**
 * Why `value` cannot be a `trustedRootWallets` list, or `undefined` when it is one: an array of
 * DIDs, each a string that starts with `did:` and has no white space around it, as a
 * `trustedRootIssuers` list is, compared whole against the `iss` of an entry note. `null` and a
 * string are refused, not read as "no list" or as text to search, so a configuration mistake never
 * admits a root.
 */
export function trustedRootWalletsRefusal(value: unknown): string | undefined {
  const got = listDefect(value, isListedDid);
  if (got === undefined) return undefined;
  return `trustedRootWallets must be an array of DIDs, each a string that starts with "did:" and has no white space around it (got ${got})`;
}

/**
 * Throw a `TypeError` naming the option, as `[kya-os] <path>trustedRootWallets ...`, for a value
 * {@link trustedRootWalletsRefusal} refuses, where an API receives the option. `undefined` sets no
 * list and passes.
 */
export function assertTrustedRootWallets(value: unknown, path = ''): void {
  const refusal = value === undefined ? undefined : trustedRootWalletsRefusal(value);
  if (refusal !== undefined) throw new TypeError(`[kya-os] ${path}${refusal}`);
}
