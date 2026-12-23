/**
 * What a server asks a person to show beside the grant they give, such as that their identity was
 * checked: the two members version two of a grant request has beyond version one's
 * (./grant-request.ts), `attestations` and `encryptTo`, and the seam a server's check of what is
 * shown is called through. The check itself is in `@kya-os/mcp/checked-person`, and a server that asks
 * for nothing bundles none of it.
 */

import type { IdentityAssuranceLevel } from '../card/schema.js';
import { strictBase64urlBytes } from '../utils/base64-reading.js';
import { isListOf, isName, isRecord } from '../utils/guards.js';
import type { Coded, MaybeUnchecked } from '../utils/refusal.js';
import type { DIDResolver, StatusListResolver } from './vc-verifier.types.js';

/** The most kinds of credential one request asks to be shown. */
export const MAX_ATTESTATIONS_ASKED = 4;
/** The most issuers one entry names. */
export const MAX_ATTESTATION_ISSUERS = 8;
/** The longest a purpose is, in code points. */
export const MAX_PURPOSE_LENGTH = 140;
/** The most characters of a showing, as it travels. */
export const SHOWING_MAX_LENGTH = 16_384;

/** One credential about the person that a server asks to be shown: an entry of a request's `attestations`. */
export interface AttestationAsked {
  /** The credential's type, such as `KYCCredential`. A wallet refuses a request for one it cannot show. */
  readonly type: string;
  /** The issuers whose credential the server takes, 1 to 8 DIDs, each once. */
  readonly issuers: readonly string[];
  /** The lowest `verificationLevel` the server takes, for a kind whose credential states one, as a `KYCCredential` does. */
  readonly minLevel?: IdentityAssuranceLevel;
  /** The oldest check the server takes, in whole seconds since the credential's own issue date. */
  readonly maxAgeSeconds?: number;
  /**
   * Why the server asks: one line of 1 to 140 code points, with no white space at either end, no
   * control character and none that turns the direction of text ({@link isPurpose}). IT IS THE
   * BUSINESS'S OWN WORD, AND NOTHING CHECKED IT. A wallet shows it as that, in quotation marks and
   * beside the server's host, and never as words of its own.
   */
  readonly purpose: string;
}

/** The public key a wallet encrypts a showing to: a P-256 JWK of exactly these members. */
export interface ShowingKey {
  readonly kty: 'EC';
  readonly crv: 'P-256';
  readonly x: string;
  readonly y: string;
}

/** What the gate learned of the person from one credential they showed, and all of it. */
export interface PersonAttestation {
  /** The credential's type, such as `KYCCredential`. */
  readonly type: string;
  /** The DID of its issuer, one of those asked. */
  readonly issuer: string;
  /** For a `KYCCredential`, its `verificationLevel`. */
  readonly level?: IdentityAssuranceLevel;
  /** The credential's own issue date, in UTC as RFC 3339 writes it. Absent where the credential states none. */
  readonly issued?: string;
}

/** The server a showing is made to: the identity it signs its grant requests with. */
export interface ShowingServer {
  readonly did: string;
  readonly kid: string;
  readonly privateKey: string | CryptoKey;
}

/** How a check reads the DID documents of wallets, people and issuers, and the status of a credential. */
export interface ShowingReads {
  readonly didResolver: DIDResolver;
  readonly dependencyTimeoutMs: number;
  /** Reads the list a credential's status is on. Without one, a credential that states a status is refused. */
  readonly statusListResolver?: StatusListResolver | undefined;
  /** Take a wallet's addresses on a private or local host. */
  readonly development?: boolean;
}

/** The call a showing came with: the server it is to, the grant it goes with, and whose grant that is. */
export interface ShownWith extends ShowingReads {
  readonly server: ShowingServer;
  /** The grant exactly as the call presented it, a VC-JWT. A showing goes with no other form. */
  readonly grant: unknown;
  /** The DID of the person: the issuer of the root of the grant's chain, as the server verified it. */
  readonly person: string;
}

/** What a showing came to. */
export type ShowingVerdict =
  | { readonly valid: true; readonly attestations: readonly PersonAttestation[] }
  | (Coded & MaybeUnchecked & {
      readonly valid: false;
      /** Why, for whoever called. It tells them nothing of the person: the agent that carries a showing cannot read it. */
      readonly reason: string;
      /** Why, for the operator's log. */
      readonly why: string;
    });

/**
 * What a tool asks a person to show, with the code that asks for it and checks it. `checkedPerson` of
 * `@kya-os/mcp/checked-person` makes one. A gate only calls it.
 */
export interface AttestationCheck {
  /** What a request says of it, as its `attestations`. */
  readonly asks: readonly AttestationAsked[];
  /**
   * Those of `wallets` a request for it may name, in the order given. A wallet whose DID document says
   * that it does not show every kind asked is left out, and the log says so. One whose document cannot be
   * read stays: it refuses by itself a request it cannot read. The documents are read through
   * `didResolver` each time, so what it keeps decides how soon a wallet's new kind is seen.
   */
  walletsTaking(wallets: readonly string[], reads: ShowingReads): Promise<readonly string[]>;
  /** Have the log say, as a server starts, which of `wallets` do not show what is asked. Waits for nothing and never throws. */
  lookAhead(wallets: readonly string[], reads: ShowingReads): void;
  /** The key the showing for the request `requestId` of `server` is encrypted to. */
  keyFor(server: ShowingServer, requestId: string): Promise<ShowingKey>;
  /** What `showing`, as a call carried it, proves of the person. Never throws. */
  check(showing: unknown, shownWith: ShownWith): Promise<ShowingVerdict>;
}

/** A DID, with no path, query or fragment. */
const PLAIN_DID = /^did:[a-z0-9]+:[^/?#\s]+$/;
/** The name of a kind of credential. */
const KIND = /^[A-Z][A-Za-z0-9]{0,63}$/;
/** A level a credential states: `IDENTITY_ASSURANCE_LEVELS` of the Card, written out so that a reader of requests needs no schema. */
const LEVEL = /^IAL[1-3]$/;
/** Whether `value` is an age a server can ask a check to be under: a whole number of seconds, 1 or more. */
export const isAge = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) > 0;
/** 32 bytes in base64url. */
const COORDINATE_LENGTH = 43;

/**
 * The code points a purpose may not hold, as the first and last of each range: the controls (Cc), a line
 * end among them, the line and paragraph separators, the marks, embeddings, overrides and isolates
 * that turn the direction of text (Unicode's `Bidi_Control`), and a surrogate that stands alone. They are
 * written out, so that a purpose one runtime takes is one every other does. The joiners stay, since
 * Persian and the scripts of India need them.
 */
const NOT_IN_A_PURPOSE: readonly (readonly [first: number, last: number])[] = [
  [0x0, 0x1f],
  [0x7f, 0x9f],
  [0x61c, 0x61c],
  [0x200e, 0x200f],
  [0x2028, 0x202e],
  [0x2066, 0x2069],
  [0xd800, 0xdfff],
];

/** Whether each of `words` is there once. */
export const isOnce = (words: readonly string[]): boolean => new Set(words).size === words.length;

/** Whether `value` is a DID, with no path, query or fragment. */
export const isPlainDid = (value: unknown): value is string => isName(value) && PLAIN_DID.test(value);

/** Whether `value` is a list of 1 to `most` DIDs, each once, with no path, query or fragment. */
export function isDidList(value: unknown, most: number): value is string[] {
  return isListOf(value, isPlainDid) && value.length >= 1 && value.length <= most && isOnce(value);
}

/** Whether `value` is a purpose a wallet can show as the server wrote it, on one line. See {@link AttestationAsked.purpose}. */
export function isPurpose(value: unknown): value is string {
  if (typeof value !== 'string' || value === '' || value !== value.trim()) return false;
  const points = Array.from(value, (character) => character.codePointAt(0)!);
  return points.length <= MAX_PURPOSE_LENGTH && !points.some((point) => NOT_IN_A_PURPOSE.some(([first, last]) => point >= first && point <= last));
}

/** Whether `object` has no member but `names`. */
const hasOnly = (object: Record<string, unknown>, names: readonly string[]): boolean => Object.keys(object).every((name) => names.includes(name));

/**
 * An entry of any kind may state a level and an age. An agent reads the request it carries by this, and refuses what it cannot read, so a rule that held the
 * two to the one kind this version defines would close every agent of this release to a later kind. A wallet refuses a kind it does not show.
 */
function isAsked(value: unknown): value is AttestationAsked {
  if (!isRecord(value) || !hasOnly(value, ['type', 'issuers', 'minLevel', 'maxAgeSeconds', 'purpose'])) return false;
  const { type, issuers, minLevel, maxAgeSeconds, purpose } = value;
  return (
    typeof type === 'string' && KIND.test(type) && isDidList(issuers, MAX_ATTESTATION_ISSUERS) && isPurpose(purpose) &&
    (minLevel === undefined || (typeof minLevel === 'string' && LEVEL.test(minLevel))) &&
    (maxAgeSeconds === undefined || isAge(maxAgeSeconds))
  );
}

/** Whether `value` is what a request has as its `attestations`: 1 to 4 entries, each of a kind of its own. */
export function areAsked(value: unknown): value is AttestationAsked[] {
  return isListOf(value, isAsked) && value.length >= 1 && value.length <= MAX_ATTESTATIONS_ASKED && isOnce(value.map(({ type }) => type));
}

/** Whether `value` is what a request has as its `encryptTo`. That the point is on the curve is for whoever encrypts to it. */
export function isShowingKey(value: unknown): value is ShowingKey {
  return (
    isRecord(value) && hasOnly(value, ['kty', 'crv', 'x', 'y']) && value.kty === 'EC' && value.crv === 'P-256' &&
    [value.x, value.y].every((at) => typeof at === 'string' && at.length === COORDINATE_LENGTH && strictBase64urlBytes(at) !== undefined)
  );
}

/** A compact JWE whose key was agreed on directly, so that its second part is empty. */
const DIRECT_JWE = /^[\w-]+\.\.[\w-]+\.[\w-]+\.[\w-]+$/;

/** Whether `value` has the form of a showing as it travels. What is in it only its server can read. */
export function isShowing(value: unknown): value is string {
  return typeof value === 'string' && value.length <= SHOWING_MAX_LENGTH && DIRECT_JWE.test(value);
}
