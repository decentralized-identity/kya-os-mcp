/**
 * The grant request: what a server asks of a person's wallet for one agent, signed by the server, so
 * that neither the agent nor a page between the two can change what the person is asked. A request is
 * in this format, which REFERENCE-IMPLEMENTATION.md states and no specification requires:
 * - a compact JWS signed by the server (./grant-jws.ts), of at most {@link GRANT_REQUEST_MAX_LENGTH}
 *   characters, whose header's `typ` is the version's;
 * - its payload exactly the members of {@link GrantRequest}, each named once.
 * A member the format does not name refuses the request, because a wallet shows the person everything
 * the server signed: a later version that adds one has a `typ` of its own. Version two
 * ({@link GRANT_REQUEST_TYPE_2}) adds `attestations` and `encryptTo` (./attestations-asked.ts) and has
 * both. A server signs it only where it asks a person to show a credential, and version one otherwise.
 *
 * The server signs with {@link signGrantRequest}. The agent and the wallet read one with
 * {@link readGrantRequest}, which fetches nothing. A wallet then holds it to its own clock and what it
 * can meet ({@link grantRequestFault}), and only then reads the server's DID document for the
 * signature ({@link verifyGrantRequestSignature}), since a stranger chose that address.
 */

import { describeValue } from '../utils/describe-value.js';
import { isListOf, isName, isWholeFrom } from '../utils/guards.js';
import type { Checked } from '../utils/refusal.js';
import { includesCredentials, urlOf } from '../utils/url.js';
import type { AssertionSignatureOptions } from './assertion-signature.js';
import { areAsked, isDidList, isOnce, isShowingKey, type AttestationAsked, type AttestationCheck, type ShowingKey } from './attestations-asked.js';
import { extractPublicKeyFromDidKey } from './did-key-decoding.js';
import {
  CLOCK_SKEW_SECONDS,
  didHost,
  isJwsId,
  isServerDid,
  newJwsId,
  readGrantJws,
  refusedBy,
  signGrantJws,
  verifyGrantJws,
  type GrantJwsFormat,
  type GrantJwsSigner,
  type PayloadRules,
} from './grant-jws.js';

export { didHost };

/** The type a request's header names. */
export const GRANT_REQUEST_TYPE = 'kya-grant-request+jwt';
/** The type of a request that also asks the person to show a credential. */
export const GRANT_REQUEST_TYPE_2 = 'kya-grant-request-2+jwt';
/** The most characters a request has. */
export const GRANT_REQUEST_MAX_LENGTH = 8_192;
/** The longest a request may be open, in seconds. */
export const GRANT_REQUEST_MAX_SECONDS = 600;
/** How long a request {@link signGrantRequest} signs is open, in seconds: the longest, since a person may make their wallet on the way. */
export const GRANT_REQUEST_SECONDS = GRANT_REQUEST_MAX_SECONDS;
/** The most scopes one request asks. */
export const GRANT_REQUEST_MAX_SCOPES = 16;
/** The most wallets one request names. */
export const GRANT_REQUEST_MAX_WALLETS = 8;
/** The longest grant a request asks for when the server sets none: 30 days, in seconds. */
export const DEFAULT_MAX_GRANT_SECONDS = 2_592_000;
/**
 * The rules a server of this library holds a person's grant to, and states only while its own
 * configuration makes them true: the grant names an audience and an end, and comes with the entry
 * note of a wallet the server lists; every call under it carries the agent's own proof, and an atomic
 * store takes each proof once; and the status list the grant names is read, where a list that cannot
 * be read refuses the call.
 */
export const PERSON_GRANT_RULES = 'kya-person-grant-1';
/** The assurance of a passkey touch for this one approval. */
export const PASSKEY_ASSURANCE = 'passkey:webauthn';

/** How far ahead of a wallet's clock a request's `iat` may be, in seconds. */
export const GRANT_REQUEST_CLOCK_SKEW_SECONDS = CLOCK_SKEW_SECONDS;

/** The payload of a grant request. */
export interface GrantRequest {
  /** The DID of the server that asks, a did:web or a did:webvh. It is the audience the grant names. */
  readonly iss: string;
  /** The wallets whose entry note the server takes, 1 to 8 DIDs, in its order of preference. The agent asks the first. */
  readonly aud: readonly string[];
  /** The agent the grant is for, an Ed25519 did:key. */
  readonly sub: string;
  /** The request's id: 18 random bytes in base64url. A wallet takes each `iss` and `jti` once. */
  readonly jti: string;
  /** When the server signed, in whole seconds since the epoch. */
  readonly iat: number;
  /** When the request ends, at most 600 seconds after `iat`. */
  readonly exp: number;
  /** What the server asks: 1 to 16 scopes ({@link isGrantScope}), in ascending order of their character codes, each once. */
  readonly scopes: readonly string[];
  /** The longest the grant may last, in whole seconds. */
  readonly maxGrantSeconds: number;
  /** What the server requires of the approval, such as {@link PASSKEY_ASSURANCE}; empty for nothing. */
  readonly assurance: readonly string[];
  /** The rules the server holds the grant to, such as {@link PERSON_GRANT_RULES}. */
  readonly rules: string;
  /** Where the wallet sends the person's browser once they answered: an https address on the host `iss` names. */
  readonly returnTo?: string;
  /**
   * What the server asks the person to show beside the grant, 1 to 4 kinds of credential. Version two
   * alone has it, and always. A wallet that cannot show each of them refuses the request, since a grant
   * without them is one the server refuses.
   */
  readonly attestations?: readonly AttestationAsked[];
  /** The key the wallet encrypts what it shows to, which the server made for this request. Version two alone has it, and always. */
  readonly encryptTo?: ShowingKey;
}

/** A request read from its JWS: its payload, and the method of the server's DID its header names. */
export interface ReadGrantRequest extends GrantRequest {
  readonly kid: string;
}

/** What a server asks of the grant and the approval, beside the scopes. */
export interface GrantRequestTerms {
  /** The longest the grant may last, in whole seconds. Default {@link DEFAULT_MAX_GRANT_SECONDS}, 30 days. */
  readonly maxGrantSeconds?: number;
  /** What the approval must meet: `["passkey:webauthn"]` for a passkey touch. Default none. */
  readonly assurance?: readonly string[];
  /** Where the wallet sends the person's browser once they answered: an https address on the host the server's DID names. */
  readonly returnTo?: string;
}

/** What {@link signGrantRequest} signs, and with which key. */
export interface GrantRequestInput extends GrantRequestTerms {
  /** The server's identity: its key is one its DID document lists under `assertionMethod` as `kid`. */
  readonly identity: GrantJwsSigner;
  /** The wallets whose entry note the server takes, 1 to 8 of its `trustedRootWallets`. */
  readonly wallets: readonly string[];
  /** The agent the grant is for. The caller has checked a proof of it, over the call that needs the grant. */
  readonly agentDid: string;
  /** The scopes the call needs, in any order. */
  readonly scopes: readonly string[];
  /** What the person is asked to show, and the key it is encrypted to: `checkedPerson` of `@kya-os/mcp/checked-person`. Default nothing. */
  readonly attestations?: Pick<AttestationCheck, 'asks' | 'keyFor'>;
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/** A scope: a resource and an action, each written as MCP lets a tool's name be. */
const SCOPE = /^[A-Za-z0-9_.-]{1,128}:[A-Za-z0-9_.-]{1,128}$/;
/** A word: a lower-case letter, then letters, digits and inner hyphens, at most 32 characters. */
const WORD = '[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?';
/** What an approval can be asked to meet: two words. */
const ASSURANCE = new RegExp(`^${WORD}:${WORD}$`);
/** The name of a set of rules. */
const RULES_NAME = new RegExp(`^${WORD}$`);

/**
 * Whether `scope` is one a person can be asked for: `resource:action`, where each half is 1 to 128 of
 * `A-Z`, `a-z`, `0-9`, `_`, `.` and `-`, the characters MCP allows in a tool's name. So the scope
 * `<tool name>:execute` is one for every tool named by that rule, and one with a wildcard never is.
 *
 * This is the one definition of it. A gateway, a runtime or a wallet that has to know whether a scope
 * can be asked for calls this, and writes no pattern of its own, which could come to differ.
 */
export function isGrantScope(scope: unknown): scope is string {
  return typeof scope === 'string' && SCOPE.test(scope);
}

/**
 * Whether `value` is a list of 1 to 16 scopes ({@link isGrantScope}), in ascending order of their
 * character codes, each once: the one rule for the scopes of a grant request and of a call record.
 */
export function isGrantScopeList(value: unknown): value is string[] {
  return isListOf(value, isGrantScope) && value.length >= 1 && value.length <= GRANT_REQUEST_MAX_SCOPES && isAscending(value);
}

const isAssurance = (value: unknown): value is string => typeof value === 'string' && ASSURANCE.test(value);
/** Whether each of `words` is more than the one before it, by their UTF-16 code units, as {@link signGrantRequest} sorts them. */
const isAscending = (words: readonly string[]): boolean => words.every((word, index) => index === 0 || words[index - 1]! < word);

/** Whether `value` is an https address on the host `iss` names, in the one spelling a URL has, with no user, password or fragment. */
function isReturnTo(value: unknown, iss: string): boolean {
  const url = isName(value) ? urlOf(value) : undefined;
  return (
    url !== undefined && url.href === value && url.protocol === 'https:' && url.host === didHost(iss) &&
    !includesCredentials(url) && !value.includes('#')
  );
}

/** Rules for each of the members `Member`. */
type Rules<Member extends keyof GrantRequest> = Readonly<Record<Member, PayloadRules[string]>>;

/**
 * What version one holds each member of a payload to, in the order a payload is written and read in:
 * a member's rule is asked only once those before it hold.
 */
const PAYLOAD_RULES = {
  iss: isServerDid,
  aud: (value) => isDidList(value, GRANT_REQUEST_MAX_WALLETS),
  sub: (value) => isName(value) && extractPublicKeyFromDidKey(value) !== null,
  jti: isJwsId,
  iat: (value) => isWholeFrom(0, value),
  exp: (value, { iat }) => isWholeFrom(1, value) && value > (iat as number) && value - (iat as number) <= GRANT_REQUEST_MAX_SECONDS,
  scopes: isGrantScopeList,
  maxGrantSeconds: (value) => isWholeFrom(1, value),
  assurance: (value) => isListOf(value, isAssurance) && isOnce(value),
  rules: (value) => typeof value === 'string' && RULES_NAME.test(value),
  returnTo: (value, { iss }) => value === undefined || isReturnTo(value, iss as string),
} satisfies Rules<Exclude<keyof GrantRequest, 'attestations' | 'encryptTo'>>;

/** What each version, by its `typ`, holds a payload to. */
const VERSIONS = new Map<unknown, PayloadRules>([
  [GRANT_REQUEST_TYPE, PAYLOAD_RULES],
  [GRANT_REQUEST_TYPE_2, { ...PAYLOAD_RULES, attestations: areAsked, encryptTo: isShowingKey } satisfies Rules<keyof GrantRequest>],
]);

/** The format: a payload of either version, and no member that its version does not name. */
const FORMAT: GrantJwsFormat = {
  name: 'request',
  maxLength: GRANT_REQUEST_MAX_LENGTH,
  refused(typ, payload) {
    const rules = VERSIONS.get(typ);
    if (rules === undefined) return 'typ';
    return Object.keys(payload).find((member) => !Object.hasOwn(rules, member)) ?? refusedBy(rules, payload);
  },
};

/** `returnTo` in the one spelling the format takes, so a server may write its address as it likes. */
function spelled(returnTo: string): string {
  return urlOf(returnTo)?.href ?? returnTo;
}

/**
 * Check the terms a server sets, as it starts, for the requests `server`, its DID, will sign.
 *
 * @throws {TypeError} naming the first the format does not take.
 */
export function assertGrantRequestTerms(server: string, terms: GrantRequestTerms): void {
  const returnTo = terms.returnTo === undefined ? undefined : spelled(terms.returnTo);
  for (const [term, value] of Object.entries({ ...terms, returnTo })) {
    if (value !== undefined && !PAYLOAD_RULES[term as keyof GrantRequestTerms](value, { iss: server })) {
      throw new TypeError(`[kya-os] ${term} is ${describeValue(value)}, which a grant request by ${describeValue(server)} does not take`);
    }
  }
}

/**
 * Sign a grant request, a compact JWS, for a call of the agent `agentDid` that needs a grant: of version
 * two where `attestations` asks the person to show something, and otherwise of version one.
 *
 * Sign one only for an agent whose own proof over that call verified, and only while the server holds
 * a person's grant to {@link PERSON_GRANT_RULES}, which the request states.
 *
 * @throws {TypeError} naming the member the format does not take, such as `iss` for a server whose DID
 *   names no host, or `scopes` for a scope a person cannot be asked for ({@link isGrantScope}).
 */
export async function signGrantRequest(input: GrantRequestInput): Promise<string> {
  const { identity, returnTo, attestations } = input;
  const iat = input.now ?? Math.floor(Date.now() / 1000);
  const jti = newJwsId();
  const payload: GrantRequest = {
    iss: identity.did,
    aud: input.wallets,
    sub: input.agentDid,
    jti,
    iat,
    exp: iat + GRANT_REQUEST_SECONDS,
    scopes: [...new Set(input.scopes)].sort(),
    maxGrantSeconds: input.maxGrantSeconds ?? DEFAULT_MAX_GRANT_SECONDS,
    assurance: input.assurance ?? [],
    rules: PERSON_GRANT_RULES,
    ...(returnTo === undefined ? {} : { returnTo: spelled(returnTo) }),
    ...(attestations === undefined ? {} : { attestations: attestations.asks, encryptTo: await attestations.keyFor(identity, jti) }),
  };
  return signGrantJws(FORMAT, identity, attestations === undefined ? GRANT_REQUEST_TYPE : GRANT_REQUEST_TYPE_2, { ...payload });
}

/**
 * `request` read as a grant request, or `undefined` when it is not one in the format. It fetches
 * nothing, reads no clock and checks no signature: {@link grantRequestFault} and
 * {@link verifyGrantRequestSignature} do. Never throws.
 */
export function readGrantRequest(request: unknown): ReadGrantRequest | undefined {
  return readGrantJws(FORMAT, request) as ReadGrantRequest | undefined;
}

/** What a wallet holds a request to before it fetches anything. */
export interface GrantRequestReader {
  /** The wallet's own DID. */
  readonly wallet: string;
  /** The assurance words the wallet can meet, such as {@link PASSKEY_ASSURANCE}. */
  readonly assurance: readonly string[];
  /**
   * The kinds of credential the wallet can show, such as `KYCCredential`: those its DID document names
   * (`readGrantRequestService`). Default none, so a wallet that has not learned to show one refuses a
   * request that asks for it, and never has the person approve one without telling them.
   */
  readonly attestations?: readonly string[];
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/** Why a wallet does not answer a request that is in the format. */
export type GrantRequestFault = 'for another wallet' | 'not yet valid' | 'expired' | 'unknown rules' | 'assurance not met' | 'attestation not shown';

/**
 * Why the wallet `by` does not answer `request`, or `undefined` when it may: the request names the
 * wallet, its time has begun, by a clock at most 30 seconds ahead of the wallet's, and has not ended,
 * its rules are {@link PERSON_GRANT_RULES}, and the wallet can meet each word of its assurance and
 * show each kind of credential it asks for.
 */
export function grantRequestFault(request: GrantRequest, by: GrantRequestReader): GrantRequestFault | undefined {
  const now = by.now ?? Math.floor(Date.now() / 1000);
  if (!request.aud.includes(by.wallet)) return 'for another wallet';
  if (request.iat > now + GRANT_REQUEST_CLOCK_SKEW_SECONDS) return 'not yet valid';
  if (request.exp <= now) return 'expired';
  if (request.rules !== PERSON_GRANT_RULES) return 'unknown rules';
  if (!request.assurance.every((word) => by.assurance.includes(word))) return 'assurance not met';
  return (request.attestations ?? []).every(({ type }) => by.attestations?.includes(type)) ? undefined : 'attestation not shown';
}

/** How {@link verifyGrantRequestSignature} reads the server's DID document. */
export type GrantRequestSignatureOptions = AssertionSignatureOptions;

/**
 * Whether `request`, a grant request as it travels, is signed by the key of the method its `kid` names,
 * which the DID document of its `iss` lists under `assertionMethod`.
 *
 * A refusal has the code of what failed. One that is `transient`, such as `did_unavailable`, says that
 * the document could not be read, and the same request may verify later. A server may have replaced
 * its key while the resolver kept its document, so the signature is checked once more under one read
 * anew, where the resolver has `resolveAnew`; with one that keeps documents and has not, ask once
 * more with the document read anew. Never throws.
 */
export function verifyGrantRequestSignature(request: unknown, options: GrantRequestSignatureOptions): Promise<Checked> {
  return verifyGrantJws(FORMAT, request, options);
}
