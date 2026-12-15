/**
 * The grant request: what a server asks of a person's wallet for one agent, signed by the server, so
 * that neither the agent nor a page between the two can change what the person is asked. A request is
 * in this format, which REFERENCE-IMPLEMENTATION.md states and no specification requires:
 * - a compact JWS of at most {@link GRANT_REQUEST_MAX_LENGTH} characters, each segment base64url as
 *   RFC 7515 writes it, and a 64-byte signature;
 * - its header exactly `{ alg: "EdDSA", typ: "kya-grant-request+jwt", kid }`, where `kid` is a method
 *   of the server its payload's `iss` names;
 * - its payload exactly the members of {@link GrantRequest}, each named once;
 * - the Ed25519 signature of `header.payload` by the key of `kid`, which the server's DID document
 *   lists under `assertionMethod`.
 * A member the format does not name refuses the request, because a wallet shows the person everything
 * the server signed: a later version that adds one has a `typ` of its own.
 *
 * The server signs with {@link signGrantRequest}. The agent and the wallet read one with
 * {@link readGrantRequest}, which fetches nothing. A wallet then holds it to its own clock and what it
 * can meet ({@link grantRequestFault}), and only then reads the server's DID document for the
 * signature ({@link verifyGrantRequestSignature}), since a stranger chose that address.
 */

import { CompactSign, compactVerify, importJWK, type JWK } from 'jose';
import { ed25519SigningKey } from '../proof/signing-key.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { strictBase64urlBytes, strictBase64urlText } from '../utils/base64-reading.js';
import { describeValue } from '../utils/describe-value.js';
import { isSmallOrderEd25519CryptoKey } from '../utils/ed25519-public-key.js';
import { isListOf, isName, isRecord } from '../utils/guards.js';
import { OUTBOUND_READ_TIMEOUT_MS } from '../utils/outbound-read-limits.js';
import { refusal, refusalCodeOf, type Checked } from '../utils/refusal.js';
import { parseStrictJson } from '../utils/strict-json.js';
import { thrownReason } from '../utils/thrown-words.js';
import { extractPublicKeyFromDidKey } from './did-key-decoding.js';
import { resolveExplained, type ExplainedResolution } from './did-resolution-failure.js';
import { parseDidWeb } from './did-web-url.js';
import { parseDidWebvh } from './did-webvh-url.js';
import type { DIDResolver } from './vc-verifier.types.js';
import { verificationMethodJwk } from './verification-method-key.js';
import { assertionMethodRefusal, selectAssertionMethod } from './verification-relationship.js';

/** The type a request's header names. */
export const GRANT_REQUEST_TYPE = 'kya-grant-request+jwt';
/** The most characters a request has. */
export const GRANT_REQUEST_MAX_LENGTH = 8_192;
/** The longest a request may be open, in seconds. */
export const GRANT_REQUEST_MAX_SECONDS = 600;
/** How long a request {@link signGrantRequest} signs is open, in seconds. */
export const GRANT_REQUEST_SECONDS = 300;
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
const CLOCK_SKEW_SECONDS = 30;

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
  /** Present, and `true`, only where the server sends call records for the grant; absent for none. */
  readonly records?: true;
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
  /** Whether the server sends call records for the grant, which the request then states. Default `false`: it says nothing of them. */
  readonly records?: boolean;
}

/** What {@link signGrantRequest} signs, and with which key. */
export interface GrantRequestInput extends GrantRequestTerms {
  /** The server's identity: its key is one its DID document lists under `assertionMethod` as `kid`. */
  readonly identity: { readonly did: string; readonly kid: string; readonly privateKey: string | CryptoKey };
  /** The wallets whose entry note the server takes, 1 to 8 of its `trustedRootWallets`. */
  readonly wallets: readonly string[];
  /** The agent the grant is for. The caller has checked a proof of it, over the call that needs the grant. */
  readonly agentDid: string;
  /** The scopes the call needs, in any order. */
  readonly scopes: readonly string[];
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
/** 18 bytes in base64url. */
const REQUEST_ID = /^[A-Za-z0-9_-]{24}$/;
/** A DID, with no path, query or fragment. */
const PLAIN_DID = /^did:[a-z0-9]+:[^/?#\s]+$/;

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

/** `text` as a URL, or `undefined` when it is none. */
function urlOf(text: string): URL | undefined {
  try {
    return new URL(text);
  } catch {
    return undefined;
  }
}

/**
 * The host a did:web or a did:webvh names, spelled as the `host` of an https URL is, so with its port
 * where the DID writes one other than 443; `undefined` for any other DID, and for one that names no host.
 */
export function didHost(did: string): string | undefined {
  const domain = (parseDidWeb(did) ?? parseDidWebvh(did))?.domain;
  return domain === undefined ? undefined : urlOf(`https://${domain}`)?.host;
}

/**
 * Whether `value` is a list of 1 to 16 scopes ({@link isGrantScope}), in ascending order of their
 * character codes, each once: the one rule for the scopes of a grant request and of a call record.
 */
export function isGrantScopeList(value: unknown): value is string[] {
  return isListOf(value, isGrantScope) && value.length >= 1 && value.length <= GRANT_REQUEST_MAX_SCOPES && isAscending(value);
}

const isWholeFrom = (least: number, value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= least;
const isWalletDid = (value: unknown): value is string => isName(value) && PLAIN_DID.test(value);
const isAssurance = (value: unknown): value is string => typeof value === 'string' && ASSURANCE.test(value);
const isOnce = (words: readonly string[]): boolean => new Set(words).size === words.length;
/** Whether each of `words` is more than the one before it, by their UTF-16 code units, as {@link signGrantRequest} sorts them. */
const isAscending = (words: readonly string[]): boolean => words.every((word, index) => index === 0 || words[index - 1]! < word);

/** Whether `value` is an https address on the host `iss` names, in the one spelling a URL has, with no user, password or fragment. */
function isReturnTo(value: unknown, iss: string): boolean {
  const url = isName(value) ? urlOf(value) : undefined;
  return (
    url !== undefined && url.href === value && url.protocol === 'https:' && url.host === didHost(iss) &&
    url.username === '' && url.password === '' && !value.includes('#')
  );
}

/**
 * What the format holds each member of a payload to, in the order a payload is written and read in:
 * a member's rule is asked only once those before it hold.
 */
const PAYLOAD_RULES: {
  readonly [Member in keyof Required<GrantRequest>]: (value: unknown, payload: Readonly<Record<string, unknown>>) => boolean;
} = {
  iss: (value) => isName(value) && didHost(value) !== undefined,
  aud: (value) => isListOf(value, isWalletDid) && value.length >= 1 && value.length <= GRANT_REQUEST_MAX_WALLETS && isOnce(value),
  sub: (value) => isName(value) && extractPublicKeyFromDidKey(value) !== null,
  jti: (value) => typeof value === 'string' && REQUEST_ID.test(value),
  iat: (value) => isWholeFrom(0, value),
  exp: (value, { iat }) => isWholeFrom(1, value) && value > (iat as number) && value - (iat as number) <= GRANT_REQUEST_MAX_SECONDS,
  scopes: isGrantScopeList,
  maxGrantSeconds: (value) => isWholeFrom(1, value),
  assurance: (value) => isListOf(value, isAssurance) && isOnce(value),
  rules: (value) => typeof value === 'string' && RULES_NAME.test(value),
  returnTo: (value, { iss }) => value === undefined || isReturnTo(value, iss as string),
  records: (value) => value === undefined || value === true,
};

/** The first member of `payload` the format does not take as it is, or `undefined` when it takes the payload. */
function refusedMember(payload: Readonly<Record<string, unknown>>): string | undefined {
  const unknown = Object.keys(payload).find((member) => !Object.hasOwn(PAYLOAD_RULES, member));
  return unknown ?? Object.entries(PAYLOAD_RULES).find(([member, holds]) => !holds(payload[member], payload))?.[0];
}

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
  if (terms.records !== undefined && typeof terms.records !== 'boolean') {
    throw new TypeError(`[kya-os] records is ${describeValue(terms.records)}, which a grant request by ${describeValue(server)} does not take`);
  }
  for (const [term, value] of Object.entries({ ...terms, returnTo, records: terms.records === true ? true : undefined })) {
    if (value !== undefined && !PAYLOAD_RULES[term as keyof GrantRequestTerms](value, { iss: server })) {
      throw new TypeError(`[kya-os] ${term} is ${describeValue(value)}, which a grant request by ${describeValue(server)} does not take`);
    }
  }
}

/** Whether `kid` names a method of the DID `did` by its absolute name. */
function isMethodOf(did: unknown, kid: unknown): kid is string {
  return typeof did === 'string' && isName(kid) && kid.startsWith(`${did}#`) && kid.length > did.length + 1;
}

/**
 * Sign a grant request, a compact JWS, for a call of the agent `agentDid` that needs a grant.
 *
 * Sign one only for an agent whose own proof over that call verified, and only while the server holds
 * a person's grant to {@link PERSON_GRANT_RULES}, which the request states.
 *
 * @throws {TypeError} naming the member the format does not take, such as `iss` for a server whose DID
 *   names no host, or `scopes` for a scope a person cannot be asked for ({@link isGrantScope}).
 */
export async function signGrantRequest(input: GrantRequestInput): Promise<string> {
  const { identity, returnTo } = input;
  const iat = input.now ?? Math.floor(Date.now() / 1000);
  const payload: GrantRequest = {
    iss: identity.did,
    aud: input.wallets,
    sub: input.agentDid,
    jti: base64urlEncodeFromBytes(globalThis.crypto.getRandomValues(new Uint8Array(18))),
    iat,
    exp: iat + GRANT_REQUEST_SECONDS,
    scopes: [...new Set(input.scopes)].sort(),
    maxGrantSeconds: input.maxGrantSeconds ?? DEFAULT_MAX_GRANT_SECONDS,
    assurance: input.assurance ?? [],
    rules: PERSON_GRANT_RULES,
    ...(returnTo === undefined ? {} : { returnTo: spelled(returnTo) }),
    ...(input.records === true ? { records: true as const } : {}),
  };
  const refuse = (what: string): TypeError => new TypeError(`[kya-os] A grant request cannot be signed: ${what}`);
  if (!isMethodOf(identity.did, identity.kid)) throw refuse(`its kid, ${describeValue(identity.kid)}, is no method of ${describeValue(identity.did)}`);
  const member = refusedMember({ ...payload }) as keyof GrantRequest | undefined;
  if (member !== undefined) throw refuse(`its ${member}, ${describeValue(payload[member])}, is not what its format takes`);
  const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: 'EdDSA', typ: GRANT_REQUEST_TYPE, kid: identity.kid })
    .sign(await ed25519SigningKey(identity.privateKey));
  if (jws.length > GRANT_REQUEST_MAX_LENGTH) throw refuse(`it has ${jws.length} characters, and its format takes ${GRANT_REQUEST_MAX_LENGTH}`);
  return jws;
}

/** The JSON object a segment carries, every member named once, or `undefined` for a segment that is not base64url of the UTF-8 of one. */
function objectOf(segment: string): Record<string, unknown> | undefined {
  const text = strictBase64urlText(segment);
  if (text === undefined) return undefined;
  try {
    const value = parseStrictJson(text);
    return isRecord(value) && !Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/**
 * `request` read as a grant request, or `undefined` when it is not one in the format. It fetches
 * nothing, reads no clock and checks no signature: {@link grantRequestFault} and
 * {@link verifyGrantRequestSignature} do. Never throws.
 */
export function readGrantRequest(request: unknown): ReadGrantRequest | undefined {
  if (typeof request !== 'string' || request.length > GRANT_REQUEST_MAX_LENGTH) return undefined;
  const segments = request.split('.');
  if (segments.length !== 3 || strictBase64urlBytes(segments[2]!)?.length !== 64) return undefined;
  const header = objectOf(segments[0]!);
  const payload = objectOf(segments[1]!);
  if (header === undefined || payload === undefined || refusedMember(payload) !== undefined) return undefined;
  // `alg`, `typ` and `kid`, each read here, and no other.
  if (Object.keys(header).length !== 3 || header.alg !== 'EdDSA' || header.typ !== GRANT_REQUEST_TYPE) return undefined;
  if (!isMethodOf(payload.iss, header.kid)) return undefined;
  return { ...(payload as unknown as GrantRequest), kid: header.kid };
}

/** What a wallet holds a request to before it fetches anything. */
export interface GrantRequestReader {
  /** The wallet's own DID. */
  readonly wallet: string;
  /** The assurance words the wallet can meet, such as {@link PASSKEY_ASSURANCE}. */
  readonly assurance: readonly string[];
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/** Why a wallet does not answer a request that is in the format. */
export type GrantRequestFault = 'for another wallet' | 'not yet valid' | 'expired' | 'unknown rules' | 'assurance not met';

/**
 * Why the wallet `by` does not answer `request`, or `undefined` when it may: the request names the
 * wallet, its time has begun, by a clock at most 30 seconds ahead of the wallet's, and has not ended,
 * its rules are {@link PERSON_GRANT_RULES}, and the wallet can meet each word of its assurance.
 */
export function grantRequestFault(request: GrantRequest, by: GrantRequestReader): GrantRequestFault | undefined {
  const now = by.now ?? Math.floor(Date.now() / 1000);
  if (!request.aud.includes(by.wallet)) return 'for another wallet';
  if (request.iat > now + CLOCK_SKEW_SECONDS) return 'not yet valid';
  if (request.exp <= now) return 'expired';
  if (request.rules !== PERSON_GRANT_RULES) return 'unknown rules';
  return request.assurance.every((word) => by.assurance.includes(word)) ? undefined : 'assurance not met';
}

/** How {@link verifyGrantRequestSignature} reads the server's DID document. */
export interface GrantRequestSignatureOptions {
  /**
   * Resolves the server's DID, which whoever brought the request chose: a resolver that holds each
   * read to the private-network rule, as the library's own do by default.
   */
  readonly didResolver: DIDResolver;
  /** How long the resolution may take, in milliseconds. Default 5,000. */
  readonly timeoutMs?: number;
}

/**
 * Whether `request`, a grant request as it travels, is signed by the key of the method its `kid` names,
 * which the DID document of its `iss` lists under `assertionMethod`.
 *
 * A refusal has the code of what failed. One that is `transient`, such as `did_unavailable`, says that
 * the document could not be read, and the same request may verify later. Where the resolver keeps
 * documents, a refusal that is not may come of a key the server has since replaced, so ask once more
 * with the document read anew. Never throws.
 */
export async function verifyGrantRequestSignature(request: unknown, options: GrantRequestSignatureOptions): Promise<Checked> {
  const read = readGrantRequest(request);
  if (read === undefined) return refusal('invalid_proof', 'It is not a grant request in the format');
  const unread = `The signature of the grant request could not be checked: could not resolve ${describeValue(read.iss)}`;
  let resolved: ExplainedResolution;
  try {
    resolved = await resolveExplained(options.didResolver, read.iss, read.kid, options.timeoutMs ?? OUTBOUND_READ_TIMEOUT_MS);
  } catch (error) {
    // A resolver the host gave may throw its transport's words, which only the operator's log is told.
    const reason = thrownReason(error, { withheld: unread, shown: (words) => `${unread}: ${words}`, tag: '[kya-os]' });
    return refusal(refusalCodeOf(error, 'did_unavailable'), reason);
  }
  if (resolved.document === null) return refusal(resolved.code, `${unread}${resolved.why}`);

  const selection = selectAssertionMethod(resolved.document, read.iss, read.kid);
  if (!('method' in selection)) {
    return refusal('key_not_authorized', assertionMethodRefusal(selection, 'Grant request kid', read.kid, read.iss));
  }
  const key = await publishedKey(verificationMethodJwk(selection.method));
  if (key === undefined) return refusal('did_invalid', `Verification method ${describeValue(read.kid)} publishes no usable Ed25519 key`);
  try {
    await compactVerify(request as string, key, { algorithms: ['EdDSA'] });
    return { valid: true };
  } catch {
    return refusal('invalid_proof', `The grant request is not signed by the key of ${describeValue(read.kid)}`);
  }
}

/** The key `jwk` publishes, or `undefined` for none, for one that does not import, and for one of small order, under which one signature holds for every message. */
async function publishedKey(jwk: ReturnType<typeof verificationMethodJwk>): Promise<Awaited<ReturnType<typeof importJWK>> | undefined> {
  if (jwk === undefined) return undefined;
  try {
    // Imported extractable whatever the JWK's own `ext` member says, so the small-order check reads the key's bytes.
    const key = await importJWK(jwk as JWK, 'EdDSA', { extractable: true });
    return (await isSmallOrderEd25519CryptoKey(key)) ? undefined : key;
  } catch {
    return undefined;
  }
}
