/**
 * What a server signs about a person's grant, as a compact JWS in a format of this library: the request
 * for one (./grant-request.ts) and the report of one (./grant-report.ts). This is the one place such a
 * JWS is signed, taken apart and checked; what its payload may say is each format's own. In both:
 * - each segment is base64url as RFC 7515 writes it, and the signature has 64 bytes;
 * - the header is exactly `{ alg: "EdDSA", typ, kid }`, where `kid` is a method of the server its
 *   payload's `iss` names;
 * - the Ed25519 signature of `header.payload` is by the key of `kid`, which the server's DID document
 *   lists under `assertionMethod`.
 */

import { CompactSign, compactVerify, importJWK, type JWK } from 'jose';
import { ed25519SigningKey } from '../proof/signing-key.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { strictBase64urlBytes } from '../utils/base64-reading.js';
import { describeValue } from '../utils/describe-value.js';
import { isSmallOrderEd25519CryptoKey } from '../utils/ed25519-public-key.js';
import { isName } from '../utils/guards.js';
import { segmentObject } from '../utils/json-segment.js';
import { OUTBOUND_READ_TIMEOUT_MS } from '../utils/outbound-read-limits.js';
import { refusal, refusalCodeOf, type Checked } from '../utils/refusal.js';
import { thrownReason } from '../utils/thrown-words.js';
import { urlOf } from '../utils/url.js';
import { checkUnderDocument } from './check-under-document.js';
import { parseDidWeb } from './did-web-url.js';
import { parseDidWebvh } from './did-webvh-url.js';
import type { DIDResolver } from './vc-verifier.types.js';
import { verificationMethodJwk } from './verification-method-key.js';
import { assertionMethodRefusal, selectAssertionMethod } from './verification-relationship.js';

type Payload = Readonly<Record<string, unknown>>;

/** What a format holds each member of a payload to, in the order they are asked: a rule may rely on those before it. */
export type PayloadRules = Readonly<Record<string, (value: unknown, payload: Payload) => boolean>>;

/** A format of what a server signs about a grant. */
export interface GrantJwsFormat {
  readonly name: 'request' | 'report';
  /** The most characters one has. */
  readonly maxLength: number;
  /** The first member of `payload` the format does not take as it is under the type `typ`, or `undefined` when it takes the payload. */
  readonly refused: (typ: unknown, payload: Payload) => string | undefined;
}

/** The identity a server signs with: its key is one its DID document lists under `assertionMethod` as `kid`. */
export interface GrantJwsSigner {
  readonly did: string;
  readonly kid: string;
  readonly privateKey: string | CryptoKey;
}

/** How a signature is checked: how the server's DID document is read. */
export interface GrantJwsSignatureOptions {
  /**
   * Resolves the server's DID, which whoever brought the JWS chose: a resolver that holds each read to
   * the private-network rule, as the library's own do by default.
   */
  readonly didResolver: DIDResolver;
  /** How long the resolution may take, in milliseconds. Default 5,000. */
  readonly timeoutMs?: number;
}

/** How far ahead of a wallet's clock the `iat` of what a server signed may be, in seconds. */
export const CLOCK_SKEW_SECONDS = 30;

/** 18 bytes in base64url. */
const JWS_ID = /^[A-Za-z0-9_-]{24}$/;

/**
 * The host a did:web or a did:webvh names, spelled as the `host` of an https URL is, so with its port
 * where the DID writes one other than 443; `undefined` for any other DID, and for one that names no host.
 */
export function didHost(did: string): string | undefined {
  const domain = (parseDidWeb(did) ?? parseDidWebvh(did))?.domain;
  return domain === undefined ? undefined : urlOf(`https://${domain}`)?.host;
}

/** Whether `value` is the DID of a server that signs: a did:web or a did:webvh that names a host. */
export const isServerDid = (value: unknown): value is string => isName(value) && didHost(value) !== undefined;
/** Whether `value` is an id as {@link newJwsId} makes one. */
export const isJwsId = (value: unknown): value is string => typeof value === 'string' && JWS_ID.test(value);
/** An id for what a server signs: 18 random bytes in base64url. */
export const newJwsId = (): string => base64urlEncodeFromBytes(globalThis.crypto.getRandomValues(new Uint8Array(18)));

/** The first member of `payload` that `rules` does not take as it is, or `undefined` when it takes each it names. */
export function refusedBy(rules: PayloadRules, payload: Payload): string | undefined {
  return Object.entries(rules).find(([member, holds]) => !holds(payload[member], payload))?.[0];
}

/** Whether `kid` names a method of the DID `did` by its absolute name. */
function isMethodOf(did: string, kid: unknown): kid is string {
  return isName(kid) && kid.startsWith(`${did}#`) && kid !== `${did}#`;
}

/**
 * Sign `payload` under `signer`, as a JWS of the type `typ` in `format`.
 *
 * @throws {TypeError} for a key that is no method of the server's DID, for a payload the format does
 *   not take, naming the first member it refuses, and for a JWS longer than one may be.
 */
export async function signGrantJws(format: GrantJwsFormat, signer: GrantJwsSigner, typ: string, payload: Payload): Promise<string> {
  const { did, kid, privateKey } = signer;
  const refuse = (what: string): TypeError => new TypeError(`[kya-os] A grant ${format.name} cannot be signed: ${what}`);
  if (!isMethodOf(did, kid)) throw refuse(`its kid, ${describeValue(kid)}, is no method of ${describeValue(did)}`);
  const member = format.refused(typ, payload);
  if (member !== undefined) throw refuse(`its ${member}, ${describeValue(payload[member])}, is not what its format takes`);
  const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: 'EdDSA', typ, kid })
    .sign(await ed25519SigningKey(privateKey));
  if (jws.length > format.maxLength) throw refuse(`it has ${jws.length} characters, and its format takes ${format.maxLength}`);
  return jws;
}

/**
 * The payload of `text`, with the method its header names as `kid`, or `undefined` when it is no JWS in
 * `format`. It fetches nothing and checks no signature. Never throws.
 */
export function readGrantJws(format: GrantJwsFormat, text: unknown): (Payload & { readonly iss: string; readonly kid: string }) | undefined {
  if (typeof text !== 'string' || text.length > format.maxLength) return undefined;
  const segments = text.split('.');
  if (segments.length !== 3 || strictBase64urlBytes(segments[2]!)?.length !== 64) return undefined;
  const header = segmentObject(segments[0]!);
  const payload = segmentObject(segments[1]!);
  // `alg`, `typ` and `kid`, each read here, and no other.
  if (header === undefined || Object.keys(header).length !== 3 || header.alg !== 'EdDSA') return undefined;
  if (payload === undefined || format.refused(header.typ, payload) !== undefined || !isMethodOf(payload.iss as string, header.kid)) return undefined;
  return { ...payload, kid: header.kid } as Payload & { readonly iss: string; readonly kid: string };
}

/**
 * Whether `text`, a JWS in `format`, is signed by the key of the method its `kid` names, which the DID
 * document of its `iss` lists under `assertionMethod`. A text that is none is refused with no document read.
 *
 * A refusal has the code of what failed. One that is `transient`, such as `did_unavailable`, says that
 * the document could not be read, and the same text may verify later. A server may have replaced its
 * key while the resolver kept its document, so the signature is checked once more under one read
 * anew, where the resolver has `resolveAnew`. Never throws.
 */
export async function verifyGrantJws(format: GrantJwsFormat, text: unknown, options: GrantJwsSignatureOptions): Promise<Checked> {
  const { name } = format;
  const read = readGrantJws(format, text);
  if (read === undefined) return refusal('invalid_proof', `It is not a grant ${name} in the format`);
  const { iss, kid } = read;
  const unread = `The signature of the grant ${name} could not be checked: could not resolve ${describeValue(iss)}`;
  const outcome = await checkUnderDocument(options.didResolver, iss, kid, options.timeoutMs ?? OUTBOUND_READ_TIMEOUT_MS, async (document): Promise<Checked> => {
    const selection = selectAssertionMethod(document, iss, kid);
    if (!('method' in selection)) return refusal('key_not_authorized', assertionMethodRefusal(selection, `Grant ${name} kid`, kid, iss));
    const key = await publishedKey(verificationMethodJwk(selection.method));
    if (key === undefined) return refusal('did_invalid', `Verification method ${describeValue(kid)} publishes no usable Ed25519 key`);
    try {
      await compactVerify(text as string, key, { algorithms: ['EdDSA'] });
      return { valid: true };
    } catch {
      return refusal('invalid_proof', `The grant ${name} is not signed by the key of ${describeValue(kid)}`);
    }
  });
  if ('threw' in outcome) {
    // A resolver the host gave may throw its transport's words, which only the operator's log is told.
    const reason = thrownReason(outcome.threw, { withheld: unread, shown: (words) => `${unread}: ${words}`, tag: '[kya-os]' });
    return refusal(refusalCodeOf(outcome.threw, 'did_unavailable'), reason);
  }
  return 'why' in outcome ? refusal(outcome.code, `${unread}${outcome.why}`) : outcome.checked;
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
