/**
 * A workload's own side of a WIMSE call: the WIT-SVID it was issued, held with the key it
 * confirms, and the workload proof token it signs with that key for each request it sends
 * (draft-ietf-wimse-wpt-02 §2). It is what `createWorkloadIdentityVerifier` verifies on the other
 * side, made as a production workload makes it: the WIT comes from the Workload API, or from
 * SPIRE's own command line tool, and the key never leaves the workload.
 *
 * Nothing here verifies the WIT against its trust domain: the workload's own Workload API handed it
 * over, and the verifier it is sent to checks it. What is checked is what would make every proof
 * refused, so that a workload is told at once and not by each refusal.
 */

import { CompactSign, compactVerify, importJWK, SignJWT, type JWK } from 'jose';
import { base64urlEncodeFromBytes } from '../../utils/base64.js';
import { readCompactToken } from '../../utils/compact-token.js';
import { trimFieldWhitespace } from '../../utils/field-whitespace.js';
import { functionOption } from '../../utils/function-option.js';
import { isRecord, isTextWithin } from '../../utils/guards.js';
import { datingInstant } from '../../utils/instant.js';
import { isJoseType } from '../../utils/media-type.js';
import { parseWorkloadId } from '../../utils/spiffe-id.js';
import { jwkOf, verificationKey } from '../../utils/verification-key.js';
import { tokenHash } from './token-hash.js';
import { confirmedKeyOf, MAX_WIT_LENGTH, type WitAlgorithm } from './wit.js';
import { MAX_OTHER_TOKENS, MAX_PROOF_LIFETIME_SEC } from './wpt.js';

/** A WIT and the key it confirms, as the workload it was issued to holds them. */
export interface HeldWit {
  /** The WIT, compact. */
  readonly token: string;
  /** The algorithm its key signs with: the WIT's `cnf.jwk.alg`. */
  readonly alg: string;
  /** The private key the WIT confirms. */
  readonly privateKey: CryptoKey;
}

/**
 * One WIT-SVID of a Workload API answer, as `WorkloadApiWitSvidResponse` of `@kya-os/mcp/spiffe`
 * holds it, and as `spire-agent api fetch wit -output json` prints it as `spiffe_id`, `wit_svid`
 * and `wit_svid_key`.
 */
export interface IssuedWit {
  /** The SPIFFE ID it was issued for. */
  spiffeId: string;
  /** The WIT-SVID, compact. */
  witSvid: string;
  /** The JWK of the private key the WIT confirms, as JSON text. SPIRE's states no `alg`. */
  witSvidKey: string;
}

/** What a workload's proof binds: the one request it is sent with. */
export interface WorkloadProofInput {
  /** The target URI of the request, e.g. `https://records.lab.example/records/read`: the proof's `aud`, with its query and fragment left out. */
  target: string;
  /** The request's method, stated as `htm`. */
  method: string;
  /** The request's transaction token, bound as `tth`. */
  transactionToken?: string;
  /** Other tokens the request carries, by header field name, each bound as a member of `oth` under its name lowercased. */
  otherTokens?: Readonly<Record<string, string>>;
  /** Lifetime in seconds (default 60). */
  ttlSec?: number;
}

/** A proof's lifetime unless the request sets another: a minute, since it is sent with the request it is made for. */
export const DEFAULT_PROOF_TTL_SEC = 60;
/** The `typ` of a workload proof token. */
const PROOF_TYPE = 'wpt+jwt';
/** An HTTP method, and a header field name: a token (RFC 9110 §5.6.2). */
const TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
/** What `holdWit` signs once, to see that the key it was handed is the one the WIT confirms. */
const PROBE = new TextEncoder().encode('holdWit: is this the key the WIT confirms?');

/**
 * The WIT of `issued`, held with its key, ready to sign proofs with. The algorithm is the WIT's
 * own `cnf.jwk.alg`, since the key SPIRE hands a workload has `kty`, `crv`, `x`, `y` and `d`, and
 * no `alg`. The key is imported once and cannot be exported.
 *
 * Rejects with a `TypeError` when `witSvid` is not a WIT that confirms a key with its `alg`, when
 * `spiffeId` is not the SPIFFE ID it names, when `witSvidKey` is not the JWK of a private key, or
 * when that key is not the key the WIT confirms: a workload that holds another's WIT with a key of
 * its own makes proofs no verifier takes, and is told so here.
 */
export async function holdWit(issued: IssuedWit): Promise<HeldWit> {
  const { spiffeId, witSvid, witSvidKey }: Partial<Record<keyof IssuedWit, unknown>> = isRecord(issued) ? issued : {};
  const confirmed = await confirmationOf(witSvid);
  if (confirmed === undefined) {
    throw new TypeError('holdWit: witSvid is no WIT-SVID, or it does not confirm a key with its alg (cnf.jwk.alg), so no proof can be signed for it');
  }
  if (spiffeId !== confirmed.spiffeId) throw new TypeError('holdWit: spiffeId is not the SPIFFE ID the WIT names (its sub)');
  const jwk = privateJwkOf(witSvidKey);
  if (jwk === undefined) throw new TypeError('holdWit: witSvidKey is not the JWK of a private key, as JSON text');
  const privateKey = await signingKey(jwk, confirmed.alg);
  if (privateKey === undefined || !(await proves(privateKey, confirmed))) {
    throw new TypeError('holdWit: witSvidKey is not the key the WIT confirms, so no proof signed with it would verify');
  }
  return Object.freeze({ token: witSvid as string, alg: confirmed.alg, privateKey });
}

/**
 * The workload proof token the holder of `wit` sends with one request, signed with the key the WIT
 * confirms: `typ` `wpt+jwt`, with `aud` the target, `exp`, a fresh `jti` of 128 random bits, `wth`
 * the hash of the WIT, `htm` the method, and `tth` and `oth` for the tokens it binds, each hash as
 * `tokenHash` makes it.
 *
 * Rejects with a `TypeError` when `target` is not an `https` URI, `method` is not an HTTP method,
 * `otherTokens` names a token by anything but a header field name, names one twice in two cases,
 * or names more than `MAX_OTHER_TOKENS`, or `now` is given and is not a function, and with a
 * `RangeError` when the clock throws or gives no instant, since the proof is dated by it, or when
 * `ttlSec` is not a whole number of seconds from 1 to `MAX_PROOF_LIFETIME_SEC`.
 */
export async function signWorkloadProof(wit: HeldWit, input: WorkloadProofInput, options: { now?: () => number } = {}): Promise<string> {
  functionOption('now', options.now, { optional: true });
  if (!isRecord(wit) || typeof wit.token !== 'string' || typeof wit.alg !== 'string') throw new TypeError('signWorkloadProof signs with a held WIT (holdWit)');
  if (!isRecord(input)) throw new TypeError('signWorkloadProof takes the request a proof is for: { target, method }');
  if (!isHttpsUri(input.target)) throw new TypeError('signWorkloadProof: target must be the https URI of the request, e.g. https://records.lab.example/records/read');
  if (typeof input.method !== 'string' || !TOKEN.test(input.method)) throw new TypeError("signWorkloadProof: method must be the request's HTTP method, e.g. POST");
  if (input.transactionToken !== undefined && typeof input.transactionToken !== 'string') throw new TypeError('signWorkloadProof: transactionToken must be the token itself');
  otherTokensOption(input.otherTokens);
  const ttlSec = input.ttlSec ?? DEFAULT_PROOF_TTL_SEC;
  if (!Number.isSafeInteger(ttlSec) || ttlSec < 1 || ttlSec > MAX_PROOF_LIFETIME_SEC) {
    throw new RangeError(`signWorkloadProof: ttlSec must be a whole number of seconds from 1 to ${MAX_PROOF_LIFETIME_SEC}`);
  }
  const issuedAt = Math.floor(datingInstant(options.now ?? Date.now, 'a WPT') / 1000);
  return signProof(wit, await proofClaims(wit.token, input, issuedAt + ttlSec, randomJti()));
}

/** What a proof binds of its request: `WorkloadProofInput`, with the method left to the caller. */
export interface ProofBinding {
  target: string;
  method?: string;
  transactionToken?: string;
  otherTokens?: Readonly<Record<string, string>>;
}

/**
 * The claims of the proof the holder of the WIT `wit` sends with the request `input` describes,
 * ending at `exp`: the one place a proof's claims are made. Nothing is checked, so the testing
 * signer makes the proofs a workload should not have made over it.
 *
 * @throws {TypeError} when `input.target` is not a URL.
 */
export async function proofClaims(wit: string, input: ProofBinding, exp: number, jti: string): Promise<Record<string, unknown>> {
  const target = new URL(input.target);
  const others = Object.entries(input.otherTokens ?? {});
  const oth = others.length === 0 ? undefined : Object.fromEntries(await Promise.all(others.map(async ([name, value]) => [name.toLowerCase(), await tokenHash(trimFieldWhitespace(value))])));
  return {
    aud: `${target.origin}${target.pathname}`,
    exp,
    jti,
    wth: await tokenHash(wit),
    ...(input.transactionToken !== undefined ? { tth: await tokenHash(input.transactionToken) } : {}),
    ...(oth !== undefined ? { oth } : {}),
    ...(input.method !== undefined ? { htm: input.method } : {}),
  };
}

/** `claims`, signed as a workload proof token with the key `wit` confirms, under `header` set over the proof's own. */
export function signProof(wit: HeldWit, claims: Record<string, unknown>, header: Record<string, unknown> = {}): Promise<string> {
  return new SignJWT(claims).setProtectedHeader({ alg: wit.alg, typ: PROOF_TYPE, ...header }).sign(wit.privateKey);
}

/** 128 random bits, base64url, as the draft has a `jti` made. */
export function randomJti(): string {
  return base64urlEncodeFromBytes(crypto.getRandomValues(new Uint8Array(16)));
}

/** Whether `value` is an `https` URI with no user in it. */
function isHttpsUri(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.username === '' && url.password === '';
  } catch {
    return false;
  }
}

/** Check that `otherTokens`, when given, names each token once, by a header field name, and no more than a verifier reads. */
function otherTokensOption(otherTokens: unknown): void {
  if (otherTokens === undefined) return;
  const refusal = `signWorkloadProof: otherTokens names each other token the request carries by its header field name, once, and at most ${MAX_OTHER_TOKENS}`;
  if (!isRecord(otherTokens)) throw new TypeError(refusal);
  const named = Object.entries(otherTokens);
  if (named.length > MAX_OTHER_TOKENS || new Set(named.map(([name]) => name.toLowerCase())).size !== named.length) throw new TypeError(refusal);
  for (const [name, value] of named) if (!TOKEN.test(name) || typeof value !== 'string') throw new TypeError(refusal);
}

/** What the WIT `token` says its holder signs by: the SPIFFE ID it names, and the key it confirms, imported to verify with. */
async function confirmationOf(token: unknown): Promise<{ spiffeId: string; alg: WitAlgorithm; key: CryptoKey } | undefined> {
  if (!isTextWithin(token, MAX_WIT_LENGTH)) return undefined;
  let header: Record<string, unknown>;
  let claims: Record<string, unknown>;
  try {
    ({ header, claims } = readCompactToken(token));
  } catch {
    return undefined;
  }
  const spiffeId = parseWorkloadId(claims.sub);
  const confirmed = confirmedKeyOf(claims.cnf);
  if (!isJoseType(header.typ, 'wit+jwt') || spiffeId === undefined || confirmed === undefined) return undefined;
  const key = await verificationKey(confirmed, confirmed.alg, 'sig');
  return typeof key === 'string' ? undefined : { spiffeId: spiffeId.id, alg: confirmed.alg, key };
}

/**
 * The private JWK in `text`, read once ({@link jwkOf}), with what it may do left to the WIT: its
 * own `alg`, `use`, `key_ops` and `ext` are not read, since SPIRE's states none.
 */
function privateJwkOf(text: unknown): JWK | undefined {
  if (typeof text !== 'string') return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return undefined;
  }
  const jwk = jwkOf(parsed);
  if (jwk === undefined || typeof jwk.d !== 'string') return undefined;
  const key: JWK = { ...jwk };
  delete key.alg;
  delete key.use;
  delete key.key_ops;
  delete key.ext;
  return key;
}

/** `jwk` imported as a private key that signs with `alg` and cannot be exported, or `undefined` when it is none. */
async function signingKey(jwk: JWK, alg: WitAlgorithm): Promise<CryptoKey | undefined> {
  try {
    const key = await importJWK(jwk, alg, { extractable: false });
    return key instanceof Uint8Array || key.type !== 'private' ? undefined : key;
  } catch {
    return undefined;
  }
}

/** Whether a signature `privateKey` makes verifies under the key the WIT confirms: whether it is that key's private half. */
async function proves(privateKey: CryptoKey, confirmed: { alg: WitAlgorithm; key: CryptoKey }): Promise<boolean> {
  try {
    const signed = await new CompactSign(PROBE).setProtectedHeader({ alg: confirmed.alg }).sign(privateKey);
    await compactVerify(signed, confirmed.key, { algorithms: [confirmed.alg] });
    return true;
  } catch {
    return false;
  }
}
