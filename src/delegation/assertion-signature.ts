/**
 * Whether a compact JWS is signed by the key of a method that a server's DID document lists under
 * `assertionMethod`: what a grant request and a call record, each signed by a server, are checked by.
 * It reads the document of `iss`, which whoever brought the JWS chose, so the caller has read the JWS
 * and held it to whatever it can before it asks.
 */

import { compactVerify, importJWK, type JWK } from 'jose';
import { describeValue } from '../utils/describe-value.js';
import { isSmallOrderEd25519CryptoKey } from '../utils/ed25519-public-key.js';
import { OUTBOUND_READ_TIMEOUT_MS } from '../utils/outbound-read-limits.js';
import { refusal, refusalCodeOf, type Checked } from '../utils/refusal.js';
import { thrownReason } from '../utils/thrown-words.js';
import { resolveExplained, type ExplainedResolution } from './did-resolution-failure.js';
import type { DIDResolver } from './vc-verifier.types.js';
import { verificationMethodJwk } from './verification-method-key.js';
import { assertionMethodRefusal, selectAssertionMethod } from './verification-relationship.js';

/** How the server's DID document is read. */
export interface AssertionSignatureOptions {
  /**
   * Resolves the server's DID, which whoever brought the JWS chose: a resolver that holds each read to
   * the private-network rule, as the library's own do by default.
   */
  readonly didResolver: DIDResolver;
  /** How long the resolution may take, in milliseconds. Default 5,000. */
  readonly timeoutMs?: number;
}

/** What is checked: the signed JWS, the DID and the method its header names, and what to call it in a reason. */
export interface AssertionSigned {
  readonly iss: string;
  readonly kid: string;
  /** What the JWS is, as a reason names it: `grant request`, `call record`. */
  readonly what: string;
}

/**
 * Whether `jws` is signed by the key of the method `signed.kid` names, which the DID document of
 * `signed.iss` lists under `assertionMethod`. A refusal has the code of what failed, and one that is
 * `transient` says that the document could not be read. Never throws.
 */
export async function verifyAssertionSignature(jws: string, signed: AssertionSigned, options: AssertionSignatureOptions): Promise<Checked> {
  const { iss, kid, what } = signed;
  const unread = `The signature of the ${what} could not be checked: could not resolve ${describeValue(iss)}`;
  let resolved: ExplainedResolution;
  try {
    resolved = await resolveExplained(options.didResolver, iss, kid, options.timeoutMs ?? OUTBOUND_READ_TIMEOUT_MS);
  } catch (error) {
    // A resolver the host gave may throw its transport's words, which only the operator's log is told.
    const reason = thrownReason(error, { withheld: unread, shown: (words) => `${unread}: ${words}`, tag: '[kya-os]' });
    return refusal(refusalCodeOf(error, 'did_unavailable'), reason);
  }
  if (resolved.document === null) return refusal(resolved.code, `${unread}${resolved.why}`);

  const selection = selectAssertionMethod(resolved.document, iss, kid);
  if (!('method' in selection)) {
    return refusal('key_not_authorized', assertionMethodRefusal(selection, `${what[0]!.toUpperCase()}${what.slice(1)} kid`, kid, iss));
  }
  const key = await publishedKey(verificationMethodJwk(selection.method));
  if (key === undefined) return refusal('did_invalid', `Verification method ${describeValue(kid)} publishes no usable Ed25519 key`);
  try {
    await compactVerify(jws, key, { algorithms: ['EdDSA'] });
    return { valid: true };
  } catch {
    return refusal('invalid_proof', `The ${what} is not signed by the key of ${describeValue(kid)}`);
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
