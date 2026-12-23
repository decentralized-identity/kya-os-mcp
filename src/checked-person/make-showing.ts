/** What a wallet makes of a person's credentials for a server that asked for them (./showing.ts). */

import { CompactEncrypt, importJWK } from 'jose';
import { SHOWING_MAX_LENGTH } from '../delegation/attestations-asked.js';
import type { GrantRequest } from '../delegation/grant-request.js';
import { ed25519SigningKey } from '../proof/signing-key.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { describeOptionValue, describeValue } from '../utils/describe-value.js';
import { ED25519_SIGNATURE_LENGTH } from '../utils/eddsa-jcs-2022.js';
import { segmentObject } from '../utils/json-segment.js';
import { grantSha256, PRESENTATION_METHOD, PRESENTATION_STEP, PRESENTATION_TYPE, SHOWING_ALGORITHM, SHOWING_CIPHER, type Presentation } from './showing.js';

/**
 * How the key of a person's `#presentation` method signs, in one of two ways: the key itself, as raw
 * bytes in base64 or a `CryptoKey`, or a function that answers the 64 bytes of its Ed25519 signature over
 * `data`. With the function, a wallet hands out no key, and the browser needs no Ed25519 of its own.
 */
export type PresentationKey =
  | { readonly privateKey: string | CryptoKey; readonly sign?: never }
  | { readonly sign: (data: Uint8Array) => Promise<Uint8Array>; readonly privateKey?: never };

/** What {@link makeShowing} shows, to whom, and who signs it. */
export interface ShowingInput {
  /** The request the person approved, as `readGrantRequest` read it: one of version two, which asks for credentials. */
  readonly request: GrantRequest;
  /** The grant given for it: its VC-JWT, exactly as the agent gets it. */
  readonly grant: string;
  /**
   * The person: the issuer of the root of the grant's chain, who may have a device sign the grant itself
   * under a delegation of theirs; and the key of their `#presentation` method, which their DID document
   * lists under `assertionMethod`.
   */
  readonly person: { readonly did: string } & PresentationKey;
  /**
   * The person's credentials by their type, each as its issuer signed it. Only those the request asks for
   * are shown. That one is from an issuer the request names, and of the level it asks, is for the wallet
   * to see before it asks the person.
   */
  readonly credentials: Readonly<Record<string, string | Readonly<Record<string, unknown>>>>;
  /** The time, in whole seconds since the epoch. Default the clock's. */
  readonly now?: number;
}

/**
 * Make the showing that goes with `grant`, for the agent to carry beside it: the wallet returns it to the
 * agent as `showing`, and the agent sends it with each call as `_meta["org.kya-os/showing"]`. It is
 * padded, so that its length does not say which credential is in it.
 *
 * @throws {TypeError} for a request that asks for no credential, a kind the person has none of, a grant
 *   that states no end, a person with both a key and a signer or with neither, a signer that answers no
 *   Ed25519 signature, and a showing longer than a server takes. What the signer throws is passed on.
 */
export async function makeShowing({ request, grant, person, credentials, now }: ShowingInput): Promise<string> {
  const refuse = (what: string): TypeError => new TypeError(`[kya-os] A showing cannot be made: ${what}`);
  const { attestations, encryptTo } = request;
  if (attestations === undefined || encryptTo === undefined) throw refuse('the request asks for no credential');
  if ((person.privateKey === undefined) === (person.sign === undefined)) throw refuse("the person needs one of 'privateKey' and 'sign', and not both");
  const missing = attestations.find(({ type }) => !Object.hasOwn(credentials, type));
  if (missing !== undefined) throw refuse(`the request asks for a ${describeValue(missing.type)}, and the person has none`);
  const exp = segmentObject(grant.split('.')[1] ?? '')?.exp;
  if (!Number.isSafeInteger(exp)) throw refuse("the grant is no VC-JWT that states its end as 'exp'");
  const unpadded: Presentation = {
    iss: person.did,
    aud: request.iss,
    nonce: request.jti,
    grantSha256: await grantSha256(grant),
    iat: now ?? Math.floor(Date.now() / 1000),
    exp: exp as number,
    vp: {
      '@context': ['https://www.w3.org/2018/credentials/v1'],
      type: ['VerifiablePresentation'],
      verifiableCredential: attestations.map(({ type }) => credentials[type]),
    },
    pad: '',
  };
  const encoder = new TextEncoder();
  const json = (value: object): Uint8Array => encoder.encode(JSON.stringify(value));
  const segment = (value: object): string => base64urlEncodeFromBytes(json(value));
  const lacks = PRESENTATION_STEP - (json(unpadded).length % PRESENTATION_STEP);
  const payload: Presentation = { ...unpadded, pad: '0'.repeat(lacks % PRESENTATION_STEP) };
  const signed = `${segment({ alg: 'EdDSA', typ: PRESENTATION_TYPE, kid: `${person.did}${PRESENTATION_METHOD}` })}.${segment(payload)}`;
  const data = encoder.encode(signed);
  const signature = person.sign === undefined
    ? new Uint8Array(await crypto.subtle.sign('Ed25519', await ed25519SigningKey(person.privateKey), data))
    : await person.sign(data);
  if (!(signature instanceof Uint8Array) || signature.length !== ED25519_SIGNATURE_LENGTH) {
    const answered = signature instanceof Uint8Array ? `${signature.length} bytes` : describeOptionValue(signature);
    throw refuse(`'sign' answered ${answered}, and an Ed25519 signature is a Uint8Array of ${ED25519_SIGNATURE_LENGTH}`);
  }
  const jws = `${signed}.${base64urlEncodeFromBytes(signature)}`;
  const showing = await new CompactEncrypt(encoder.encode(jws))
    .setProtectedHeader({ alg: SHOWING_ALGORITHM, enc: SHOWING_CIPHER, kid: request.jti, cty: 'JWT' })
    .encrypt(await importJWK({ ...encryptTo }, SHOWING_ALGORITHM));
  if (showing.length > SHOWING_MAX_LENGTH) throw refuse(`it has ${showing.length} characters, and a server takes ${SHOWING_MAX_LENGTH}`);
  return showing;
}
