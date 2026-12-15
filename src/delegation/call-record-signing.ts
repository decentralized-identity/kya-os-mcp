/**
 * Signing a call record, and checking the signature of one a wallet received (REFERENCE-IMPLEMENTATION.md,
 * "A call record a server signs"). {@link signCallRecord} writes what {@link readCallRecord} reads; a
 * server signs only for a grant whose signature and audience it verified, and, for a call, only once the
 * agent's proof of that call has verified.
 */

import { CompactSign } from 'jose';
import { ed25519SigningKey } from '../proof/signing-key.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { describeValue } from '../utils/describe-value.js';
import { refusal, type Checked } from '../utils/refusal.js';
import { verifyAssertionSignature, type AssertionSignatureOptions } from './assertion-signature.js';
import {
  CALL_RECORD_MAX_LENGTH,
  CALL_RECORD_TYPE,
  readCallRecord,
  type CallRecordReason,
} from './call-record.js';
import { CALL_RECORD_SECRET_BYTES, callRecordKey, callRecordTag, stoppedRecordId } from './call-record-key.js';

/** Who signs: the identity the grant names as its audience. A gateway passes its own for each call. */
export interface CallRecordSigner {
  readonly did: string;
  /** A method of `did`, which its DID document lists under `assertionMethod`. */
  readonly kid: string;
  readonly privateKey: string | CryptoKey;
}

/** A call the server took, for the record it makes of it. */
export interface CallRecordCall {
  /** The wallet the record is for: the grant's root wallet. */
  readonly wallet: string;
  /** The credential's own id, exactly as it stands. */
  readonly grant: string;
  readonly agent: string;
  /** The scopes the call needed, in any order. */
  readonly scopes: readonly string[];
  readonly outcome: 'allowed' | 'refused';
  /** Only with `refused`. */
  readonly reason?: CallRecordReason;
  /** The canonical bytes of the call's arguments ({@link canonicalArgumentsOf}), taken before the tool ran. */
  readonly arguments: Uint8Array;
  /** When the call was made, in whole seconds since the epoch. */
  readonly at: number;
}

/** The business stopped the agent: the server found that the operator's list denies the grant. */
export interface CallRecordStop {
  readonly wallet: string;
  readonly grant: string;
  readonly agent: string;
  /** When the server learned of it, in whole seconds since the epoch. */
  readonly at: number;
}

/** Whether `what` is a call, and not a stop. */
const isCall = (what: CallRecordCall | CallRecordStop): what is CallRecordCall => 'scopes' in what;

/** `kid` names a method of the DID `did` by its absolute name. */
const isMethodOf = (did: string, kid: string): boolean => kid.startsWith(`${did}#`) && kid.length > did.length + 1;

/**
 * Sign a call record, a compact JWS, for a call or a stop, and read it back as a wallet will.
 *
 * `secret` is the 32 bytes the record's key derives from ({@link callRecordSecretOf}).
 *
 * @throws {TypeError} naming the member the format does not take, such as `scopes` for none, `grant`
 *   for a bare UUID or `reason` for a refusal with none, and for a `kid` that is no method of the DID
 *   or a secret that is not 32 bytes.
 */
export async function signCallRecord(what: CallRecordCall | CallRecordStop, signer: CallRecordSigner, secret: Uint8Array): Promise<string> {
  const refuse = (why: string): TypeError => new TypeError(`[kya-os] A call record cannot be signed: ${why}`);
  if (secret.length !== CALL_RECORD_SECRET_BYTES) throw refuse(`its secret has ${secret.length} bytes, and its format takes ${CALL_RECORD_SECRET_BYTES}`);
  if (!isMethodOf(signer.did, signer.kid)) throw refuse(`its kid, ${describeValue(signer.kid)}, is no method of ${describeValue(signer.did)}`);
  const base = { iss: signer.did, aud: what.wallet, iat: what.at, grant: what.grant, agent: what.agent };
  let payload: Record<string, unknown>;
  if (isCall(what)) {
    const jti = base64urlEncodeFromBytes(globalThis.crypto.getRandomValues(new Uint8Array(18)));
    const args = await callRecordTag(await callRecordKey(secret, { iss: signer.did, grant: what.grant, jti }), what.arguments);
    payload = {
      ...base, jti, event: 'call', scopes: [...new Set(what.scopes)].sort(), outcome: what.outcome,
      ...(what.reason === undefined ? {} : { reason: what.reason }), args,
    };
  } else {
    payload = { ...base, jti: await stoppedRecordId(what.grant), event: 'stopped' };
  }
  const jws = await new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: 'EdDSA', typ: CALL_RECORD_TYPE, kid: signer.kid })
    .sign(await ed25519SigningKey(signer.privateKey));
  const reading = await readCallRecord(jws);
  if (reading.read) return jws;
  if (reading.fault === 'too_long') throw refuse(`it has ${jws.length} characters, and its format takes ${CALL_RECORD_MAX_LENGTH}`);
  const member = reading.member ?? reading.fault;
  throw refuse(`its ${member}, ${describeValue(payload[member])}, is not what its format takes`);
}

/**
 * Whether `record`, as a wallet received it, is signed by the key of the method its `kid` names, which
 * the DID document of its `iss` lists under `assertionMethod`. A refusal has the code of what failed,
 * and `transient` where the document could not be read. A `key_not_authorized` or `invalid_proof` may
 * come of a key the server has since replaced, so look the document up once more where the resolver
 * keeps one. Never throws.
 */
export async function verifyCallRecordSignature(record: unknown, options: AssertionSignatureOptions): Promise<Checked> {
  const reading = await readCallRecord(record);
  if (!reading.read) return refusal('invalid_proof', 'It is not a call record in the format');
  return verifyAssertionSignature(record as string, { iss: reading.record.iss, kid: reading.record.kid, what: 'call record' }, options);
}

