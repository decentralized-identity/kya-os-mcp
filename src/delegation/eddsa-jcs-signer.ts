/**
 * Opt-in `eddsa-jcs-2022` `VCSigningFunction` for `DelegationCredentialIssuer` and `StatusList2021Manager`.
 */

import type { CryptoProvider } from '../providers/base.js';
import type { Proof } from '../types/protocol.js';
import {
  buildEddsaJcs2022ProofConfig,
  concatEddsaJcs2022Hashes,
  encodeEddsaJcs2022Signature,
  isValidXsdDateTimeStamp,
  jcsSha256,
  namesIssuerKey,
  sha256BytesFromProvider,
} from '../utils/eddsa-jcs-2022.js';
import { isRecord } from '../utils/guards.js';
import { DATE_TIME_FORM, parseDateTime } from '../utils/rfc3339.js';
import type { VCSigningFunction } from './vc-issuer.js';
import { ASSERTION_METHOD } from './verification-relationship.js';

const encoder = new TextEncoder();

export type EddsaJcs2022SignerInput =
  | {
      readonly crypto: Pick<CryptoProvider, 'sign'> & Partial<Pick<CryptoProvider, 'hash'>>;
      readonly privateKey: string;
    }
  | {
      readonly signRaw: (data: Uint8Array) => Promise<Uint8Array>;
      readonly hash?: (data: Uint8Array) => Promise<string>;
    };

export interface EddsaJcs2022SigningFunctionOptions {
  readonly proofPurpose?: string;
  readonly created?: string;
  readonly expires?: string;
}

export function createEddsaJcs2022SigningFunction(
  signer: EddsaJcs2022SignerInput,
  options: EddsaJcs2022SigningFunctionOptions = {},
): VCSigningFunction {
  if (options.created !== undefined && !isValidXsdDateTimeStamp(options.created)) {
    throw new TypeError(`eddsa-jcs-2022 created must be ${DATE_TIME_FORM} with upper-case T and Z`);
  }
  if (options.expires !== undefined && parseDateTime(options.expires) === undefined) {
    throw new TypeError(`eddsa-jcs-2022 expires must be ${DATE_TIME_FORM}`);
  }

  const proofPurpose = options.proofPurpose ?? ASSERTION_METHOD;
  const sha256 = sha256BytesFromProvider('crypto' in signer ? signer.crypto : { hash: signer.hash });
  const signBytes = (data: Uint8Array): Promise<Uint8Array> =>
    'crypto' in signer ? signer.crypto.sign(data, signer.privateKey) : signer.signRaw(data);

  return async (canonicalVC: string, issuerDid: string, kid: string): Promise<Proof> => {
    if (typeof kid !== 'string' || !namesIssuerKey(kid, issuerDid, true)) {
      throw new Error(`signer key ${String(kid)} is not a verification method of issuer ${String(issuerDid)}`);
    }

    const parsed: unknown = JSON.parse(canonicalVC);
    const proofConfig = buildEddsaJcs2022ProofConfig({
      verificationMethod: kid,
      proofPurpose,
      created: options.created,
      expires: options.expires,
      context: isRecord(parsed) ? parsed['@context'] : undefined,
    });

    const [configurationHash, documentHash] = await Promise.all([
      jcsSha256(proofConfig, sha256),
      sha256(encoder.encode(canonicalVC)),
    ]);
    const signature = await signBytes(concatEddsaJcs2022Hashes(configurationHash, documentHash));

    return { ...proofConfig, proofValue: encodeEddsaJcs2022Signature(signature) } as Proof;
  };
}
