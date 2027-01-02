/**
 * The VC-JWT envelope-signature check, with a refusal that cannot be built without its code. The
 * credential verifier reads it through {@link checkVcJwtSignature}, so the code of a refusal is typed
 * as always present; adopters call it as `verifyVcJwtSignature` (./vc-jwt-verify), whose result keeps
 * the shape it had in 1.22.0.
 */

import { compactVerify, importJWK } from "jose";
import type { JWK } from "jose";
import { DID_RESOLUTION_TIMEOUT_MS } from "./did-resource-limits.js";
import { checkUnderDocument } from "./check-under-document.js";
import { unresolvedIssuer } from "./did-resolution-failure.js";
import type { DIDDocument, DIDResolver, VerificationMethod } from "./vc-verifier.types.js";
import type { SignatureCheck } from "./vc-verification-checks.js";
import { verificationMethodJwk } from "./verification-method-key.js";
import { assertionMethodRefusal, selectAssertionMethod } from "./verification-relationship.js";
import { isSmallOrderEd25519CryptoKey } from "../utils/ed25519-public-key.js";
import { describeValue } from "../utils/describe-value.js";
import { sanitizeForMessage } from "../utils/message-text.js";
import { refusal, uncheckedWhere } from "../utils/refusal.js";
import { thrownRefusal } from "../utils/thrown-words.js";
import type { RefusalCode } from "../refusal-codes.js";

/** The text of an error the verifier did not write, as a reason holds it: bounded and well-formed. */
function errMsg(err: unknown): string {
  return sanitizeForMessage(err instanceof Error ? err.message : String(err));
}

/** How {@link checkVcJwtSignature} reads an issuer's key from its DID document. */
export interface IssuerKeyReading {
  /** The key the selected verification method states, as a JWK, or `undefined` for none. */
  methodKey?: (method: VerificationMethod) => { kty: string; crv: string; x: string } | undefined;
  /** Why a resolved document is not one of the issuer `did`, or `undefined` when it is. */
  documentRefusal?: (document: DIDDocument, did: string) => string | undefined;
}

/**
 * Check a VC-JWT's EdDSA envelope signature against the issuer's published key, as
 * `verifyVcJwtSignature` documents, with the refusal's code and whether it is transient typed as
 * always present. `algorithms` are the JWS `alg`s it takes, each an Ed25519 signature: `EdDSA`
 * alone by default, as a delegation is signed. `reading` says how the issuer's key is read: its
 * `methodKey` reads the key the selected verification method states, {@link verificationMethodJwk}
 * by default, as a delegation's is read; its `documentRefusal`, when given, says why a resolved
 * document is not one of the issuer, which is then refused as `did_invalid`.
 */
export async function checkVcJwtSignature(
  jwt: string,
  issuerDid: string,
  kid: string | undefined,
  didResolver: DIDResolver | undefined,
  timeoutMs: number = DID_RESOLUTION_TIMEOUT_MS,
  algorithms: readonly string[] = ["EdDSA"],
  reading: IssuerKeyReading = {},
): Promise<SignatureCheck> {
  const { methodKey = verificationMethodJwk, documentRefusal } = reading;
  const startTime = Date.now();
  const durationMs = (): number => Date.now() - startTime;
  const refused = (code: RefusalCode, reason: string): SignatureCheck => ({
    ...refusal(code, reason),
    durationMs: durationMs(),
  });

  if (!didResolver) {
    return refused("configuration_error", "No DID resolver configured \u2014 signature cannot be verified");
  }

  const issuer = describeValue(issuerDid);
  /** The envelope under the issuer's document `didDoc`. */
  const underDocument = async (didDoc: DIDDocument): Promise<SignatureCheck> => {
    const notOfIssuer = documentRefusal?.(didDoc, issuerDid);
    if (notOfIssuer !== undefined) {
      return refused("did_invalid", `${unresolvedIssuer(issuerDid)}; the document the resolver gave ${notOfIssuer}`);
    }

    // VC-JOSE-COSE §4.1.1 makes `kid` a hint to the key that secured the credential; the relationship
    // is what lets that key issue it (W3C Controlled Identifiers v1.0 §3.3).
    const selection = selectAssertionMethod(didDoc, issuerDid, kid);
    if (!("method" in selection)) {
      return refused("key_not_authorized", assertionMethodRefusal(selection, "JWT kid", kid, issuerDid));
    }
    const publicKeyJwk = methodKey(selection.method);
    if (!publicKeyJwk) {
      return refused(
        "did_invalid",
        "Verification method has no usable public key (publicKeyJwk / publicKeyMultibase / publicKeyBase58)",
      );
    }

    let key: Awaited<ReturnType<typeof importJWK>>;
    try {
      // Imported extractable whatever the JWK's own `ext` member says, so the
      // small-order check below reads the key's bytes.
      key = await importJWK(publicKeyJwk as JWK, "EdDSA", { extractable: true });
    } catch (err) {
      return refused("did_invalid", `JWT envelope signature is not valid: ${errMsg(err)}`);
    }
    try {
      // jose verifies under a small-order key, where one signature fits every payload.
      if (await isSmallOrderEd25519CryptoKey(key)) {
        return refused("did_invalid", "Verification method key is a small-order Ed25519 point");
      }
      await compactVerify(jwt, key, { algorithms: [...algorithms] });
      return { valid: true, durationMs: durationMs() };
    } catch (err) {
      return refused("invalid_proof", `JWT envelope signature is not valid: ${errMsg(err)}`);
    }
  };

  const outcome = await checkUnderDocument(didResolver, issuerDid, kid, timeoutMs, underDocument);
  if ("threw" in outcome) {
    // A resolver the host gave may throw its transport's words, which only the operator's log is told.
    const thrown = thrownRefusal(outcome.threw, "did_unavailable", {
      withheld: unresolvedIssuer(issuerDid),
      shown: (words) => `Could not resolve issuer DID ${issuer}: ${words}`,
      tag: "[kya-os]",
    });
    return { ...thrown, durationMs: durationMs() };
  }
  if ("why" in outcome) {
    return { ...refused(outcome.code, `${unresolvedIssuer(issuerDid)}${outcome.why}`), ...uncheckedWhere(outcome.code, outcome.unchecked) };
  }
  return outcome.checked;
}
