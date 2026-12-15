/**
 * High-level VC-JWT verification tests (real EdDSA crypto).
 *
 * `vc-jwt.test.ts` covers the create/parse PRIMITIVES in `utils.ts`. This file
 * covers `DelegationCredentialVerifier.verifyDelegationJwt` — the DID-resolving
 * verify of the JWT serialization (the compact JWS a browser wallet mints,
 * where the envelope signature IS the proof, with no embedded `proof` block).
 * It proves the verifier accepts that wire format and rejects the failure modes
 * that matter — most importantly the DID-doc-key-vs-signing-key mismatch that
 * surfaced against the Hobbsidian wallet.
 */

import { describe, it, expect, beforeAll, afterEach, vi } from "vitest";
import { generateKeyPair, exportJWK, SignJWT, type JWK } from "jose";
import {
  DelegationCredentialVerifier,
  type DIDResolver,
  type DIDDocument,
} from "../vc-verifier.js";
import { credentialIssuerDid, JWT_NBF_LEEWAY_SECONDS } from "../vc-jwt-verify.js";
import type { DelegationCredential } from "../../types/protocol.js";
import { issuerDidDocument, methodOf } from "../../__tests__/utils/did-documents.js";
import { keyOf, signedJwt } from "../../__tests__/utils/delegation-credentials.js";
import { WITHHELD_SUFFIX } from "../../utils/thrown-words.js";

const ISSUER_DID = "did:web:example.com:u:alice";
const KID = `${ISSUER_DID}#0`;

function delegationVcClaim(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    "@context": ["https://www.w3.org/2018/credentials/v1"],
    id: "urn:uuid:test-credential-1",
    type: ["VerifiableCredential", "DelegationCredential"],
    issuer: ISSUER_DID,
    issuanceDate: "2026-01-01T00:00:00.000Z",
    expirationDate: "2099-01-01T00:00:00.000Z",
    credentialSubject: {
      id: ISSUER_DID,
      delegation: {
        id: "del_test_1",
        issuerDid: ISSUER_DID,
        subjectDid: ISSUER_DID,
        signature: "",
        status: "active",
        constraints: { scopes: ["vault:read"] },
      },
    },
    ...overrides,
  };
}

describe("verifyDelegationJwt (VC-JWT / compact JWS wire format)", () => {
  let privateKey: CryptoKey;
  let publicJwk: JWK;
  let verifier: DelegationCredentialVerifier;

  const resolverFor = (jwk: JWK): DIDResolver => ({
    async resolve(did: string): Promise<DIDDocument | null> {
      if (did !== ISSUER_DID) return null;
      return issuerDidDocument(methodOf({ did: ISSUER_DID, kid: KID, publicKey: Buffer.from(jwk.x!, "base64url").toString("base64") }));
    },
  });

  async function mintVcJwt(
    signer: CryptoKey,
    vcClaim: Record<string, unknown> = delegationVcClaim(),
    timeClaims: Record<string, unknown> = {},
  ): Promise<string> {
    return new SignJWT({ vc: vcClaim, ...timeClaims })
      .setProtectedHeader({ alg: "EdDSA", typ: "JWT", kid: KID })
      .setIssuer(ISSUER_DID)
      .setSubject(ISSUER_DID)
      .setIssuedAt()
      .sign(signer);
  }

  beforeAll(async () => {
    const pair = await generateKeyPair("EdDSA", { extractable: true });
    privateKey = pair.privateKey;
    publicJwk = await exportJWK(pair.publicKey);
    verifier = new DelegationCredentialVerifier({
      didResolver: resolverFor(publicJwk),
    });
  });

  afterEach(() => vi.useRealTimers());

  it.each([
    ["exp", -1, false], ["exp", 0, false], ["exp", 0.5, true],
    ["nbf", -0.5, true], ["nbf", 0, true], ["nbf", 1, true],
    ["nbf", JWT_NBF_LEEWAY_SECONDS, true], ["nbf", JWT_NBF_LEEWAY_SECONDS + 1, false],
  ] as const)("checks envelope %s at offset %s independently of the inner VC", async (claim, offset, valid) => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-09-22T12:00:00.000Z"));
    const jwt = await mintVcJwt(privateKey, delegationVcClaim(), { [claim]: Date.now() / 1000 + offset });
    const result = await verifier.verifyDelegationJwt(jwt);
    expect(result.valid).toBe(valid);
    if (!valid) {
      expect(result.stage).toBe("basic");
      expect(result.reason).toContain(claim);
    }
  });

  it.each(["exp", "nbf"] as const)("rejects malformed %s values rather than treating them as omitted", async (claim) => {
    for (const value of [null, "1800000000", true, [], {}]) {
      const jwt = await mintVcJwt(privateKey, delegationVcClaim(), { [claim]: value });
      const result = await verifier.verifyDelegationJwt(jwt);
      expect(result).toMatchObject({ valid: false, stage: "basic" });
      expect(result.reason).toContain(`JWT ${claim} must be a finite NumericDate`);
    }
  });

  it("checks envelope expiration on a warm signature cache", async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-09-22T12:00:00.000Z"));
    const isolated = new DelegationCredentialVerifier({ didResolver: resolverFor(publicJwk) });
    const jwt = await mintVcJwt(privateKey, delegationVcClaim(), { exp: Date.now() / 1000 + 5 });
    expect((await isolated.verifyDelegationJwt(jwt)).valid).toBe(true);
    expect((await isolated.verifyDelegationJwt(jwt)).cached).toBe(true);
    vi.advanceTimersByTime(5000);
    expect(await isolated.verifyDelegationJwt(jwt)).toMatchObject({ valid: false, stage: "basic", reason: "JWT expired (exp)" });
  });

  it("accepts a valid VC-JWT that carries NO embedded proof", async () => {
    const jwt = await mintVcJwt(privateKey);
    const result = await verifier.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(true);
    expect(result.stage).toBe("complete");
    expect(result.checks?.signatureValid).toBe(true);
  });

  it("rejects a token signed by a key that is NOT the one published in the DID Document", async () => {
    // The exact failure Hobbsidian hit: resolved DID-doc key != signing key.
    const attacker = await generateKeyPair("EdDSA", { extractable: true });
    const jwt = await mintVcJwt(attacker.privateKey);
    const result = await verifier.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(false);
    expect(result.checks?.signatureValid).toBe(false);
    expect(result.reason).toMatch(/signature is not valid/i);
  });

  it("refuses a delegation signed under the alg Ed25519, which a Card credential's JWT may use but a delegation's may not", async () => {
    const jwt = await new SignJWT({ vc: delegationVcClaim() })
      .setProtectedHeader({ alg: "Ed25519", typ: "JWT", kid: KID })
      .setIssuer(ISSUER_DID)
      .setSubject(ISSUER_DID)
      .setIssuedAt()
      .sign(privateKey);
    const result = await verifier.verifyDelegationJwt(jwt);
    expect(result).toMatchObject({ valid: false, code: "invalid_proof" });
  });

  it("rejects a tampered payload (signature no longer covers the claims)", async () => {
    const jwt = await mintVcJwt(privateKey);
    const [header, , signature] = jwt.split(".");
    const forgedPayload = Buffer.from(
      JSON.stringify({
        iss: ISSUER_DID,
        vc: delegationVcClaim({ id: "urn:uuid:forged" }),
      }),
    ).toString("base64url");
    const tampered = `${header}.${forgedPayload}.${signature}`;
    const result = await verifier.verifyDelegationJwt(tampered, {
      skipCache: true,
    });
    expect(result.valid).toBe(false);
    expect(result.checks?.signatureValid).toBe(false);
  });

  it("rejects a token whose credential `issuer` differs from the signed `iss`", async () => {
    const other = "did:web:evil.example:u:mallory";
    const claim = delegationVcClaim({ issuer: other }) as unknown as DelegationCredential;
    claim.credentialSubject.delegation.issuerDid = other;
    const jwt = await mintVcJwt(privateKey, claim as unknown as Record<string, unknown>);
    const result = await verifier.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(false);
    expect(result.stage).toBe("basic");
    expect(result.reason).toMatch(/does not match the JWT `iss`/i);
  });

  it("denies when the issuer DID cannot be resolved", async () => {
    const isolated = new DelegationCredentialVerifier({
      didResolver: {
        async resolve(): Promise<DIDDocument | null> {
          return null;
        },
      },
    });
    const jwt = await mintVcJwt(privateKey);
    const result = await isolated.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/could not resolve issuer DID/i);
  });

  it("denies when no DID resolver is configured", async () => {
    const noResolver = new DelegationCredentialVerifier({});
    const jwt = await mintVcJwt(privateKey);
    const result = await noResolver.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/no DID resolver/i);
  });

  it("denies, without throwing, when the DID resolver throws", async () => {
    const isolated = new DelegationCredentialVerifier({
      didResolver: {
        async resolve(): Promise<DIDDocument | null> {
          throw new Error("resolver down");
        },
      },
    });
    const jwt = await mintVcJwt(privateKey);
    const result = await isolated.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result).toMatchObject({ valid: false, stage: "signature", code: "did_unavailable" });
    // The resolver's words go to the operator's log, never to whoever presented the credential.
    expect(result.reason).toBe(`Could not resolve issuer DID: "${ISSUER_DID}"${WITHHELD_SUFFIX}`);
  });

  it("refuses an issuer DID over the length limit without asking its resolver", async () => {
    const long = `${ISSUER_DID}:${"a".repeat(2_049 - ISSUER_DID.length - 1)}`;
    const asked: string[] = [];
    const isolated = new DelegationCredentialVerifier({
      didResolver: {
        async resolve(did: string): Promise<DIDDocument | null> {
          asked.push(did);
          throw new Error("resolver down");
        },
      },
    });
    const mint = async (issuer: string) => signedJwt(await keyOf(issuer, "0"), { kid: `${issuer}#0` });
    const refused = await isolated.verifyDelegationJwt(await mint(long), { skipCache: true });
    expect(refused).toMatchObject({ reason: `Could not resolve issuer DID: "${long.slice(0, 64)}"...`, code: "did_invalid" });
    expect(asked).toEqual([]);
    // One code unit shorter, the DID is at the limit, and the resolver is asked.
    const atLimit = long.slice(0, -1);
    const resolved = await isolated.verifyDelegationJwt(await mint(atLimit), { skipCache: true });
    expect(resolved).toMatchObject({ reason: `Could not resolve issuer DID: "${atLimit.slice(0, 64)}"...${WITHHELD_SUFFIX}`, code: "did_unavailable" });
    expect(asked).toEqual([atLimit]);
  });

  it("rejects, without throwing, a JOSE header that is not a JSON object", async () => {
    const [, payload, signature] = (await mintVcJwt(privateKey)).split(".");
    const headers = ["null", "[]", '"EdDSA"', "42", '{"alg":"EdDSA","kid":42}'];
    for (const header of headers) {
      const jwt = `${Buffer.from(header).toString("base64url")}.${payload}.${signature}`;
      const result = await verifier.verifyDelegationJwt(jwt, { skipCache: true });
      expect(result, header).toMatchObject({ valid: false, stage: "basic", reason: "Not a valid VC-JWT (parse failed)" });
    }
  });

  it("fast-rejects a non-JWT string at the basic stage", async () => {
    const result = await verifier.verifyDelegationJwt("not-a-jwt", {
      skipCache: true,
    });
    expect(result.valid).toBe(false);
    expect(result.stage).toBe("basic");
  });

  it("reads the declared issuer from a string or object `issuer`", () => {
    expect(credentialIssuerDid({ issuer: ISSUER_DID } as DelegationCredential)).toBe(
      ISSUER_DID,
    );
    expect(
      credentialIssuerDid({ issuer: { id: ISSUER_DID } } as DelegationCredential),
    ).toBe(ISSUER_DID);
    expect(
      credentialIssuerDid({} as DelegationCredential),
    ).toBeUndefined();
  });

  it("caches a valid result and serves it on the next call", async () => {
    const isolated = new DelegationCredentialVerifier({
      didResolver: resolverFor(publicJwk),
    });
    const jwt = await mintVcJwt(
      privateKey,
      delegationVcClaim({ id: "urn:uuid:cache-test" }),
    );

    const first = await isolated.verifyDelegationJwt(jwt);
    expect(first.valid).toBe(true);
    expect(first.cached).toBeUndefined();

    const second = await isolated.verifyDelegationJwt(jwt);
    expect(second.valid).toBe(true);
    expect(second.cached).toBe(true);
  });

  it("denies the very next call after a mid-session revocation — warm cache, no clears", async () => {
    let revoked = false;
    const gated = new DelegationCredentialVerifier({
      didResolver: resolverFor(publicJwk),
      statusListResolver: { checkStatus: async () => revoked },
    });
    const jwt = await mintVcJwt(
      privateKey,
      delegationVcClaim({
        id: "urn:uuid:revocation-freshness-jwt",
        credentialStatus: {
          id: "https://status.example/1#7",
          type: "StatusList2021Entry",
          statusPurpose: "revocation",
          statusListIndex: "7",
          statusListCredential: "https://status.example/1",
        },
      }),
    );

    const before = await gated.verifyDelegationJwt(jwt);
    expect(before.valid).toBe(true);

    revoked = true;

    const after = await gated.verifyDelegationJwt(jwt);
    expect(after.valid).toBe(false);
    expect(after.statusOutcome).toBe("revoked");
    expect(after.cached).toBe(true);
  });

  it("accepts a VC-JWT when the issuer publishes only publicKeyMultibase", async () => {
    const publicKey = Buffer.from(publicJwk.x as string, "base64url").toString("base64");
    const multibaseResolver: DIDResolver = {
      async resolve(did: string): Promise<DIDDocument | null> {
        if (did !== ISSUER_DID) return null;
        return issuerDidDocument(methodOf({ did: ISSUER_DID, kid: KID, publicKey }, { form: "multibase" }));
      },
    };
    const verifier = new DelegationCredentialVerifier({ didResolver: multibaseResolver });
    const jwt = await mintVcJwt(privateKey);
    const result = await verifier.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(true);
    expect(result.checks?.signatureValid).toBe(true);
  });

  it("honors skipSignature (trusts the envelope without re-checking)", async () => {
    const jwt = await mintVcJwt(privateKey);
    const result = await verifier.verifyDelegationJwt(jwt, {
      skipCache: true,
      skipSignature: true,
    });
    expect(result.valid).toBe(true);
    expect(result.checks?.signatureValid).toBe(true);
  });

  it("checks credentialStatus when the JWT credential carries one", async () => {
    const checked: string[] = [];
    const withStatus = new DelegationCredentialVerifier({
      didResolver: resolverFor(publicJwk),
      statusListResolver: {
        async checkStatus(status): Promise<boolean> {
          checked.push(status.id);
          return false; // not revoked
        },
      },
    });
    const jwt = await mintVcJwt(
      privateKey,
      delegationVcClaim({
        credentialStatus: {
          id: "https://example.com/status/1",
          type: "StatusList2021Entry",
          statusPurpose: "revocation",
          statusListIndex: "0",
          statusListCredential: "https://example.com/status",
        },
      }),
    );

    const result = await withStatus.verifyDelegationJwt(jwt, { skipCache: true });
    expect(result.valid).toBe(true);
    expect(result.checks?.statusValid).toBe(true);
    expect(checked).toContain("https://example.com/status/1");
  });

  it('verifies a credential with no top-level id (cache key falls back to "")', async () => {
    const isolated = new DelegationCredentialVerifier({
      didResolver: resolverFor(publicJwk),
    });
    const claim = delegationVcClaim();
    delete (claim as Record<string, unknown>).id;

    const jwt = await mintVcJwt(privateKey, claim);
    const result = await isolated.verifyDelegationJwt(jwt);

    expect(result.valid).toBe(true);
  });
});
