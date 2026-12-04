/**
 * SPEC.md Appendix C.6: the digest a response proof signs as `requestProofDigest` (SPEC §7.8), for
 * the first request proof of Appendix C.5, written out to the last byte. The signed form and its
 * digest are reproduced here by hand, with node:crypto and nothing from the modules under test,
 * then read by them.
 */
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { NoSignedFormError } from '../../delegation/signed-form.js';
import { nodeCrypto, nodeHash as hash } from '../../__tests__/utils/node-crypto-provider.js';
import { canonicalizeJson } from '../../utils/canonical-json.js';
import { buildProofJwsPayload, computeCanonicalHashes } from '../payload.js';
import { requestProofDigest, requestProofSignedForm } from '../request-proof-digest.js';

const DID = 'did:key:z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw';
const KID = `${DID}#z6MktwupdmLXVVqTzCw4i46r4uGyosGXRnR3XjN4Zq7oMMsw`;
const SERVER = 'did:web:server.example.com';
const TS = 1710288000;
const REQUEST_HASH = 'sha256:c8f3d59959c9247211de8c76b94ef17f0c279f09362350ced67f69ecdb89d6c7';
const META = { did: DID, kid: KID, ts: TS, nonce: 'bm9uY2UtYzUtMDAwMDAwMQ', audience: SERVER, sessionId: 'kyaos_c5-session', requestHash: REQUEST_HASH };
const base64url = (text: string): string => Buffer.from(text).toString('base64url');
const HEADER = base64url(
  `{"alg":"EdDSA","kid":"${KID}","org.kya-os/delegation":"sha256:52bf13b89717bcec22e230f770471f09746b081b7f73da43094cd9aad511dc1a"}`,
);
const PAYLOAD = base64url(
  `{"aud":"${SERVER}","iss":"${DID}","nonce":"bm9uY2UtYzUtMDAwMDAwMQ","requestHash":"${REQUEST_HASH}",` +
    `"sessionId":"kyaos_c5-session","sub":"${DID}","ts":${TS}}`,
);
const SIGNATURE = 'wn1TFvrzCXbbYlB4f8q3g3JTJvVZOO7CzyutpqvVILWfAo1Xg-VXJZ1H0lbVgfi_ImIPdytpT561MBCOUqwtBw';
/** The first request proof of Appendix C.5, sent with its payload. */
const PROOF = { jws: `${HEADER}.${PAYLOAD}.${SIGNATURE}`, meta: META };
/** The second, which states the same delegation as a VC-JWT, for the same call. */
const HEADER_VC_JWT = base64url(
  `{"alg":"EdDSA","kid":"${KID}","org.kya-os/delegation":"sha256:118311d6a525a36fe5e3d7fc5dc67b7e4fdd032d8b9b71799b476a82cbacb1ca"}`,
);
const SIGNATURE_VC_JWT = 'tki3aTL2MZwFUmKHZHQ28GRmI1kEahphrsJr-1v245z4M_n-qVp_Wabn-gdaIFjy1YYHCFalRarTOMzs9DT1Dg';

const SIGNED_FORM = `{"signature":"${SIGNATURE}","signingInput":"${HEADER}.${PAYLOAD}"}`;
const DIGEST = 'sha256:ef206caa1f8334b640800ce100e087b4be6128ad7ae8080e7e7cc21c99473e16';
const RESPONSE_HASH = 'sha256:5c9b2c6b02db7f154754a06d122a2de898b77e4efde4d5f083082696d089abf5';
const RESPONSE_PROOF_PAYLOAD =
  `{"aud":"${SERVER}","iss":"${SERVER}","nonce":"bm9uY2UtYzYtcmVjZWlwdA","requestHash":"${REQUEST_HASH}",` +
  `"requestProofDigest":"${DIGEST}","responseHash":"${RESPONSE_HASH}","sub":"${SERVER}","ts":${TS}}`;

describe('SPEC Appendix C.6: a response proof that names its request proof', () => {
  it('is the digest, under the request proof domain, of the signed form the appendix writes', async () => {
    const byHand = createHash('sha256').update(`org.kya-os.request-proof.v1\0${SIGNED_FORM}`, 'utf8').digest('hex');
    expect(DIGEST).toBe(`sha256:${byHand}`);
    expect(canonicalizeJson(requestProofSignedForm(PROOF))).toBe(SIGNED_FORM);
    expect(await requestProofDigest(PROOF, hash)).toBe(DIGEST);
  });

  it('is the same digest for the proof sent detached, and for its signature with spare bits set', async () => {
    expect(SIGNATURE.at(-1)).toBe('w');
    expect(await requestProofDigest({ ...PROOF, jws: `${HEADER}..${SIGNATURE}` }, hash)).toBe(DIGEST);
    expect(await requestProofDigest({ ...PROOF, jws: `${HEADER}.${PAYLOAD}.${SIGNATURE.slice(0, -1)}_` }, hash)).toBe(DIGEST);
  });

  it('is no digest for the signature padded, or with a space inside it', () => {
    for (const written of [`${SIGNATURE}==`, `${SIGNATURE.slice(0, 40)} ${SIGNATURE.slice(40)}`]) {
      expect(() => requestProofSignedForm({ ...PROOF, jws: `${HEADER}.${PAYLOAD}.${written}` })).toThrow(NoSignedFormError);
    }
  });

  it('is another digest for the second request proof of C.5, for the same call', async () => {
    const second = { ...PROOF, jws: `${HEADER_VC_JWT}.${PAYLOAD}.${SIGNATURE_VC_JWT}` };
    expect(await requestProofDigest(second, hash)).not.toBe(DIGEST);
  });

  it('is signed in the payload of a response proof with no session, as the appendix writes it', async () => {
    const { responseHash } = await computeCanonicalHashes(
      { method: 'tools/call', params: { name: 'echo', arguments: { msg: 'hi' } } },
      { data: [{ type: 'text', text: 'hi' }] },
      (bytes) => nodeCrypto.hash(bytes),
    );
    expect(responseHash).toBe(RESPONSE_HASH);
    const payload = buildProofJwsPayload({
      did: SERVER,
      kid: `${SERVER}#key-1`,
      ts: TS,
      nonce: 'bm9uY2UtYzYtcmVjZWlwdA',
      audience: SERVER,
      requestHash: REQUEST_HASH,
      responseHash: RESPONSE_HASH,
      requestProofDigest: DIGEST,
    });
    expect(canonicalizeJson(payload)).toBe(RESPONSE_PROOF_PAYLOAD);
  });
});
