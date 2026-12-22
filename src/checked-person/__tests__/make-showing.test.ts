/**
 * What a wallet makes for a server that asked for a checked person: the grant's own showing, signed by
 * the person and encrypted to that server for that request.
 */
import { compactDecrypt } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';
import { isShowing, SHOWING_MAX_LENGTH, type ShowingKey } from '../../delegation/attestations-asked.js';
import type { GrantRequest } from '../../delegation/grant-request.js';
import { anAgent, payloadFor, SHOP } from '../../delegation/__tests__/helpers/grant-requests.js';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import type { AgentIdentity } from '../../providers/base.js';
import { makeShowing } from '../index.js';
import { openingKey, showingKey } from '../showing-key.js';
import { checkedIdentity, checkedPersonAt, grantEnding, ISSUER, issuerAt, sha256Of, type CheckedPerson } from './helpers/showings.js';

const NOW = 1_800_000_000;
const ASKED = { type: 'KYCCredential', issuers: [ISSUER], minLevel: 'IAL2', purpose: 'We sell medicine.' };
const GRANT = grantEnding(NOW + 3600);
let server: AgentIdentity;
let person: CheckedPerson;
let encryptTo: ShowingKey;
let credential: string;
let request: GrantRequest;

beforeAll(async () => {
  server = await keyOf(SHOP, 'key-1');
  person = await checkedPersonAt();
  credential = checkedIdentity(issuerAt().issuer, person.did);
  const payload = payloadFor(await anAgent());
  encryptTo = await showingKey(server, payload.jti as string);
  request = { ...payload, attestations: [ASKED], encryptTo } as unknown as GrantRequest;
});

const make = (changed: Partial<Parameters<typeof makeShowing>[0]> = {}) =>
  makeShowing({
    request, grant: GRANT, person: { did: person.did, privateKey: person.presentation.privateKey }, credentials: { KYCCredential: credential }, now: NOW, ...changed,
  });
const jsonOf = (part: string): unknown => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));

describe('makeShowing', () => {
  it('makes exactly what the format states', async () => {
    const showing = await make();
    expect(isShowing(showing)).toBe(true);
    const { plaintext, protectedHeader } = await compactDecrypt(showing, await openingKey(server, request.jti));
    expect(protectedHeader).toEqual({ alg: 'ECDH-ES', enc: 'A256GCM', kid: request.jti, cty: 'JWT', epk: expect.objectContaining({ kty: 'EC', crv: 'P-256' }) });
    const [header, payload, signature] = Buffer.from(plaintext).toString('utf8').split('.') as [string, string, string];
    expect(jsonOf(header)).toEqual({ alg: 'EdDSA', typ: 'kya-presentation+jwt', kid: `${person.did}#presentation` });
    expect(jsonOf(payload)).toEqual({
      iss: person.did, aud: SHOP, nonce: request.jti, grantSha256: sha256Of(GRANT), iat: NOW, exp: NOW + 3600,
      vp: { '@context': ['https://www.w3.org/2018/credentials/v1'], type: ['VerifiablePresentation'], verifiableCredential: [credential] },
    });
    const key = await crypto.subtle.importKey('raw', Buffer.from(person.presentation.publicKey, 'base64'), 'Ed25519', false, ['verify']);
    expect(await crypto.subtle.verify('Ed25519', key, Buffer.from(signature, 'base64url'), Buffer.from(`${header}.${payload}`))).toBe(true);
  });

  it('shows nothing the request does not ask for', async () => {
    const other = checkedIdentity(issuerAt().issuer, person.did, { type: 'OverEighteenCredential' });
    const showing = await make({ credentials: { OverEighteenCredential: other, KYCCredential: credential } });
    const { plaintext } = await compactDecrypt(showing, await openingKey(server, request.jti));
    const { vp } = jsonOf(Buffer.from(plaintext).toString('utf8').split('.')[1]!) as { vp: { verifiableCredential: string[] } };
    expect(vp.verifiableCredential.map((one) => one === credential)).toEqual([true]);
  });

  it.each<[string, () => Parameters<typeof make>[0], RegExp]>([
    ['a request that asks for nothing', () => ({ request: { ...request, attestations: undefined, encryptTo: undefined } as unknown as GrantRequest }), /asks for no/],
    ['a kind the person has no credential of', () => ({ credentials: {} }), /KYCCredential/],
    ['a kind named only by the prototype', () => ({ request: { ...request, attestations: [{ ...ASKED, type: 'constructor' }] } as unknown as GrantRequest }), /constructor/],
    ['a grant with no end', () => ({ grant: grantEnding(undefined) }), /end/],
    ['a grant that is no JWT', () => ({ grant: 'grant' }), /end/],
    ['more than a server takes', () => ({ credentials: { KYCCredential: 'a'.repeat(SHOWING_MAX_LENGTH) } }), /16384/],
  ])('throws for %s', async (_what, changed, words) => {
    await expect(make(changed())).rejects.toThrow(TypeError);
    await expect(make(changed())).rejects.toThrow(words);
  });
});
