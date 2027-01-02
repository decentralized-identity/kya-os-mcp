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
import { ed25519SigningKey } from '../../proof/signing-key.js';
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
/** What the person's wallet signs with where it hands out no key: `key`'s signature over what it is given. */
const signerOf = (key: AgentIdentity) => async (data: Uint8Array): Promise<Uint8Array> => {
  const signing = await ed25519SigningKey(key.privateKey);
  return new Uint8Array(await crypto.subtle.sign('Ed25519', signing, new Uint8Array(data)));
};
/** The JWS in `showing`, which its server alone opens. */
const signedIn = async (showing: string): Promise<string> =>
  Buffer.from((await compactDecrypt(showing, await openingKey(server, request.jti))).plaintext).toString('utf8');
const jsonOf = (part: string): unknown => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
/** The payload the person signed in `showing`: its length in bytes, and its members. */
const payloadIn = async (showing: string): Promise<{ bytes: number; members: Record<string, unknown> & { pad: string } }> => {
  const part = (await signedIn(showing)).split('.')[1]!;
  return { bytes: Buffer.from(part, 'base64url').length, members: jsonOf(part) as Record<string, unknown> & { pad: string } };
};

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
      pad: expect.stringMatching(/^0+$/),
    });
    const key = await crypto.subtle.importKey('raw', Buffer.from(person.presentation.publicKey, 'base64'), 'Ed25519', false, ['verify']);
    expect(await crypto.subtle.verify('Ed25519', key, Buffer.from(signature, 'base64url'), Buffer.from(`${header}.${payload}`))).toBe(true);
  });

  it('has one length, whoever checked the person, however strongly, and however long the credential is', async () => {
    const LONG = 'did:web:checks-of-a-company-with-a-longer-name.example';
    const credentials = [
      credential,
      checkedIdentity(issuerAt(LONG).issuer, person.did, { level: 'IAL1' }),
      checkedIdentity(issuerAt().issuer, person.did, { members: { name: 'Gepr\u00fcfte Identit\u00e4t' } }),
      `${'a'.repeat(3_498)}.b`,
    ];
    expect(new Set(credentials.map(({ length }) => length)).size).toBe(4);
    const showings = await Promise.all(credentials.map((one) => make({ credentials: { KYCCredential: one } })));
    expect(new Set(showings.map(({ length }) => length)).size).toBe(1);
    for (const showing of showings) expect(await payloadIn(showing)).toMatchObject({ bytes: 4_096, members: { pad: expect.stringMatching(/^0+$/) } });
  });

  it('goes to the next length where the credential does not fit the first, which a server takes too', async () => {
    // A credential given as an object is written into the payload as JSON, whose letters may take more than a byte.
    const { bytes, members } = await payloadIn(await make({ credentials: { KYCCredential: { name: '' } } }));
    const room = bytes - Buffer.byteLength(JSON.stringify({ ...members, pad: '' }));
    const fits = await payloadIn(await make({ credentials: { KYCCredential: { name: `\u00fc${'a'.repeat(room - 2)}` } } }));
    expect([fits.bytes, fits.members.pad]).toEqual([4_096, '']);
    const over = await make({ credentials: { KYCCredential: { name: `\u00fc${'a'.repeat(room - 1)}` } } });
    expect(await payloadIn(over)).toMatchObject({ bytes: 8_192, members: { pad: '0'.repeat(4_095) } });
    expect(isShowing(over)).toBe(true);
  });

  it("signs with the wallet's own signer just what it signs with the key", async () => {
    const asked: Uint8Array[] = [];
    const sign = signerOf(person.presentation);
    const showing = await make({ person: { did: person.did, sign: (data) => (asked.push(data), sign(data)) } });
    const jws = await signedIn(showing);
    expect(jws).toBe(await signedIn(await make()));
    expect(asked.map((data) => Buffer.from(data).toString('utf8'))).toEqual([jws.slice(0, jws.lastIndexOf('.'))]);
  });

  it.each<[string, () => Record<string, unknown>]>([
    ['both a key and a signer', () => ({ privateKey: person.presentation.privateKey, sign: signerOf(person.presentation) })],
    ['neither', () => ({})],
  ])('throws for %s', async (_what, has) => {
    const made = make({ person: { did: person.did, ...has() } as unknown as Parameters<typeof makeShowing>[0]['person'] });
    await expect(made).rejects.toThrow(new TypeError("[kya-os] A showing cannot be made: the person needs one of 'privateKey' and 'sign', and not both"));
  });

  it.each<[string, unknown, string]>([
    ['63 bytes', new Uint8Array(63), '63 bytes'],
    ['65 bytes', new Uint8Array(65), '65 bytes'],
    ['an ArrayBuffer', new ArrayBuffer(64), 'a value of type object'],
    ['nothing', undefined, 'a value of type undefined'],
  ])('throws for a signer that answers %s', async (_what, answer, said) => {
    const made = make({ person: { did: person.did, sign: async () => answer as Uint8Array } });
    await expect(made).rejects.toThrow(new TypeError(`[kya-os] A showing cannot be made: 'sign' answered ${said}, and an Ed25519 signature is a Uint8Array of 64`));
  });

  it("passes on what the signer throws", async () => {
    const closed = new Error('the wallet is closed');
    await expect(make({ person: { did: person.did, sign: () => Promise.reject(closed) } })).rejects.toBe(closed);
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
