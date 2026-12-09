/**
 * Whose fault a JWT-SVID that does not verify is, as the one rule for keys reads it. A key of the
 * trust domain that cannot verify any token (it does not import, its `key_ops` leave verifying
 * out, it carries its private part, or no algorithm takes it as it is written) is at fault itself,
 * and whose fault that is depends on who chose it. A token that names the key by its `kid` chose
 * it: it is refused as one no authority vouches for, and never as an outage, since a forger names
 * whatever key the bundle serves wrongly. A token that names none left the choice to the source:
 * the SVID is `unavailable`, and may be presented again. A usable key whose type, curve or named
 * algorithm is not the one the token's `alg` takes did not sign it, and a token that names that
 * key, or that no other key verifies, is refused for its signature.
 */
import { createSign, generateKeyPairSync } from 'node:crypto';
import { SignJWT, exportJWK, generateKeyPair, type JWK } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { verifyJwtSvid } from '../index.js';
import { logger } from '../../../logging/index.js';
import { coded } from '../../../utils/refusal.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-12T09:00:00Z');
const AUDIENCE = 'did:web:gateway.prod.example';
const VALID = { sub: 'spiffe://prod.example/ns/agents/sa/planner', aud: AUDIENCE, exp: T0 / 1000 + 300 };
const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');

/** A JWT authority of the trust domain for `alg`, under `kid`, with the key that signs as it. */
async function authority(alg: string, kid: string) {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, use: 'jwt-svid' };
  const sign = (claims: Record<string, unknown> = VALID, header: Record<string, unknown> = { kid }): Promise<string> =>
    new SignJWT(claims).setProtectedHeader({ alg, ...header }).sign(privateKey);
  return { jwk, sign, privateKey };
}

const verify = (token: string, bundle: JWK[]) => verifyJwtSvid(token, { bundles: () => bundle, audience: AUDIENCE, now: () => T0 });

describe('an SVID that names an authority its alg cannot be checked against', () => {
  it('is refused for its signature when the authority is a usable key of another type: an ES256 token naming an RSA key', async () => {
    const rsa = await authority('RS256', 'k-rs');
    const attacker = await authority('ES256', 'k-rs');
    expect(await verify(await attacker.sign(), [rsa.jwk])).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
  });

  it('is refused for its signature when the authority is of another curve, or names another algorithm it is a key for', async () => {
    const p384 = await authority('ES384', 'k1');
    const attacker = await authority('ES256', 'k1');
    expect(await verify(await attacker.sign(), [p384.jwk])).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
    expect(await verify(await attacker.sign(), [{ ...p384.jwk, alg: 'ES384' }])).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
  });

  it('that names no kid is refused for its signature when no authority of its alg signed it, beside one of another type', async () => {
    const rsa = await authority('RS256', 'k-rs');
    const ec = await authority('ES256', 'k-es');
    const attacker = await authority('ES256', 'k-es');
    expect(await verify(await attacker.sign(VALID, {}), [rsa.jwk, ec.jwk])).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
    // The authority that did sign it, beside a key of another type, verifies it.
    expect(await verify(await ec.sign(VALID, {}), [rsa.jwk, ec.jwk])).toMatchObject({ ok: true });
  });
});

describe('an SVID checked against an authority that cannot verify any token', () => {
  /** What the operator's log is told. */
  let warn: ReturnType<typeof vi.spyOn>;
  beforeEach(() => {
    warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  });
  afterEach(() => warn.mockRestore());

  const UNAVAILABLE = { ok: false, reason: 'unavailable', ...coded('did_unavailable') };
  const NOT_AUTHORIZED = { ok: false, reason: 'trust-domain', ...coded('key_not_authorized') };
  const NAMED_KEY_AT_FAULT = '[jwt-svid] refused a credential of prod.example (jwt-svid): the authority the credential names by its key ID cannot verify any signature';

  it.each<[string, (jwk: JWK) => JWK]>([
    ['key_ops that leave verifying out', (jwk) => ({ ...jwk, key_ops: ['sign'] })],
    ['an algorithm named that its curve is no key for', (jwk) => ({ ...jwk, alg: 'ES384' })],
    ['a type no algorithm takes', (jwk) => ({ ...jwk, kty: 'oct' })],
    ['no key type', (jwk) => Object.fromEntries(Object.entries(jwk).filter(([name]) => name !== 'kty')) as JWK],
  ])('is not authorized when the authority it names has %s, whatever the token is, and unavailable when it names none', async (_name, broken) => {
    const signer = await authority('ES256', 'k1');
    const attacker = await authority('ES256', 'k1');
    // The token chose the key by its kid: a forger names whatever key a bundle serves wrongly, and that is no outage.
    expect(await verify(await signer.sign(), [broken(signer.jwk)])).toEqual(NOT_AUTHORIZED);
    expect(await verify(await attacker.sign(), [broken(signer.jwk)])).toEqual(NOT_AUTHORIZED);
    // The second, of the same trust domain and cause within the minute, is held back to be counted.
    expect(warn.mock.calls).toEqual([[NAMED_KEY_AT_FAULT]]);
    // The source chose the key: its fault, and the SVID may be presented again.
    expect(await verify(await signer.sign(VALID, {}), [broken(signer.jwk)])).toEqual(UNAVAILABLE);
    expect(await verify(await attacker.sign(VALID, {}), [broken(signer.jwk)])).toEqual(UNAVAILABLE);
  });

  it('is not authorized when the authority it names carries its private part, and unavailable when it names none', async () => {
    const signer = await authority('ES256', 'k1');
    const leaked: JWK = { ...(await exportJWK(signer.privateKey)), kid: 'k1', use: 'jwt-svid' };
    expect(await verify(await signer.sign(), [leaked])).toEqual(NOT_AUTHORIZED);
    expect(await verify(await signer.sign(VALID, {}), [leaked])).toEqual(UNAVAILABLE);
  });

  it('is not authorized when the authority it names is of another type and its own key_ops leave verifying out: the key is at fault first', async () => {
    const rsa = await authority('RS256', 'k-rs');
    const attacker = await authority('ES256', 'k-rs');
    expect(await verify(await attacker.sign(), [{ ...rsa.jwk, key_ops: ['sign'] }])).toEqual(NOT_AUTHORIZED);
    expect(await verify(await attacker.sign(VALID, {}), [{ ...rsa.jwk, key_ops: ['sign'] }])).toEqual(UNAVAILABLE);
  });

  it('is taken when a usable authority of its kid signed it, beside one of that kid that cannot verify any token', async () => {
    const signer = await authority('ES256', 'k1');
    expect(await verify(await signer.sign(), [{ ...signer.jwk, key_ops: ['sign'] }, signer.jwk])).toMatchObject({ ok: true });
    expect(warn).not.toHaveBeenCalled();
  });

  it('is at fault with an authority that imports and still cannot verify: an RSA key too short, alone or beside one that did not sign it', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const short: JWK = { ...(publicKey.export({ format: 'jwk' }) as JWK), kid: 'short', use: 'jwt-svid' };
    // A JWT builder refuses to sign with a key that short: signed by hand.
    const signed = (header: Record<string, unknown>): string => {
      const input = `${encode({ alg: 'RS256', ...header })}.${encode(VALID)}`;
      return `${input}.${createSign('RSA-SHA256').update(input).sign(privateKey).toString('base64url')}`;
    };
    const other = await authority('RS256', 'k-other');
    expect(await verify(signed({}), [short])).toEqual(UNAVAILABLE);
    expect(await verify(signed({}), [other.jwk, short])).toEqual(UNAVAILABLE);
    expect(await verify(signed({ kid: 'short' }), [other.jwk, short])).toEqual(NOT_AUTHORIZED);
  });
});

describe('an SVID that is no JWS a verifier reads', () => {
  it.each([
    ['a critical header it does not know', { crit: ['x-unknown'], 'x-unknown': 1 }],
    ['a critical header that is not there', { crit: ['exp'] }],
  ])('is malformed when it has %s, though the authority signed it, and whatever other authority there is', async (_name, header) => {
    const signer = await authority('ES256', 'k1');
    const other = await authority('ES256', 'k2');
    const input = `${encode({ alg: 'ES256', ...header })}.${encode(VALID)}`;
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signer.privateKey as CryptoKey, new TextEncoder().encode(input));
    const token = `${input}.${Buffer.from(signature).toString('base64url')}`;
    expect(await verify(token, [signer.jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    expect(await verify(token, [other.jwk, signer.jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
  });
});

describe('the audiences of an SVID', () => {
  it.each<[string, unknown]>([
    ['a list with members that are not text', [AUDIENCE, { evil: 1 }, 7]],
    ['a list with an empty name', [AUDIENCE, '']],
    ['an empty list', []],
    ['a number', 7],
    ['empty text', ''],
  ])('are malformed when they are %s, and no bundle is asked', async (_name, aud) => {
    const signer = await authority('ES256', 'k1');
    let asked = 0;
    const bundles = () => {
      asked += 1;
      return [signer.jwk];
    };
    const token = await signer.sign({ ...VALID, aud });
    expect(await verifyJwtSvid(token, { bundles, audience: AUDIENCE, now: () => T0 })).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    expect(asked).toBe(0);
  });

  it('are every name it gives, each of them text, this verifier among them', async () => {
    const signer = await authority('ES256', 'k1');
    const token = await signer.sign({ ...VALID, aud: ['spiffe://prod.example/other', AUDIENCE] });
    expect(await verify(token, [signer.jwk])).toMatchObject({ ok: true, svid: { audience: ['spiffe://prod.example/other', AUDIENCE] } });
  });
});
