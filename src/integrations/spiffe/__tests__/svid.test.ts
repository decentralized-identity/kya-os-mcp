import { FlattenedSign, SignJWT, decodeJwt, exportJWK, generateKeyPair, type JWK } from 'jose';
import { describe, expect, it, vi } from 'vitest';
import { verifyJwtSvid, type JwtSvidVerifyOptions, type TrustBundleSource } from '../index.js';
import { createTestTrustDomain, testTrustBundles } from '../testing.js';
import { coded } from '../../../utils/refusal.js';
import { respellings } from '../../../utils/__tests__/helpers/respellings.js';
import { lastToldCause, UNVOUCHED } from '../../../utils/__tests__/helpers/unvouched.js';

vi.mock('../../../utils/trust-bundle.js', async (original) => (await import('../../../utils/__tests__/helpers/unvouched.js')).withToldCauses(await original()));

const T0 = Date.parse('2026-11-12T09:00:00Z');
const AUDIENCE = 'did:web:gateway.prod.example';
const WORKLOAD = '/ns/agents/sa/planner';

describe('verifyJwtSvid', () => {
  const setup = async (alg: 'ES256' | 'RS256' = 'ES256') => {
    let nowMs = T0;
    const clock = { now: () => nowMs, advance: (sec: number) => (nowMs += sec * 1000) };
    const domain = await createTestTrustDomain('prod.example', { alg, now: clock.now });
    const options: JwtSvidVerifyOptions = { bundles: testTrustBundles(domain), audience: AUDIENCE, now: clock.now };
    return { clock, domain, options };
  };

  it.each(['ES256', 'RS256'] as const)('accepts an %s SVID for this audience and reports what it says', async (alg) => {
    const { domain, options } = await setup(alg);
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: [AUDIENCE, 'spiffe://prod.example/other'] });
    const result = await verifyJwtSvid(token, options);
    expect(result).toMatchObject({
      ok: true,
      svid: {
        spiffeId: { id: `spiffe://prod.example${WORKLOAD}`, trustDomain: 'prod.example', path: WORKLOAD },
        audience: [AUDIENCE, 'spiffe://prod.example/other'],
        expiresAt: T0 / 1000 + 300,
        issuedAt: T0 / 1000,
      },
    });
    expect(result.ok && result.svid.digest).toMatch(/^sha256:[0-9a-f]{64}$/);
  });

  it('names one token by one digest and another token by another', async () => {
    const { clock, domain, options } = await setup();
    const first = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    clock.advance(1);
    const second = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const digests = await Promise.all(
      [first, first, second].map(async (token) => {
        const result = await verifyJwtSvid(token, options);
        return result.ok ? result.svid.digest : undefined;
      }),
    );
    expect(digests[0]).toBe(digests[1]);
    expect(digests[0]).not.toBe(digests[2]);
  });

  it.each(['ES256', 'RS256'] as const)('names an %s token by one digest however its signature is spelled', async (alg) => {
    const { domain, options } = await setup(alg);
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const issued = await verifyJwtSvid(token, options);
    if (!issued.ok) throw new Error(`refused: ${issued.reason}`);
    for (const [name, spelled] of Object.entries(respellings(token))) {
      const again = await verifyJwtSvid(spelled, options);
      expect([name, again.ok && again.svid.digest]).toEqual([name, issued.svid.digest]);
    }
  });

  it('refuses an SVID issued for another audience', async () => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: 'did:web:someone.else' });
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'audience', ...coded('chain_invalid') });
  });

  it('accepts an SVID up to its expiry plus the tolerance, and refuses it after', async () => {
    const { clock, domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE, ttlSec: 60 });
    clock.advance(64);
    expect((await verifyJwtSvid(token, options)).ok).toBe(true);
    clock.advance(2);
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'expired', ...coded('delegation_expired') });
  });

  it('refuses an SVID issued in the future', async () => {
    const { clock, domain, options } = await setup();
    clock.advance(30);
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    clock.advance(-30);
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('delegation_not_yet_valid') });
  });

  it('refuses an SVID valid for longer than the verifier accepts', async () => {
    const { clock, domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE, ttlSec: 3601 });
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'lifetime', ...coded('delegation_malformed') });
    expect((await verifyJwtSvid(token, { ...options, maxLifetimeSec: 3601 })).ok).toBe(true);
    // The whole lifetime counts, not what is left of it.
    clock.advance(3000);
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'lifetime', ...coded('delegation_malformed') });
  });

  it('refuses a token from a trust domain it has no bundle for', async () => {
    const { options } = await setup();
    const stranger = await createTestTrustDomain('other.example', { now: () => T0 });
    const token = await stranger.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
  });

  it('refuses a token an impostor of the trust domain signed, same name and same kid', async () => {
    const { options } = await setup();
    const impostor = await createTestTrustDomain('prod.example', { now: () => T0 });
    const token = await impostor.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    expect(await verifyJwtSvid(token, options)).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
  });

  it('refuses a forged signature under a key the bundle does hold', async () => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const [header, payload, signature = ''] = token.split('.');
    const flipped = signature.startsWith('A') ? `B${signature.slice(1)}` : `A${signature.slice(1)}`;
    expect(await verifyJwtSvid(`${header}.${payload}.${flipped}`, options)).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
  });

  it('refuses a token whose claims were changed after signing', async () => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const [header, , signature] = token.split('.');
    const claims = { sub: 'spiffe://prod.example/ns/agents/sa/admin', aud: AUDIENCE, exp: T0 / 1000 + 300 };
    const forged = Buffer.from(JSON.stringify(claims)).toString('base64url');
    expect(await verifyJwtSvid(`${header}.${forged}.${signature}`, options)).toEqual(UNVOUCHED);
    expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
  });

  describe('with a hand-made token', () => {
    const mint = async (
      alg: string,
      claims: Record<string, unknown>,
      header: Record<string, unknown> = {},
    ): Promise<{ token: string; jwk: JWK }> => {
      const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
      const jwk: JWK = { ...(await exportJWK(publicKey)), use: 'jwt-svid' };
      const token = await new SignJWT(claims).setProtectedHeader({ alg, ...header }).sign(privateKey);
      return { token, jwk };
    };
    const valid = { sub: `spiffe://prod.example${WORKLOAD}`, aud: AUDIENCE, exp: T0 / 1000 + 300 };
    const verify = (token: string, bundle: JWK[]) =>
      verifyJwtSvid(token, { bundles: () => bundle, audience: AUDIENCE, now: () => T0 });

    it('accepts one with no kid, no typ and no iat, trying each JWT authority', async () => {
      const { token, jwk } = await mint('ES256', valid);
      const other = (await mint('ES256', valid)).jwk;
      expect((await verify(token, [other, jwk])).ok).toBe(true);
    });

    it('never checks it against the X.509 authority of the same bundle', async () => {
      const { token, jwk } = await mint('ES256', valid);
      expect(await verify(token, [{ ...jwk, use: 'x509-svid' }])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
    });

    it('only tries the authority its kid names', async () => {
      const { token, jwk } = await mint('ES256', valid, { kid: 'k1' });
      expect(await verify(token, [{ ...jwk, kid: 'k2' }])).toEqual({ ok: false, reason: 'trust-domain', ...coded('key_not_authorized') });
      expect((await verify(token, [{ ...jwk, kid: 'k1' }])).ok).toBe(true);
    });

    it('refuses EdDSA, which a JWT-SVID may not use, even under a key the bundle holds', async () => {
      const { token, jwk } = await mint('EdDSA', valid);
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'algorithm', ...coded('invalid_proof') });
    });

    it('refuses an unsigned token and an HMAC token', async () => {
      const encode = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url');
      const unsigned = `${encode({ alg: 'none' })}.${encode(valid)}.`;
      expect(await verify(unsigned, [])).toEqual({ ok: false, reason: 'algorithm', ...coded('invalid_proof') });
      const hmac = await new SignJWT(valid).setProtectedHeader({ alg: 'HS256' }).sign(new Uint8Array(32));
      expect(await verify(hmac, [])).toEqual({ ok: false, reason: 'algorithm', ...coded('invalid_proof') });
    });

    it.each([
      ['no sub', { ...valid, sub: undefined }],
      ['a sub that is a URL', { ...valid, sub: 'https://prod.example/ns/agents' }],
      ['a sub that is the trust domain itself', { ...valid, sub: 'spiffe://prod.example' }],
      ['a sub that is not a string', { ...valid, sub: 7 }],
    ])('refuses %s', async (_name, claims) => {
      const { token, jwk } = await mint('ES256', claims);
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'subject', ...coded('delegation_malformed') });
    });

    it.each([
      ['no aud', { ...valid, aud: undefined }],
      ['no exp', { ...valid, exp: undefined }],
      ['an exp that is not a number', { ...valid, exp: 'tomorrow' }],
    ])('refuses %s as malformed', async (_name, claims) => {
      const { token, jwk } = await mint('ES256', claims);
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });

    it('refuses a typ that is neither JWT nor JOSE, and accepts JOSE', async () => {
      const wrong = await mint('ES256', valid, { typ: 'at+jwt' });
      expect(await verify(wrong.token, [wrong.jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
      const jose = await mint('ES256', valid, { typ: 'JOSE' });
      expect((await verify(jose.token, [jose.jwk])).ok).toBe(true);
    });

    it.each(['jwt', 'Jwt', 'application/jwt', 'APPLICATION/JWT', 'application/jose'])('reads a typ of %s as the media type it is, and accepts it', async (typ) => {
      const { token, jwk } = await mint('ES256', valid, { typ });
      expect((await verify(token, [jwk])).ok).toBe(true);
    });

    it.each(['text/jwt', 'application/jwt+json', ' JWT'])('refuses a typ of %j, which is another media type', async (typ) => {
      const { token, jwk } = await mint('ES256', valid, { typ });
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });

    it('refuses a token that is not yet valid by its nbf', async () => {
      const { token, jwk } = await mint('ES256', { ...valid, nbf: T0 / 1000 + 60 });
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('delegation_not_yet_valid') });
    });

    it('refuses an nbf that is not a time as malformed', async () => {
      const { token, jwk } = await mint('ES256', { ...valid, nbf: 'soon' });
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });

    it('refuses a token whose header calls its payload unencoded, though the signature holds', async () => {
      const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
      const jwk: JWK = { ...(await exportJWK(publicKey)), use: 'jwt-svid' };
      const other = (await mint('ES256', valid)).jwk;
      // RFC 7797: the signature is over the payload as written, so the same three segments verify.
      const payload = Buffer.from(JSON.stringify(valid)).toString('base64url');
      const signed = await new FlattenedSign(new TextEncoder().encode(payload))
        .setProtectedHeader({ alg: 'ES256', b64: false, crit: ['b64'] })
        .sign(privateKey);
      const token = `${signed.protected}.${payload}.${signed.signature}`;
      // It is refused for what it is, not passed on to the next key to fail as a bad signature.
      expect(await verify(token, [jwk, other])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });

    it('refuses a kid that is not a string as malformed', async () => {
      const { token, jwk } = await mint('ES256', valid, { kid: 42 });
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });

    it('holds a token issued a little ahead to the lifetime it states, as every verifier of this package holds one', async () => {
      // Issued five seconds ahead of this clock, inside the tolerance: it is held to how long it
      // says it lasts, from the instant it says it was issued.
      const ahead = await mint('ES256', { ...valid, iat: T0 / 1000 + 5, exp: T0 / 1000 + 5 + 3600 });
      expect((await verify(ahead.token, [ahead.jwk])).ok).toBe(true);
      const longer = await mint('ES256', { ...valid, iat: T0 / 1000 + 5, exp: T0 / 1000 + 5 + 3601 });
      expect(await verify(longer.token, [longer.jwk])).toEqual({ ok: false, reason: 'lifetime', ...coded('delegation_malformed') });
      const onTime = await mint('ES256', { ...valid, iat: T0 / 1000, exp: T0 / 1000 + 3600 });
      expect((await verify(onTime.token, [onTime.jwk])).ok).toBe(true);
    });

    it('holds a fractional iat to now in whole seconds, the one rule every verifier of this package holds iat to', async () => {
      // Read 999 ms into the second, with five seconds of tolerance.
      const at = { audience: AUDIENCE, now: () => T0 + 999 };
      const ahead = await mint('ES256', { ...valid, iat: T0 / 1000 + 5.5 });
      expect(await verifyJwtSvid(ahead.token, { ...at, bundles: () => [ahead.jwk] })).toEqual({ ok: false, reason: 'not-yet-valid', ...coded('delegation_not_yet_valid') });
      const within = await mint('ES256', { ...valid, iat: T0 / 1000 + 5 });
      expect((await verifyJwtSvid(within.token, { ...at, bundles: () => [within.jwk] })).ok).toBe(true);
    });

    it('tries no more than eight authorities for a token that names none', async () => {
      const { token, jwk } = await mint('ES256', valid);
      const others = await Promise.all(Array.from({ length: 8 }, async () => (await mint('ES256', valid)).jwk));
      // The eighth authority tried is the one that signed it.
      expect((await verify(token, [...others.slice(0, 7), jwk])).ok).toBe(true);
      // The ninth is never tried.
      expect(await verify(token, [...others, jwk])).toEqual(UNVOUCHED);
      expect(lastToldCause()).toBe('no authority of this kind its bundle holds verifies its signature');
    });

    it('finds the authority its kid names among any number of them', async () => {
      const { token, jwk } = await mint('ES256', valid, { kid: 'k20' });
      const others = await Promise.all(Array.from({ length: 19 }, async (_, index) => ({ ...(await mint('ES256', valid)).jwk, kid: `k${index + 1}` })));
      expect((await verify(token, [...others, { ...jwk, kid: 'k20' }])).ok).toBe(true);
    });

    // RFC 7519 §4 lets a parser take the last of two members of one name, or refuse the token. Read
    // one way here and another way by whatever the SVID is shown to next, it would say two things.
    // Each is written out as text and signed as its bytes, as no JWT builder would write it.
    it.each([
      ['its subject', '{"alg":"ES256"}', `{"sub":"spiffe://prod.example/ns/agents/sa/admin","aud":"${AUDIENCE}","exp":${T0 / 1000 + 300},"sub":"spiffe://prod.example${WORKLOAD}"}`],
      ['its audience', '{"alg":"ES256"}', `{"sub":"spiffe://prod.example${WORKLOAD}","aud":"did:web:else.example","exp":${T0 / 1000 + 300},"aud":"${AUDIENCE}"}`],
      ['its key', '{"alg":"ES256","kid":"k2","kid":"k1"}', `{"sub":"spiffe://prod.example${WORKLOAD}","aud":"${AUDIENCE}","exp":${T0 / 1000 + 300}}`],
    ])('refuses one that names %s twice as malformed, though it is signed', async (_name, header, claims) => {
      const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
      const jwk: JWK = { ...(await exportJWK(publicKey)), use: 'jwt-svid' };
      const signingInput = `${Buffer.from(header).toString('base64url')}.${Buffer.from(claims).toString('base64url')}`;
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey as CryptoKey, new TextEncoder().encode(signingInput));
      const token = `${signingInput}.${Buffer.from(signature).toString('base64url')}`;
      const bundle = [jwk, { ...jwk, kid: 'k1' }, { ...jwk, kid: 'k2' }];
      // Read as the last member of each name says, it verifies.
      expect(decodeJwt(token).sub).toBe(`spiffe://prod.example${WORKLOAD}`);
      expect(await verify(token, bundle)).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });

    it.each([
      ['its claims name', '{"alg":"ES256"}', `{"__proto__":{"sub":"spiffe://prod.example/ns/agents/sa/admin"},"sub":"spiffe://prod.example${WORKLOAD}","aud":"${AUDIENCE}","exp":${T0 / 1000 + 300}}`],
      ['an object in its claims names', '{"alg":"ES256"}', `{"sub":"spiffe://prod.example${WORKLOAD}","aud":"${AUDIENCE}","exp":${T0 / 1000 + 300},"ctx":{"__proto__":{}}}`],
      ['its header names', '{"alg":"ES256","__proto__":{"kid":"k2"}}', `{"sub":"spiffe://prod.example${WORKLOAD}","aud":"${AUDIENCE}","exp":${T0 / 1000 + 300}}`],
    ])('refuses one in which %s __proto__ as malformed, saying so, though it is signed', async (_name, header, claims) => {
      const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
      const jwk: JWK = { ...(await exportJWK(publicKey)), use: 'jwt-svid' };
      const signingInput = `${Buffer.from(header).toString('base64url')}.${Buffer.from(claims).toString('base64url')}`;
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey as CryptoKey, new TextEncoder().encode(signingInput));
      const token = `${signingInput}.${Buffer.from(signature).toString('base64url')}`;
      const detail = 'A member is named "__proto__", which a copy drops without a word';
      expect(await verify(token, [jwk])).toEqual({ ok: false, reason: 'malformed', detail, ...coded('delegation_malformed') });
    });

    it('does not parse a token longer than a JWT-SVID ever is, though it would verify', async () => {
      const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
      const jwk: JWK = { ...(await exportJWK(publicKey)), use: 'jwt-svid' };
      /**
       * A valid SVID padded to exactly `length` characters, and the authority that signed it. A
       * base64url segment is never one more than a multiple of four characters long, so the
       * header varies in length too: between them the two segments reach every length.
       */
      const sized = async (length: number): Promise<{ token: string; bundle: JWK[] }> => {
        for (const kid of ['k', 'kk', 'kkk', 'kkkk']) {
          const sign = (pad: number): Promise<string> =>
            new SignJWT({ ...valid, pad: 'x'.repeat(pad) }).setProtectedHeader({ alg: 'ES256', kid }).sign(privateKey);
          const about = Math.floor(((length - (await sign(0)).length) * 3) / 4);
          for (let pad = Math.max(0, about - 6); pad <= about + 6; pad += 1) {
            const token = await sign(pad);
            if (token.length === length) return { token, bundle: [{ ...jwk, kid }] };
          }
        }
        throw new Error(`no token of ${length} characters`);
      };
      const longest = await sized(16_384);
      expect((await verify(longest.token, longest.bundle)).ok).toBe(true);
      const tooLong = await sized(16_385);
      expect(await verify(tooLong.token, tooLong.bundle)).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
    });
  });

  it.each([
    ['not a string', 42],
    ['not a JWT', 'spiffe://prod.example/a'],
    ['two segments', 'a.b'],
    ['a payload that is not JSON', `${Buffer.from('{"alg":"ES256"}').toString('base64url')}.!!!.sig`],
    ['oversized', `${'a'.repeat(16_385)}`],
  ])('refuses %s as malformed', async (_name, token) => {
    const { options } = await setup();
    expect(await verifyJwtSvid(token, options)).toEqual({ ok: false, reason: 'malformed', ...coded('delegation_malformed') });
  });

  // A window held to NaN never closes: an expired SVID would be accepted for ever.
  it.each([
    ['clockToleranceSec', Number.NaN],
    ['clockToleranceSec', -1],
    ['maxLifetimeSec', Number.NaN],
    ['maxLifetimeSec', Number.POSITIVE_INFINITY],
  ])('is not held to %s of %s', async (option, value) => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    await expect(verifyJwtSvid(token, { ...options, [option]: value })).rejects.toThrow(RangeError);
    await expect(verifyJwtSvid('not a token', { ...options, [option]: value })).rejects.toThrow(RangeError);
  });

  // No window can be confirmed on such a clock. That is the clock's fault: it says nothing of
  // the token, neither that it ran out nor that nobody signed it. A number past the range of a
  // date is no instant either: a date made of it is invalid, and every check against it fails.
  it.each<[string, unknown]>([
    ['NaN', Number.NaN],
    ['infinity', Number.POSITIVE_INFINITY],
    ['the other infinity', Number.NEGATIVE_INFINITY],
    ['1e300', 1e300],
    ['-1e300', -1e300],
    ['a millisecond past the range of a date', 8.64e15 + 1],
    ['a word', 'now'],
  ])('refuses an SVID on a clock that gives %s as the clock’s fault, and says nothing against the token', async (_name, instant) => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    expect((await verifyJwtSvid(token, options)).ok).toBe(true);
    expect(await verifyJwtSvid(token, { ...options, now: () => instant as number })).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
  });

  it('refuses an SVID on a clock that throws as the clock’s fault, and says nothing against the token', async () => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const now = (): number => {
      throw new Error('clock unavailable');
    };
    expect(await verifyJwtSvid(token, { ...options, now })).toEqual({ ok: false, reason: 'clock', ...coded('runtime_error') });
  });

  it.each<[string, unknown]>([
    ['a number', T0],
    ['null', null],
    ['a word', 'now'],
  ])('has no clock in %s, and reads no token', async (_name, now) => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    const bundles = vi.fn(options.bundles);
    await expect(verifyJwtSvid(token, { ...options, bundles, now: now as () => number })).rejects.toThrow('now must be a function');
    await expect(verifyJwtSvid('not a token', { ...options, bundles, now: now as () => number })).rejects.toThrow(TypeError);
    expect(bundles).not.toHaveBeenCalled();
  });

  it('reads the time of day when it is given no clock', async () => {
    const domain = await createTestTrustDomain('prod.example');
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: AUDIENCE });
    expect(await verifyJwtSvid(token, { bundles: testTrustBundles(domain), audience: AUDIENCE })).toMatchObject({ ok: true });
  });

  // `jose` checks `aud` only when told what to expect: told nothing, an SVID for anyone would pass.
  it.each<[string, unknown]>([
    ['nothing', undefined],
    ['an empty string', ''],
    ['blank text', '  '],
    ['text longer than a name', 'a'.repeat(2049)],
    ['an empty list', []],
    ['a list of an empty string', ['']],
    ['a list of its own audience', [AUDIENCE]],
    ['a number', 42],
    ['null', null],
  ])('has no audience in %s, and reads no token', async (_name, audience) => {
    const { domain, options } = await setup();
    const token = await domain.issueJwtSvid({ path: WORKLOAD, audience: 'did:web:someone.else' });
    const bundles = vi.fn(options.bundles);
    await expect(verifyJwtSvid(token, { ...options, bundles, audience: audience as string })).rejects.toThrow(TypeError);
    await expect(verifyJwtSvid('not a token', { ...options, bundles, audience: audience as string })).rejects.toThrow(TypeError);
    expect(bundles).not.toHaveBeenCalled();
  });

  it('has no keys unless it is given a bundle source', async () => {
    const { options } = await setup();
    await expect(verifyJwtSvid('not a token', { ...options, bundles: undefined as unknown as TrustBundleSource })).rejects.toThrow(
      'bundles must be a function',
    );
  });
});
