import { generateKeyPairSync, sign as signWith } from 'node:crypto';
import { SignJWT, exportJWK, generateKeyPair, jwtVerify, type JWK } from 'jose';
import { describe, expect, it } from 'vitest';
import { isKeyFor, jwkOf, keyChosenBy, verificationFailure, verificationKey } from '../verification-key.js';

/** A public JWK for `alg`, with a token it signed. */
async function signed(alg: string, options: { crv?: string } = {}): Promise<{ jwk: JWK; token: string }> {
  const { publicKey, privateKey } = await generateKeyPair(alg, { ...options, extractable: true });
  const token = await new SignJWT({ sub: 'x' }).setProtectedHeader({ alg }).sign(privateKey);
  return { jwk: await exportJWK(publicKey), token };
}

/** Why verifying `token` under `jwk` failed, as the rule reads it, or `'verified'`. */
async function outcome(token: string, jwk: JWK, alg: string): Promise<string> {
  const key = await verificationKey(jwk, alg, 'sig');
  if (typeof key === 'string') return key;
  try {
    await jwtVerify(token, key, { algorithms: [alg] });
    return 'verified';
  } catch (error) {
    return verificationFailure(error);
  }
}

describe('the key a signature is verified under', () => {
  it.each([
    ['ES256', {}],
    ['ES384', {}],
    ['ES512', {}],
    ['RS256', {}],
    ['PS384', {}],
    ['EdDSA', { crv: 'Ed25519' }],
  ] as const)('is the public key of the type %s needs, and a token it signed verifies under it', async (alg, options) => {
    const { jwk, token } = await signed(alg, options);
    expect(await outcome(token, jwk, alg)).toBe('verified');
  });

  it("is another algorithm's, the token's fault, when it is a usable key whose type or curve the algorithm does not take", async () => {
    const ec = (await signed('ES256')).jwk;
    const rsa = (await signed('RS256')).jwk;
    const p384 = (await signed('ES384')).jwk;
    const ed = (await signed('EdDSA', { crv: 'Ed25519' })).jwk;
    expect(await verificationKey(rsa, 'ES256', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'RS256', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'PS512', 'sig')).toBe('algorithm');
    expect(await verificationKey(p384, 'ES256', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'ES384', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'ES512', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'EdDSA', 'sig')).toBe('algorithm');
    expect(await verificationKey(ed, 'ES256', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'HS256', 'sig')).toBe('algorithm');
    expect(await verificationKey(ec, 'toString', 'sig')).toBe('algorithm');
  });

  it("is another algorithm's when it is a usable key that names another algorithm it is a key for", async () => {
    const p384 = (await signed('ES384')).jwk;
    const rsa = (await signed('RS256')).jwk;
    expect(await verificationKey({ ...p384, alg: 'ES384' }, 'ES256', 'sig')).toBe('algorithm');
    expect(await verificationKey({ ...rsa, alg: 'PS256' }, 'RS256', 'sig')).toBe('algorithm');
    expect(typeof (await verificationKey({ ...rsa, alg: 'PS256' }, 'PS256', 'sig'))).toBe('object');
  });

  it('is at fault itself when no algorithm takes it as it is written: its type, its curve and the algorithm it names together', async () => {
    const ec = (await signed('ES256')).jwk;
    const ed = (await signed('EdDSA', { crv: 'Ed25519' })).jwk;
    expect(await verificationKey({ ...ed, crv: 'X25519' }, 'EdDSA', 'sig')).toBe('key');
    expect(await verificationKey({ ...ec, crv: 'secp256k1' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ ...ec, alg: 'ES384' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ ...ec, alg: 'HS256' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ kty: 'oct', k: 'c2VjcmV0' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ kty: 'nonsense' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ kty: 'toString' }, 'ES256', 'sig')).toBe('key');
  });

  it('is at fault itself when it cannot be imported: a curve with no coordinates, or coordinates off the curve', async () => {
    const ec = (await signed('ES256')).jwk;
    expect(await verificationKey({ kty: 'EC', crv: 'P-256' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ ...ec, x: ec.y }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ kty: 'RSA', n: 'AQAB' }, 'RS256', 'sig')).toBe('key');
    // So it is when the token's algorithm takes another type: whether a key is usable is asked of the key first.
    expect(await verificationKey({ kty: 'RSA', n: 'AQAB' }, 'ES256', 'sig')).toBe('key');
    expect(await verificationKey({ ...ec, x: ec.y }, 'RS256', 'sig')).toBe('key');
  });

  it('is at fault itself when it says it is for another use, or operations other than verifying, whatever the algorithm', async () => {
    const { jwk, token } = await signed('ES256');
    for (const alg of ['ES256', 'RS256']) {
      expect(await verificationKey({ ...jwk, use: 'enc' }, alg, 'sig')).toBe('key');
      // Naming the token's own algorithm does not make a key for another use one for this.
      expect(await verificationKey({ ...jwk, alg, use: 'enc' }, alg, 'sig')).toBe('key');
      expect(await verificationKey({ ...jwk, use: 'sig' }, alg, 'jwt-svid')).toBe('key');
      expect(await verificationKey({ ...jwk, key_ops: ['encrypt'] }, alg, 'sig')).toBe('key');
      expect(await verificationKey({ ...jwk, key_ops: ['sign'] }, alg, 'sig')).toBe('key');
      expect(await verificationKey({ ...jwk, key_ops: 'verify' } as unknown as JWK, alg, 'sig')).toBe('key');
    }
    expect(await outcome(token, { ...jwk, alg: 'ES256', use: 'sig', key_ops: ['verify'] }, 'ES256')).toBe('verified');
    expect(typeof (await verificationKey({ ...jwk, use: 'jwt-svid' }, 'ES256', 'jwt-svid'))).toBe('object');
  });

  it('is at fault itself when it carries the private part, whatever the algorithm: a verifier is handed what anyone may hold', async () => {
    const { privateKey } = await generateKeyPair('ES256', { extractable: true });
    expect(await verificationKey(await exportJWK(privateKey), 'ES256', 'sig')).toBe('key');
    expect(await verificationKey(await exportJWK(privateKey), 'RS256', 'sig')).toBe('key');
  });

  it('is at fault itself when it is an Ed448 key, which no algorithm here verifies with', () => {
    const { publicKey } = generateKeyPairSync('ed448');
    const jwk = publicKey.export({ format: 'jwk' }) as JWK;
    expect(jwk.crv).toBe('Ed448');
    expect(isKeyFor(jwk, 'EdDSA', 'sig')).toBe(false);
  });

  it('is at fault itself as an Ed448 key whatever the algorithm, and imports as none', async () => {
    const { publicKey } = generateKeyPairSync('ed448');
    const jwk = publicKey.export({ format: 'jwk' }) as JWK;
    expect(await verificationKey(jwk, 'EdDSA', 'sig')).toBe('key');
    expect(await verificationKey(jwk, 'ES256', 'sig')).toBe('key');
  });

  it('is said to be for an algorithm, before it is imported, by the same rule', async () => {
    const ec = (await signed('ES256')).jwk;
    expect(isKeyFor(ec, 'ES256', 'sig')).toBe(true);
    expect(isKeyFor({ ...ec, alg: 'ES256', use: 'sig', key_ops: ['verify', 'sign'] }, 'ES256', 'sig')).toBe(true);
    expect(isKeyFor(ec, 'ES384', 'sig')).toBe(false);
    expect(isKeyFor({ ...ec, use: 'enc' }, 'ES256', 'sig')).toBe(false);
    expect(isKeyFor({ ...ec, d: 'secret' }, 'ES256', 'sig')).toBe(false);
  });
});

describe('why a signature check failed', () => {
  it('is the signature when the key is usable and did not sign it', async () => {
    const { token } = await signed('ES256');
    const other = (await signed('ES256')).jwk;
    expect(await outcome(token, other, 'ES256')).toBe('signature');
  });

  it('is the claim jose refused once the signature held: when, for whom, or what it is', async () => {
    const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
    const jwk = await exportJWK(publicKey);
    const failure = async (claims: Record<string, unknown>, options: { audience?: string; requiredClaims?: string[] } = {}): Promise<string> => {
      const token = await new SignJWT(claims).setProtectedHeader({ alg: 'ES256' }).sign(privateKey);
      const key = (await verificationKey(jwk, 'ES256', 'sig')) as CryptoKey;
      try {
        await jwtVerify(token, key, { algorithms: ['ES256'], currentDate: new Date(1_000_000), ...options });
        return 'verified';
      } catch (error) {
        return verificationFailure(error);
      }
    };
    expect(await failure({ exp: 999 })).toBe('expired');
    expect(await failure({ nbf: 1001 })).toBe('not-yet-valid');
    expect(await failure({ nbf: 'soon' })).toBe('malformed');
    expect(await failure({ exp: 'later' })).toBe('malformed');
    expect(await failure({ iat: 'now' })).toBe('malformed');
    expect(await failure({ aud: 'someone else' }, { audience: 'me' })).toBe('audience');
    expect(await failure({}, { audience: 'me' })).toBe('audience');
    expect(await failure({}, { requiredClaims: ['exp'] })).toBe('malformed');
    expect(await failure({ aud: 'me', exp: 1001, nbf: 999 }, { audience: 'me' })).toBe('verified');
  });

  it('is the key when the key imports and still cannot verify for the algorithm: an RSA key too short', async () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 1024 });
    const input = `${Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url')}.${Buffer.from('{}').toString('base64url')}`;
    const token = `${input}.${signWith('sha256', Buffer.from(input), privateKey).toString('base64url')}`;
    expect(await outcome(token, publicKey.export({ format: 'jwk' }) as JWK, 'RS256')).toBe('key');
  });

  it('is the token when it is no JWS a verifier reads: a critical header it does not know, or a signature that is not base64url', async () => {
    const { publicKey, privateKey } = await generateKeyPair('ES256', { extractable: true });
    const jwk = await exportJWK(publicKey);
    const signedAs = async (header: Record<string, unknown>): Promise<string> => {
      const input = `${Buffer.from(JSON.stringify(header)).toString('base64url')}.${Buffer.from('{}').toString('base64url')}`;
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey as CryptoKey, new TextEncoder().encode(input));
      return `${input}.${Buffer.from(signature).toString('base64url')}`;
    };
    const critical = await signedAs({ alg: 'ES256', crit: ['x-unknown'], 'x-unknown': 1 });
    const missing = await signedAs({ alg: 'ES256', crit: ['exp'] });
    const [header, payload] = critical.split('.');
    expect(await outcome(await signedAs({ alg: 'ES256' }), jwk, 'ES256')).toBe('verified');
    expect(await outcome(critical, jwk, 'ES256')).toBe('malformed');
    expect(await outcome(missing, jwk, 'ES256')).toBe('malformed');
    expect(await outcome(`${header}.${payload}.***`, jwk, 'ES256')).toBe('malformed');
  });

  it('is the key for anything else thrown, a value that throws when asked what it is among them', () => {
    const poison = new Proxy(
      {},
      {
        getPrototypeOf: (): never => {
          throw new Error('poisoned');
        },
      },
    );
    expect(verificationFailure(new TypeError('usages'))).toBe('key');
    expect(verificationFailure(poison)).toBe('key');
    expect(verificationFailure(undefined)).toBe('key');
  });
});

describe('a key lookup answer read once', () => {
  it('is a copy of its text, true or false, and lists of text members, and nothing else', () => {
    const answer = { kty: 'EC', crv: 'P-256', x: 'a', ext: true, key_ops: ['verify'], n: 5, nested: { a: 1 }, mixed: ['a', 1] };
    const read = jwkOf(answer);
    expect(read).toEqual({ kty: 'EC', crv: 'P-256', x: 'a', ext: true, key_ops: ['verify'] });
    answer.key_ops.push('sign');
    expect(read?.key_ops).toEqual(['verify']);
  });

  it.each([['text', 'garbage'], ['a list', [{ kty: 'EC' }]], ['nothing', null], ['a number', 7]])('is no key for %s', (_name, answer) => {
    expect(jwkOf(answer)).toBeUndefined();
  });

  it('is a key at fault itself when the object has no key type, or one that is not text', async () => {
    const ec = (await signed('ES256')).jwk;
    for (const answer of [{ ...ec, kty: undefined }, { ...ec, kty: 1 }, { keys: [ec] }]) {
      const read = jwkOf(answer) as JWK;
      expect(read.kty).toBeUndefined();
      expect(await verificationKey(read, 'ES256', 'sig')).toBe('key');
    }
  });

  it('lets a key do nothing when a member that narrows what it may do is of no kind that member is: a number, an object, nothing, or a list with something other than text or a hole in it', async () => {
    const { jwk, token } = await signed('ES256');
    const holed = ['verify'];
    holed[2] = 'verify';
    const wrong: Array<[string, unknown]> = [
      ['key_ops', ['verify', 1]],
      ['key_ops', JSON.parse('["sign", 1]') as unknown],
      ['key_ops', holed],
      ['key_ops', 7],
      ['key_ops', null],
      ['key_ops', { 0: 'verify' }],
      ['use', 5],
      ['use', ['sig']],
      ['alg', { name: 'ES256' }],
      ['d', 1],
    ];
    expect(await outcome(token, jwkOf(jwk) as JWK, 'ES256')).toBe('verified');
    for (const [name, value] of wrong) {
      const read = jwkOf({ ...jwk, [name]: value }) as JWK;
      expect([name, isKeyFor(read, 'ES256', 'sig')]).toEqual([name, false]);
      expect([name, await outcome(token, read, 'ES256')]).toEqual([name, 'key']);
    }
  });

  it('keeps no member named __proto__, so the copy is a plain key whatever the answer names', () => {
    const answer = JSON.parse('{"kty":"EC","crv":"P-256","__proto__":["verify"]}') as unknown;
    const read = jwkOf(answer) as JWK;
    expect(Object.getPrototypeOf(read)).toBe(Object.prototype);
    expect(Object.keys(read)).toEqual(['kty', 'crv']);
  });

  it('reads each member once, so a member that answers otherwise the second time is held to what it said first', () => {
    let reads = 0;
    const answer = {
      get kty(): string {
        reads += 1;
        return reads === 1 ? 'EC' : 'RSA';
      },
    };
    expect(jwkOf(answer)).toEqual({ kty: 'EC' });
    expect(reads).toBe(1);
  });

  it('throws what a member throws, for the lookup to take as one that failed', () => {
    expect(() =>
      jwkOf({
        kty: 'EC',
        get crv(): never {
          throw new Error('boom');
        },
      }),
    ).toThrow('boom');
  });
});

describe('who chose the key a token was checked under', () => {
  it('is the token when it named the key by its kid, and the source of keys when it named none', () => {
    expect(keyChosenBy('sig-1')).toBe('token');
    expect(keyChosenBy('')).toBe('token');
    expect(keyChosenBy(undefined)).toBe('source');
  });
});
