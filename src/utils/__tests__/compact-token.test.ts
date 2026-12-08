import { describe, expect, it } from 'vitest';
import { compactTokenDigest, readCompactToken } from '../compact-token.js';
import { textDigest } from '../digest.js';
import { respellings } from './helpers/respellings.js';
import { PROTO_MEMBER_REFUSAL, ProtoMemberError } from '../proto-member.js';

/** A part of a compact token: `text`, as UTF-8 bytes in base64url. */
const part = (text: string): string => Buffer.from(text, 'utf8').toString('base64url');
/** A compact token of a header and claims written as text, and a signature that is never checked here. */
const token = (header: string, claims: string, signature = 'c2ln'): string => `${part(header)}.${part(claims)}.${signature}`;

describe('what a compact token says', () => {
  it('is its header and its claims, each as JSON reads it, and its signature is not read', () => {
    const claims = { iss: 'https://idp.example', aud: ['a', 'b'], nested: { list: [{ a: 1 }, { a: 2 }] }, note: 'Café 日本 🚀' };
    expect(readCompactToken(token('{"alg":"ES256","kid":"k1"}', JSON.stringify(claims), 'not even base64url!'))).toEqual({
      header: { alg: 'ES256', kid: 'k1' },
      claims,
    });
  });

  it('reads an empty signature, as an unsecured token has: nothing is verified here', () => {
    expect(readCompactToken(token('{"alg":"none"}', '{}', ''))).toEqual({ header: { alg: 'none' }, claims: {} });
  });

  it.each<[string, string]>([
    ['the header names a member twice', token('{"alg":"ES256","alg":"none"}', '{}')],
    ['the claims name a member twice', token('{"alg":"ES256"}', '{"sub":"a","sub":"b"}')],
    ['a nested object names a member twice', token('{"alg":"ES256"}', '{"tctx":{"purpose":"read","purpose":"write"}}')],
    ['a member is named twice once its escapes are read', token('{"alg":"ES256"}', '{"aud":"a","\\u0061ud":"b"}')],
    ['the header is not JSON', token('{alg:ES256}', '{}')],
    ['the claims are not JSON', token('{"alg":"ES256"}', 'not json')],
    ['the header is a list', token('["ES256"]', '{}')],
    ['the claims are a string', token('{"alg":"ES256"}', '"claims"')],
    ['the claims are null', token('{"alg":"ES256"}', 'null')],
    ['the claims are a number', token('{"alg":"ES256"}', '7')],
    ['it is two parts', `${part('{"alg":"ES256"}')}.${part('{}')}`],
    ['it is four parts', `${token('{"alg":"ES256"}', '{}')}.more`],
    ['it is one part', part('{"alg":"ES256"}')],
    ['it is empty', ''],
    ['its header is empty', `.${part('{}')}.c2ln`],
  ])('is not read when %s', (_name, compact) => {
    expect(() => readCompactToken(compact)).toThrow(SyntaxError);
  });

  // What reads the bytes throws its own error, and every caller takes any throw for a token not read.
  it.each<[string, string]>([
    ['the claims are not UTF-8', `${part('{"alg":"ES256"}')}.${Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]).toString('base64url')}.c2ln`],
    ['the header is not base64url', `!!!.${part('{}')}.c2ln`],
    ['the header is padded', `${part('{"alg":"ES256"}')}=.${part('{}')}.c2ln`],
    ['the header is written in the base64 alphabet', `${Buffer.from('{"alg":"ES256?>"}').toString('base64')}.${part('{}')}.c2ln`],
  ])('is not read when %s', (_name, compact) => {
    expect(() => readCompactToken(compact)).toThrow();
  });

  it('names the same member in its header and in its claims without naming it twice', () => {
    expect(readCompactToken(token('{"typ":"JWT"}', '{"typ":"other"}'))).toEqual({ header: { typ: 'JWT' }, claims: { typ: 'other' } });
  });

  it('names a member once in each of two objects of one list without naming it twice', () => {
    expect(readCompactToken(token('{"alg":"ES256"}', '{"list":[{"a":1},{"a":2}]}')).claims).toEqual({ list: [{ a: 1 }, { a: 2 }] });
  });

  // JSON.parse keeps a member named __proto__ as the object's own, and a copy made by assignment drops it.
  it.each<[string, string]>([
    ['its header holds', token('{"alg":"ES256","__proto__":{"kid":"k2"}}', '{}')],
    ['its claims hold', token('{"alg":"ES256"}', '{"iss":"https://idp.example","__proto__":{"sub":"admin"}}')],
    ['an object nested in its claims holds', token('{"alg":"ES256"}', '{"events":{"https://events.example/a":{"__proto__":{"current_status":"retired"}}}}')],
    ['an object in a list of its claims holds', token('{"alg":"ES256"}', '{"list":[{"a":1},{"__proto__":null}]}')],
    ['its claims hold, once their escapes are read,', token('{"alg":"ES256"}', '{"\\u005f_proto__":{"sub":"admin"}}')],
  ])('is not read when %s a member named __proto__, and says so in words of its own', (_name, compact) => {
    expect(() => readCompactToken(compact)).toThrow(SyntaxError);
    expect(() => readCompactToken(compact)).toThrow(new ProtoMemberError());
    expect(new ProtoMemberError()).toMatchObject({ name: 'ProtoMemberError', message: PROTO_MEMBER_REFUSAL });
    expect(PROTO_MEMBER_REFUSAL).toBe('A member is named "__proto__", which a copy drops without a word');
  });

  it('reads __proto__ where it is a value, or part of a name, and not a name', () => {
    expect(readCompactToken(token('{"alg":"ES256"}', '{"jti":"__proto__","__proto":1,"proto__":2}')).claims).toEqual({ jti: '__proto__', __proto: 1, proto__: 2 });
  });
});

describe('the digest of a compact token', () => {
  /** A token as an issuer writes it, its 64-byte signature in base64url without padding. */
  const written = token('{"alg":"ES256"}', '{"sub":"w"}', Buffer.alloc(64, 7).toString('base64url'));

  it('is that of its text, as its issuer wrote it', async () => {
    expect(await compactTokenDigest(written)).toBe(await textDigest(written));
  });

  it('is the same for every spelling of the signature a JWS library reads as the same bytes', async () => {
    for (const [name, spelled] of Object.entries(respellings(written))) {
      expect([name, await compactTokenDigest(spelled)]).toEqual([name, await textDigest(written)]);
    }
  });

  it('tells two signatures apart by their bytes', async () => {
    const other = token('{"alg":"ES256"}', '{"sub":"w"}', Buffer.alloc(64, 8).toString('base64url'));
    expect(await compactTokenDigest(other)).not.toBe(await compactTokenDigest(written));
  });

  it('takes its header and its claims as they were handed over, since the signature covers them so', async () => {
    const [header, claims, signature] = written.split('.') as [string, string, string];
    expect(await compactTokenDigest(`${header}=.${claims}.${signature}`)).toBe(await textDigest(`${header}=.${claims}.${signature}`));
  });

  it('is that of the text as handed over when its signature is not base64url, as no key verifies', async () => {
    for (const unread of [token('{}', '{}', 'not base64url!'), token('{}', '{}', 'A'), 'no dots at all']) {
      expect(await compactTokenDigest(unread)).toBe(await textDigest(unread));
    }
  });
});

