/**
 * A WIT and its WPT, checked against the request they arrived with: every binding the draft
 * defines, each refused on its own, and the WIT's refusals carried through.
 */
import { describe, expect, it } from 'vitest';
import { MemoryNonceCacheProvider } from '../../../providers/index.js';
import { base64urlEncodeFromString } from '../../../utils/base64.js';
import { PROTO_MEMBER_REFUSAL } from '../../../utils/proto-member.js';
import { coded } from '../../../utils/refusal.js';
import { createTestTrustDomain, testTrustBundles, type TestWit } from '../../spiffe/testing.js';
import { presentWorkloadProof, signWorkloadProof, type TestProofInput } from '../testing.js';
import { tokenHash } from '../token-hash.js';
import { checkWorkloadProof, workloadProofSettings, type PresentedWorkloadProof, type WorkloadProofOptions } from '../workload-proof.js';

const T0 = Date.parse('2026-11-17T09:00:00Z');
const TARGET = 'https://gateway.prod.example/mcp';
const TXN = 'eyJ0eXAiOiJ0eG4rand0In0.eyJ0eG4iOiJ0LTEifQ.c2ln';

const setup = async () => {
  const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
  const wit = await domain.issueWit({ path: '/ns/agents/sa/planner' });
  const settings = workloadProofSettings(
    { targets: ['https://gateway.prod.example', 'https://gw.internal.example:8443'], replay: new MemoryNonceCacheProvider() },
    { bundles: testTrustBundles(domain), toleranceSec: 5, timeoutMs: 5000 },
  );
  const check = (presented: PresentedWorkloadProof, at = T0) => checkWorkloadProof(presented, settings, () => at);
  const present = (input: Partial<TestProofInput> = {}, holder: TestWit = wit) =>
    presentWorkloadProof(holder, { target: TARGET, method: 'POST', ...input }, { now: () => T0 });
  return { domain, wit, settings, check, present };
};

const refused = (reason: string, code: Parameters<typeof coded>[0]) => ({ ok: false, reason, ...coded(code) });

describe('a WIT with its proof, for the request they arrived with', () => {
  it('verifies the workload, the key it proved it holds, and the transaction token the proof bound', async () => {
    const { wit, check, present } = await setup();
    const checked = await check(await present({ transactionToken: TXN }));
    if (!checked.ok) throw new Error(`refused: ${checked.reason}`);
    expect(checked.verified.spiffeId.id).toBe(wit.spiffeId);
    expect(checked.verified.expiresAt).toBe(T0 / 1000 + 3600);
    expect(checked.verified.transactionToken).toBe(await tokenHash(TXN));
    expect(checked.verified.keyThumbprint).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('takes a proof that states no method, which the draft does not define', async () => {
    const { wit, check } = await setup();
    const proof = await signWorkloadProof(wit, { target: TARGET }, { now: () => T0 });
    expect((await check({ wit: wit.token, proof, request: { method: 'POST', path: '/mcp' } })).ok).toBe(true);
  });

  it('takes a proof for any origin the verifier is addressed at, and a request whose path carries a query', async () => {
    const { check, present } = await setup();
    expect((await check(await present({ target: 'https://gw.internal.example:8443/mcp' }))).ok).toBe(true);
    const presented = await present();
    expect((await check({ ...presented, request: { ...presented.request, path: '/mcp?session=1' } })).ok).toBe(true);
  });

  it.each<[string, string, string]>([
    ['the origin alone, for the root', 'https://gateway.prod.example', '/'],
    ['the origin in another case and with its default port', 'HTTPS://Gateway.Prod.Example:443/mcp', '/mcp'],
    ['a path with an escape, written as the request wrote it', 'https://gateway.prod.example/a%20b/%7Euser', '/a%20b/%7Euser'],
    ['a path with dots that make no dot segment', 'https://gateway.prod.example/v1.2/.well-known/...', '/v1.2/.well-known/...'],
  ])('takes a proof that names %s', async (_name, aud, path) => {
    const { check, present } = await setup();
    const presented = await present({ claims: { aud } });
    expect((await check({ ...presented, request: { ...presented.request, path } })).ok).toBe(true);
  });
});

describe('a proof bound to something else than this request', () => {
  it.each<[string, string]>([
    ['another path', 'https://gateway.prod.example/admin'],
    ['another origin', 'https://other.example/mcp'],
    ['the same host by plain http', 'http://gateway.prod.example/mcp'],
    ['another port', 'https://gateway.prod.example:8443/mcp'],
  ])('is refused for its audience when it names %s', async (_name, target) => {
    const { check, present } = await setup();
    const presented = await present({ target });
    expect(await check({ ...presented, request: { ...presented.request, path: '/mcp' } })).toEqual(refused('proof-audience', 'audience_mismatch'));
  });

  it.each<[string, unknown]>([
    ['a query', `${TARGET}?a=1`],
    ['a fragment', `${TARGET}#a`],
    ['a user', 'https://user@gateway.prod.example/mcp'],
    ['a list with no target of this request', ['https://other.example/mcp']],
  ])('is refused for its audience when it carries %s', async (_name, aud) => {
    const { check, present } = await setup();
    expect(await check(await present({ claims: { aud } }))).toEqual(refused('proof-audience', 'audience_mismatch'));
  });

  it.each<[string, string, string]>([
    ['a path a parser would fold into the request’s', 'https://gateway.prod.example/x/../mcp', '/mcp'],
    ['an encoded dot segment a parser would fold', 'https://gateway.prod.example/x/%2e%2e/mcp', '/mcp'],
    ['the request’s path with a letter escaped', 'https://gateway.prod.example/%6dcp', '/mcp'],
    ['the request’s path with an escape in another case', 'https://gateway.prod.example/a%2fb', '/a%2Fb'],
    ['the request’s path without its trailing slash', 'https://gateway.prod.example/mcp', '/mcp/'],
    ['a space before it, which a parser would trim', ' https://gateway.prod.example/mcp', '/mcp'],
    ['a tab within it, which a parser would drop', 'https://gateway.prod.example/m\tcp', '/mcp'],
    ['a backslash, which a parser would read as a slash', 'https://gateway.prod.example\\mcp', '/mcp'],
  ])('is refused for its audience when it names %s: the path is compared as it was written', async (_name, aud, path) => {
    const { check, present } = await setup();
    const presented = await present({ claims: { aud } });
    expect(await check({ ...presented, request: { ...presented.request, path } })).toEqual(refused('proof-audience', 'audience_mismatch'));
  });

  it('is refused for its method when it states another', async () => {
    const { check, present } = await setup();
    const presented = await present({ method: 'GET' });
    expect(await check({ ...presented, request: { ...presented.request, method: 'POST' } })).toEqual(refused('proof-method', 'workload_proof_unbound'));
  });

  it('is refused when it rides with another WIT than the one it was made for', async () => {
    const { domain, check, present } = await setup();
    const presented = await present();
    // The same workload's next WIT, confirming another key, with the proof made for the first.
    const next = await domain.issueWit({ path: '/ns/agents/sa/planner' });
    expect(await check({ ...presented, wit: next.token })).toEqual(refused('proof-signature', 'invalid_proof'));
    // A proof signed with the right key that names another WIT's hash.
    expect(await check(await present({ claims: { wth: await tokenHash(next.token) } }))).toEqual(refused('proof-identity-token', 'workload_proof_unbound'));
  });

  it('is refused when it binds another transaction token, none, or one the request does not carry', async () => {
    const { check, present } = await setup();
    const bound = await present({ transactionToken: TXN });
    expect(await check({ ...bound, request: { ...bound.request, transactionToken: `${TXN}x` } })).toEqual(refused('proof-transaction-token', 'workload_proof_unbound'));
    const { transactionToken: _dropped, ...without } = bound.request;
    expect(await check({ ...bound, request: without })).toEqual(refused('proof-transaction-token', 'workload_proof_unbound'));
    const unbound = await present();
    expect(await check({ ...unbound, request: { ...unbound.request, transactionToken: TXN } })).toEqual(refused('proof-transaction-token', 'workload_proof_unbound'));
  });

  it('is refused unless it binds exactly the other tokens the request carries', async () => {
    const { check, present } = await setup();
    const bound = await present({ otherTokens: { 'X-User-Token': ' user-1 ' } });
    expect((await check(bound)).ok).toBe(true);
    expect(await check({ ...bound, request: { ...bound.request, otherTokens: { 'x-user-token': 'user-2' } } })).toEqual(
      refused('proof-other-tokens', 'workload_proof_unbound'),
    );
    expect(await check({ ...bound, request: { ...bound.request, otherTokens: {} } })).toEqual(refused('proof-other-tokens', 'workload_proof_unbound'));
    const unbound = await present();
    expect(await check({ ...unbound, request: { ...unbound.request, otherTokens: { 'x-user-token': 'user-1' } } })).toEqual(
      refused('proof-other-tokens', 'workload_proof_unbound'),
    );
    // As many tokens as the request carries, and the same value, under another field's name.
    expect(await check({ ...bound, request: { ...bound.request, otherTokens: { 'x-act-token': ' user-1 ' } } })).toEqual(
      refused('proof-other-tokens', 'workload_proof_unbound'),
    );
  });
});

describe('a proof that names an alias the operator configured', () => {
  /** The URI callers address the verifier by, at an ingress that rewrites its path to `/mcp`. */
  const ALIAS = 'https://api.example.com/agents/planner/mcp';

  const behind = async (addressedBy: Pick<WorkloadProofOptions, 'targets' | 'aliases'>) => {
    const domain = await createTestTrustDomain('prod.example', { now: () => T0 });
    const wit = await domain.issueWit({ path: '/ns/agents/sa/planner' });
    const settings = workloadProofSettings({ ...addressedBy, replay: new MemoryNonceCacheProvider() }, { bundles: testTrustBundles(domain), toleranceSec: 5, timeoutMs: 5000 });
    /** What a proof whose `aud` is exactly `aud` is taken for, on a request that arrived on `path`. */
    return async (aud: unknown, path = '/mcp') => {
      const presented = await presentWorkloadProof(wit, { target: TARGET, method: 'POST', claims: { aud } }, { now: () => T0 });
      return checkWorkloadProof({ ...presented, request: { ...presented.request, path } }, settings, () => T0);
    };
  };

  it('is taken on the path the ingress rewrote its request to, by a verifier addressed at no origin at all', async () => {
    const arriving = await behind({ aliases: [ALIAS] });
    expect((await arriving(ALIAS)).ok).toBe(true);
    expect((await arriving(['https://other.example/mcp', ALIAS])).ok).toBe(true);
    // The alias is the operator's word for this verifier, whatever path the ingress hands the request on by.
    expect((await arriving(ALIAS, '/internal/mcp?session=1')).ok).toBe(true);
  });

  it.each<[string, string]>([
    ['a trailing slash more', `${ALIAS}/`],
    ['its host in another case', 'https://API.example.com/agents/planner/mcp'],
    ['its default port written out', 'https://api.example.com:443/agents/planner/mcp'],
    ['a path under it', `${ALIAS}/tools`],
    ['a path it is under', 'https://api.example.com/agents/planner'],
    ['a path a parser would fold into it', 'https://api.example.com/agents/planner/x/../mcp'],
    ['its origin with the path the request arrived on', 'https://api.example.com/mcp'],
    ['a query after it', `${ALIAS}?a=1`],
  ])('is refused for its audience with %s: an alias is matched character for character, and is no prefix', async (_name, aud) => {
    const arriving = await behind({ aliases: [ALIAS] });
    expect(await arriving(aud)).toEqual(refused('proof-audience', 'audience_mismatch'));
  });

  it('stands beside the origins: a proof names either, each by its own rule', async () => {
    const arriving = await behind({ targets: ['https://gateway.prod.example'], aliases: [ALIAS] });
    expect((await arriving('https://gateway.prod.example/mcp')).ok).toBe(true);
    expect((await arriving(ALIAS)).ok).toBe(true);
    expect(await arriving('https://gateway.prod.example/agents/planner/mcp')).toEqual(refused('proof-audience', 'audience_mismatch'));
  });

  it('is still refused on a path with a dot segment, and for every other binding', async () => {
    const arriving = await behind({ aliases: [ALIAS] });
    expect(await arriving(ALIAS, '/x/../mcp')).toEqual(refused('proof-request', 'workload_malformed'));
  });
});

describe('a proof that is not one', () => {
  it.each<[string, Partial<TestProofInput>]>([
    ['no type', { header: { typ: undefined } }],
    ['the type of a WIT', { header: { typ: 'wit+jwt' } }],
    ['no jti', { claims: { jti: undefined } }],
    ['an empty jti', { claims: { jti: '' } }],
    ['a jti too long to be one', { claims: { jti: 'j'.repeat(257) } }],
    ['no wth', { claims: { wth: undefined } }],
    ['no expiry', { claims: { exp: undefined } }],
    ['no audience', { claims: { aud: undefined } }],
    ['a tth that is no text', { claims: { tth: 1 } }],
    ['an htm that is no text', { claims: { htm: ['POST'] } }],
    ['an oth that is a list', { claims: { oth: ['x'] } }],
    ['an oth naming a field in capitals', { claims: { oth: { 'X-User-Token': 'h' } } }],
    ['an oth naming one field well and one in capitals', { claims: { oth: { 'x-user-token': 'h', 'X-Act-Token': 'h' } } }],
    ['an oth whose hash is no text', { claims: { oth: { 'x-user-token': 1 } } }],
  ])('is malformed with %s', async (_name, input) => {
    const { check, present } = await setup();
    expect(await check(await present(input))).toEqual(refused('proof-malformed', 'workload_malformed'));
  });

  it('is malformed when it names a member twice, and says so when the member is __proto__', async () => {
    const { wit, check } = await setup();
    const header = base64urlEncodeFromString('{"alg":"ES256","typ":"wpt+jwt"}');
    const request = { method: 'POST', path: '/mcp' };
    expect(await check({ wit: wit.token, proof: `${header}.${base64urlEncodeFromString('{"jti":"a","jti":"b"}')}.c2ln`, request })).toEqual(
      refused('proof-malformed', 'workload_malformed'),
    );
    expect(await check({ wit: wit.token, proof: `${header}.${base64urlEncodeFromString('{"jti":"a","__proto__":{"exp":1}}')}.c2ln`, request })).toEqual({
      ...refused('proof-malformed', 'workload_malformed'),
      detail: PROTO_MEMBER_REFUSAL,
    });
  });

  it('is refused for its algorithm unless it is the one the WIT confirms, string for string', async () => {
    const { wit, check } = await setup();
    const [, claims = '', signature = ''] = (await signWorkloadProof(wit, { target: TARGET }, { now: () => T0 })).split('.');
    for (const alg of ['es256', 'ES384', 'none']) {
      const proof = `${base64urlEncodeFromString(JSON.stringify({ alg, typ: 'wpt+jwt' }))}.${claims}.${signature}`;
      expect(await check({ wit: wit.token, proof, request: { method: 'POST', path: '/mcp' } })).toEqual(refused('proof-algorithm', 'invalid_proof'));
    }
  });

  it('is refused when another key signed it', async () => {
    const { domain, wit, check } = await setup();
    const other = await domain.issueWit({ path: '/ns/agents/sa/planner' });
    const proof = await signWorkloadProof({ ...other, token: wit.token }, { target: TARGET }, { now: () => T0 });
    expect(await check({ wit: wit.token, proof, request: { method: 'POST', path: '/mcp' } })).toEqual(refused('proof-signature', 'invalid_proof'));
  });

  it('is held to its expiry, within the clock skew allowed, and to the longest lifetime accepted', async () => {
    const { check, present } = await setup();
    const presented = await present({ ttlSec: 60 });
    expect((await check(presented, T0 + 64_000)).ok).toBe(true);
    expect(await check(await present({ ttlSec: 60 }), T0 + 65_000)).toEqual(refused('proof-expired', 'workload_expired'));
    expect((await check(await present({ ttlSec: 300 }))).ok).toBe(true);
    expect(await check(await present({ ttlSec: 301 }))).toEqual(refused('proof-lifetime', 'workload_malformed'));
    expect(await check(await present({ claims: { nbf: T0 / 1000 + 60 } }))).toEqual(refused('proof-not-yet-valid', 'workload_not_yet_valid'));
  });

  it.each<[string, unknown]>([
    ['no object', 'POST /mcp'],
    ['nothing', null],
    ['a method that is no token', { method: 'PO ST', path: '/mcp' }],
    ['a path with no leading slash', { method: 'POST', path: 'mcp' }],
    ['a path with a dot segment', { method: 'POST', path: '/x/../mcp' }],
    ['a path with an encoded dot segment', { method: 'POST', path: '/x/%2e%2e/mcp' }],
    ['a path with a dot segment half encoded', { method: 'POST', path: '/x/.%2E/mcp' }],
    ['a path with a single dot segment', { method: 'POST', path: '/./mcp' }],
    ['a path that ends in a dot segment, before its query', { method: 'POST', path: '/mcp/%2e?session=1' }],
    ['a transaction token that is no text', { method: 'POST', path: '/mcp', transactionToken: 1 }],
    ['other tokens by a name in capitals', { method: 'POST', path: '/mcp', otherTokens: { 'X-A': 'a' } }],
    ['other tokens that are no text', { method: 'POST', path: '/mcp', otherTokens: { 'x-a': 1 } }],
    ['other tokens given as text, not by name', { method: 'POST', path: '/mcp', otherTokens: 'x' }],
  ])('is refused when the host hands over a request that is %s', async (_name, request) => {
    const { check, present } = await setup();
    const presented = await present();
    expect(await check({ ...presented, request: request as PresentedWorkloadProof['request'] })).toEqual(refused('proof-request', 'workload_malformed'));
  });

  it('is refused for a request on a path with a dot segment even when it names that very path', async () => {
    const { check, present } = await setup();
    for (const path of ['/x/../mcp', '/x/%2e%2e/mcp']) {
      const presented = await present({ claims: { aud: `https://gateway.prod.example${path}` } });
      expect(await check({ ...presented, request: { ...presented.request, path } })).toEqual(refused('proof-request', 'workload_malformed'));
    }
  });

  it('carries the WIT’s own refusal, and checks no proof of a WIT that did not verify', async () => {
    const { domain, check, present } = await setup();
    const forged = await present({}, await (await createTestTrustDomain('prod.example', { now: () => T0 })).issueWit({ path: '/ns/agents/sa/planner' }));
    expect(await check(forged)).toEqual(refused('wit-trust-domain', 'key_not_authorized'));
    const expired = await present({}, await domain.issueWit({ path: '/ns/agents/sa/planner', ttlSec: 60 }));
    expect(await check(expired, T0 + 120_000)).toEqual(refused('wit-expired', 'workload_expired'));
  });
});
