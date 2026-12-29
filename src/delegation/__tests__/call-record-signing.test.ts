/**
 * Signing a call record, and checking its signature against the DID document of the server that
 * signed it (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"): what the signer writes,
 * what it refuses to write, and each way the signature or the document that checks it can fail.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import type { AgentIdentity } from '../../providers/base.js';
import { documentOf, methodOf } from '../../__tests__/utils/did-documents.js';
import { keyOf } from '../../__tests__/utils/delegation-credentials.js';
import { forgedJws, IDENTITY } from '../../__tests__/utils/small-order.js';
import {
  callRecordArgsMatch,
  callRecordKey,
  canonicalArgumentsOf,
  readCallRecord,
  signCallRecord,
  stoppedRecordId,
  verifyCallRecordSignature,
  type CallRecordCall,
  type CallRecordStop,
} from '../index.js';
import type { DIDDocument, DIDResolver } from '../vc-verifier.types.js';
import { anAgent, NOW, SHOP, serverAt, WALLET } from './helpers/grant-requests.js';

const SECRET = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const GRANT = 'urn:uuid:3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d';
const ARGUMENTS = { note: 'buy milk', done: false };

let key: AgentIdentity;
let document: DIDDocument;
let agent: string;

beforeAll(async () => {
  ({ key, document } = await serverAt());
  agent = await anAgent();
});

const signer = () => ({ did: SHOP, kid: key.kid, privateKey: key.privateKey });
const call = (changed: Partial<CallRecordCall> = {}): CallRecordCall => ({
  wallet: WALLET,
  grant: GRANT,
  agent,
  scopes: ['notes:write'],
  outcome: 'allowed',
  arguments: canonicalArgumentsOf(ARGUMENTS)!,
  at: NOW,
  ...changed,
});
const stop = (changed: Partial<CallRecordStop> = {}): CallRecordStop => ({ wallet: WALLET, grant: GRANT, agent, at: NOW, ...changed });
const payloadOf = (jws: string): Record<string, unknown> => JSON.parse(Buffer.from(jws.split('.')[1]!, 'base64url').toString('utf8'));

describe('canonicalArgumentsOf', () => {
  it('gives the RFC 8785 bytes of the arguments, and of none the bytes of {}', () => {
    expect(Buffer.from(canonicalArgumentsOf({ b: 1, a: [true] })!).toString()).toBe('{"a":[true],"b":1}');
    expect(Buffer.from(canonicalArgumentsOf(undefined)!).toString()).toBe('{}');
  });

  it('gives none for what cannot be canonicalized, and does not throw', () => {
    const loop: Record<string, unknown> = {};
    loop.self = loop;
    expect(canonicalArgumentsOf(loop)).toBeUndefined();
    expect(canonicalArgumentsOf({ n: 10n })).toBeUndefined();
  });
});

describe('signCallRecord', () => {
  it('writes a record the reader reads, for an allowed call', async () => {
    const jws = await signCallRecord(call(), signer(), SECRET);
    const reading = await readCallRecord(jws);
    expect(reading).toMatchObject({ read: true, record: { kid: key.kid, iss: SHOP, aud: WALLET, grant: GRANT, agent, event: 'call', scopes: ['notes:write'], outcome: 'allowed', iat: NOW } });
    expect(payloadOf(jws)).not.toHaveProperty('reason');
  });

  it('writes the scopes in order, each once', async () => {
    const jws = await signCallRecord(call({ scopes: ['notes:write', 'notes:read', 'notes:write'] }), signer(), SECRET);
    expect(payloadOf(jws).scopes).toEqual(['notes:read', 'notes:write']);
  });

  it('writes a refused call with its reason', async () => {
    const jws = await signCallRecord(call({ outcome: 'refused', reason: 'delegation_revoked' }), signer(), SECRET);
    expect(payloadOf(jws)).toMatchObject({ outcome: 'refused', reason: 'delegation_revoked' });
  });

  it('writes a new id for each call, 18 random bytes', async () => {
    const [one, two] = await Promise.all([signCallRecord(call(), signer(), SECRET), signCallRecord(call(), signer(), SECRET)]);
    expect(payloadOf(one).jti).toMatch(/^[A-Za-z0-9_-]{24}$/);
    expect(payloadOf(one).jti).not.toBe(payloadOf(two).jti);
  });

  it('writes the keyed hash of the arguments, which only the key of that record opens', async () => {
    const jws = await signCallRecord(call(), signer(), SECRET);
    const { jti, args } = payloadOf(jws) as { jti: string; args: string };
    const revealed = await callRecordKey(SECRET, { iss: SHOP, grant: GRANT, jti });
    expect(await callRecordArgsMatch(args, revealed, ARGUMENTS)).toBe(true);
    expect(await callRecordArgsMatch(args, revealed, { note: 'buy bread', done: false })).toBe(false);
    const other = await signCallRecord(call(), signer(), SECRET);
    expect(await callRecordArgsMatch(args, await callRecordKey(SECRET, { iss: SHOP, grant: GRANT, jti: payloadOf(other).jti as string }), ARGUMENTS)).toBe(false);
  });

  it('signs a record of a grant of 2,000 characters, and its arguments are still checked by the record\'s key', async () => {
    const grant = `urn:example:${'g'.repeat(1988)}`;
    const jws = await signCallRecord(call({ grant }), signer(), SECRET);
    const { jti, args } = payloadOf(jws) as { jti: string; args: string };
    expect(await callRecordArgsMatch(args, await callRecordKey(SECRET, { iss: SHOP, grant, jti }), ARGUMENTS)).toBe(true);
  });

  it('writes a stopped record with the id that follows from the grant, and no scopes, outcome or args', async () => {
    const jws = await signCallRecord(stop(), signer(), SECRET);
    expect(payloadOf(jws)).toEqual({ iss: SHOP, aud: WALLET, jti: await stoppedRecordId(GRANT), iat: NOW, grant: GRANT, agent, event: 'stopped' });
    expect(await readCallRecord(jws)).toMatchObject({ read: true });
    expect(await signCallRecord(stop(), signer(), SECRET)).toBe(jws);
  });

  it('writes the header of the format and no other member', async () => {
    const [header] = (await signCallRecord(call(), signer(), SECRET)).split('.');
    expect(JSON.parse(Buffer.from(header!, 'base64url').toString())).toEqual({ alg: 'EdDSA', typ: 'kya-call-record+jwt', kid: key.kid });
  });

  it.each<[string, () => Parameters<typeof signCallRecord>, RegExp]>([
    ['a kid that is no method of the DID', () => [call(), { ...signer(), kid: 'did:web:other.example#key-1' }, SECRET], /kid/],
    ['a DID that names no host', () => [call(), { ...signer(), did: 'did:key:z6Mk', kid: 'did:key:z6Mk#k' }, SECRET], /iss/],
    ['no scope', () => [call({ scopes: [] }), signer(), SECRET], /scopes/],
    ['a scope with a wildcard', () => [call({ scopes: ['notes:*'] }), signer(), SECRET], /scopes/],
    ['seventeen scopes', () => [call({ scopes: Array.from({ length: 17 }, (_, n) => `notes:${String.fromCharCode(97 + n)}`) }), signer(), SECRET], /scopes/],
    ['a grant that is a bare UUID', () => [call({ grant: '3f2b8c64-5d1e-4a7b-9c0d-1e2f3a4b5c6d' }), signer(), SECRET], /grant/],
    ['a wallet that is no DID', () => [call({ wallet: 'https://wallet.example' }), signer(), SECRET], /aud/],
    ['a refusal with no reason', () => [call({ outcome: 'refused' }), signer(), SECRET], /reason/],
    ['an allowed call with a reason', () => [call({ reason: 'delegation_revoked' }), signer(), SECRET], /reason/],
    ['a time that is no whole number', () => [call({ at: NOW + 0.5 }), signer(), SECRET], /iat/],
    ['a secret of 31 bytes', () => [call(), signer(), new Uint8Array(31)], /secret/],
  ])('throws a TypeError for %s, naming it', async (_what, args, member) => {
    const sign = signCallRecord(...args());
    await expect(sign).rejects.toThrow(TypeError);
    await expect(signCallRecord(...args())).rejects.toThrow(member);
  });
});

describe('verifyCallRecordSignature', () => {
  const asked: string[] = [];
  const resolving = (found: DIDDocument | null): DIDResolver => ({
    resolve: async (did) => {
      asked.push(did);
      return found;
    },
  });
  const record = () => signCallRecord(call(), signer(), SECRET);

  it('holds under the key the server lists under assertionMethod, read from the DID the record names', async () => {
    asked.length = 0;
    expect(await verifyCallRecordSignature(await record(), { didResolver: resolving(document) })).toEqual({ valid: true });
    expect(asked).toEqual([SHOP]);
  });

  it('holds for a stopped record', async () => {
    expect(await verifyCallRecordSignature(await signCallRecord(stop(), signer(), SECRET), { didResolver: resolving(document) })).toEqual({ valid: true });
  });

  it('refuses a record another key signed', async () => {
    const other = await keyOf(SHOP, 'key-1');
    const jws = await signCallRecord(call(), { did: SHOP, kid: key.kid, privateKey: other.privateKey }, SECRET);
    expect(await verifyCallRecordSignature(jws, { didResolver: resolving(document) })).toMatchObject({ valid: false, code: 'invalid_proof', transient: false });
  });

  it('refuses a record changed after it was signed', async () => {
    const [header, payload, signature] = (await record()).split('.') as [string, string, string];
    const changed = Buffer.from(JSON.stringify({ ...payloadOf(`${header}.${payload}.x`), scopes: ['notes:delete'] })).toString('base64url');
    expect(await verifyCallRecordSignature(`${header}.${changed}.${signature}`, { didResolver: resolving(document) })).toMatchObject({ valid: false, code: 'invalid_proof' });
  });

  it('refuses a key the server keeps for signing in', async () => {
    const login = documentOf({ verificationMethod: [methodOf(key)], authentication: [key.kid] }, SHOP);
    expect(await verifyCallRecordSignature(await record(), { didResolver: resolving(login) })).toMatchObject({ valid: false, code: 'key_not_authorized', transient: false });
  });

  it('refuses a kid the document does not list', async () => {
    const without = documentOf({ verificationMethod: [], assertionMethod: [] }, SHOP);
    expect(await verifyCallRecordSignature(await record(), { didResolver: resolving(without) })).toMatchObject({ valid: false, code: 'key_not_authorized' });
  });

  it('reads the document anew for a key the kept copy does not have', async () => {
    const before = documentOf({ verificationMethod: [], assertionMethod: [] }, SHOP);
    const didResolver: DIDResolver = { resolve: async () => before, resolveAnew: async () => document };
    expect(await verifyCallRecordSignature(await record(), { didResolver })).toEqual({ valid: true });
  });

  it('refuses a key of small order, under which one signature holds for every record', async () => {
    const small = documentOf({ verificationMethod: [methodOf({ ...key, publicKey: Buffer.from(IDENTITY).toString('base64') })], assertionMethod: [key.kid] }, SHOP);
    const forged = forgedJws({ alg: 'EdDSA', typ: 'kya-call-record+jwt', kid: key.kid }, JSON.stringify(payloadOf(await record())));
    expect(await readCallRecord(forged)).toMatchObject({ read: true });
    expect(await verifyCallRecordSignature(forged, { didResolver: resolving(small) })).toMatchObject({ valid: false, code: 'did_invalid' });
  });

  it('refuses what is no record, reading no document', async () => {
    asked.length = 0;
    expect(await verifyCallRecordSignature('a.b.c', { didResolver: resolving(document) })).toMatchObject({ valid: false, code: 'invalid_proof' });
    expect(asked).toEqual([]);
  });

  it('says a document that could not be read may be read later', async () => {
    expect(await verifyCallRecordSignature(await record(), { didResolver: resolving(null) })).toMatchObject({ valid: false, code: 'did_unavailable', transient: true });
  });

  it('keeps the words of a resolver that throws to the log', async () => {
    const didResolver: DIDResolver = { resolve: async () => { throw new Error('connect ECONNREFUSED 10.0.0.7'); } };
    const verdict = await verifyCallRecordSignature(await record(), { didResolver });
    expect(verdict).toMatchObject({ valid: false, code: 'did_unavailable', transient: true });
    expect(JSON.stringify(verdict)).not.toContain('10.0.0.7');
  });

  it('stops waiting for a document at its deadline', async () => {
    const didResolver: DIDResolver = { resolve: () => new Promise(() => {}) };
    expect(await verifyCallRecordSignature(await record(), { didResolver, timeoutMs: 20 })).toMatchObject({ valid: false, code: 'deadline_exceeded', transient: true });
  });

  it('names the call record in its reasons, not a grant request', async () => {
    const other = await keyOf(SHOP, 'key-1');
    const jws = await signCallRecord(call(), { did: SHOP, kid: key.kid, privateKey: other.privateKey }, SECRET);
    const verdict = await verifyCallRecordSignature(jws, { didResolver: resolving(document) });
    expect(JSON.stringify(verdict)).toMatch(/call record/i);
    expect(JSON.stringify(verdict)).not.toMatch(/grant request/i);
  });
});
