/**
 * The call record vectors (`conformance/call-record/vectors.json`) each turn on one rule, so each is
 * held here to what the reference reads it with; the keys and tags are checked against Node's own
 * HKDF and HMAC, not the library's; every record that is read has a signature by the server's key; and
 * the committed file is what its generator writes.
 */

import { createHash, createHmac, createPublicKey, hkdfSync, verify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  CALL_RECORD_REASONS,
  callRecordArgsMatch,
  callRecordFault,
  callRecordKey,
  readCallRecord,
  stoppedRecordId,
  callRecordServerOnWeb,
  verifyCallRecordSignature,
  type CallRecordGrant,
} from '../../src/delegation/index.js';
import { canonicalizeJSON } from '../../src/delegation/utils.js';
import { base64urlDecodeToBytes, base64urlEncodeFromBytes } from '../../src/utils/base64.js';
import { VECTORS_FILE, callRecordVectorText } from '../call-record/generate.js';
import type { ReadCase } from '../call-record/cases.js';
import type { HoldCase } from '../call-record/hold-cases.js';
import type { KeyCase, TagCase } from '../call-record/key-cases.js';
import type { SignatureCase } from '../call-record/signature-cases.js';
import type { WebCase } from '../call-record/web-cases.js';

interface File {
  now: number;
  parties: { server: { did: string; publicKeyJwk: { x: string } } };
  secret: string;
  read: ReadCase[];
  hold: HoldCase[];
  signatures: SignatureCase[];
  web: WebCase[];
  keys: KeyCase[];
  tags: TagCase[];
  stopped: { grant: string; jti: string }[];
}

const text = readFileSync(VECTORS_FILE, 'utf8').replace(/\r\n/g, '\n');
const file = JSON.parse(text) as File;
const secret = Uint8Array.from(Buffer.from(file.secret, 'hex'));

const prefixed = (parts: string[]): Buffer =>
  Buffer.concat(parts.map((part) => Buffer.concat([Buffer.from(new Uint32Array([Buffer.byteLength(part)]).buffer).reverse(), Buffer.from(part)])));
// OpenSSL takes at most 1,024 bytes of HKDF info, and a grant may be 2,048 characters, so the info is the SHA-256 of the length-prefixed members.
const nodeKey = (of: { iss: string; grant: string; jti: string }): string =>
  base64urlEncodeFromBytes(
    new Uint8Array(hkdfSync('sha256', secret, new Uint8Array(0), createHash('sha256').update(prefixed(['kya-os/call-record-key/v1', of.iss, of.grant, of.jti])).digest(), 32)),
  );

describe('the call record vectors', () => {
  it('are what the generator writes', async () => {
    expect(text).toBe(await callRecordVectorText());
  });

  it('cover each fault of a reader, each reason, each fault of a wallet, and a case that is read', () => {
    const faults = new Set(file.read.map(({ expect: e }) => (e.read ? 'read' : e.fault)));
    expect([...faults].sort()).toEqual(['crit', 'form', 'header', 'kid', 'member', 'read', 'too_long', 'unknown_event']);
    for (const reason of CALL_RECORD_REASONS) expect(file.read.some(({ id }) => id === `refused-call-${reason}`)).toBe(true);
    expect(new Set(file.hold.map(({ expect: e }) => e)).size).toBe(7);
  });

  it.each(file.read.map((vector) => [vector.id, vector] as const))('read: %s', async (_id, vector) => {
    const reading = await readCallRecord(vector.record);
    expect(reading).toEqual(vector.expect.read ? { read: true, record: vector.expect.record } : vector.expect);
  });

  it('read: every record that is read is signed by the server key it names', async () => {
    const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: file.parties.server.publicKeyJwk.x }, format: 'jwk' });
    for (const vector of file.read.filter(({ expect: e }) => e.read)) {
      const [header, payload, signature] = (vector.record as string).split('.') as [string, string, string];
      expect(verify(null, Buffer.from(`${header}.${payload}`), key, Buffer.from(base64urlDecodeToBytes(signature)))).toBe(true);
    }
  });

  it.each(file.hold.map((vector) => [vector.id, vector] as const))('hold: %s', async (_id, vector) => {
    const reading = await readCallRecord(vector.record);
    if (!reading.read) throw new Error('a hold case is a record that is read');
    const grant: CallRecordGrant | undefined = vector.grant ?? undefined;
    expect(callRecordFault(reading.record, { wallet: vector.wallet, grant, now: vector.now }) ?? null).toBe(vector.expect);
  });

  it.each(file.signatures.map((vector) => [vector.id, vector] as const))('signature: %s', async (_id, vector) => {
    const asked: string[] = [];
    const didResolver = { resolve: async (did: string) => (asked.push(did), vector.document as never) };
    expect(await verifyCallRecordSignature(vector.record, { didResolver })).toMatchObject(vector.expect);
    expect(asked.length > 0).toBe(vector.asksForDocument);
  });

  it.each(file.web.map((vector) => [vector.iss || '(nothing)', vector] as const))('web: %s', (_iss, vector) => {
    expect(callRecordServerOnWeb(vector.iss)).toBe(vector.onWeb);
  });

  it('signature: covers each code a check can refuse with', () => {
    const codes = new Set(file.signatures.map(({ expect: e }) => (e.valid ? 'valid' : e.code)));
    expect([...codes].sort()).toEqual(['did_invalid', 'did_unavailable', 'invalid_proof', 'key_not_authorized', 'valid']);
  });

  it.each(file.keys.map((vector) => [vector.id, vector] as const))('key: %s, by the library and by Node', async (_id, vector) => {
    expect(await callRecordKey(secret, vector.of)).toBe(vector.key);
    expect(nodeKey(vector.of)).toBe(vector.key);
  });

  it('key: no two records have one key', () => {
    expect(new Set(file.keys.map(({ key }) => key)).size).toBe(file.keys.length);
  });

  it.each(file.tags.map((vector) => [vector.id, vector] as const))('tag: %s', async (_id, vector) => {
    expect(await callRecordArgsMatch(vector.args, vector.key, vector.arguments)).toBe(vector.matches);
  });

  it('tag: is the HMAC-SHA-256 of the JCS of the arguments under the key, by Node', () => {
    const [revealed] = file.tags as [TagCase];
    const mac = createHmac('sha256', Buffer.from(base64urlDecodeToBytes(revealed.key))).update(canonicalizeJSON(revealed.arguments as Record<string, unknown>)).digest();
    expect(base64urlEncodeFromBytes(new Uint8Array(mac))).toBe(revealed.args);
  });

  it.each(file.stopped.map((vector) => [vector.grant, vector] as const))('stopped: the id of %s', async (_grant, vector) => {
    expect(await stoppedRecordId(vector.grant)).toBe(vector.jti);
  });
});
