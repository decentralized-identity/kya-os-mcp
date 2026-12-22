/**
 * What the gate of a server calls is what `callRecordSink` makes of a sink (`delegation.callRecords`): it
 * takes a call's arguments as canonical bytes before the tool runs, keeps a call no wallet admitted or
 * whose proof did not verify out of the sink, reports operator stops, never lets a sink fail a call,
 * and says whether a wallet can check the server's records.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import type { DelegationCredential } from '../../types/protocol.js';
import { callRecordSink } from '../call-record-tap.js';
import type { CallRecordCall, CallRecordSigner, CallRecordSink, CallRecordStop, RecordedGrant } from '../call-record-sink.js';
import { isCallRecordGrant } from '../index.js';

const SIGNER: CallRecordSigner = { did: 'did:web:shop.example', kid: 'did:web:shop.example#key-1', privateKey: 'k' };
const WALLET = 'did:web:wallet.example';
const AGENT = 'did:key:z6Mk';
/** A grant with the id `id`, whose root {@link WALLET} admitted. */
const grantOf = (id: string): RecordedGrant => ({ vc: { id, credentialSubject: { id: AGENT, delegation: { id: 'del-1', metadata: { callRecords: WALLET } } } } as unknown as DelegationCredential, rootWallet: WALLET });
const CALL = { grant: grantOf('urn:uuid:g'), bound: true, scopeId: 'notes:write', args: { note: 'milk' } };
const answers = async (): Promise<string> => 'saved';
const tick = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));
/** What the gate of the server {@link SIGNER} calls. */
const serverOf = (sink: CallRecordSink) => callRecordSink(sink).forServer(SIGNER);

afterEach(() => vi.restoreAllMocks());

function spy() {
  const calls: CallRecordCall[] = [];
  const stops: CallRecordStop[] = [];
  const signers: CallRecordSigner[] = [];
  return { calls, stops, signers, sink: { record: (call: CallRecordCall, signer: CallRecordSigner) => void (calls.push(call), signers.push(signer)), stopped: (stop: CallRecordStop) => void stops.push(stop) } };
}

describe('callRecordSink', () => {
  it('tells an allowed call once its tool has answered, with the canonical bytes of the arguments as they were, and the signer', async () => {
    const { sink, calls, signers } = spy();
    const args: Record<string, unknown> = { note: 'milk' };
    const answer = await serverOf(sink).allowed({ ...CALL, args }, async () => {
      args.note = 'changed';
      return `saved after ${calls.length} told`;
    });
    expect(answer).toBe('saved after 0 told');
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ wallet: WALLET, grant: 'urn:uuid:g', agent: AGENT, scopes: ['notes:write'], outcome: 'allowed' });
    expect(Buffer.from(calls[0]!.arguments).toString()).toBe('{"note":"milk"}');
    expect(signers[0]).toBe(SIGNER);
  });

  it('tells an allowed call whose tool failed with its own error, which the caller still gets', async () => {
    const { sink, calls } = spy();
    await expect(serverOf(sink).allowed(CALL, async () => { throw new Error('out of milk'); })).rejects.toThrow('out of milk');
    expect(calls).toMatchObject([{ outcome: 'allowed' }]);
  });

  it('tells a refused call with its reason', () => {
    const { sink, calls } = spy();
    serverOf(sink).refused(CALL, 'insufficient_scope');
    expect(calls[0]).toMatchObject({ outcome: 'refused', reason: 'insufficient_scope' });
  });

  it.each([
    ['no wallet admitted the grant', { grant: { ...grantOf('urn:uuid:g'), rootWallet: undefined } }],
    ['the agent\'s proof of the call did not verify', { bound: false }],
  ])('tells none where %s, and the tool runs all the same', async (_what, changed) => {
    const { sink, calls } = spy();
    const server = serverOf(sink);
    expect(await server.allowed({ ...CALL, ...changed }, answers)).toBe('saved');
    server.refused({ ...CALL, ...changed }, 'insufficient_scope');
    expect(calls).toEqual([]);
  });

  it('tells none for arguments that cannot be canonicalized, says so once, and the tool runs all the same', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const { sink, calls } = spy();
    const server = serverOf(sink);
    expect(await server.allowed({ ...CALL, args: { n: 10n } }, answers)).toBe('saved');
    server.refused({ ...CALL, args: { n: 11n } }, 'insufficient_scope');
    expect(calls).toEqual([]);
    expect(warn.mock.calls.filter(([line]) => String(line).includes('canonicalized'))).toHaveLength(1);
  });

  it('leaves deduplication to the sender, which can distinguish queued from delivered stops', () => {
    const { sink, stops } = spy();
    const server = serverOf(sink);
    server.stopped(CALL.grant);
    server.stopped(CALL.grant);
    server.stopped({ ...CALL.grant, rootWallet: undefined });
    expect(stops.map(({ grant }) => grant)).toEqual(['urn:uuid:g', 'urn:uuid:g']);
  });

  it.each([
    ['old grant', { metadata: undefined }],
    ['different recipient', { metadata: { callRecords: 'did:web:elsewhere.example' } }],
    ['bare flag', { metadata: { callRecords: true } }],
    ['inherited field', { metadata: Object.create({ callRecords: WALLET }) as Record<string, unknown> }],
    ['delegated grant', { parentId: 'parent' }],
    ['parent digest', { parentCredentialDigest: 'parent' }],
  ] as const)('skips every kind of reporting for %s', async (_, changed) => {
    const grant = grantOf('urn:uuid:g');
    Object.assign(grant.vc.credentialSubject.delegation, changed);
    expect(isCallRecordGrant(grant.vc, WALLET)).toBe(false);
    const { sink, calls, stops } = spy();
    const server = serverOf(sink);
    const call = { ...CALL, grant };
    await expect(server.allowed(call, answers)).resolves.toEqual('saved');
    server.refused(call, 'insufficient_scope');
    server.stopped(grant);
    expect([...calls, ...stops]).toEqual([]);
  });

  it('never fails a call nor holds it up: a sink that throws, rejects or never answers', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    for (const record of [() => { throw new Error('down'); }, () => Promise.reject(new Error('down')), () => new Promise<void>(() => undefined)]) {
      const server = serverOf({ record, stopped: record });
      expect(await server.allowed(CALL, answers)).toBe('saved');
      expect(() => server.refused(CALL, 'insufficient_scope')).not.toThrow();
      expect(() => server.stopped(grantOf(`g${String(record)}`))).not.toThrow();
    }
    await tick();
    expect(warn).toHaveBeenCalled();
  });

  it('says of each server whether a wallet can check its records, by whether its DID is on the web', () => {
    const { sends } = serverOf(spy().sink);
    const local = callRecordSink(spy().sink).forServer({ ...SIGNER, did: 'did:web:localhost%3A4444' });
    expect({ sends, local: local.sends }).toEqual({ sends: true, local: false });
  });

  it('asks a sink that has assertSigner before the server has any records, and lets what it throws through', () => {
    const asked: CallRecordSigner[] = [];
    const refusing = { ...spy().sink, assertSigner: (signer: CallRecordSigner) => { asked.push(signer); throw new TypeError('no key for this server'); } };
    expect(() => serverOf(refusing)).toThrow('no key for this server');
    expect(asked).toEqual([SIGNER]);
  });

  it('refuses what is no sink, naming itself', () => {
    expect(() => callRecordSink({ record: () => undefined } as never)).toThrow(/callRecordSink/);
  });
});
