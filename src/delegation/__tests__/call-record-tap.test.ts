/**
 * What the gate calls (`delegation.callRecords`) is what `callRecordSink` makes of a sink: it takes a
 * call's arguments as canonical bytes before the tool runs, keeps a call no wallet admitted or whose
 * proof did not verify out of the sink, tells one stop for a grant, and never lets a sink fail a call.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../logging/index.js';
import { callRecordSink, type CallRecordCall, type CallRecordSigner, type CallRecordStop } from '../index.js';

const SIGNER: CallRecordSigner = { did: 'did:web:shop.example', kid: 'did:web:shop.example#key-1', privateKey: 'k' };
const CALL = { wallet: 'did:web:wallet.example', bound: true, grant: 'urn:uuid:g', agent: 'did:key:z6Mk', scopeId: 'notes:write', args: { note: 'milk' } };

afterEach(() => vi.restoreAllMocks());

function spy() {
  const calls: CallRecordCall[] = [];
  const stops: CallRecordStop[] = [];
  const signers: CallRecordSigner[] = [];
  return { calls, stops, signers, sink: { record: (call: CallRecordCall, signer: CallRecordSigner) => void (calls.push(call), signers.push(signer)), stopped: (stop: CallRecordStop) => void stops.push(stop) } };
}

describe('callRecordSink', () => {
  it('tells an allowed call with the canonical bytes of the arguments as they were, and the signer', () => {
    const { sink, calls, signers } = spy();
    const args = { note: 'milk' };
    const taken = callRecordSink(sink).take({ ...CALL, args }, SIGNER)!;
    args.note = 'changed';
    taken.allowed();
    expect(calls).toHaveLength(1);
    expect(calls[0]).toMatchObject({ wallet: CALL.wallet, grant: 'urn:uuid:g', agent: CALL.agent, scopes: ['notes:write'], outcome: 'allowed' });
    expect(Buffer.from(calls[0]!.arguments).toString()).toBe('{"note":"milk"}');
    expect(signers[0]).toBe(SIGNER);
  });

  it('tells a refused call with its reason', () => {
    const { sink, calls } = spy();
    callRecordSink(sink).take(CALL, SIGNER)!.refused('insufficient_scope');
    expect(calls[0]).toMatchObject({ outcome: 'refused', reason: 'insufficient_scope' });
  });

  it.each([
    ['no wallet admitted the grant', { wallet: undefined }],
    ['the agent\'s proof of the call did not verify', { bound: false }],
  ])('takes none where %s', (_what, changed) => {
    const { sink } = spy();
    expect(callRecordSink(sink).take({ ...CALL, ...changed }, SIGNER)).toBeUndefined();
  });

  it('takes none for arguments that cannot be canonicalized, and says so once', () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const gate = callRecordSink(spy().sink);
    expect(gate.take({ ...CALL, args: { n: 10n } }, SIGNER)).toBeUndefined();
    expect(gate.take({ ...CALL, args: { n: 11n } }, SIGNER)).toBeUndefined();
    expect(warn.mock.calls.filter(([line]) => String(line).includes('canonicalized'))).toHaveLength(1);
  });

  it('tells one stop for a grant once the sink has kept it, whatever number of calls find it, and none without a wallet', async () => {
    const { sink, stops } = spy();
    const gate = callRecordSink(sink);
    const stop = { wallet: CALL.wallet, grant: 'urn:uuid:g', agent: CALL.agent };
    const tick = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 5));
    gate.stop(stop, SIGNER);
    await tick();
    gate.stop(stop, SIGNER);
    gate.stop({ ...stop, grant: 'urn:uuid:other' }, SIGNER);
    gate.stop({ ...stop, wallet: undefined, grant: 'urn:uuid:third' }, SIGNER);
    await tick();
    gate.stop(stop, SIGNER);
    expect(stops.map(({ grant }) => grant)).toEqual(['urn:uuid:g', 'urn:uuid:other']);
  });

  it('tells a stop again, at the next call, until the sink has kept it: not after a throw, a rejection or a false', async () => {
    vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    const stop = { wallet: CALL.wallet, grant: 'urn:uuid:g', agent: CALL.agent };
    for (const failing of [() => { throw new Error('down'); }, () => Promise.reject(new Error('down')), () => false, () => Promise.resolve(false)]) {
      let tried = 0;
      const gate = callRecordSink({ record: () => undefined, stopped: () => (tried += 1) === 1 ? failing() : undefined });
      gate.stop(stop, SIGNER);
      await new Promise((resolve) => setTimeout(resolve, 5));
      gate.stop(stop, SIGNER);
      await new Promise((resolve) => setTimeout(resolve, 5));
      gate.stop(stop, SIGNER);
      await new Promise((resolve) => setTimeout(resolve, 5));
      expect(tried).toBe(2);
    }
  });

  it('never throws into the gate: a sink that throws, rejects or never answers', async () => {
    const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
    for (const record of [() => { throw new Error('down'); }, () => Promise.reject(new Error('down')), () => new Promise<void>(() => undefined)]) {
      const gate = callRecordSink({ record, stopped: record });
      expect(() => gate.take(CALL, SIGNER)!.allowed()).not.toThrow();
      expect(() => gate.stop({ wallet: CALL.wallet, grant: `g${String(record)}`, agent: CALL.agent }, SIGNER)).not.toThrow();
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(warn).toHaveBeenCalled();
  });

  it('refuses what is no sink, naming itself', () => {
    expect(() => callRecordSink({ record: () => undefined } as never)).toThrow(/callRecordSink/);
  });
});
