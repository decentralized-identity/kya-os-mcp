import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { anAgent } from '../../middleware/__tests__/helpers/entry-notes.js';
import { jwkFor, makeIdentity, makeVerifier } from '../../proof/__tests__/helpers/chain-bound-proofs.js';
import { createUsageHistory, type UsageTrust, type VerifiedUsage } from '../usage-history.js';
import { verifiedUsage } from '../verified-usage.js';

// The verifier's own tests cover real signed exchanges. Here we control completion and failures.
vi.mock('../verified-usage.js', () => ({ verifiedUsage: vi.fn() }));
const check = vi.mocked(verifiedUsage);
const request = { method: 'tools/call', params: { name: 'secret-tool', arguments: { token: 'do-not-copy' } } };
const answer = { content: [{ type: 'text', text: 'private result' }] };
const grant = 'urn:uuid:6cff121a-e222-43fc-ac6f-d598f2c3c9a7';
const now = 1800000000;
const entry = (n = 0): VerifiedUsage => ({
  grant, outcome: 'allowed', at: now - n, id: 'sha256:' + n.toString(16).padStart(64, '0'),
});

describe('optional local usage history', () => {
  let trust: UsageTrust;

  beforeAll(async () => {
    const server = await makeIdentity();
    const agent = await anAgent();
    trust = { serverDid: server.did, agentDid: agent.did, serverKey: jwkFor(server), verifier: makeVerifier() };
  });
  beforeEach(() => {
    vi.useFakeTimers({ now: now * 1000 });
    check.mockReset();
  });
  afterEach(() => { vi.useRealTimers(); });

  it('passes through the exact result before verification settles and never masks transport errors', async () => {
    const history = createUsageHistory(trust);
    let complete!: (entry: VerifiedUsage) => void;
    check.mockImplementationOnce(() => new Promise((resolve) => { complete = resolve; }));
    const send = vi.fn(async () => answer);
    expect(await history.wrap(send)(request)).toBe(answer);
    expect(send).toHaveBeenCalledExactlyOnceWith(request);
    const reading = history.entries();
    complete(entry());
    expect(await reading).toEqual([entry()]);
    const error = new Error('transport down');
    await expect(history.wrap(async () => { throw error; })(request)).rejects.toBe(error);
    expect(check).toHaveBeenCalledTimes(1);
    check.mockRejectedValueOnce(new Error('verification unavailable'));
    expect(await history.wrap(send)(request)).toBe(answer);
    expect(await history.entries()).toEqual([entry()]);
  });

  it('limits queued observations and clear discards in-flight work', async () => {
    const history = createUsageHistory(trust);
    let complete!: (entry: VerifiedUsage) => void;
    const held = new Promise<VerifiedUsage>((resolve) => { complete = resolve; });
    check.mockReturnValue(held);
    const send = history.wrap(async () => answer);
    for (let i = 0; i < 25; i++) expect(await send(request)).toBe(answer);
    expect(check).toHaveBeenCalledTimes(8);
    history.clear();
    expect(await history.entries()).toEqual([]);
    complete(entry());
    await held;
    expect(await history.entries()).toEqual([]);
  });

  it('bounds, deduplicates and ages out observations independently of storage order', async () => {
    const history = createUsageHistory(trust);
    const send = history.wrap(async () => answer);
    for (let n = 0; n < 104; n++) {
      check.mockResolvedValueOnce(entry(n));
      await send(request);
      await history.entries();
    }
    check.mockResolvedValueOnce(entry(1)).mockResolvedValueOnce(entry(-121)).mockResolvedValueOnce(entry(30 * 86400));
    await send(request);
    await send(request);
    await send(request);
    expect(await history.entries()).toEqual(Array.from({ length: 100 }, (_, i) => entry(i)));
    vi.setSystemTime((now + 30 * 86400) * 1000);
    expect(await history.entries()).toEqual([]);
  });
  it('keeps local history read-only with no signing or file export API', () => {
    expect(Object.keys(createUsageHistory(trust)).sort()).toEqual(['clear', 'entries', 'wrap']);
  });
});
