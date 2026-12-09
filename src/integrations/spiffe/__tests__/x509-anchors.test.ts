/**
 * What the operator is told of the entries of a bundle passed over: one line for each cause, with
 * how many, once for as long as what those lines say holds, however many entries the bundle holds.
 * The log remembers a bundle by its trust domain and the causes with their counts, as one entry of
 * a memory of 256 bundles, and forgets the one told of longest ago first. A file of its own, so
 * that the memory starts empty; each test has trust domains of its own.
 */
import type { JWK } from 'jose';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logger } from '../../../logging/index.js';
import { createTestX509Authority, testTlsPeer, testX509Bundles } from '../testing-x509.js';
import { TOLD_BUNDLES, tellPassedOver, type PassedOver } from '../x509-anchors.js';
import { verifyX509Svid } from '../x509-svid.js';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const warned = () => vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
const told = (warn: ReturnType<typeof warned>) => warn.mock.calls.map((call) => String(call[0]));
const NOT_BASE64: PassedOver = { cause: 'not-base64', why: 'its certificate is not standard base64' };
const NO_CERTIFICATE: PassedOver = { cause: 'no-certificate', why: 'it holds no certificate in its x5c' };
const TOO_LONG: PassedOver = { cause: 'too-long', why: 'its certificate is longer than 16384 bytes' };
/** Past the minute a line was told in, and the minute after with none, so the pace holds no line back and what is not told is the memory's doing. */
const PAST_THE_PACE = 2 * 60_000;

describe('the entries of a bundle passed over', () => {
  // 255 is the most a bundle beside its one authority passes over: a bundle is read to its first 256 entries.
  it.each([65, 255])('are told of in one line, on the first request alone, when a bundle passes over %i of them for one cause', async (junk) => {
    const warn = warned();
    const authority = await createTestX509Authority(`junk${junk}.example`);
    const real = testX509Bundles(authority);
    // Entries of the x509-svid use whose x5c is no standard base64, each of its own text.
    const passed = Array.from({ length: junk }, (_unused, index) => ({ kty: 'EC', use: 'x509-svid', x5c: [`not base64 ${junk}.${index}`] }) as JWK);
    const bundles = (trustDomain: string, kid?: string, use?: string) => {
      const entries = real(trustDomain, kid, use as never) as JWK[] | undefined;
      return entries === undefined ? undefined : [...entries, ...passed];
    };
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const count: number[] = [];
    for (let request = 0; request < 3; request += 1) {
      const before = warn.mock.calls.length;
      expect((await verifyX509Svid(testTlsPeer(chain), { bundles })).ok).toBe(true);
      count.push(warn.mock.calls.length - before);
    }
    expect(count).toEqual([1, 0, 0]);
    expect(told(warn)).toEqual([`[x509-svid] passed over ${junk} entries of the bundle of junk${junk}.example: its certificate is not standard base64`]);
  });

  it('are told of a line for each cause, and again once what the lines say changes, whatever order the entries come in, at the pace of the path', () => {
    vi.useFakeTimers();
    const warn = warned();
    tellPassedOver('[x509-svid]', 'changed.example', [NOT_BASE64, NO_CERTIFICATE, NOT_BASE64]);
    tellPassedOver('[x509-svid]', 'changed.example', [NOT_BASE64, NOT_BASE64, NO_CERTIFICATE]);
    const first = [
      '[x509-svid] passed over 2 entries of the bundle of changed.example: its certificate is not standard base64',
      '[x509-svid] passed over an entry of the bundle of changed.example: it holds no certificate in its x5c',
    ];
    expect(told(warn)).toEqual(first);
    // Another count of a cause is another line, held back within the minute its cause was told in, and counted when it ends.
    tellPassedOver('[x509-svid]', 'changed.example', [NOT_BASE64, NO_CERTIFICATE]);
    expect(told(warn)).toEqual(first);
    vi.advanceTimersByTime(60_000);
    expect(told(warn).slice(2)).toEqual([
      '[x509-svid] 1 more held back in the last minute: lines of entries of the bundle of changed.example passed over: its certificate is not standard base64',
      '[x509-svid] 1 more held back in the last minute: lines of entries of the bundle of changed.example passed over: it holds no certificate in its x5c',
    ]);
    // A minute with none of them, and the next is told.
    vi.advanceTimersByTime(60_000);
    tellPassedOver('[x509-svid]', 'changed.example', [NOT_BASE64]);
    expect(told(warn).slice(4)).toEqual(['[x509-svid] passed over an entry of the bundle of changed.example: its certificate is not standard base64']);
  });

  it('are remembered by their causes and how many of each, whatever order the causes come in, and told again for another cause of as many', () => {
    vi.useFakeTimers();
    const warn = warned();
    tellPassedOver('[x509-svid]', 'causes.example', [NOT_BASE64, NO_CERTIFICATE]);
    vi.advanceTimersByTime(PAST_THE_PACE);
    // The same causes, as many of each, the other way round: the lines would say nothing new.
    tellPassedOver('[x509-svid]', 'causes.example', [NO_CERTIFICATE, NOT_BASE64]);
    expect(warn).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(PAST_THE_PACE);
    // Another cause in place of one, as many of it: a line that says something new.
    tellPassedOver('[x509-svid]', 'causes.example', [NOT_BASE64, TOO_LONG]);
    expect(told(warn).slice(2)).toEqual([
      '[x509-svid] passed over an entry of the bundle of causes.example: its certificate is not standard base64',
      '[x509-svid] passed over an entry of the bundle of causes.example: its certificate is longer than 16384 bytes',
    ]);
  });

  it('are one to the memory when they differ only in what no line says, as the second would say nothing new', () => {
    vi.useFakeTimers();
    const warn = warned();
    tellPassedOver('[x509-svid]', 'alike.example', [{ cause: 'not-der extension-twice', why: 'its certificate is not DER as RFC 5280 has one written: extension 1.2.3 twice' }]);
    vi.advanceTimersByTime(PAST_THE_PACE);
    tellPassedOver('[x509-svid]', 'alike.example', [{ cause: 'not-der extension-twice', why: 'its certificate is not DER as RFC 5280 has one written: extension 1.2.4 twice' }]);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it('are remembered for 256 bundles, the one told of longest ago forgotten first, never all at once', () => {
    expect(TOLD_BUNDLES).toBe(256);
    vi.useFakeTimers();
    const warn = warned();
    const tell = (bundle: number) => tellPassedOver('[x509-svid]', `bundle${bundle}.example`, [NOT_BASE64]);
    // Past the minute's 100 lines, the pace holds the rest back: a minute on, a key told is quiet no more.
    for (let bundle = 1; bundle <= 256; bundle += 1) {
      tell(bundle);
      if (bundle % 100 === 0) vi.advanceTimersByTime(3 * 60_000);
    }
    vi.advanceTimersByTime(3 * 60_000);
    expect(warn).toHaveBeenCalledTimes(256);
    // Remembered while the memory holds 256.
    tell(1);
    tell(256);
    expect(warn).toHaveBeenCalledTimes(256);
    // The 257th takes the place of the first, and of no other.
    tell(257);
    expect(warn).toHaveBeenCalledTimes(257);
    tell(2);
    expect(warn).toHaveBeenCalledTimes(257);
    tell(1);
    expect(warn).toHaveBeenCalledTimes(258);
    expect(String(warn.mock.calls[257]?.[0])).toBe('[x509-svid] passed over an entry of the bundle of bundle1.example: its certificate is not standard base64');
  });

  it('take no room in the memory when a bundle passes over none', () => {
    vi.useFakeTimers();
    const warn = warned();
    tellPassedOver('[x509-svid]', 'first.example', [NOT_BASE64]);
    // Were a bundle that passes over nothing remembered, these would push the first out of the memory.
    for (let bundle = 0; bundle < TOLD_BUNDLES; bundle += 1) tellPassedOver('[x509-svid]', `clean${bundle}.example`, []);
    vi.advanceTimersByTime(PAST_THE_PACE);
    tellPassedOver('[x509-svid]', 'first.example', [NOT_BASE64]);
    expect(warn).toHaveBeenCalledTimes(1);
  });
});
