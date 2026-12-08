import { afterEach, describe, expect, it, vi } from 'vitest';
import { DerError } from '../der.js';
import { createTestX509Authority, testX509Bundles } from '../testing-x509.js';
import * as certificates from '../x509-certificate.js';
import { x509Authorities } from '../x509-anchors.js';
import { MAX_KEPT_PARSES, parsedCertificate } from '../x509-parses.js';
import { verifyX509Svid } from '../x509-svid.js';

vi.mock('../x509-certificate.js', async (actual) => {
  const module = await actual<typeof import('../x509-certificate.js')>();
  return { ...module, parseCertificate: vi.fn(module.parseCertificate) };
});
const parses = vi.mocked(certificates.parseCertificate);
afterEach(() => parses.mockClear());

/** `der` with its last `count` octets, all of the signature, set to `value` in base 256: the same certificate under another signature. */
function resigned(der: Uint8Array, value: number, count = 2): Uint8Array {
  const copy = Uint8Array.from(der);
  for (let index = 0; index < count; index += 1) copy[copy.length - 1 - index] = (value >> (8 * index)) & 0xff;
  return copy;
}

describe('a certificate, by its bytes', () => {
  it('is parsed once, and given again as it parsed', async () => {
    const { root } = await createTestX509Authority('prod.example');
    const first = await parsedCertificate(root);
    expect(await parsedCertificate(Uint8Array.from(root))).toBe(first);
    expect(parses).toHaveBeenCalledTimes(1);
  });

  it('is refused once, and refused again with the same error, unparsed', async () => {
    const malformed = Uint8Array.of(0x30, 0x03, 0x02, 0x01, 0x00);
    const refusal = await parsedCertificate(malformed).catch((error: unknown) => error);
    expect(refusal).toBeInstanceOf(DerError);
    await expect(parsedCertificate(malformed)).rejects.toBe(refusal);
    expect(parses).toHaveBeenCalledTimes(1);
  });

  it('is told from another by every octet', async () => {
    const { root } = await createTestX509Authority('prod.example');
    const one = await parsedCertificate(resigned(root, 1));
    const two = await parsedCertificate(resigned(root, 2));
    expect(two).not.toBe(one);
    expect(two.der).toEqual(resigned(root, 2));
  });

  it('keeps none of the bytes of its caller, who may write to them', async () => {
    const { root } = await createTestX509Authority('prod.example');
    const bytes = resigned(root, 0xbeef);
    const certificate = await parsedCertificate(bytes);
    bytes.fill(0);
    expect(certificate.der).toEqual(resigned(root, 0xbeef));
  });

  it(`is kept among at most ${MAX_KEPT_PARSES}, the one least recently given dropped first`, async () => {
    const { root } = await createTestX509Authority('prod.example');
    const oldest = await parsedCertificate(resigned(root, 0));
    const given = await parsedCertificate(resigned(root, 1));
    for (let value = 2; value < MAX_KEPT_PARSES; value += 1) await parsedCertificate(resigned(root, value));
    // Given again, it is the most recently given: two more drop the first set and the third, never it.
    expect(await parsedCertificate(resigned(root, 1))).toBe(given);
    await parsedCertificate(resigned(root, MAX_KEPT_PARSES));
    await parsedCertificate(resigned(root, MAX_KEPT_PARSES + 1));
    parses.mockClear();
    expect(await parsedCertificate(resigned(root, 1))).toBe(given);
    expect(parses).not.toHaveBeenCalled();
    expect(await parsedCertificate(resigned(root, 0))).not.toBe(oldest);
    expect(parses).toHaveBeenCalledTimes(1);
  });
});

describe('what a verifier reads again', () => {
  it('parses no certificate of a peer chain judged again', async () => {
    const authority = await createTestX509Authority('prod.example');
    const { chain } = await authority.issueX509Svid({ path: '/ns/agents/sa/planner' });
    const options = { bundles: testX509Bundles(authority), trustCallerSuppliedChain: true };
    const before = parses.mock.calls.length;
    const first = await verifyX509Svid(chain, options);
    expect(first.ok).toBe(true);
    const once = parses.mock.calls.length;
    expect(once - before).toBe(chain.length + 1);
    expect(await verifyX509Svid(chain.map((der) => Uint8Array.from(der)), options)).toEqual(first);
    expect(parses).toHaveBeenCalledTimes(once);
  });

  it('parses no entry of a bundle answered again', async () => {
    const authority = await createTestX509Authority('partner.example');
    // A source that answers with new objects each time, as one that reads its bundle from JSON does.
    const bundles = (trustDomain: string) => JSON.parse(JSON.stringify(testX509Bundles(authority)(trustDomain, undefined, 'x509-svid'))) as unknown;
    const before = parses.mock.calls.length;
    const first = await x509Authorities(bundles, 'partner.example', 1_000);
    expect(first.ok && first.key.anchors).toHaveLength(1);
    expect(parses.mock.calls.length - before).toBe(1);
    const again = await x509Authorities(bundles, 'partner.example', 1_000);
    expect(again.ok && again.key.anchors[0]).toBe(first.ok && first.key.anchors[0]);
    expect(parses.mock.calls.length - before).toBe(1);
  });
});
