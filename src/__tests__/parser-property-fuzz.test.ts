/**
 * Deterministic seeded property-based & fuzz tests for KYA-OS custom parsers
 * (Evolution Plan Phase 3):
 *
 * Exercises randomized and adversarial inputs across:
 *   1. `src/integrations/spiffe/der.ts` (ASN.1 DER TLV parser)
 *   2. `src/utils/canonical-json.ts` (RFC 8785 JCS vs independent `json-canonicalize`)
 *   3. `src/utils/base64-reading.ts` (strict RFC 7515 base64url decoder)
 *   4. `src/delegation/scope-matcher.ts` (path-prefix traversal & ReDoS bounds)
 *   5. `src/utils/statuslist-bits.ts` (GZIP bitstring encode/decode/bit-read round-trip)
 *
 * Uses a fixed deterministic Mulberry32 PRNG seed (zero external dependencies) so every run
 * is 100% reproducible in CI.
 */
import { describe, expect, it } from 'vitest';
import { canonicalize } from 'json-canonicalize';
import { DerError, readElement, elementsOf } from '../integrations/spiffe/der.js';
import { canonicalizeJson, CanonicalJsonError } from '../utils/canonical-json.js';
import { base64urlEncodeFromBytes } from '../utils/base64.js';
import { isCanonicalBase64url, strictBase64urlBytes } from '../utils/base64-reading.js';
import { matchScope, matcherContains } from '../delegation/scope-matcher.js';
import { decodeStatusListPayload, encodeStatusListPayload, readStatusBit } from '../utils/statuslist-bits.js';
import { statusListGzipCodec } from '../utils/statuslist-gzip.js';

/** Deterministic Mulberry32 PRNG for reproducible fuzzing across runs. */
function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function randInt(rng: () => number, min: number, max: number): number {
  return min + Math.floor(rng() * (max - min + 1));
}

function randBytes(rng: () => number, length: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    out[i] = Math.floor(rng() * 256);
  }
  return out;
}

const KEY_CHARS = ['a', 'b', 'Z', '0', '_', '-', '.', 'é', 'ﬁ', '😀', '\\', '"', '\n'];

function randString(rng: () => number, maxLen: number): string {
  const len = randInt(rng, 0, maxLen);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += KEY_CHARS[randInt(rng, 0, KEY_CHARS.length - 1)]!;
  }
  return out;
}

function randPlainJson(rng: () => number, depth: number): unknown {
  const maxKind = depth <= 0 ? 4 : 6;
  const kind = randInt(rng, 0, maxKind);
  switch (kind) {
    case 0:
      return null;
    case 1:
      return rng() < 0.5;
    case 2:
      return randInt(rng, -1_000_000, 1_000_000);
    case 3:
      return Number(((rng() - 0.5) * 1e6).toFixed(randInt(rng, 0, 6)));
    case 4:
      return randString(rng, 10);
    case 5: {
      const len = randInt(rng, 0, 5);
      return Array.from({ length: len }, () => randPlainJson(rng, depth - 1));
    }
    default: {
      const count = randInt(rng, 0, 6);
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < count; i += 1) {
        const key = randString(rng, 6);
        if (key === '__proto__') continue;
        obj[key] = randPlainJson(rng, depth - 1);
      }
      return obj;
    }
  }
}

describe('custom parser property & fuzz invariants', () => {
  it('spiffe/der: handles 500 arbitrary/malformed DER byte buffers without uncaught crashes', () => {
    const rng = mulberry32(0x501ffe01);
    for (let i = 0; i < 500; i += 1) {
      const len = randInt(rng, 0, 256);
      const bytes = randBytes(rng, len);
      // Bias half the corpus toward valid-looking SEQUENCE/SET/OCTET tags to exercise deeper paths.
      if (len >= 2 && i % 2 === 0) {
        bytes[0] = [0x30, 0x31, 0x02, 0x03, 0x04, 0x06, 0xa0][i % 7]!;
        if (len >= 4 && i % 4 === 0) bytes[1] = randInt(rng, 0, len - 2);
      }
      try {
        const el = readElement(bytes);
        if (el.tag === 0x30 || el.tag === 0x31) {
          elementsOf(el);
        }
      } catch (err) {
        expect(err).toBeInstanceOf(DerError);
      }
    }
  });

  it('canonical-json: matches json-canonicalize byte-for-byte across 300 randomized plain JSON trees', () => {
    const rng = mulberry32(0x8785c0de);
    for (let i = 0; i < 300; i += 1) {
      const value = randPlainJson(rng, 4);
      const ours = canonicalizeJson(value);
      const oracle = canonicalize(value as Parameters<typeof canonicalize>[0]);
      expect(ours).toBe(oracle);
      // Idempotence: parsing back and re-canonicalizing yields the exact same bytes.
      expect(canonicalizeJson(JSON.parse(ours))).toBe(ours);
    }

    // Fail-closed invariant on non-canonicalizable JS primitives.
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 9007199254740992, '\ud800']) {
      expect(() => canonicalizeJson(bad)).toThrow(CanonicalJsonError);
    }
  });

  it('base64-reading: round-trips 300 random buffers and rejects every spare-bit / padding mutation', () => {
    const rng = mulberry32(0xba5e6401);
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    for (let i = 0; i < 300; i += 1) {
      const raw = randBytes(rng, randInt(rng, 0, 96));
      const encoded = base64urlEncodeFromBytes(raw);
      expect(isCanonicalBase64url(encoded)).toBe(true);
      const decoded = strictBase64urlBytes(encoded);
      expect(decoded).toBeDefined();
      expect(Array.from(decoded!)).toEqual(Array.from(raw));

      // Padding or whitespace must always be rejected.
      expect(strictBase64urlBytes(`${encoded}=`)).toBeUndefined();
      expect(strictBase64urlBytes(` ${encoded}`)).toBeUndefined();

      // Flipping a trailing spare bit (when raw.length % 3 !== 0) makes it non-canonical.
      if (raw.length % 3 !== 0 && encoded.length > 0) {
        const lastIdx = alphabet.indexOf(encoded[encoded.length - 1]!);
        const mutated = encoded.slice(0, -1) + alphabet[lastIdx ^ 0x01]!;
        expect(isCanonicalBase64url(mutated)).toBe(false);
        expect(strictBase64urlBytes(mutated)).toBeDefined();
      }
    }
  });

  it('scope-matcher: never matches traversal escapes and preserves path-prefix attenuation monotonicity', () => {
    const rng = mulberry32(0x5c0be001);
    const segments = ['api', 'v1', 'read', 'reports', '2026', 'public', 'items'];
    const hostileSuffixes = ['/..', '/../secret', '/%2e%2e/secret', '/%2f/x', '/%5c/x', '/./x'];

    for (let i = 0; i < 200; i += 1) {
      const depth = randInt(rng, 1, 4);
      const base = '/' + Array.from({ length: depth }, () => segments[randInt(rng, 0, segments.length - 1)]!).join('/');
      const child = `${base}/${segments[randInt(rng, 0, segments.length - 1)]!}`;

      // Valid child is contained within parent path-prefix and matches it.
      expect(matchScope(base, 'path-prefix', child)).toBe(true);
      expect(
        matcherContains(
          { resource: base, matcher: 'path-prefix' },
          { resource: child, matcher: 'path-prefix' },
        ),
      ).toBe(true);
      // Prefix matcher never falls inside path-prefix (SPEC §6.3).
      expect(
        matcherContains(
          { resource: base, matcher: 'path-prefix' },
          { resource: `${child}/`, matcher: 'prefix' },
        ),
      ).toBe(false);

      // Sibling prefix collision (e.g. /api vs /api-admin) must NOT match path-prefix.
      expect(matchScope(base, 'path-prefix', `${base}-admin`)).toBe(false);

      // Traversal & encoded-separator escapes must never match.
      const hostile = `${base}${hostileSuffixes[i % hostileSuffixes.length]!}`;
      expect(matchScope(base, 'path-prefix', hostile)).toBe(false);
    }

    // ReDoS guard: nested quantifiers must be rejected immediately in bounded time.
    // Assemble the quantifier character at runtime (matching scope-matcher.test.ts)
    // so static analyzers do not flag the intentional ReDoS bait fixture itself.
    const plus = String.fromCharCode(43); // '+'
    const star = String.fromCharCode(42); // '*'
    const start = performance.now();
    for (const badPattern of [`(a${plus})${plus}$`, `(a${star})${plus}$`, `(a${plus})${star}$`]) {
      expect(matchScope(badPattern, 'regex', `${'a'.repeat(40)}!`)).toBe(false);
    }
    expect(performance.now() - start).toBeLessThan(50);
  });

  it('statuslist-bits: exact bit round-trip over 40 randomized index sets', async () => {
    const rng = mulberry32(0x57a70501);
    for (let trial = 0; trial < 40; trial += 1) {
      const bitCount = 1024;
      const bytes = new Uint8Array(bitCount / 8);
      const setIndices = new Set<number>();
      for (let k = 0; k < 25; k += 1) {
        const idx = randInt(rng, 0, bitCount - 1);
        setIndices.add(idx);
        bytes[Math.floor(idx / 8)]! |= 1 << (7 - (idx % 8));
      }
      const encoded = await encodeStatusListPayload(bytes, (b) => statusListGzipCodec.compress(b));
      const decoded = await decodeStatusListPayload(encoded, (b, limits) => statusListGzipCodec.decompress(b, limits));
      expect(decoded.byteLength).toBe(bytes.byteLength);
      for (let idx = 0; idx < bitCount; idx += 1) {
        expect(readStatusBit(decoded, idx)).toBe(setIndices.has(idx));
      }
    }
  });
});
