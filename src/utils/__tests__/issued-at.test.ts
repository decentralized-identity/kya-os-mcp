import { describe, expect, it } from 'vitest';
import { hasExpired, issuedAhead, outlives } from '../issued-at.js';

const T0_SEC = Date.parse('2026-11-12T09:00:00Z') / 1000;

describe('whether a token was issued ahead of now', () => {
  // Read 999 ms into the second: now is that second, whole, as `jose` reads it for `exp` and `nbf`.
  const NOW_MS = T0_SEC * 1000 + 999;

  it.each<[string, number, number, boolean]>([
    ['issued now', T0_SEC, 5, false],
    ['issued in the past', T0_SEC - 100, 5, false],
    ['issued as far ahead as the skew allowed', T0_SEC + 5, 5, false],
    ['issued half a second past the skew allowed, though now is most of a second on', T0_SEC + 5.5, 5, true],
    ['issued a second past the skew allowed', T0_SEC + 6, 5, true],
    ['issued within the second, with no skew allowed', T0_SEC + 0.5, 0, true],
    ['issued at the start of the second, with no skew allowed', T0_SEC, 0, false],
  ])('takes a token %s, at %s with %s s of skew, to be ahead: %s', (_name, iat, toleranceSec, ahead) => {
    expect(issuedAhead(iat, NOW_MS, toleranceSec)).toBe(ahead);
  });
});

describe('whether a token is valid for longer than a verifier accepts', () => {
  const NOW_MS = T0_SEC * 1000 + 999;

  it.each<[string, number, number | undefined, boolean]>([
    ['for exactly that long from when it says it was issued', T0_SEC - 10 + 300, T0_SEC - 10, false],
    ['for a second longer than that', T0_SEC - 10 + 301, T0_SEC - 10, true],
    ['for that long, issued a little ahead of now, as it says', T0_SEC + 5 + 300, T0_SEC + 5, false],
    ['for a fraction of a second longer, issued ahead', T0_SEC + 5 + 300.5, T0_SEC + 5, true],
    ['for that long from now, stating no iat', T0_SEC + 300, undefined, false],
    ['for a second longer from now, stating no iat, though now is most of a second on', T0_SEC + 301, undefined, true],
  ])('takes a token valid %s, expiring at %s and issued at %s, to outlive 300 s: %s', (_name, exp, iat, outlived) => {
    expect(outlives(exp, iat, NOW_MS, 300)).toBe(outlived);
  });
});

describe('whether a token has expired', () => {
  it.each<[string, number, number, boolean]>([
    ['the second before its exp and the skew', (T0_SEC + 5) * 1000 - 1, 5, false],
    ['at its exp and the skew, as jose holds it', (T0_SEC + 5) * 1000, 5, true],
    ['at its exp, with no skew allowed', T0_SEC * 1000, 0, true],
    ['the millisecond before its exp, with no skew allowed', T0_SEC * 1000 - 1, 0, false],
  ])('takes a token read %s, at %s ms with %s s of skew, to have expired: %s', (_name, nowMs, toleranceSec, expired) => {
    expect(hasExpired(T0_SEC, nowMs, toleranceSec)).toBe(expired);
  });

  it.each<[string, number, number, number]>([
    ['an exp', Number.NaN, T0_SEC * 1000, 5],
    ['a now', T0_SEC, Number.NaN, 5],
    ['a skew', T0_SEC, T0_SEC * 1000, Number.NaN],
  ])('has expired with %s that is no number', (_name, exp, nowMs, toleranceSec) => {
    expect(hasExpired(exp, nowMs, toleranceSec)).toBe(true);
  });
});

describe('a token held to a rule that is no number', () => {
  const NOW_MS = T0_SEC * 1000;

  it.each<[string, number, number, number]>([
    ['an iat', Number.NaN, NOW_MS, 5],
    ['a now', T0_SEC, Number.NaN, 5],
    ['a skew', T0_SEC, NOW_MS, Number.NaN],
  ])('is issued ahead with %s that is no number', (_name, iat, nowMs, toleranceSec) => {
    expect(issuedAhead(iat, nowMs, toleranceSec)).toBe(true);
  });

  it.each<[string, number, number | undefined, number, number]>([
    ['an exp', Number.NaN, T0_SEC, NOW_MS, 300],
    ['an iat', T0_SEC + 10, Number.NaN, NOW_MS, 300],
    ['a now, stating no iat', T0_SEC + 10, undefined, Number.NaN, 300],
    ['a lifetime', T0_SEC + 10, T0_SEC, NOW_MS, Number.NaN],
  ])('outlives a lifetime with %s that is no number', (_name, exp, iat, nowMs, maxLifetimeSec) => {
    expect(outlives(exp, iat, nowMs, maxLifetimeSec)).toBe(true);
  });
});
