/**
 * Conformance harness TDD/regression test.
 *
 * The reference implementation MUST pass 100% of positive vectors and reject
 * 100% of negative vectors. This test runs the bundled vectors through the
 * reference adapter — the same path `npm run conformance` and CI use — and fails
 * the build on ANY mismatch, so a regression in a verify primitive surfaces here.
 * It runs the reference suite of `conformance/reference/` too, which is not
 * normative, as `npm run conformance -- --reference` does: the reference
 * implementation gives the reference's report of every vector by definition, so
 * a change to what it reports where the specification leaves a choice surfaces
 * here as well.
 */

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import { REFERENCE_DIR, VECTORS_DIR, loadReferenceVectors, loadVectors } from '../loader.js';
import { runConformance } from '../runner.js';
import { ReferenceConformanceAdapter } from '../reference-adapter.js';
import type { VectorCategory } from '../types.js';

const REQUIRED_CATEGORIES: VectorCategory[] = [
  'signed-proof',
  'delegation-chain',
  'status-list',
  'did-key-resolution',
  'did-web-resolution',
  'did-webvh-resolution',
  'card-proof',
  'entity-card',
  'audit-integrity',
  'negotiation',
  'agent-deployment',
  'workload-identity',
];

describe('KYA-OS conformance — reference implementation', () => {
  const vectors = loadVectors();

  it('covers every required category with both positive and negative vectors', () => {
    for (const category of REQUIRED_CATEGORIES) {
      const inCategory = vectors.filter((v) => v.category === category);
      expect(inCategory.length, `category ${category} has vectors`).toBeGreaterThan(0);
      expect(
        inCategory.some((v) => v.expected === 'pass'),
        `category ${category} has a positive vector`,
      ).toBe(true);
      expect(
        inCategory.some((v) => v.expected === 'fail'),
        `category ${category} has a negative vector`,
      ).toBe(true);
    }
  });

  it('passes 100% of positive vectors and rejects 100% of negative vectors', async () => {
    const report = await runConformance(new ReferenceConformanceAdapter(), vectors);
    const mismatches = report.results.filter((r) => !r.ok);
    // Surface a readable diff if anything fails.
    expect(
      mismatches.map((m) => `${m.id}: expected ${m.expected}, got ${m.actual} (${m.detail ?? ''})`),
    ).toEqual([]);
    expect(report.allMatched).toBe(true);
    expect(report.passed).toBe(vectors.length);
  });

  it('the runner exits clean only when every vector matches (allMatched invariant)', async () => {
    const report = await runConformance(new ReferenceConformanceAdapter(), vectors);
    expect(report.failed).toBe(0);
  });
});

describe('KYA-OS conformance: the reference suite, which is not normative', () => {
  const normative = loadVectors();
  const vectors = loadReferenceVectors();

  it('holds every vector of the normative suite, in its order, and then its own', () => {
    expect(vectors.slice(0, normative.length).map(({ id }) => id)).toEqual(normative.map(({ id }) => id));
    expect(vectors.length).toBeGreaterThan(normative.length);
    expect(vectors.some((vector) => vector.referenceReport !== undefined)).toBe(true);
  });

  it('passes the reference implementation on every vector, each held to its referenceReport too', async () => {
    const report = await runConformance(new ReferenceConformanceAdapter(), vectors);
    expect(report.results.filter((r) => !r.ok).map((m) => `${m.id}: expected ${m.expected}, got ${m.actual} (${m.detail ?? ''})`)).toEqual([]);
    expect(report.passed).toBe(vectors.length);
  });
});

describe('the loader of the reference suite', () => {
  const NAME = 'entity-card-attestation.json';
  const reference = JSON.parse(readFileSync(join(REFERENCE_DIR, NAME), 'utf8')) as Record<string, unknown> & { reports: { id: string }[] };

  /** What loadReferenceVectors throws, or `undefined`, for the bundled vectors under a reference file changed by `change`. */
  function loadingWith(change: (file: typeof reference) => unknown): string | undefined {
    const dir = mkdtempSync(join(tmpdir(), 'kya-os-reference-'));
    try {
      writeFileSync(join(dir, NAME), JSON.stringify(change(structuredClone(reference))));
      loadReferenceVectors(VECTORS_DIR, dir);
      return undefined;
    } catch (error) {
      return error instanceof Error ? error.message : String(error);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it('reads the bundled reference file', () => {
    expect(loadingWith((file) => file)).toBeUndefined();
  });

  it('refuses a file of another version than the vector file it overlays, or that names none', () => {
    expect(loadingWith((file) => ({ ...file, version: '1.16.0' }))).toMatch(/is of version 1\.16\.0/);
    expect(loadingWith((file) => ({ ...file, overlays: 'no-such-file.json' }))).toMatch(/does not name a vector file/);
  });

  it('refuses a report on a vector the file it overlays does not hold, or on one twice', () => {
    expect(loadingWith((file) => ({ ...file, reports: [...file.reports, { ...file.reports[0]!, id: 'entity-card/no-such-vector' }] })))
      .toMatch(/reports on entity-card\/no-such-vector, which entity-card-attestation\.json does not hold/);
    expect(loadingWith((file) => ({ ...file, reports: [...file.reports, file.reports[0]!] }))).toMatch(/twice/);
  });

  it('refuses a list of codes that is not two or more in code-point order', () => {
    const coded = (code: unknown) => (file: typeof reference) => ({
      ...file,
      reports: [{ ...file.reports[0]!, referenceReport: { attestations: [{ recognized: true, checked: true, verified: false, code }] } }],
    });
    expect(loadingWith(coded(['untrusted_issuer']))).toMatch(/two or more non-empty strings in code-point order/);
    expect(loadingWith(coded(['untrusted_issuer', 'attestation_malformed']))).toMatch(/two or more non-empty strings in code-point order/);
    expect(loadingWith(coded(['attestation_malformed', 'untrusted_issuer']))).toBeUndefined();
  });

  it('refuses a vector file that gives a referenceReport itself', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kya-os-vectors-'));
    try {
      const [vector] = (JSON.parse(readFileSync(join(VECTORS_DIR, NAME), 'utf8')) as { vectors: Record<string, unknown>[] }).vectors;
      writeFileSync(join(dir, NAME), JSON.stringify({ version: '1.0.0', category: 'entity-card', vectors: [{ ...vector, referenceReport: vector!['expectedReport'] }] }));
      expect(() => loadVectors(dir)).toThrow(/states "referenceReport"/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
