/**
 * The Workload API client is the package's one user of Node's HTTP/2, and it sits behind an entry
 * point of its own, `@kya-os/mcp/spiffe/workload-api`. An adopter who imports the package's root or
 * `./spiffe`, and never the client's entry, loads none of `http2`, `net` or `tls`, and installs
 * nothing for the client: the package's dependencies are the ones it had before the client.
 *
 * Each entry is imported by the package's own name in a process of its own, as an adopter imports
 * it, so the exports map and the built files are what is read, and the process then says which of
 * Node's network modules it holds. That reads `dist/`, which CI builds before it tests. A process
 * started through a TypeScript loader cannot say it: the loader holds `net` itself. Nor can the
 * test's own process, which holds `net` already, so the check stays in a process of its own.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import * as entry from '../workload-api-client.js';
import { DEFAULT_ANSWER_WITHIN_MS } from '../workload-api-timing.js';

const PACKAGE_ROOT = fileURLToPath(new URL('../../../../', import.meta.url));
const SPIFFE_SOURCE = fileURLToPath(new URL('../', import.meta.url));
const PACKAGE = JSON.parse(readFileSync(join(PACKAGE_ROOT, 'package.json'), 'utf8')) as {
  name: string;
  dependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
};
const BUILT = existsSync(join(PACKAGE_ROOT, 'dist', 'index.js'));

if (!BUILT && process.env.CI) {
  throw new Error('workload-api-entry: dist/ is missing; CI must run `pnpm build` before `pnpm test`');
}

/**
 * The child: it imports the entry, then reads Node's list of the modules it has loaded, before
 * anything touches `process.stdout`, which loads `net` for a pipe, and writes what it found to the
 * pipe's descriptor directly.
 */
const CHILD = (entry: string): string => `
await import(${JSON.stringify(entry)});
const held = process.moduleLoadList
  .filter((name) => /^NativeModule (http2|net|tls)$/.test(name))
  .map((name) => name.slice('NativeModule '.length));
(await import('node:fs')).writeSync(1, JSON.stringify(held));
`;

/** Which of `http2`, `net` and `tls` a fresh process holds once it has imported `entry`. */
function networkAfter(entry: string): string[] {
  const env = { ...process.env };
  delete env.NODE_OPTIONS;
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', CHILD(entry)], {
    cwd: PACKAGE_ROOT,
    env,
    encoding: 'utf8',
  });
  expect(result.status, `importing ${entry}: ${result.stderr}`).toBe(0);
  return (JSON.parse(result.stdout) as string[]).sort();
}

/** What a file of the client imports: every module specifier in it. */
function importsOf(file: string): string[] {
  const text = readFileSync(join(SPIFFE_SOURCE, file), 'utf8');
  const found = text.matchAll(/^\s*(?:import|export)\b[^'"]*?from\s+['"]([^'"]+)['"]|^\s*import\s+['"]([^'"]+)['"]|\bimport\(\s*['"]([^'"]+)['"]\s*\)/gm);
  return [...found].map((match) => match[1] ?? match[2] ?? match[3] ?? '');
}

describe.skipIf(!BUILT)("the Workload API client's entry point", () => {
  it("loads Node's HTTP/2 and net, which nothing else of the package may", () => {
    expect(networkAfter(`${PACKAGE.name}/spiffe/workload-api`)).toEqual(expect.arrayContaining(['http2', 'net']));
  });

  it.each([
    ["the package's root", PACKAGE.name],
    ['./spiffe', `${PACKAGE.name}/spiffe`],
  ])('is all an adopter loads them by: one who imports %s alone holds none of http2, net or tls', (_name, entry) => {
    expect(networkAfter(entry)).toEqual([]);
  });
});

describe("what the Workload API client's entry point gives", () => {
  it('is the way to connect, the error a call fails with, and the deadline a call gets where none is given', () => {
    expect(Object.keys(entry).sort()).toEqual(['DEFAULT_ANSWER_WITHIN_MS', 'WorkloadApiError', 'connectWorkloadApi']);
    expect(entry.DEFAULT_ANSWER_WITHIN_MS).toBe(DEFAULT_ANSWER_WITHIN_MS);
  });
});

describe('what the Workload API client brings', () => {
  it('adds no package to what installing the library installs', () => {
    expect(Object.keys(PACKAGE.dependencies ?? {}).sort()).toEqual(['jose', 'json-canonicalize', 'zod']);
    expect(Object.keys(PACKAGE.peerDependencies ?? {}).sort()).toEqual(['@modelcontextprotocol/sdk']);
    expect(Object.keys(PACKAGE.optionalDependencies ?? {}).sort()).toEqual(['didwebvh-ts']);
  });

  it("imports from outside the library node:http2 and node:net alone, in each of the client's files", () => {
    const files = readdirSync(SPIFFE_SOURCE).filter((name) => /^workload-api-.+\.ts$/.test(name));
    expect(files).toContain('workload-api-client.ts');
    for (const file of files) {
      const outside = importsOf(file).filter((specifier) => !specifier.startsWith('.'));
      expect(outside.filter((specifier) => specifier !== 'node:http2' && specifier !== 'node:net'), file).toEqual([]);
    }
  });
});
