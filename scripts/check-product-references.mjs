#!/usr/bin/env node
/**
 * Fails when the name of a proprietary product or service appears where the open specification and
 * its reference implementation are written: the TypeScript under `src/`, and every Markdown
 * document but the changelogs, which record each release as it was published.
 *
 * Other `@kya-os/<product>` packages, such as `@kya-os/argus`, are caught by their product name, so
 * the `@kya-os` scope, this package's own, is not on the list. Nor is "Checkpoint": the audit
 * specification uses the word for a signed tree head, as RFC 9162 does, so a product of that name
 * is kept out by review.
 *
 * Run from the repository root: `node scripts/check-product-references.mjs`.
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import process from 'node:process';

/**
 * The names checked in source, each matched anywhere in a line, in any case. The last is a hosted
 * wallet's domain, written as the domain is, so `kya-os.org` and a `kya.identity` member pass.
 */
const IN_SOURCE = [/kta/i, /bouncer/i, /argus/i, /agentshield/i, /knowthat/i, /kya\.id(?![a-z0-9-])/i];

/**
 * The names checked in prose: those of {@link IN_SOURCE}, with "kta" only as a word of its own, so
 * "Okta" passes, and "vouched" too, except in a maintainer's contact address.
 */
const IN_PROSE = [/\bkta\b/i, /bouncer/i, /argus/i, /agentshield/i, /knowthat/i, /(?<!@)vouched/i, /kya\.id(?![a-z0-9-])/i];

/** The names `path` is checked for, or none when it is not checked. */
function namesFor(path) {
  if (path.startsWith('src/') && path.endsWith('.ts')) return IN_SOURCE;
  if (/\.mdx?$/.test(path) && !/(^|\/)CHANGELOG\.md$/.test(path) && !path.startsWith('.changes/')) return IN_PROSE;
  return undefined;
}

const tracked = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8' }).split('\0').filter(Boolean);
const found = [];
for (const path of tracked) {
  const names = namesFor(path);
  if (names === undefined) continue;
  readFileSync(path, 'utf8')
    .split('\n')
    .forEach((line, index) => {
      if (names.some((name) => name.test(line))) found.push({ path, line: index + 1, text: line.trim() });
    });
}

if (found.length > 0) {
  for (const { path, line, text } of found) {
    process.stdout.write(`::error file=${path},line=${line}::A product name in the open specification or its reference implementation: ${text}\n`);
  }
  process.stdout.write(`Product references found: ${found.length}. Describe the role, such as "a remote recorder", instead of naming a product.\n`);
  process.exit(1);
}
process.stdout.write('No product references found in src/ or the Markdown documents.\n');
