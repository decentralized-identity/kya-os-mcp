#!/usr/bin/env node
/**
 * Fetches the x509-limbo suite file (https://github.com/C2SP/x509-limbo) at the commit that
 * `src/integrations/spiffe/__tests__/x509-limbo.pin.json` pins, into
 * `node_modules/.cache/x509-limbo/<commit>/`, and holds its bytes to the pin's length and SHA-256.
 * The file is 42 MB, so it is fetched and not committed. A copy already there with the pin's
 * digest is kept, so only the first run reads the network.
 *
 * Nothing of the file is parsed or run here: it is written only once its digest is the pin's, and
 * `src/integrations/spiffe/__tests__/helpers/x509-limbo.ts` checks the digest again before it
 * reads a byte of it. To move the pin, set `commit`, `sha256` and `bytes` together, run the suite,
 * and account for each case it then names (`helpers/x509-limbo-scope.ts`).
 *
 * Run from the repository root: `node scripts/fetch-x509-limbo.mjs` (`npm run test:x509-limbo`
 * runs it first).
 */
import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import process from 'node:process';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const ATTEMPTS = 3;
const root = dirname(dirname(fileURLToPath(import.meta.url)));
const pin = JSON.parse(readFileSync(join(root, 'src/integrations/spiffe/__tests__/x509-limbo.pin.json'), 'utf8'));
const target = join(root, 'node_modules/.cache/x509-limbo', pin.commit, pin.file);
const url = `${pin.repository.replace('https://github.com/', 'https://raw.githubusercontent.com/')}/${pin.commit}/${pin.file}`;

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** The copy already fetched, when its digest is the pin's. */
function kept() {
  try {
    return sha256(readFileSync(target)) === pin.sha256;
  } catch {
    return false;
  }
}

/** The file's bytes, read no further than the pin's length. */
async function fetched() {
  const response = await fetch(url);
  if (!response.ok || response.body === null) throw new Error(`${url} answered ${response.status}`);
  const chunks = [];
  let length = 0;
  for await (const chunk of response.body) {
    length += chunk.length;
    if (length > pin.bytes) throw new Error(`${url} is longer than the ${pin.bytes} bytes the pin states`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

if (kept()) {
  process.stdout.write(`x509-limbo ${pin.commit.slice(0, 12)} is at ${target}\n`);
  process.exit(0);
}

for (let attempt = 1; attempt <= ATTEMPTS; attempt += 1) {
  try {
    const bytes = await fetched();
    const digest = sha256(bytes);
    if (bytes.length !== pin.bytes || digest !== pin.sha256) {
      // Not a fault of the network: the commit's file is not what the pin says, and no retry changes that.
      process.stderr.write(`${url} is ${bytes.length} bytes with SHA-256 ${digest}; the pin states ${pin.bytes} bytes and ${pin.sha256}. Nothing was written.\n`);
      process.exit(1);
    }
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(`${target}.part`, bytes);
    renameSync(`${target}.part`, target);
    process.stdout.write(`x509-limbo ${pin.commit.slice(0, 12)} fetched to ${target}\n`);
    process.exit(0);
  } catch (error) {
    process.stderr.write(`x509-limbo fetch, attempt ${attempt} of ${ATTEMPTS}: ${error instanceof Error ? error.message : String(error)}\n`);
    if (attempt < ATTEMPTS) await sleep(2000 * attempt);
  }
}
process.exit(1);
