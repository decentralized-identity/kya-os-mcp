#!/usr/bin/env node
/**
 * Deterministic generator for the call record vectors, `conformance/call-record/vectors.json`
 * (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"). The format is the library's own and
 * no specification defines it, so these vectors are not part of the pinned conformance suite. The
 * parties' keys and the clock are fixed (./kit.ts), so re-running reproduces a byte-identical file.
 *
 *   run:  tsx conformance/call-record/generate.ts   (npm run conformance:generate:call-record)
 */

import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { holdCases } from './hold-cases.js';
import { keyCases, stoppedIds, tagCases } from './key-cases.js';
import { readCases } from './cases.js';
import { signatureCases } from './signature-cases.js';
import { webCases } from './web-cases.js';
import { AGENT, AGENT_JWK, NOW, SECRET, SERVER_DID, SERVER_JWK, WALLET_DID } from './kit.js';

export const VECTORS_FILE = join(fileURLToPath(new URL('.', import.meta.url)), 'vectors.json');

export async function callRecordVectorText(): Promise<string> {
  const file = {
    suite: 'kya-call-record',
    description:
      'Vectors of the call record (REFERENCE-IMPLEMENTATION.md, "A call record a server signs"). `read` is what a reader makes of a record; `hold` is what a wallet holds a record that was read to; `signatures` is what the check of the signature of a record against the DID document of its server comes to; `web` is which servers a wallet can check a record of; `keys`, `tags` and `stopped` are what an implementation derives. The parties and the secret are test-only.',
    now: NOW,
    parties: { server: { did: SERVER_DID, publicKeyJwk: SERVER_JWK }, wallet: WALLET_DID, agent: { did: AGENT.did, publicKeyJwk: AGENT_JWK } },
    secret: Buffer.from(SECRET).toString('hex'),
    read: await readCases(),
    hold: await holdCases(),
    signatures: await signatureCases(),
    web: webCases(),
    keys: await keyCases(),
    tags: await tagCases(),
    stopped: await stoppedIds(),
  };
  return `${JSON.stringify(file, null, 2)}\n`;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  writeFileSync(VECTORS_FILE, await callRecordVectorText(), 'utf8');
  console.log(`wrote ${VECTORS_FILE}`);
}
