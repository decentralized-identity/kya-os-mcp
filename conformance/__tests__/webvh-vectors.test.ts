/**
 * The did:webvh vectors (suite 1.16.0) are generated from fixed test keys at fixed times, so the
 * committed files are exactly what `pnpm run conformance:generate:webvh` writes, on every run, and
 * each negative `did-webvh-resolution` vector is refused for the check it was made to break.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { createDidWebvhResolver, WebvhVersionsSeen } from '../../src/index.js';
import { VECTORS_DIR, loadVectors } from '../loader.js';
import { vectorFileText } from '../numbers-as-written.js';
import { didWebvhUrls } from '../adapter-helpers.js';
import type { DidWebvhResolutionInput } from '../types.js';
import { webvhVectorFiles } from '../webvh-vectors.js';

describe('the committed did:webvh vector files', () => {
  it('are what their generator writes, on every run', async () => {
    for (const [name, file] of await webvhVectorFiles()) {
      const committed = readFileSync(join(VECTORS_DIR, name), 'utf8').replace(/\r\n/g, '\n');
      expect(vectorFileText(file, name, []), name).toBe(committed);
    }
  });
});

/** Why the reference resolver finds no document for the DID of the vector `id`, or `undefined` when it finds one. */
async function refusal(id: string): Promise<string | undefined> {
  const vector = loadVectors().find((item) => item.id === `did-webvh-resolution/${id}`);
  const input = vector!.input as DidWebvhResolutionInput;
  const urls = didWebvhUrls(input.did)!;
  const bodies: Record<string, string> = {};
  const serve = (log: string | undefined) => {
    for (const url of Object.keys(bodies)) delete bodies[url];
    if (log !== undefined) bodies[urls.log] = log;
    if (input.witness !== undefined) bodies[urls.witness] = JSON.stringify(input.witness);
    if (input.didWebDocument !== undefined) bodies[urls.didWeb] = JSON.stringify(input.didWebDocument);
  };
  const resolver = createDidWebvhResolver(
    {
      fetch: async (url: string) => {
        const body = bodies[url];
        return new Response(body ?? '', { status: body === undefined ? 404 : 200 });
      },
    },
    {
      cacheTtl: 0,
      versionsSeen: new WebvhVersionsSeen(),
      ...(input.requireWitnesses !== undefined ? { requireWitnesses: input.requireWitnesses } : {}),
    },
  );
  if (input.previousLog !== undefined) {
    serve(input.previousLog);
    await resolver.resolve(input.did);
  }
  serve(input.log);
  if ((await resolver.resolve(input.did, input.signedAt === undefined ? undefined : { signedAt: new Date(input.signedAt) })) !== null) return undefined;
  return resolver.lastFailure?.(input.did)?.detail;
}

describe('did-webvh-resolution vectors', () => {
  it.each([
    ['bad-scid', /does not hash to the SCID the DID names/],
    ['scid-of-another-did', /the SCID the DID names is not its log's SCID/],
    ['broken-hash-chain', /does not hash to its versionId from the entry before/],
    ['bad-entry-proof', /proof does not verify/],
    ['update-key-not-in-force', /not an update key in force/],
    ['update-key-rotated-out', /not an update key in force/],
    ['prerotation-broken', /did not commit to/],
    ['rollback', /ends at version 1, before version 2/],
    ['fork', /holds another entry at version 2/],
    ['deactivated-rolled-back', /ends at version 2, before version 3, which this verifier has seen/],
    ['rollback-signed-at', /ends at version 1, before version 2, which this verifier has seen/],
    ['log-too-long', /holds more than 1,000 entries/],
    ['log-blank-line', /holds a blank line, which is no entry/],
    ['witness-approval-missing', /witness approvals its threshold requires/],
    ['require-witnesses-unwitnessed', /names no witnesses/],
    ['version-time-not-increasing', /versionTime is not after the one before it/],
    ['deactivated', /is refused: it is deactivated$/],
    ['deactivated-signed-after', /it was deactivated when the evidence was signed/],
    ['witness-file-missing', /HTTP 404 for "https:\/\/witnessed\.example\.com\/\.well-known\/did-witness\.json"/],
    ['signed-before-genesis', /is refused: no entry of its log was in force when the evidence was signed/],
    ['parallel-did-web-only', /HTTP 404 for "https:\/\/agent\.example\.com\/agents\/pay-1\/did\.jsonl"/],
  ])('%s is refused for the check it breaks', async (id, reason) => {
    expect(await refusal(id)).toMatch(reason);
  });
});
