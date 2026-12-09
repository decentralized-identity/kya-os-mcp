/**
 * Checks the Durable Object records against the did:webvh version store contract, and then what
 * their compare-and-set answers for a record that is the version to keep already, with the object
 * run locally in workerd, the Workers runtime, through Miniflare.
 */

import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import { createWebvhVersionStore } from '@kya-os/mcp';
import { assertWebvhVersionStoreContract, evaluateWebvhVersionStoreContract } from '@kya-os/mcp/delegation/testing';
import { durableObjectWebvhVersionRecords } from '../src/durable-object-records.js';
import { printReport } from './report.js';
import { checkUnchangedRecord } from './unchanged-record.js';

const bundle = await build({
  entryPoints: [fileURLToPath(new URL('../src/durable-object.ts', import.meta.url))],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  external: ['cloudflare:workers'],
  write: false,
});
const worker = () =>
  new Miniflare({
    modules: true,
    script: `${bundle.outputFiles[0]!.text}\nexport default { fetch: () => new Response(null, { status: 404 }) };`,
    compatibilityDate: '2026-07-01',
    durableObjects: { WEBVH_VERSIONS_SEEN: 'WebvhVersionSeen' },
  });

type Namespace = Parameters<typeof durableObjectWebvhVersionRecords>[0];
const running = worker();
// The same store over a runtime that has been stopped, whose every call fails.
const stopped = worker();
const stoppedNamespace = (await stopped.getDurableObjectNamespace('WEBVH_VERSIONS_SEEN')) as unknown as Namespace;
await stopped.dispose();
try {
  const namespace = (await running.getDurableObjectNamespace('WEBVH_VERSIONS_SEEN')) as unknown as Namespace;
  const report = await evaluateWebvhVersionStoreContract(() => createWebvhVersionStore(durableObjectWebvhVersionRecords(namespace)), {
    createFailingStore: () => createWebvhVersionStore(durableObjectWebvhVersionRecords(stoppedNamespace)),
  });
  printReport(report);
  assertWebvhVersionStoreContract(report);
  await checkUnchangedRecord(durableObjectWebvhVersionRecords(namespace));
} finally {
  await running.dispose();
}
